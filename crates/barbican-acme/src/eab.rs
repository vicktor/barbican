//! Register a durable account key with a CA that requires external account binding.
use crate::{Error, transport::Https};
use aws_lc_rs::{
    hmac,
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http::{HeaderMap, Method, Request, StatusCode};
use instant_acme::HttpClient;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs::File, io::Read, path::PathBuf};
use zeroize::Zeroizing;

/// EAB identifier and an operator-provided private file containing the base64url MAC key.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    /// Key identifier issued by this CA.
    pub kid: String,
    /// Absolute path to a private 0600 credential file.
    pub key_file: PathBuf,
}

impl Binding {
    pub(crate) fn validate(&self) -> Result<(), Error> {
        if self.kid.is_empty()
            || self.kid.len() > 1024
            || !self.kid.bytes().all(|b| b.is_ascii_graphic())
            || !self.key_file.is_absolute()
        {
            return Err(Error::Invalid(
                "invalid EAB key identifier or credential path",
            ));
        }
        Ok(())
    }
    pub(crate) fn account_name(&self) -> String {
        let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, self.kid.as_bytes());
        format!("eab-{}", B64.encode(hash))
    }
    fn mac_key(&self) -> Result<hmac::Key, Error> {
        use rustix::fs::{Mode, OFlags, open};
        self.validate()?;
        let file = File::from(open(
            &self.key_file,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?);
        crate::store::check(&file, false)?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take(4097).read_to_end(&mut bytes)?;
        if bytes.len() > 4096 {
            return Err(Error::Invalid("oversized EAB credential"));
        }
        let key = Zeroizing::new(
            B64.decode(bytes.trim_ascii())
                .map_err(|_| Error::Invalid("invalid base64url EAB credential"))?,
        );
        if key.len() < 32 {
            return Err(Error::Invalid("HS256 EAB requires at least 256 key bits"));
        }
        Ok(hmac::Key::new(hmac::HMAC_SHA256, &key))
    }
}

async fn exchange(
    client: &Https,
    method: Method,
    url: &str,
    body: Option<&Value>,
) -> Result<(StatusCode, HeaderMap, Value), Error> {
    if !crate::secure_url(url) {
        return Err(Error::Invalid("invalid HTTPS ACME endpoint"));
    }
    let mut request = Request::builder().method(method).uri(url).header(
        "user-agent",
        concat!("Barbican/", env!("CARGO_PKG_VERSION")),
    );
    let bytes = if let Some(value) = body {
        request = request.header("content-type", "application/jose+json");
        serde_json::to_vec(value).map_err(|_| Error::Invalid("invalid ACME envelope"))?
    } else {
        Vec::new()
    };
    let mut reply = client
        .request(
            request
                .body(bytes.into())
                .map_err(|_| Error::Invalid("invalid ACME request"))?,
        )
        .await
        .map_err(|_| Error::Remote("account registration request"))?;
    let data = reply
        .body
        .into_bytes()
        .await
        .map_err(|_| Error::Remote("account registration response"))?;
    let value = if data.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&data).map_err(|_| Error::Remote("invalid account response"))?
    };
    Ok((reply.parts.status, reply.parts.headers, value))
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str, Error> {
    value[name]
        .as_str()
        .ok_or(Error::Remote("incomplete ACME directory"))
}

fn jws(
    header: &Value,
    payload: &Value,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, Error>,
) -> Result<Value, Error> {
    let encode = |v: &Value| {
        serde_json::to_vec(v)
            .map(|s| B64.encode(s))
            .map_err(|_| Error::Invalid("invalid ACME envelope"))
    };
    let protected = encode(header)?;
    let payload = encode(payload)?;
    let signature = sign(format!("{protected}.{payload}").as_bytes())?;
    Ok(json!({"protected":protected,"payload":payload,"signature":B64.encode(signature)}))
}

pub(crate) async fn register(
    client: &Https,
    directory: &str,
    key: &[u8],
    binding: &Binding,
) -> Result<String, Error> {
    let mac = binding.mac_key()?;
    let signer = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, key)
        .map_err(|_| Error::Invalid("invalid account signing key"))?;
    let point = signer.public_key().as_ref();
    if point.len() != 65 || point[0] != 4 {
        return Err(Error::Invalid("invalid P-256 account key"));
    }
    let jwk = json!({"kty":"EC","crv":"P-256","x":B64.encode(&point[1..33]),"y":B64.encode(&point[33..])});
    let (status, _, info) = exchange(client, Method::GET, directory, None).await?;
    if !status.is_success() {
        return Err(Error::Remote("ACME directory"));
    }
    let url = field(&info, "newAccount")?;
    let binding = jws(
        &json!({"alg":"HS256","kid":binding.kid,"url":url}),
        &jwk,
        |input| Ok(hmac::sign(&mac, input).as_ref().to_vec()),
    )?;
    let payload = json!({"termsOfServiceAgreed":true,"externalAccountBinding":binding});
    for _ in 0..3 {
        let (status, headers, _) =
            exchange(client, Method::HEAD, field(&info, "newNonce")?, None).await?;
        let nonce = headers
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .filter(|v| status.is_success() && !v.is_empty())
            .ok_or(Error::Remote("ACME nonce"))?;
        let envelope = jws(
            &json!({"alg":"ES256","jwk":jwk,"nonce":nonce,"url":url}),
            &payload,
            |input| {
                signer
                    .sign(&SystemRandom::new(), input)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| Error::Invalid("account signing failed"))
            },
        )?;
        let (status, headers, result) =
            exchange(client, Method::POST, url, Some(&envelope)).await?;
        if status == StatusCode::BAD_REQUEST
            && result["type"] == "urn:ietf:params:acme:error:badNonce"
        {
            continue;
        }
        if !matches!(status, StatusCode::OK | StatusCode::CREATED)
            || result["status"] != "valid"
            || (status == StatusCode::CREATED && result["externalAccountBinding"] != binding)
        {
            return Err(Error::Remote("external account binding"));
        }
        return headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .filter(|s| crate::secure_url(s))
            .map(str::to_owned)
            .ok_or(Error::Remote("ACME account location"));
    }
    Err(Error::Remote("ACME nonce retries exhausted"))
}
