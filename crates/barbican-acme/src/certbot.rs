//! Read a stable Certbot lineage without running hooks or opening external symlink targets.
use crate::{
    Certificate, Error, KeyType,
    profile::{Challenge, Profile},
};
use rustix::fs::{Mode, OFlags, open, openat, readlinkat};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};
use std::{collections::BTreeMap, fs::File, io::Read, os::unix::fs::MetadataExt, path::Path};
use x509_parser::public_key::PublicKey;
use zeroize::Zeroizing;

const READ: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);
const DIR: OFlags = READ.union(OFlags::DIRECTORY);

fn owned(file: &File, secret: bool) -> Result<(), Error> {
    let m = file.metadata()?;
    if (m.uid() != 0 && m.uid() != rustix::process::geteuid().as_raw())
        || m.mode() & if secret { 0o077 } else { 0o022 } != 0
    {
        return Err(Error::Invalid("unsafe Certbot ownership or permissions"));
    }
    Ok(())
}

fn sub(parent: &File, name: &str) -> Result<File, Error> {
    let file = File::from(openat(parent, name, DIR, Mode::empty())?);
    owned(&file, false)?;
    Ok(file)
}

fn read(parent: &File, name: &str, secret: bool) -> Result<Zeroizing<String>, Error> {
    const LIMIT: u64 = 1024 * 1024;
    let file = File::from(openat(parent, name, READ, Mode::empty())?);
    owned(&file, secret)?;
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.len() > LIMIT {
        return Err(Error::Invalid("invalid Certbot input file"));
    }
    let mut text = Zeroizing::new(String::with_capacity(
        usize::try_from(m.len()).unwrap_or_default(),
    ));
    file.take(LIMIT + 1).read_to_string(&mut text)?;
    if text.len() as u64 != m.len() {
        return Err(Error::Invalid("Certbot file changed during import"));
    }
    Ok(text)
}

fn section(text: &str) -> Result<BTreeMap<(&str, &str), &str>, Error> {
    let mut fields = BTreeMap::new();
    let mut scope = "";
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        if line.starts_with('[') && line.ends_with(']') {
            scope = line;
            continue;
        }
        if !scope.is_empty() && scope != "[renewalparams]" {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or(Error::Invalid("malformed Certbot renewal file"))?;
        if fields.insert((scope, key.trim()), value.trim()).is_some() {
            return Err(Error::Invalid("duplicate Certbot renewal setting"));
        }
    }
    Ok(fields)
}

fn archive_name(live: &File, name: &str, kind: &str) -> Result<(String, u64), Error> {
    let target = readlinkat(live, format!("{kind}.pem"), Vec::new())?;
    let target = target
        .to_str()
        .map_err(|_| Error::Invalid("invalid Certbot archive link"))?;
    let digits = target
        .strip_prefix(&format!("../../archive/{name}/{kind}"))
        .and_then(|s| s.strip_suffix(".pem"))
        .filter(|s| !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or(Error::Invalid(
            "Certbot link must select its own numbered archive file",
        ))?;
    let version = digits
        .parse()
        .map_err(|_| Error::Invalid("invalid Certbot archive revision"))?;
    Ok((format!("{kind}{digits}.pem"), version))
}

/// A validated certificate, private key and corresponding native renewal policy.
pub struct Lineage {
    /// Certbot renewal configuration basename.
    pub name: String,
    /// Leaf and full chain plus the matching secret key.
    pub certificate: Certificate,
    /// Settings for the first native renewal.
    pub profile: Profile,
}

fn inspect(chain: &str, key: &str) -> Result<(Vec<String>, KeyType), Error> {
    let invalid = || Error::Invalid("invalid or mismatched Certbot certificate and private key");
    let ders = CertificateDer::pem_slice_iter(chain.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let der = ders.first().ok_or_else(invalid)?;
    let (_, leaf) = x509_parser::parse_x509_certificate(der).map_err(|_| invalid())?;
    let san = leaf
        .subject_alternative_name()
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    let names = san
        .value
        .general_names
        .iter()
        .map(|san| match san {
            x509_parser::extensions::GeneralName::DNSName(name) => Ok(name.to_ascii_lowercase()),
            _ => Err(Error::Invalid(
                "only DNS certificate lineages can be imported",
            )),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let public = leaf.public_key().parsed().map_err(|_| invalid())?;
    let algorithm = match (&public, public.key_size()) {
        (PublicKey::RSA(_), 2048) => KeyType::Rsa2048,
        (PublicKey::RSA(_), 3072) => KeyType::Rsa3072,
        (PublicKey::EC(_), 256) => KeyType::P256,
        _ => return Err(Error::Invalid("unsupported Certbot key type for renewal")),
    };
    let private =
        Zeroizing::new(PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|_| invalid())?);
    let signer =
        rustls::crypto::aws_lc_rs::sign::any_supported_type(&private).map_err(|_| invalid())?;
    CertifiedKey::new(ders, signer)
        .keys_match()
        .map_err(|_| invalid())?;
    Ok((names, algorithm))
}

fn check_hooks(fields: &BTreeMap<(&str, &str), &str>) -> Result<(), Error> {
    if [
        "pre_hook",
        "post_hook",
        "renew_hook",
        "deploy_hook",
        "manual_auth_hook",
        "manual_cleanup_hook",
    ]
    .iter()
    .any(|k| {
        fields
            .get(&("[renewalparams]", *k))
            .is_some_and(|v| !v.is_empty())
    }) {
        return Err(Error::Invalid(
            "review and explicitly migrate Certbot hooks before importing",
        ));
    }
    Ok(())
}

fn check_paths(
    fields: &BTreeMap<(&str, &str), &str>,
    root_path: &Path,
    name: &str,
) -> Result<(), Error> {
    for (field, wanted) in [
        ("archive_dir", root_path.join("archive").join(name)),
        (
            "privkey",
            root_path.join("live").join(name).join("privkey.pem"),
        ),
        (
            "fullchain",
            root_path.join("live").join(name).join("fullchain.pem"),
        ),
    ] {
        let from_conf = fields
            .get(&("", field))
            .ok_or(Error::Invalid("missing Certbot lineage path"))?;
        // macOS may spell the same trusted root as /tmp or /private/tmp.
        let expected = Path::new(from_conf).file_name() == wanted.file_name()
            && Path::new(from_conf)
                .parent()
                .and_then(|p| p.canonicalize().ok())
                == wanted.parent().map(Path::to_owned);
        if !expected {
            return Err(Error::Invalid(
                "renewal paths must identify this Certbot lineage",
            ));
        }
    }
    Ok(())
}

/// Import each HTTP-validated lineage in an explicitly selected Certbot installation.
/// DNS lineages require an explicit zone-scoped native provider configuration.
/// All source files are opened read-only.
///
/// # Errors
/// Returns an error before returning any lineages on invalid settings, ownership, file
/// type, inconsistent revisions, unsupported hooks or key mismatch.
pub fn read_lineages(root: &Path, dns: Option<&Challenge>) -> Result<Vec<Lineage>, Error> {
    let root_path = root.canonicalize()?;
    let root = File::from(open(&root_path, DIR, Mode::empty())?);
    owned(&root, false)?;
    let renewal = sub(&root, "renewal")?;
    let live = sub(&root, "live")?;
    let archive = sub(&root, "archive")?;
    let mut result = Vec::new();
    let mut total = 0;
    for entry in rustix::fs::Dir::read_from(&renewal)? {
        let entry = entry?;
        let Some(name) = entry
            .file_name()
            .to_str()
            .ok()
            .and_then(|s| s.strip_suffix(".conf"))
        else {
            continue;
        };
        if name.is_empty()
            || name.len() > 253
            || name == "."
            || name == ".."
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
            || result.len() >= 128
        {
            return Err(Error::Invalid(
                "invalid Certbot lineage name or excessive lineage count",
            ));
        }
        let conf = read(&renewal, &format!("{name}.conf"), false)?;
        let fields = section(&conf)?;
        let param = |field| fields.get(&("[renewalparams]", field)).copied();
        check_hooks(&fields)?;
        let challenge = match param("authenticator") {
            Some("nginx" | "webroot" | "standalone") => Challenge::Http,
            Some("dns-cloudflare") => dns
                .filter(|c| matches!(c, Challenge::Cloudflare { .. }))
                .cloned()
                .ok_or(Error::Invalid(
                    "provide a scoped Cloudflare zone and credentials for import",
                ))?,
            _ => return Err(Error::Invalid("unsupported Certbot authenticator")),
        };
        let live_dir = sub(&live, name)?;
        let archive_dir = sub(&archive, name)?;
        check_paths(&fields, &root_path, name)?;
        let (chain, n) = archive_name(&live_dir, name, "fullchain")?;
        let (key, k) = archive_name(&live_dir, name, "privkey")?;
        if n != k {
            return Err(Error::Invalid(
                "Certbot renewal is in progress; retry import",
            ));
        }
        let chain = read(&archive_dir, &chain, false)?.to_string();
        let key = read(&archive_dir, &key, true)?;
        let (names, key_type) = inspect(&chain, &key)?;
        if archive_name(&live_dir, name, "fullchain")?.1 != n
            || archive_name(&live_dir, name, "privkey")?.1 != n
        {
            return Err(Error::Invalid("Certbot changed during import; retry"));
        }
        total += chain.len() + key.len();
        if total > 16 * 1024 * 1024 {
            return Err(Error::Invalid("Certbot import exceeds 16 MiB"));
        }
        let profile = Profile {
            eab: None,
            version: 1,
            directory: param("server")
                .ok_or(Error::Invalid("missing Certbot CA directory"))?
                .into(),
            trust: None,
            names,
            key: key_type,
            challenge,
            native: false,
            revoked: false,
            email: None,
            deploy_hook: None,
            health_path: "/".into(),
            https_port: 443,
        };
        profile.validate()?;
        result.push(Lineage {
            name: name.to_owned(),
            certificate: Certificate { chain, key },
            profile,
        });
    }
    result.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(result)
}
