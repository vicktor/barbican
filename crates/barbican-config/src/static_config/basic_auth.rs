//! Literal realms and password paths inherit independently.
use super::{ConfigError, Directive, HeaderValue, PathBuf, argument, error, set_once};
use std::{os::unix::ffi::OsStrExt, sync::Arc};

/// HTTP Basic access policy for a selected content location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicAuth {
    /// Complete value of the WWW-Authenticate challenge.
    pub challenge: HeaderValue,
    /// Absolute path of the administrator's htpasswd file.
    pub file: PathBuf,
}

#[derive(Clone)]
enum Realm {
    Off,
    Challenge(HeaderValue),
}

#[derive(Default)]
pub(super) struct Settings {
    realm: Option<Realm>,
    file: Option<PathBuf>,
}

impl Settings {
    pub(super) fn set(&mut self, node: &Directive) -> Result<(), ConfigError> {
        let raw = argument(node)?;
        if node.name.value == b"auth_basic_user_file" {
            let path = PathBuf::from(std::ffi::OsStr::from_bytes(raw));
            if !path.is_absolute() || raw.contains(&b'$') || raw.contains(&0) {
                return Err(error(node, "use a literal absolute password file path"));
            }
            return set_once(&mut self.file, path, node);
        }
        let realm = if raw == b"off" {
            Realm::Off
        } else {
            if raw.is_empty()
                || raw.len() > 256
                || !raw
                    .iter()
                    .all(|b| (32..=126).contains(b) && !b"\"\\$".contains(b))
            {
                return Err(error(
                    node,
                    "use a printable literal realm without quotes, backslashes or variables",
                ));
            }
            let mut field = b"Basic realm=\"".to_vec();
            field.extend_from_slice(raw);
            field.push(b'"');
            Realm::Challenge(
                HeaderValue::from_bytes(&field)
                    .map_err(|_| error(node, "use a valid literal realm"))?,
            )
        };
        set_once(&mut self.realm, realm, node)
    }

    pub(super) fn inherit(self, parent: &Self) -> Self {
        Self {
            realm: self.realm.or_else(|| parent.realm.clone()),
            file: self.file.or_else(|| parent.file.clone()),
        }
    }

    pub(super) fn compile(&self, node: &Directive) -> Result<Option<Arc<BasicAuth>>, ConfigError> {
        let Some(Realm::Challenge(challenge)) = &self.realm else {
            return Ok(None);
        };
        let file = self.file.clone().ok_or_else(|| {
            error(
                node,
                "set auth_basic_user_file for the effective auth_basic realm",
            )
        })?;
        Ok(Some(Arc::new(BasicAuth {
            challenge: challenge.clone(),
            file,
        })))
    }
}
