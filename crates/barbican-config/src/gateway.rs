//! Compile local WSGI and SCGI application handlers and independent parameter scopes.
use crate::{
    ConfigError, Directive, FastcgiEndpoint, FastcgiParam, HttpMaps, static_config::error,
};
use std::sync::Arc;

/// Application protocol chosen by the location handler.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GatewayKind {
    /// Standard uwsgi WSGI application request.
    Uwsgi,
    /// Simple CGI netstring.
    Scgi,
}

/// Effective local application handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayPass {
    /// Application protocol.
    pub kind: GatewayKind,
    /// Fixed Unix or loopback TCP endpoint.
    pub address: FastcgiEndpoint,
    /// Configured parameters for this protocol.
    pub params: Arc<Vec<FastcgiParam>>,
}

#[derive(Default)]
pub(super) struct Settings {
    target: Option<(GatewayKind, FastcgiEndpoint)>,
    uwsgi: Option<Arc<Vec<FastcgiParam>>>,
    scgi: Option<Arc<Vec<FastcgiParam>>>,
}

impl Settings {
    pub(super) fn set(
        &mut self,
        node: &Directive,
        location: bool,
        maps: &HttpMaps,
    ) -> Result<(), ConfigError> {
        let kind = if node.name.value.starts_with(b"uwsgi_") {
            GatewayKind::Uwsgi
        } else {
            GatewayKind::Scgi
        };
        if node.name.value.ends_with(b"_pass") {
            let [value] = node.arguments.as_slice() else {
                return Err(error(node, "specify one local application socket"));
            };
            if !location || self.target.is_some() || node.children.is_some() {
                return Err(error(
                    node,
                    "specify one application pass directive in a location",
                ));
            }
            self.target = Some((kind, FastcgiEndpoint::parse(node, &value.value)?));
            return Ok(());
        }
        let params = match kind {
            GatewayKind::Scgi => &mut self.scgi,
            GatewayKind::Uwsgi => &mut self.uwsgi,
        };
        if let [key, value, ..] = node.arguments.as_slice()
            && (key.value.starts_with(b"UWSGI_")
                || key.value == b"CONTENT_LENGTH"
                    && (kind == GatewayKind::Scgi || value.value != b"$content_length")
                || kind == GatewayKind::Scgi && key.value == b"SCGI" && value.value != b"1")
        {
            return Err(error(
                node,
                "use the application server for process settings and preserve the protocol framing parameters",
            ));
        }
        let list = Arc::make_mut(params.get_or_insert_with(Arc::default));
        crate::fastcgi::param(node, maps, list)?;
        if list.last().is_some_and(|p| {
            matches!(
                p.value,
                crate::FastcgiValue::Filename
                    | crate::FastcgiValue::RealFilename
                    | crate::FastcgiValue::Script
            )
        }) {
            return Err(error(
                node,
                "use request URI and document root variables for application gateways",
            ));
        }
        Ok(())
    }

    pub(super) fn inherit(self, parent: &Self) -> Self {
        Self {
            target: self.target.or_else(|| parent.target.clone()),
            scgi: self.scgi.or_else(|| parent.scgi.clone()),
            uwsgi: self.uwsgi.or_else(|| parent.uwsgi.clone()),
        }
    }

    pub(super) fn compile(
        &self,
        node: &Directive,
        conflicting: bool,
    ) -> Result<Option<Arc<GatewayPass>>, ConfigError> {
        let Some((kind, address)) = &self.target else {
            return Ok(None);
        };
        if conflicting {
            return Err(error(node, "put the application pass in its own location"));
        }
        let params = match kind {
            GatewayKind::Scgi => &self.scgi,
            GatewayKind::Uwsgi => &self.uwsgi,
        };
        Ok(Some(Arc::new(GatewayPass {
            kind: *kind,
            address: address.clone(),
            params: params.clone().unwrap_or_default(),
        })))
    }
}
