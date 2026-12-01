//! Ordered request assignments and terminal guards in the HTTP rewrite phase.
use crate::{
    ConditionalReturn, ConfigError, Directive, HttpMaps, ProxyHeaderValue, http_map::fragments,
    static_config::error,
};

/// Literal and request-variable fragments of a rewrite argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestExpression(Vec<ProxyHeaderValue>);

impl RequestExpression {
    pub(crate) fn compile(
        node: &Directive,
        bytes: &[u8],
        maps: &HttpMaps,
    ) -> Result<Self, ConfigError> {
        fragments(node, bytes)?
            .into_iter()
            .map(|word| maps.proxy_value(node, word))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Compiled pieces, in expansion order.
    #[must_use]
    pub fn pieces(&self) -> &[ProxyHeaderValue] {
        &self.0
    }

    /// Whether this expression reads any variable.
    #[must_use]
    pub fn dynamic(&self) -> bool {
        self.0
            .iter()
            .any(|piece| !matches!(piece, ProxyHeaderValue::Expression(expr) if !expr.dynamic()))
    }

    /// Whether two GETs with identical host and URI can yield different values.
    #[must_use]
    pub fn request_specific(&self) -> bool {
        self.0
            .iter()
            .any(|piece| !matches!(piece, ProxyHeaderValue::Expression(_)))
    }
}

/// A rewrite instruction that precedes the unconditional return or content handler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RewriteStep {
    /// Return when a request satisfies the condition.
    Guard(ConditionalReturn),
    /// Match and change the current URI or issue a redirect.
    Rewrite(crate::RewriteRule),
    /// Overwrite a request-local variable.
    Set(usize, RequestExpression),
}

impl RewriteStep {
    /// Whether this step requires private request state.
    #[must_use]
    pub fn request_specific(&self) -> bool {
        match self {
            Self::Guard(rule) => rule.request_specific(),
            Self::Set(..) | Self::Rewrite(_) => true,
        }
    }

    pub(crate) fn compile(node: &Directive, maps: &HttpMaps) -> Result<Self, ConfigError> {
        if node.name.value == b"rewrite" {
            return crate::RewriteRule::compile(node, maps).map(Self::Rewrite);
        }
        if node.name.value == b"if" {
            return ConditionalReturn::compile(node, maps).map(Self::Guard);
        }
        let [dest, expr] = node.arguments.as_slice() else {
            return Err(error(node, "specify set $variable VALUE"));
        };
        if node.children.is_some() {
            return Err(error(node, "terminate set with a semicolon"));
        }
        let slot = maps
            .assignment(&dest.value)
            .ok_or_else(|| error(node, "use a named request-local variable in set"))?;
        Ok(Self::Set(
            slot,
            RequestExpression::compile(node, &expr.value, maps)?,
        ))
    }
}
