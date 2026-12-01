//! Compile the return-only form of an nginx rewrite condition.
use crate::{ConfigError, Directive, RequestExpression, ReturnRule, static_config::error};

/// A conditional terminal action in declaration order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionalReturn {
    left: RequestExpression,
    comparison: Option<(bool, RequestExpression)>,
    /// Action selected when the condition is true.
    pub action: ReturnRule,
}

impl ConditionalReturn {
    pub(crate) fn compile(node: &Directive, maps: &crate::HttpMaps) -> Result<Self, ConfigError> {
        let invalid = || {
            error(
                node,
                "use if ($variable), if ($variable = value) or if ($variable != value) with one return",
            )
        };
        let Some([action]) = node.children.as_deref() else {
            return Err(invalid());
        };
        if action.name.value != b"return" {
            return Err(invalid());
        }
        let mut words = node
            .arguments
            .iter()
            .map(|arg| arg.value.as_slice())
            .collect::<Vec<_>>();
        let first = words.first_mut().ok_or_else(invalid)?;
        *first = first.strip_prefix(b"(").ok_or_else(invalid)?;
        if first.is_empty() {
            words.remove(0);
        }
        let last = words.last_mut().ok_or_else(invalid)?;
        *last = last.strip_suffix(b")").ok_or_else(invalid)?;
        if last.is_empty() {
            words.pop();
        }
        let (left, comparison) = match words.as_slice() {
            [left] => (*left, None),
            [left, op @ (b"=" | b"!="), right] => (
                *left,
                Some((*op == b"=", RequestExpression::compile(node, right, maps)?)),
            ),
            _ => return Err(invalid()),
        };
        let Some(name) = left.strip_prefix(b"$") else {
            return Err(invalid());
        };
        if name.is_empty() || !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
            return Err(invalid());
        }
        Ok(Self {
            left: RequestExpression::compile(node, left, maps)?,
            comparison,
            action: ReturnRule::compile(action, maps)?,
        })
    }

    pub(crate) fn request_specific(&self) -> bool {
        self.left.request_specific()
            || self
                .comparison
                .as_ref()
                .is_some_and(|(_, right)| right.request_specific())
            || self.action.value.request_specific()
    }

    /// Test a condition using the current request and redirect state.
    ///
    /// # Errors
    /// Propagates expansion failures from the caller.
    pub fn matches<E>(
        &self,
        mut expand: impl FnMut(&RequestExpression) -> Result<Vec<u8>, E>,
    ) -> Result<bool, E> {
        let left = expand(&self.left)?;
        match &self.comparison {
            Some((equal, right)) => Ok((left == expand(right)?) == *equal),
            None => Ok(!left.is_empty() && left != b"0"),
        }
    }
}
