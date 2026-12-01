//! Compile the return-only form of an nginx rewrite condition.
use crate::{ConfigError, Directive, RequestExpression, ReturnRule, static_config::error};

/// A conditional terminal action in declaration order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionalReturn {
    left: RequestExpression,
    comparison: Comparison,
    /// Action selected when the condition is true.
    pub action: ReturnRule,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Comparison {
    Truth,
    Value(bool, RequestExpression),
    Pattern { positive: bool, regex: Pattern },
}

#[derive(Clone, Debug)]
struct Pattern {
    compiled: pcre2::bytes::Regex,
    caseless: bool,
}

impl PartialEq for Pattern {
    fn eq(&self, other: &Self) -> bool {
        self.caseless == other.caseless && self.compiled.as_str() == other.compiled.as_str()
    }
}
impl Eq for Pattern {}

impl ConditionalReturn {
    pub(crate) fn compile(node: &Directive, maps: &crate::HttpMaps) -> Result<Self, ConfigError> {
        let invalid = || {
            error(
                node,
                "use if with a request variable, a supported comparison and one return",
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
            [left] => (*left, Comparison::Truth),
            [left, op @ (b"=" | b"!="), right] => (
                *left,
                Comparison::Value(*op == b"=", RequestExpression::compile(node, right, maps)?),
            ),
            [left, op @ (b"~" | b"~*" | b"!~" | b"!~*"), raw] => {
                let caseless = op.ends_with(b"*");
                let compiled = crate::routing::regex(node, raw, caseless)?;
                if compiled.captures_len() != 1 {
                    return Err(error(
                        node,
                        "use a capture-free regex in a return condition",
                    ));
                }
                (
                    *left,
                    Comparison::Pattern {
                        positive: !op.starts_with(b"!"),
                        regex: Pattern { compiled, caseless },
                    },
                )
            }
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
            || matches!(&self.comparison, Comparison::Value(_, right) if right.request_specific())
            || self.action.value.request_specific()
    }

    /// Test a condition using the current request and redirect state.
    ///
    /// # Errors
    /// Propagates expansion failures and reports exhausted regex budgets as HTTP 500.
    pub fn matches<E: From<http::StatusCode>>(
        &self,
        mut expand: impl FnMut(&RequestExpression) -> Result<Vec<u8>, E>,
    ) -> Result<bool, E> {
        let left = expand(&self.left)?;
        match &self.comparison {
            Comparison::Value(equal, right) => Ok((left == expand(right)?) == *equal),
            Comparison::Truth => Ok(!left.is_empty() && left != b"0"),
            Comparison::Pattern { positive, regex } => {
                let matched = regex
                    .compiled
                    .is_match(&left)
                    .map_err(|_| http::StatusCode::INTERNAL_SERVER_ERROR)?;
                Ok(matched == *positive)
            }
        }
    }
}
