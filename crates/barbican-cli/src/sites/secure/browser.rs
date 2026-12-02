//! Optional browser settings stored in the site's managed nginx header lines.
use super::{Directive, Result};

const POLICY: &str =
    "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'";
const REPORT: &str = "Content-Security-Policy-Report-Only";
const ENFORCE: &str = "Content-Security-Policy";
const ISOLATION: &[(&str, &str)] = &[
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Cross-Origin-Embedder-Policy", "require-corp"),
];

#[derive(Default, Debug, PartialEq, Eq, Clone)]
pub(in crate::sites) struct Options {
    pub(in crate::sites) enforce: bool,
    pub(in crate::sites) report: Option<String>,
    pub(in crate::sites) isolate: bool,
}

pub(in crate::sites) fn report_path(raw: &str) -> std::result::Result<String, String> {
    if !raw.starts_with('/')
        || raw.starts_with("//")
        || raw.len() > 512
        || !raw
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"/_-.".contains(&v))
        || raw.split('/').any(|v| matches!(v, "." | ".."))
    {
        return Err("use a same-origin reporting path such as /csp-reports".into());
    }
    Ok(raw.to_owned())
}

#[derive(Default)]
pub(super) struct State {
    csp: Option<(bool, Option<String>)>,
    isolate: bool,
}

impl State {
    pub(super) fn observe(&mut self, directives: &[Directive]) -> Result<()> {
        for d in directives {
            let [field, value, ..] = d.arguments.as_slice() else {
                continue;
            };
            let key = field.value.as_slice();
            self.isolate |= ISOLATION.iter().any(|(name, expected)| {
                key.eq_ignore_ascii_case(name.as_bytes()) && value.value == expected.as_bytes()
            });
            if !key.eq_ignore_ascii_case(REPORT.as_bytes())
                && !key.eq_ignore_ascii_case(ENFORCE.as_bytes())
            {
                continue;
            }
            let Some(tail) = value.value.strip_prefix(POLICY.as_bytes()) else {
                continue;
            };
            let report = if tail.is_empty() {
                None
            } else {
                let path = tail
                    .strip_prefix(b"; report-uri ")
                    .ok_or("altered managed CSP")?;
                Some(report_path(std::str::from_utf8(path)?)?)
            };
            let old = (key.eq_ignore_ascii_case(ENFORCE.as_bytes()), report);
            if self.csp.as_ref().is_some_and(|s| s != &old) {
                return Err("inconsistent managed CSP across site scopes".into());
            }
            self.csp = Some(old);
        }
        Ok(())
    }

    pub(super) fn select(&mut self, options: &Options) -> Result<()> {
        if options.enforce && self.csp.is_none() {
            return Err("apply the managed report-only CSP before enabling enforcement".into());
        }
        let (enforced, report) = self.csp.get_or_insert((false, None));
        *enforced |= options.enforce;
        if let Some(path) = &options.report {
            *report = Some(path.clone());
        }
        self.isolate |= options.isolate;
        Ok(())
    }

    pub(super) fn check_operator_fields(&self, active: &[&Directive]) -> Result<()> {
        let custom_csp = self
            .csp
            .as_ref()
            .is_some_and(|(enforced, path)| *enforced || path.is_some());
        for directive in active {
            let Some(name) = directive.arguments.first() else {
                continue;
            };
            let matches = |field: &str| name.value.eq_ignore_ascii_case(field.as_bytes());
            if (custom_csp && (matches(REPORT) || matches(ENFORCE)))
                || (self.isolate && ISOLATION.iter().any(|(field, _)| matches(field)))
            {
                return Err(format!("browser header already belongs to the operator at {}; review it before applying this policy", directive.span).into());
            }
        }
        Ok(())
    }

    pub(super) fn fields(&self) -> impl Iterator<Item = (&'static str, String)> {
        let (enforced, report) = self
            .csp
            .as_ref()
            .map_or((false, None), |(e, r)| (*e, r.as_deref()));
        let mut policy = POLICY.to_owned();
        if let Some(path) = report {
            policy.push_str("; report-uri ");
            policy.push_str(path);
        }
        std::iter::once((if enforced { ENFORCE } else { REPORT }, policy)).chain(
            ISOLATION
                .iter()
                .filter(|_| self.isolate)
                .map(|&(name, value)| (name, value.to_owned())),
        )
    }
}
