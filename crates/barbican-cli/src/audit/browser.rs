//! Conservative comparisons against the named site's browser policy.
use super::{Rule, Severity, Site};

const FRAMING: Rule = Rule {
    id: "framing",
    level: Severity::Medium,
    description: "Restrict framing with DENY, SAMEORIGIN or an enforced frame-ancestors policy limited to self or none.",
    remedy: "headers",
};
const REFERRER: Rule = Rule {
    id: "referrer",
    level: Severity::Low,
    description: "Use a referrer policy that omits cross-origin paths and suppresses the referrer on downgrade.",
    remedy: "headers",
};
const PERMISSIONS: Rule = Rule {
    id: "browser_permissions",
    level: Severity::Low,
    description: "The baseline Permissions-Policy disables camera, microphone and geolocation.",
    remedy: "headers",
};
const CSP: Rule = Rule {
    id: "content_security_policy",
    level: Severity::Medium,
    description: "A report-only or enforced CSP must restrict base-uri to self or none and object-src to none.",
    remedy: "headers",
};

fn source_is(policy: &str, name: &str, accepted: &[&str]) -> bool {
    policy
        .split(';')
        .map(str::split_ascii_whitespace)
        .find_map(|mut tokens| {
            tokens.next()?.eq_ignore_ascii_case(name).then(|| {
                tokens.next().is_some_and(|v| accepted.contains(&v)) && tokens.next().is_none()
            })
        })
        .unwrap_or(false)
}

fn permissions(value: &str) -> bool {
    ["camera", "microphone", "geolocation"]
        .iter()
        .all(|feature| {
            let mut values = value.split(',').filter_map(|member| {
                let (name, value) = member.split_once('=')?;
                (name.trim() == *feature).then(|| value.trim())
            });
            values.next() == Some("()") && values.next().is_none()
        })
}

pub(super) fn check<'a>(site: &mut Site, field: impl Fn(&str) -> Option<&'a str>) {
    let csp = field("content-security-policy");
    site.check(
        &FRAMING,
        field("x-frame-options").is_some_and(|v| {
            v.eq_ignore_ascii_case("deny") || v.eq_ignore_ascii_case("sameorigin")
        }) || csp.is_some_and(|v| source_is(v, "frame-ancestors", &["'self'", "'none'"])),
    );
    site.check(
        &REFERRER,
        field("referrer-policy").is_some_and(|v| {
            matches!(
                v,
                "no-referrer" | "same-origin" | "strict-origin" | "strict-origin-when-cross-origin"
            )
        }),
    );
    site.check(
        &PERMISSIONS,
        field("permissions-policy").is_some_and(permissions),
    );
    site.check(
        &CSP,
        [csp, field("content-security-policy-report-only")]
            .into_iter()
            .flatten()
            .any(|v| {
                source_is(v, "base-uri", &["'self'", "'none'"])
                    && source_is(v, "object-src", &["'none'"])
            }),
    );
}
