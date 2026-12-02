//! Preserve inherited nginx fields across independent browser and transport policies.
use super::{Directive, LoadedConfig, Measure, Path, Result, block_ranges, strip_blocks};
use std::ops::Range;
use zeroize::Zeroizing;

const HEADERS: &[(&str, &str)] = &[
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "SAMEORIGIN"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    (
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=()",
    ),
];

const SHARED: &str = "header-inheritance";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::sites) enum Stage {
    Trial,
    Week,
    Month,
    Year,
    Preload,
}

impl Stage {
    pub(in crate::sites) fn parse(name: Option<&str>) -> std::result::Result<Self, String> {
        match name {
            Some("trial") => Ok(Self::Trial),
            Some("week") => Ok(Self::Week),
            Some("month") => Ok(Self::Month),
            Some("year") => Ok(Self::Year),
            _ => Err("choose --hsts-stage trial, week, month or year".into()),
        }
    }

    fn line(self) -> String {
        let value = match self {
            Self::Trial => "max-age=300",
            Self::Week => "max-age=604800",
            Self::Month => "max-age=2592000",
            Self::Year => "max-age=31536000",
            Self::Preload => "max-age=31536000; includeSubDomains; preload",
        };
        format!("    add_header Strict-Transport-Security \"{value}\" always;\n")
    }

    fn read(content: &[u8]) -> Result<Self> {
        [
            Self::Trial,
            Self::Week,
            Self::Month,
            Self::Year,
            Self::Preload,
        ]
        .into_iter()
        .find(|stage| content == stage.line().as_bytes())
        .ok_or_else(|| "altered or unsupported managed HSTS value".into())
    }

    fn select(old: Option<Self>, desired: Option<Self>, preload: bool) -> Result<Self> {
        let mut next = desired.or(old).unwrap_or(Self::Trial);
        if preload {
            if !matches!(old, Some(Self::Year | Self::Preload)) || next < Self::Year {
                return Err(
                    "complete the year stage before explicitly opting in to preload".into(),
                );
            }
            next = Self::Preload;
        }
        let ceiling = match old {
            None => Self::Trial,
            Some(Self::Trial) => Self::Week,
            Some(Self::Week) => Self::Month,
            Some(Self::Month) => Self::Year,
            Some(Self::Year | Self::Preload) => Self::Preload,
        };
        if next > ceiling {
            return Err("increase HSTS one stage at a time: trial, week, month, year".into());
        }
        Ok(next)
    }
}

pub(super) struct Policy {
    browser: bool,
    settings: super::browser::State,
    hsts: Option<Stage>,
}

fn header_lines(path: &Path, content: &[u8]) -> Result<Vec<Directive>> {
    let block = barbican_config::parse(path, content)?;
    if block.directives.is_empty()
        || block
            .directives
            .iter()
            .any(|d| d.name.value != b"add_header" || d.children.is_some())
    {
        return Err("managed header block contains unrelated configuration".into());
    }
    Ok(block.directives)
}

// A copied declaration is needed only while this very scope still owns a header.
fn scope_start(nodes: &[Directive], offset: usize) -> Option<usize> {
    nodes.iter().find_map(|node| {
        let children = node.children.as_ref()?;
        if !(node.header_terminator.end.offset..node.span.end.offset).contains(&offset) {
            return None;
        }
        scope_start(children, offset).or(Some(node.span.start.offset))
    })
}

pub(super) fn ranges(path: &Path, original: &[u8]) -> Result<[Vec<Range<usize>>; 3]> {
    Ok([
        block_ranges(path, original, "headers", |v| {
            header_lines(path, v).map(drop)
        })?,
        block_ranges(path, original, "hsts", |v| Stage::read(v).map(drop))?,
        block_ranges(path, original, SHARED, |v| header_lines(path, v).map(drop))?,
    ])
}

pub(super) fn undo(path: &Path, original: &[u8], measure: Measure) -> Result<Zeroizing<Vec<u8>>> {
    let [browser, transport, copies] = ranges(path, original)?;
    let (mut remove, keep) = if measure == Measure::Headers {
        (browser, transport)
    } else {
        (transport, browser)
    };
    let mut bytes = Zeroizing::new(original.to_vec());
    if remove.is_empty() {
        return Ok(bytes);
    }
    let tree = barbican_config::parse(path, original)?;
    let owner = |r: &Range<usize>| {
        scope_start(&tree.directives, r.start + 1).ok_or("managed header block outside a scope")
    };
    let keep = keep
        .iter()
        .map(owner)
        .collect::<std::result::Result<std::collections::BTreeSet<_>, _>>()?;
    for range in copies {
        if !keep.contains(&owner(&range)?) {
            remove.push(range);
        }
    }
    remove.sort_unstable_by_key(|r| std::cmp::Reverse(r.start));
    for r in remove {
        bytes.drain(r);
    }
    Ok(bytes)
}

pub(super) fn prepare(
    path: &Path,
    original: &[u8],
    measure: Measure,
    req: &super::Settings,
) -> Result<(Zeroizing<Vec<u8>>, Policy)> {
    let mut browser = false;
    let mut settings = super::browser::State::default();
    let mut hsts = None;
    let bytes = strip_blocks(path, original, "headers", |v| {
        settings.observe(&header_lines(path, v)?)?;
        browser = true;
        Ok(())
    })?;
    let bytes = strip_blocks(path, &bytes, "hsts", |v| {
        let value = Stage::read(v)?;
        if hsts.replace(value).is_some_and(|seen| seen != value) {
            return Err("inconsistent HSTS stages in managed site".into());
        }
        Ok(())
    })?;
    let bytes = strip_blocks(path, &bytes, SHARED, |v| header_lines(path, v).map(drop))?;
    match measure {
        Measure::Headers => {
            settings.select(&req.browser)?;
            browser = true;
        }
        Measure::Hsts => hsts = Some(Stage::select(hsts, req.hsts_stage, req.preload)?),
        _ => return Err("expected a response header measure".into()),
    }
    Ok((
        bytes,
        Policy {
            browser,
            settings,
            hsts,
        },
    ))
}

pub(super) fn fields(children: &[Directive]) -> Vec<&Directive> {
    children
        .iter()
        .filter(|n| n.name.value == b"add_header")
        .collect()
}

fn append_block(chunk: &mut Vec<u8>, feature: &str, content: &[u8]) {
    if !content.is_empty() {
        chunk.extend(format!("\n# barbican:begin secure {feature} v1\n").bytes());
        chunk.extend_from_slice(content);
        chunk.extend(format!("# barbican:end secure {feature}\n").bytes());
    }
}

impl Policy {
    pub(super) fn plan(
        &self,
        doc: &LoadedConfig,
        path: &Path,
        server: &Directive,
        inherited: &[&Directive],
        edits: &mut Vec<(usize, Vec<u8>)>,
    ) -> Result<()> {
        let children = server
            .children
            .as_deref()
            .ok_or("missing application scope")?;
        if self.hsts.is_some() {
            let mut listens = children
                .iter()
                .filter(|d| d.name.value == b"listen")
                .peekable();
            if listens.peek().is_none()
                || !listens.all(|d| d.arguments.iter().any(|arg| arg.value == b"ssl"))
            {
                return Err("HSTS requires a dedicated HTTPS application; use separate HTTP and TLS server blocks".into());
            }
        }
        self.scope(doc, path, server, Some(inherited), edits)
    }

    fn scope(
        &self,
        doc: &LoadedConfig,
        path: &Path,
        node: &Directive,
        inherited: Option<&[&Directive]>,
        edits: &mut Vec<(usize, Vec<u8>)>,
    ) -> Result<()> {
        let children = node.children.as_deref().ok_or("missing HTTP scope")?;
        let local = fields(children);
        if inherited.is_some() || !local.is_empty() {
            let ancestors = if local.is_empty() {
                inherited.unwrap_or_default()
            } else {
                &[]
            };
            let active = if local.is_empty() { ancestors } else { &local };
            let has = |name: &str| {
                active.iter().find(|d| {
                    d.arguments
                        .first()
                        .is_some_and(|n| n.value.eq_ignore_ascii_case(name.as_bytes()))
                })
            };
            if self.hsts.is_some()
                && let Some(d) = has("Strict-Transport-Security")
            {
                return Err(format!("HSTS already belongs to the operator at {}; review it before managing HSTS here", d.span).into());
            }
            let mut browser = Vec::new();
            if self.browser {
                self.settings.check_operator_fields(active)?;
                for (name, value) in HEADERS
                    .iter()
                    .map(|&(k, v)| (k, v.to_owned()))
                    .chain(self.settings.fields())
                {
                    if has(name).is_none() {
                        browser
                            .extend(format!("    add_header {name} \"{value}\" always;\n").bytes());
                    }
                }
            }
            if self.hsts.is_some() || !browser.is_empty() {
                if node.span.file.as_path() != path {
                    return Err(format!(
                        "manage header policy in the included scope at {}",
                        node.span
                    )
                    .into());
                }
                let mut copies = Vec::new();
                for d in ancestors {
                    copies.extend_from_slice(super::directive_bytes(doc, d)?);
                    copies.push(b'\n');
                }
                let mut chunk = Vec::new();
                append_block(&mut chunk, SHARED, &copies);
                append_block(&mut chunk, "headers", &browser);
                if let Some(stage) = self.hsts {
                    append_block(&mut chunk, "hsts", stage.line().as_bytes());
                }
                edits.push((
                    node.span
                        .end
                        .offset
                        .checked_sub(1)
                        .ok_or("invalid block end")?,
                    chunk,
                ));
            }
        }
        for child in children.iter().filter(|n| n.name.value == b"location") {
            self.scope(doc, path, child, None, edits)?;
        }
        Ok(())
    }
}
