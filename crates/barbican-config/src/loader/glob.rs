//! Byte-oriented include patterns. nginx uses the C locale and calls glob(3)
//! only if the fully resolved path contains '*', '?' or '['.
use super::include_path;
use crate::{ConfigError, Span};
use std::{
    ffi::{OsStr, OsString},
    fs, io,
    ops::RangeInclusive,
    path::{Path, PathBuf},
};

#[derive(Debug)]
enum Atom {
    Literal(u8),
    One,
    Star,
    Class {
        ranges: Vec<RangeInclusive<u8>>,
        negated: bool,
    },
}

fn escaped(bytes: &[u8]) -> Option<(u8, usize)> {
    match *bytes {
        [b'\\', next, ..] => Some((next, 2)),
        [first, ..] => Some((first, 1)),
        [] => None,
    }
}

// glibc glob supports POSIX character classes in the C locale. Darwin glob
// with flags 0 parses the same spelling as an ordinary bracket expression.
fn named_class(bytes: &[u8]) -> Option<(&'static [(u8, u8)], usize)> {
    let word = bytes.strip_prefix(b"[:")?;
    let end = word.iter().position(|&value| value == b':')?;
    if word.get(end + 1) != Some(&b']') {
        return None;
    }
    let ranges: &[(u8, u8)] = match &word[..end] {
        b"alnum" => &[(b'0', b'9'), (b'A', b'Z'), (b'a', b'z')],
        b"alpha" => &[(b'A', b'Z'), (b'a', b'z')],
        b"blank" => &[(9, 9), (32, 32)],
        b"cntrl" => &[(0, 31), (127, 127)],
        b"digit" => &[(b'0', b'9')],
        b"graph" => &[(33, 126)],
        b"lower" => &[(b'a', b'z')],
        b"print" => &[(32, 126)],
        b"punct" => &[(33, 47), (58, 64), (91, 96), (123, 126)],
        b"space" => &[(9, 13), (32, 32)],
        b"upper" => &[(b'A', b'Z')],
        b"xdigit" => &[(b'0', b'9'), (b'A', b'F'), (b'a', b'f')],
        _ => return None,
    };
    Some((ranges, end + 4))
}

fn bracket_member(bytes: &[u8]) -> Result<Option<(u8, usize)>, &'static str> {
    if cfg!(target_os = "linux") && matches!(bytes, [b'[', b'.' | b'=', ..]) {
        return Err(
            "collating symbols and equivalence classes in include globs are unsupported; use literal includes or an explicit byte list",
        );
    }
    Ok(escaped(bytes))
}

// In a bracket expression the first ']' is data. An unclosed '[' is literal.
fn bracket(bytes: &[u8]) -> Result<Option<(Atom, usize)>, &'static str> {
    let negated =
        bytes.get(1) == Some(&b'!') || (cfg!(target_os = "linux") && bytes.get(1) == Some(&b'^'));
    let mut i = 1 + usize::from(negated);
    let mut ranges = Vec::new();
    while let Some(&byte) = bytes.get(i) {
        if byte == b']' && !ranges.is_empty() {
            return Ok(Some((Atom::Class { ranges, negated }, i + 1)));
        }
        if cfg!(target_os = "linux")
            && let Some((class, len)) = named_class(&bytes[i..])
        {
            ranges.extend(class.iter().map(|&(start, end)| start..=end));
            i += len;
            continue;
        }
        let Some((start, len)) = bracket_member(&bytes[i..])? else {
            break;
        };
        i += len;
        let end = if bytes.get(i) == Some(&b'-') && bytes.get(i + 1) != Some(&b']') {
            let Some((end, len)) = bracket_member(&bytes[i + 1..])? else {
                break;
            };
            i += 1 + len;
            end
        } else {
            start
        };
        ranges.push(start..=end);
    }
    Ok(None)
}

fn parse_component(mut bytes: &[u8]) -> Result<Vec<Atom>, &'static str> {
    let mut atoms = Vec::new();
    while let Some(&first) = bytes.first() {
        let (atom, consumed) = match first {
            b'?' => (Atom::One, 1),
            b'*' => {
                // Consecutive stars never recurse through directory separators.
                let count = bytes.iter().take_while(|&&b| b == b'*').count();
                (Atom::Star, count)
            }
            b'[' => bracket(bytes)?.unwrap_or((Atom::Literal(b'['), 1)),
            _ => match escaped(bytes) {
                Some((value, n)) => (Atom::Literal(value), n),
                None => break,
            },
        };
        atoms.push(atom);
        bytes = &bytes[consumed..];
    }
    Ok(atoms)
}

fn matches(atoms: &[Atom], name: &[u8]) -> bool {
    if name.first() == Some(&b'.') && !matches!(atoms.first(), Some(Atom::Literal(b'.'))) {
        return false;
    }
    let (mut pattern, mut input) = (0, 0);
    let mut star = None;
    while input < name.len() {
        let byte = name[input];
        let accepted = match atoms.get(pattern) {
            Some(Atom::Star) => {
                pattern += 1;
                star = Some((pattern, input));
                continue;
            }
            Some(Atom::One) => true,
            Some(Atom::Literal(value)) => *value == byte,
            Some(Atom::Class { ranges, negated }) => {
                ranges.iter().any(|range| range.contains(&byte)) != *negated
            }
            None => false,
        };
        if accepted {
            pattern += 1;
            input += 1;
        } else if let Some((resume, consumed)) = &mut star {
            // Only the latest star needs another trial. No recursive backtracking.
            *consumed += 1;
            input = *consumed;
            pattern = *resume;
        } else {
            return false;
        }
    }
    atoms[pattern..]
        .iter()
        .all(|atom| matches!(atom, Atom::Star))
}

enum Name {
    Literal(OsString),
    Pattern(Vec<Atom>),
}

struct Component {
    name: Name,
    separator: &'static str,
}

// Unmatched directory entries still count towards the scan budget.
type Entries<'a> = Box<dyn Iterator<Item = io::Result<Option<PathBuf>>> + 'a>;

impl Component {
    fn parse(bytes: &[u8], span: &Span) -> Result<Self, ConfigError> {
        let (word, separator) = match bytes {
            [word @ .., b'/'] => (word, "/"),
            [word @ .., b'\\'] if cfg!(windows) => (word, "\\"),
            word => (word, ""),
        };
        let atoms =
            parse_component(word).map_err(|message| ConfigError::new(message, span.clone()))?;
        let literals: Option<Vec<_>> = atoms
            .iter()
            .map(|atom| match atom {
                Atom::Literal(b) => Some(*b),
                _ => None,
            })
            .collect();
        let name = match literals {
            Some(bytes) if bytes.is_empty() => Name::Literal(OsString::new()),
            Some(bytes) => Name::Literal(include_path(&bytes, span)?.into_os_string()),
            None => Name::Pattern(atoms),
        };
        Ok(Self { name, separator })
    }

    fn append(&self, prefix: &Path, name: &OsStr) -> PathBuf {
        // glob(3) retains the spelling of literal './' and repeated separators.
        let mut path = prefix.as_os_str().to_owned();
        path.push(name);
        path.push(self.separator);
        path.into()
    }

    fn entries(&self, prefix: PathBuf) -> io::Result<Entries<'_>> {
        let atoms = match &self.name {
            Name::Literal(name) => {
                return Ok(Box::new(std::iter::once(Ok(Some(
                    self.append(&prefix, name),
                )))));
            }
            Name::Pattern(atoms) => atoms,
        };
        let directory = if prefix.as_os_str().is_empty() {
            Path::new(".")
        } else {
            &prefix
        };
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if no_match(&error) => return Ok(Box::new(std::iter::empty())),
            Err(error) => return Err(error),
        };
        // read_dir omits the two special entries that libc glob can match.
        let dots = [OsString::from("."), OsString::from("..")]
            .into_iter()
            .map(Ok);
        Ok(Box::new(
            dots.chain(entries.map(|entry| entry.map(|ent| ent.file_name())))
                .map(move |entry| {
                    entry.map(|name| {
                        matches(atoms, name.as_encoded_bytes()).then(|| self.append(&prefix, &name))
                    })
                }),
        ))
    }
}

fn no_match(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::PermissionDenied
    )
}

pub(super) fn include_matches(
    path: &Path,
    span: &Span,
    max: usize,
    remaining_entries: &mut usize,
) -> Result<Vec<PathBuf>, ConfigError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if !bytes.iter().any(|b| matches!(b, b'*' | b'?' | b'[')) {
        return Ok(vec![path.to_path_buf()]);
    }
    let components = bytes
        .split_inclusive(|&b| b == b'/' || (cfg!(windows) && b == b'\\'))
        .map(|bytes| Component::parse(bytes, span))
        .collect::<Result<Vec<_>, _>>()?;
    let io_error = |error| ConfigError::new(format!("include glob failed: {error}"), span.clone());
    // One iterator per component streams directory entries, even for wide trees.
    let mut levels = vec![components[0].entries(PathBuf::new()).map_err(io_error)?];
    let mut paths = Vec::new();
    while let Some(entries) = levels.last_mut() {
        let Some(entry) = entries.next() else {
            levels.pop();
            continue;
        };
        if matches!(components[levels.len() - 1].name, Name::Pattern(_)) {
            *remaining_entries = remaining_entries.checked_sub(1).ok_or_else(|| {
                ConfigError::new("include glob scan limit exceeded; narrow the wildcard or use a literal include", span.clone())
            })?;
        }
        let Some(candidate) = entry.map_err(io_error)? else {
            continue;
        };
        if let Some(next) = components.get(levels.len()) {
            levels.push(next.entries(candidate).map_err(io_error)?);
        } else {
            match fs::symlink_metadata(&candidate) {
                Err(error) if no_match(&error) => continue,
                Err(error) => return Err(io_error(error)),
                Ok(_) => {}
            }
            if paths.len() >= max {
                return Err(ConfigError::new(
                    "include match-count limit exceeded",
                    span.clone(),
                ));
            }
            paths.push(candidate);
        }
    }
    paths.sort_by(|a, b| a.as_os_str().cmp(b.as_os_str()));
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::{matches, parse_component};
    use proptest::prelude::*;

    // Independent dynamic-programming model for literal, '?' and '*' bytes.
    fn wildcard_model(pattern: &[u8], name: &[u8]) -> bool {
        let mut previous = vec![false; name.len() + 1];
        previous[0] = true;
        for &token in pattern {
            let mut next = vec![false; previous.len()];
            next[0] = token == b'*' && previous[0];
            for (index, &byte) in name.iter().enumerate() {
                next[index + 1] = if token == b'*' {
                    next[index] || previous[index + 1]
                } else {
                    previous[index] && (token == b'?' || token == byte)
                };
            }
            previous = next;
        }
        previous[name.len()]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]
        #[test]
        fn byte_wildcards_match_the_dynamic_programming_model(
            pattern in prop::collection::vec(prop::sample::select(b"*?ab\xff".to_vec()), 0..32),
            name in prop::collection::vec(prop::sample::select(b"ab\xff".to_vec()), 0..24),
        ) {
            prop_assert_eq!(matches(&parse_component(&pattern).unwrap(), &name), wildcard_model(&pattern, &name));
        }
    }
}
