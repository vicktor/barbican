//! Read an nginx configuration tree and report its migration scope.
use crate::options::{Action, Options};
use barbican_config::{
    ConfigError, Directive, Limits, Span,
    compatibility::{self, Entry, Status},
};
use serde_json::json;
use std::{collections::BTreeMap, ffi::OsString, path::PathBuf};

pub(crate) fn parse(
    mut args: impl Iterator<Item = OsString>,
    opts: &mut Options,
) -> Result<Action, String> {
    let mut from = None;
    let mut json = false;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--from") if from.is_none() => {
                from = Some(PathBuf::from(
                    args.next()
                        .filter(|v| !v.is_empty() && !v.as_encoded_bytes().starts_with(b"-"))
                        .ok_or("expected nginx configuration directory")?,
                ));
            }
            Some("--json") => json = true,
            Some("--dry-run") => {}
            _ => return Err("use migrate --from DIRECTORY [--json] [--dry-run]".into()),
        }
    }
    opts.prefix = from.ok_or("migrate requires --from DIRECTORY")?;
    opts.config = "nginx.conf".into();
    Ok(Action::Migrate { json })
}

struct Row {
    name: String,
    status: &'static str,
    note: &'static str,
    column: usize,
    line: usize,
}

type Rows = BTreeMap<(PathBuf, usize), Row>;

fn add(rows: &mut Rows, entries: &[Entry], node: &Directive) {
    let key = node.name.value.as_slice();
    let entry = entries
        .iter()
        .find(|e| e.name.as_bytes() == key)
        .or_else(|| {
            entries.iter().find(|e| {
                e.name
                    .strip_suffix('*')
                    .is_some_and(|s| key.starts_with(s.as_bytes()))
            })
        });
    let status = match entry.map(|e| e.status) {
        Some(Status::Supported) => "supported_within_scope",
        Some(Status::Ignored) => "ignored",
        Some(Status::Unsupported) | None => "unsupported",
    };
    let span = &node.name.span;
    rows.entry((span.file.as_ref().clone(), span.start.offset))
        .or_insert_with(|| Row {
            name: key.escape_ascii().to_string(),
            status,
            note: entry.map_or("Retain nginx for this directive.", |e| e.note),
            line: span.start.line,
            column: span.start.column,
        });
}

fn collect(nodes: &[Directive], rows: &mut Rows, entries: &[Entry], includes_only: bool) {
    for node in nodes {
        let name = node.name.value.as_slice();
        if !includes_only || name == b"include" {
            add(rows, entries, node);
        }
        // These blocks contain data, such as MIME names, CIDRs or map keys.
        // An include in one of them still counts as a configuration directive.
        if let Some(children) = &node.children {
            if matches!(
                name,
                b"types" | b"geo" | b"map" | b"split_clients" | b"charset_map"
            ) {
                if includes_only {
                    for include in children.iter().filter(|c| c.name.value == b"include") {
                        add(rows, entries, include);
                    }
                }
            } else {
                collect(children, rows, entries, includes_only);
            }
        }
    }
}

fn location(span: &Span) -> serde_json::Value {
    json!({"file": span.file.display().to_string(), "line":span.start.line, "column":span.start.column})
}

pub(crate) fn run(opts: &Options, as_json: bool) -> Result<(), String> {
    let mut rows = Rows::new();
    let mut sources = Vec::new();
    let error = (|| -> Result<(), ConfigError> {
        let config = barbican_config::load(&opts.config, &opts.prefix, Limits::default())?;
        let entries = compatibility::registry();
        collect(&config.directives, &mut rows, &entries, false);
        for source in &config.sources {
            sources.push(source.path.display().to_string());
            let raw = barbican_config::parse(&source.path, &source.bytes)?;
            collect(&raw.directives, &mut rows, &entries, true);
        }
        barbican_config::compile_static(&config.directives, &opts.prefix)?;
        Ok(())
    })()
    .err();
    if as_json {
        let directives: Vec<_> = rows.iter().map(|((path, _), row)| {
            json!({"file":path.display().to_string(),"line":row.line,"column":row.column,"directive":row.name,"matrix_status":row.status,"scope":row.note})
        }).collect();
        println!(
            "{}",
            json!({"configuration_compiles":error.is_none(), "sources":sources, "directives":directives,
            "blocking_error":error.as_ref().map(|e|json!({"message":e.message,"source":location(&e.span)}))})
        );
    } else {
        for ((path, _), row) in rows {
            println!(
                "{}:{}:{}  {}  {}  {}",
                path.display(),
                row.line,
                row.column,
                row.name,
                row.status,
                row.note
            );
        }
        if let Some(e) = &error {
            println!("Configuration blocked: {e}");
        } else {
            println!("Configuration compiles within Barbican's serving scope.");
        }
    }
    if error.is_some() {
        Err("migration assessment found a configuration blocker".into())
    } else {
        Ok(())
    }
}
