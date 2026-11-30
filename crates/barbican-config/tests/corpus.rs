//! Actual upstream inputs and portable deployment-shaped configurations.
#![forbid(unsafe_code)]

use barbican_config::{Limits, load, parse};
use std::path::{Path, PathBuf};

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/configs")
}

#[test]
fn loads_all_eight_portable_configurations() {
    let root = corpus();
    let cases = std::fs::read_to_string(root.join("cases.txt")).unwrap();
    assert_eq!(cases.lines().count(), 8);
    for case in cases.lines() {
        let config = load(Path::new(case), &root, Limits::default())
            .unwrap_or_else(|error| panic!("{case}: {error}"));
        assert!(!config.directives.is_empty(), "{case}");
        assert!(!config.sources.is_empty(), "{case}");
    }
}

#[test]
fn parses_unmodified_nginx_debian_and_certbot_sources() {
    let root = corpus();
    for file in [
        "originals/nginx-org/nginx.conf",
        "originals/debian/nginx.conf",
        "originals/debian/sites-available/default",
        "originals/debian/snippets/fastcgi-php.conf",
        "originals/certbot/nginx.conf",
        "originals/certbot/edge_cases.conf",
        "originals/certbot/multiline_quotes.conf",
        "originals/certbot/invalid_unicode_comments.conf",
        "originals/certbot/sites-enabled/example.com",
        "originals/certbot/sites-enabled/migration.com",
    ] {
        let path = root.join(file);
        let bytes = std::fs::read(&path).unwrap();
        let doc = parse(&path, &bytes).unwrap_or_else(|error| panic!("{file}: {error}"));
        assert_eq!(&*doc.source.bytes, bytes);
    }
}
