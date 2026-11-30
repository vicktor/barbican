//! Static reader, descriptor containment and response limits.
#![forbid(unsafe_code)]

#[path = "../../../tests/support/mod.rs"]
mod support;

use barbican_static::DocumentRoot;
use std::{fs, os::unix::fs::symlink, path::Path, process::Command};
use support::TempDir;

#[test]
fn reads_binary_files_and_indices_with_decoded_names() {
    let temp = TempDir::new();
    temp.write("www/index.HTML", b"<h1>home</h1>\n");
    temp.write("www/a b/index.HTML", b"<h1>nested</h1>\n");
    temp.write("www/a b/pic.GIF", [0x47, 0x49, 0x46, 0, 0xff]);
    temp.write("www/%2F", b"literal percent");
    temp.write("www/a+b", b"literal plus");
    let root = DocumentRoot::open(&temp.path().join("www")).unwrap();
    let home = root.read("/", "index.HTML").unwrap();
    assert_eq!(home.bytes, b"<h1>home</h1>\n");
    assert_eq!(home.extension.as_deref(), Some("html"));
    assert_eq!(
        root.read("/a%20b/", "index.HTML").unwrap().bytes,
        b"<h1>nested</h1>\n"
    );
    let image = root.read("/a%20b//./p%69c.GIF", "index.HTML").unwrap();
    assert_eq!(image.bytes, [0x47, 0x49, 0x46, 0, 0xff]);
    assert_eq!(image.extension.as_deref(), Some("gif"));
    assert_eq!(
        root.read("/%252F", "index.HTML").unwrap().bytes,
        b"literal percent"
    );
    assert_eq!(
        root.read("/a+b", "index.HTML").unwrap().bytes,
        b"literal plus"
    );
}

#[test]
fn missing_files_and_directory_indices_return_expected_statuses() {
    let temp = TempDir::new();
    temp.write("www/asset", b"plain");
    fs::create_dir(temp.path().join("www/empty")).unwrap();
    let root = DocumentRoot::open(&temp.path().join("www")).unwrap();
    for (path, status) in [
        ("/missing", 404),
        ("/missing/", 404),
        ("/asset/child", 404),
        ("/empty", 403),
        ("/empty/", 403),
    ] {
        assert_eq!(
            root.read(path, "index.html").unwrap_err().status_code(),
            status,
            "{path}"
        );
    }
    assert!(
        root.read("/asset", "index.html")
            .unwrap()
            .extension
            .is_none()
    );
    assert_eq!(
        root.read("/empty/", "../asset").unwrap_err().status_code(),
        500
    );
}

#[test]
fn unsafe_or_malformed_paths_fail_before_lookup() {
    let temp = TempDir::new();
    let root = DocumentRoot::open(temp.path()).unwrap();
    for path in [
        "a",
        "",
        "/%",
        "/%4",
        "/%fe%xx",
        "/%2f",
        "/a%5Cb",
        "/%00",
        "/%0A",
        "/a\\b",
        "/digest?key",
        "/#fragment",
    ] {
        assert_eq!(
            root.read(path, "index.html").unwrap_err().status_code(),
            400,
            "{path}"
        );
    }
    for path in ["/..", "/%2E%2e/file", "/missing/.%2e/file"] {
        assert_eq!(
            root.read(path, "index.html").unwrap_err().status_code(),
            403,
            "{path}"
        );
    }
    for path in [format!("/{}", "a".repeat(8192)), "/a".repeat(129)] {
        assert_eq!(
            root.read(&path, "index.html").unwrap_err().status_code(),
            400
        );
    }
}

#[test]
fn open_handle_pins_the_site_across_root_replacements() {
    let temp = TempDir::new();
    temp.write("www/page", b"original");
    temp.write("other/page", b"other");
    let configured = temp.path().join("www");
    let root = DocumentRoot::open(&configured).unwrap();
    fs::rename(&configured, temp.path().join("original")).unwrap();
    symlink("other", &configured).unwrap();
    assert_eq!(root.read("/page", "index.html").unwrap().bytes, b"original");
    assert!(DocumentRoot::open(&configured).is_err());
    assert!(DocumentRoot::open(&configured.join("")).is_err());
}

#[test]
fn symlinks_and_special_files_are_never_served() {
    let temp = TempDir::new();
    temp.write("outside/page", b"private fixture");
    let site = temp.path().join("www");
    fs::create_dir(&site).unwrap();
    symlink("../outside/page", site.join("file")).unwrap();
    symlink("../outside", site.join("dir")).unwrap();
    symlink("../outside/page", site.join("index.html")).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(site.join("pipe"))
            .status()
            .unwrap()
            .success()
    );
    let root = DocumentRoot::open(&site).unwrap();
    for path in ["/file", "/dir/page", "/", "/pipe"] {
        // DIRECTORY | NOFOLLOW on intermediate symlinks reports ENOTDIR on some kernels.
        assert!(
            matches!(
                root.read(path, "index.html").unwrap_err().status_code(),
                403 | 404
            ),
            "{path}"
        );
    }
}

#[test]
fn size_limit_applies_at_its_exact_byte_boundary() {
    let temp = TempDir::new();
    let name = temp.write("asset", []);
    let asset = fs::File::options().write(true).open(name).unwrap();
    let root = DocumentRoot::open(temp.path()).unwrap();
    asset.set_len(1_048_576).unwrap();
    assert_eq!(
        root.read("/asset", "index.html").unwrap().bytes.len(),
        1_048_576
    );
    asset.set_len(1_048_577).unwrap();
    assert_eq!(
        root.read("/asset", "index.html").unwrap_err().status_code(),
        413
    );
    assert!(DocumentRoot::open(Path::new("")).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn escaped_non_utf8_filename_bytes_are_preserved() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let temp = TempDir::new();
    fs::write(temp.path().join(OsStr::from_bytes(b"\xff.html")), b"raw").unwrap();
    let root = DocumentRoot::open(temp.path()).unwrap();
    assert_eq!(root.read("/%ff.html", "index.html").unwrap().bytes, b"raw");
}

#[test]
fn positional_reads_remain_pinned_and_never_append_a_short_read() {
    let temp = TempDir::new();
    let path = temp.write("asset", b"0123456789");
    let opened = DocumentRoot::open(temp.path())
        .unwrap()
        .open_file("/asset", "index")
        .unwrap();
    let renamed = temp.path().join("old");
    fs::rename(&path, &renamed).unwrap();
    temp.write("asset", b"replacement");
    let mut result = Vec::new();
    opened.append_range(6..8, &mut result).unwrap();
    opened.append_range(1..3, &mut result).unwrap();
    assert_eq!(result, b"6712");
    assert!(opened.append_range(8..11, &mut result).is_err());
    fs::write(renamed, b"x").unwrap();
    assert!(opened.append_range(0..5, &mut result).is_err());
    assert_eq!(result, b"6712");
}

#[test]
fn full_get_uses_the_open_length_and_rejects_a_short_read() {
    let temp = TempDir::new();
    let path = temp.write("asset", b"original");
    let root = DocumentRoot::open(temp.path()).unwrap();
    let opened = root.open_file("/asset", "index").unwrap();
    fs::write(&path, b"original and more").unwrap();
    assert_eq!(opened.into_bytes().unwrap(), b"original");
    let opened = root.open_file("/asset", "index").unwrap();
    fs::write(path, b"x").unwrap();
    assert_eq!(
        opened.into_bytes().unwrap_err().kind(),
        std::io::ErrorKind::UnexpectedEof
    );
}
