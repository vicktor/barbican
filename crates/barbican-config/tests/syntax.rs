//! Lexer/parser contracts: structure, decoding, source preservation and bounds.
#![forbid(unsafe_code)]

use barbican_config::{Limits, TokenKind, lex, parse, parse_with_limits};
use proptest::prelude::*;
use std::path::Path;

#[test]
fn retains_original_bytes_comments_markers_and_spans() {
    let bytes = b"# barbican:begin tls v1\r\n  ssl_protocols 'TLSv1.3'; # comment\xff\n# barbican:end tls\n";
    let doc = parse(Path::new("site.conf"), bytes).unwrap();
    assert_eq!(&*doc.source.bytes, bytes);
    let node = &doc.directives[0];
    assert_eq!(node.name.value, b"ssl_protocols");
    assert_eq!(node.span.start.line, 2);
    assert_eq!(node.span.start.column, 3);
    assert_eq!(
        &bytes[node.span.start.offset..node.span.end.offset],
        b"ssl_protocols 'TLSv1.3';"
    );
    let argument = &node.arguments[0];
    assert_eq!(argument.value, b"TLSv1.3");
    assert_eq!(
        &bytes[argument.span.start.offset..argument.span.end.offset],
        b"'TLSv1.3'"
    );
}

#[test]
fn nginx_quoting_and_escape_rules_are_not_shell_rules() {
    let input = br#"set $v "a\n\t\r\\\"\'\$\q\;"; set $x foo#bar; set $y foo"bar"; set $z a\ b;"#;
    let doc = parse(Path::new("escapes.conf"), input).unwrap();
    assert_eq!(
        doc.directives[0].arguments[1].value,
        b"a\n\t\r\\\"'\\$\\q\\;"
    );
    assert_eq!(doc.directives[1].arguments[1].value, b"foo#bar");
    assert_eq!(doc.directives[2].arguments[1].value, b"foo\"bar\"");
    assert_eq!(doc.directives[3].arguments[1].value, b"a\\ b");
}

#[test]
fn braces_in_variables_and_words_are_preserved() {
    let doc = parse(
        Path::new("vars.conf"),
        b"set $x ${host}/a}b; set $y '${scheme}://$host';",
    )
    .unwrap();
    assert_eq!(doc.directives[0].arguments[1].value, b"${host}/a}b");
    assert_eq!(doc.directives[1].arguments[1].value, b"${scheme}://$host");
}

#[test]
fn accepts_nested_locations_all_modifiers_and_data_blocks() {
    let doc = parse(
        Path::new("routing.conf"),
        br#"
http {
 map $http_upgrade $connection { default upgrade; '' close; ~^(a)(?=b) $1; }
 geo $local { default 0; 127.0.0.1/32 1; }
 types { text/html html htm; }
 server {
  location = /exact { return 200; }
  location ^~ /prefix/ { location ~* \.jpg$ { return 204; } }
  location ~ "^/a{2}$" { return 201; }
  location / { if ($request_method = "POST") { return 405; } }
  location @named { return 404; }
 }
}"#,
    )
    .unwrap();
    let http = doc.directives[0].children.as_ref().unwrap();
    assert_eq!(http.len(), 4);
    let locations = http[3].children.as_ref().unwrap();
    assert_eq!(locations.len(), 5);
    assert_eq!(locations[0].arguments[0].value, b"=");
    assert_eq!(locations[1].arguments[0].value, b"^~");
    let condition = &locations[3].children.as_ref().unwrap()[0];
    assert_eq!(condition.arguments.last().unwrap().value, b")");
}

#[test]
fn multiline_quotes_and_non_utf8_values_are_accepted() {
    let doc = parse(Path::new("bytes.conf"), b"value '\xff\nsecond';\nnext yes;").unwrap();
    assert_eq!(doc.directives[0].arguments[0].value, b"\xff\nsecond");
    assert_eq!(doc.directives[1].span.start.line, 3);
}

#[test]
fn empty_quotes_are_arguments_and_empty_blocks_are_blocks() {
    let doc = parse(Path::new("empty.conf"), b"a '' \"\"; block {}").unwrap();
    assert_eq!(doc.directives[0].arguments.len(), 2);
    assert_eq!(doc.directives[0].arguments[0].value, b"");
    assert!(doc.directives[0].children.is_none());
    assert_eq!(doc.directives[1].children, Some(vec![]));
}

#[test]
fn reports_syntax_error_file_line_and_column() {
    for (input, line, column, fragment) in [
        (";", 1, 1, "unexpected \";\""),
        ("{", 1, 1, "unexpected \"{\""),
        ("\n}", 2, 1, "unexpected \"}\""),
        ("events {\n", 2, 1, "expecting \"}\""),
        ("env A\n", 2, 1, "expecting \";\""),
        ("a 'b'x;", 1, 6, "unexpected \"x\""),
        ("a \"b\"#x;", 1, 6, "unexpected \"#\""),
        ("a b }", 1, 5, "unexpected \"}\""),
        (";\nenv 'unfinished", 1, 1, "unexpected \";\""),
        ("}\nenv \\", 1, 1, "unexpected \"}\""),
    ] {
        let error = parse(Path::new("bad.conf"), input.as_bytes()).unwrap_err();
        assert_eq!(error.span.file.as_path(), Path::new("bad.conf"));
        assert_eq!(
            (error.span.start.line, error.span.start.column),
            (line, column),
            "{input}"
        );
        assert!(error.message.contains(fragment), "{error}");
    }
}

#[test]
fn header_terminators_retain_separate_spans_from_nested_contents() {
    let bytes = b"events\n { worker_connections 8\n;\n }";
    let doc = parse(Path::new("multiline.conf"), bytes).unwrap();
    let events = &doc.directives[0];
    let worker = &events.children.as_ref().unwrap()[0];
    for (directive, expected_line, delimiter) in [(events, 2, b'{'), (worker, 3, b';')] {
        let header_end = &directive.header_terminator;
        assert_eq!(header_end.start.line, expected_line);
        assert_eq!(
            &bytes[header_end.start.offset..header_end.end.offset],
            &[delimiter]
        );
    }
    assert_eq!(events.span.end.line, 4);
}

#[test]
fn nginx_buffer_counts_raw_escaped_bytes_and_resets_after_a_word() {
    let file = Path::new("limit.conf");
    let word = br"\?".repeat(2047);
    let words = [b"env ".as_slice(), &word, b"x; env ", &word, b"x;"].concat();
    assert!(parse(file, &words).is_ok());
    let over = [b"env ".as_slice(), &word, b"xx;"].concat();
    let error = parse(file, &over).unwrap_err();
    assert_eq!(error.message, "too long parameter");
}

#[test]
fn rejects_resource_exhaustion_before_deep_recursion() {
    let deep = format!("{}{}", "block {".repeat(2000), "}".repeat(2000));
    let err = parse(Path::new("deep.conf"), deep.as_bytes()).unwrap_err();
    assert!(err.message.contains("nesting limit"));
    let limits = Limits {
        nesting: usize::MAX,
        ..Limits::default()
    };
    assert!(parse_with_limits(Path::new("deep.conf"), deep.as_bytes(), limits).is_err());
    for limits in [
        Limits {
            file_bytes: 2,
            ..Limits::default()
        },
        Limits {
            tokens: 1,
            ..Limits::default()
        },
        Limits {
            token_bytes: 2,
            ..Limits::default()
        },
    ] {
        assert!(parse_with_limits(Path::new("limit.conf"), b"hello world;", limits).is_err());
    }
}

#[test]
fn lexer_exposes_punctuation_and_half_open_spans() {
    let tokens = lex(Path::new("tokens.conf"), b"x { y; }").unwrap();
    assert_eq!(tokens.len(), 5);
    assert_eq!(tokens[1].kind, TokenKind::Open);
    assert_eq!(tokens[3].kind, TokenKind::Semicolon);
    assert_eq!(tokens[4].kind, TokenKind::Close);
    assert_eq!(
        (tokens[4].span.start.offset, tokens[4].span.end.offset),
        (7, 8)
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]
    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..8192)) {
        let result = parse(Path::new("fuzz.conf"), &bytes);
        if let Err(error) = result {
            prop_assert!(error.span.start.offset <= bytes.len());
            prop_assert!(error.span.start.line >= 1);
            prop_assert!(error.span.start.column >= 1);
        }
    }

    #[test]
    fn quoted_byte_values_roundtrip(value in prop::collection::vec(any::<u8>(), 0..256)) {
        let mut input = b"name \"".to_vec();
        for &byte in &value {
            if matches!(byte, b'\\' | b'"') { input.push(b'\\'); }
            input.push(byte);
        }
        input.extend_from_slice(b"\";");
        let doc = parse(Path::new("roundtrip.conf"), &input).unwrap();
        prop_assert_eq!(&doc.directives[0].arguments[0].value, &value);
        prop_assert_eq!(&*doc.source.bytes, input);
    }
}
