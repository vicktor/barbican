//! Exercise byte syntax, nested AST construction and safe destruction.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(document) = barbican_config::parse(std::path::Path::new("fuzz.conf"), data) {
        assert_eq!(&*document.source.bytes, data);
        for directive in &document.directives {
            assert!(directive.span.start.offset <= directive.span.end.offset);
            assert!(directive.span.end.offset <= data.len());
        }
    }
});
