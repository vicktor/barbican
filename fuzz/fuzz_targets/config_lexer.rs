//! Exercise quoting, escaping and spans for arbitrary byte sequences.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(tokens) = barbican_config::lex(std::path::Path::new("fuzz.conf"), data) {
        let mut previous_end = 0;
        for token in tokens {
            assert!(previous_end <= token.span.start.offset);
            assert!(token.span.start.offset < token.span.end.offset);
            assert!(token.span.end.offset <= data.len());
            previous_end = token.span.end.offset;
        }
    }
});
