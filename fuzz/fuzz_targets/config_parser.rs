//! Exercise byte syntax, nested AST construction and safe destruction.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;

fn check_directives(nodes: &[barbican_config::Directive], data: &[u8], start: usize, end: usize) {
    let mut cursor = start;
    for node in nodes {
        assert!(cursor <= node.span.start.offset);
        assert_eq!(node.name.span.start.offset, node.span.start.offset);
        cursor = node.name.span.end.offset;
        for arg in &node.arguments {
            assert!(cursor <= arg.span.start.offset);
            assert!(arg.span.start.offset < arg.span.end.offset);
            cursor = arg.span.end.offset;
        }
        let delimiter = &node.header_terminator;
        assert!(cursor <= delimiter.start.offset);
        assert!(delimiter.end.offset <= node.span.end.offset);
        assert!(node.span.end.offset <= end);
        let byte = &data[delimiter.start.offset..delimiter.end.offset];
        if let Some(children) = &node.children {
            assert_eq!(byte, b"{");
            assert_eq!(data[node.span.end.offset - 1], b'}');
            check_directives(
                children,
                data,
                delimiter.end.offset,
                node.span.end.offset - 1,
            );
        } else {
            assert_eq!(byte, b";");
            assert_eq!(delimiter.end.offset, node.span.end.offset);
        }
        cursor = node.span.end.offset;
    }
}

fuzz_target!(|data: &[u8]| {
    match barbican_config::parse(std::path::Path::new("fuzz.conf"), data) {
        Ok(document) => {
            assert_eq!(&*document.source.bytes, data);
            check_directives(&document.directives, data, 0, data.len());
        }
        Err(error) => {
            assert!(error.span.start.offset <= error.span.end.offset);
            assert!(error.span.end.offset <= data.len());
        }
    }
});
