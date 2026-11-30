//! Compare expansion of small generated on-disk include graphs to an independent model.
#![no_main]
#![forbid(unsafe_code)]

#[path = "../../tests/support/mod.rs"]
mod support;

use barbican_config::{Limits, load};
use libfuzzer_sys::fuzz_target;
use std::path::Path;

const FILES: [&str; 4] = ["nginx.conf", "conf.d/a.conf", "conf.d/b.conf", "extra.conf"];

// Each byte selects one instruction. Only these fixed paths can reach the loader.
const INCLUDES: [(&str, &[usize]); 8] = [
    ("", &[]),
    ("conf.d/a.conf", &[1]),
    ("conf.d/b.conf", &[2]),
    ("extra.conf", &[3]),
    ("conf.d/*.conf", &[1, 2]),
    ("conf.d/absent*.conf", &[]),
    ("nginx.conf", &[0]),
    ("absent.conf", &[]),
];

fn expand(file: usize, graph: &[[usize; 2]; 4], active: u8, order: &mut Vec<usize>) -> bool {
    let bit = 1 << file;
    if active & bit != 0 {
        return false;
    }
    order.push(file);
    for instruction in graph[file] {
        if instruction == 7 {
            return false;
        }
        for &child in INCLUDES[instruction].1 {
            if !expand(child, graph, active | bit, order) {
                return false;
            }
        }
    }
    true
}

fuzz_target!(|data: &[u8]| {
    let temp = support::TempDir::new();
    let mut graph = [[0; 2]; 4];
    for (index, &byte) in data.iter().take(8).enumerate() {
        graph[index / 2][index % 2] = usize::from(byte) % INCLUDES.len();
    }
    for (file, edges) in graph.iter().enumerate() {
        let mut config = format!("marker {file};\n");
        for &edge in edges {
            if edge != 0 {
                config.push_str("include ");
                config.push_str(INCLUDES[edge].0);
                config.push_str(";\n");
            }
        }
        temp.write(FILES[file], config);
    }

    let mut order = Vec::new();
    let valid = expand(0, &graph, 0, &mut order);
    let result = load(Path::new(FILES[0]), temp.path(), Limits::default());
    assert_eq!(result.is_ok(), valid);
    if let Ok(loaded) = result {
        assert_eq!(loaded.directives.len(), order.len());
        let mut sources = Vec::new();
        for (node, file) in loaded.directives.iter().zip(order) {
            assert_eq!(node.name.value, b"marker");
            assert_eq!(node.arguments[0].value, file.to_string().as_bytes());
            let path = temp.path().join(FILES[file]);
            assert_eq!(node.span.file.as_path(), path);
            if !sources.contains(&path) {
                sources.push(path);
            }
        }
        assert!(
            loaded
                .sources
                .iter()
                .map(|s| s.path.as_path())
                .eq(sources.iter())
        );
    }
});
