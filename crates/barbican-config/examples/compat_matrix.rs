//! Print the generated compatibility matrix to stdout.
#![forbid(unsafe_code)]

fn main() {
    print!("{}", barbican_config::compatibility::markdown());
}
