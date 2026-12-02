//! Compiles proto/ (no protoc needed) into Rust types and a descriptor set,
//! which the strict decoder reads to check messages from peers.

use std::{env, path::PathBuf};

fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../proto");
    let files = [
        "keywire/v1/forward.proto",
        "keywire/v1/guest.proto",
        "keywire/v1/pair.proto",
        "keywire/v1/relay.proto",
        "keywire/v1/roster.proto",
        "keywire/v1/sync.proto",
        "keywire/state/v1/state.proto",
        "keywire/discovery/v1/discovery.proto",
    ];
    for f in &files {
        println!("cargo:rerun-if-changed={}", root.join(f).display());
    }
    let set = protox::compile(files, [&root]).expect("compile proto");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    std::fs::write(
        out.join("descriptors.bin"),
        prost::Message::encode_to_vec(&set),
    )
    .unwrap();
    prost_build::Config::new()
        .bytes(["."])
        .enable_type_names()
        .compile_fds(set)
        .expect("generate Rust from proto");
}
