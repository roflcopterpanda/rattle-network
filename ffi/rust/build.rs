// SPDX-License-Identifier: MIT

//! Finds librattle_network.so in RATTLE_NETWORK_DIR, or where tools/ffi.sh puts it.

fn main() {
    println!("cargo:rerun-if-env-changed=RATTLE_NETWORK_DIR");
    let near = concat!(env!("CARGO_MANIFEST_DIR"), "/../../build/ffi");
    let dir = std::env::var("RATTLE_NETWORK_DIR").unwrap_or(near.into());
    println!("cargo:rustc-link-search=native={dir}");
    println!("cargo:rustc-link-lib=dylib=rattle_network");
    println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
}
