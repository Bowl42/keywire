# WebRTC crypto provider

This crate adapts the `str0m-rust-crypto` 0.7.0 provider from the str0m
project under its MIT license. It replaces that provider's native-backed
certificate generator with RustCrypto P-256 and X.509 certificate generation.
The upstream MIT license is in `LICENSE-MIT.txt`.
