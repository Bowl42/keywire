# WebRTC crypto provider

This crate is derived from `str0m-rust-crypto` 0.7.0, licensed by its
upstream authors under MIT or Apache-2.0. The upstream MIT license is in
`LICENSE-MIT.txt`.

Changes from the published 0.7.0 source:

- The package is private to this workspace, renamed `keywire-rtc-crypto`,
  and requires Rust 1.90. Its dependency versions are specified directly.
  `dimpl` uses `rust-crypto` without its `rcgen` feature; `time` is removed,
  and `getrandom`, `x509-cert`, and `zeroize` are added. P-256 enables ECDH
  and PKCS#8 support.
- DTLS certificate generation uses RustCrypto P-256 and `x509-cert` instead
  of dimpl's rcgen generator, avoiding its native-backed dependency. It makes
  a random P-256 key and serial, a self-signed certificate valid for one day,
  and a PKCS#8 private key. Its key usage includes digital signatures, which
  DTLS peers require. A test checks the usage, uniqueness, and signature.
- The crate forbids unsafe code. SHA-1 HMAC initialization returns a zero
  tag if initialization fails. AES-128 and AES-256 SRTP block encryption
  clear the output and return on invalid key, input, or output lengths rather
  than panicking. Valid inputs retain upstream behavior.
- The SHA-256 implementation is unchanged. Other provider code is unchanged.
