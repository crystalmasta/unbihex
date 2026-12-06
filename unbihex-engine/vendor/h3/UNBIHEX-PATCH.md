# h3 0.0.8, patched for HTTP/3 CONNECT

`src/` and `Cargo.toml` are h3 0.0.8 from crates.io (README and `Cargo.toml.orig` left out).

## Why

h3 0.0.8 sends `:scheme` and `:path` on every request, a plain `CONNECT` too.
RFC 9114 §4.4 says a CONNECT request carries only `:method` and `:authority`;
strict servers (quic-go, so NaiveProxy's Caddy, and TrustTunnel endpoints) refuse
the request otherwise. NaiveProxy and TrustTunnel over HTTP/3 (SPEC §11.11,
§11.17) are plain CONNECT tunnels.

## Change

`src/proto/headers.rs`, `Pseudo::request`: a `CONNECT` without `:protocol`
(extended CONNECT keeps both, RFC 9220) gets no `:scheme` and no `:path`.
Nothing else changes; Hysteria 2's POST is untouched. `src/lib.rs` allows the warnings
upstream 0.0.8 raises on newer rustc (unused items, elided lifetimes).

Builds that use the engine (unbihex-client, test_server) carry the same
`[patch.crates-io]` entry.
