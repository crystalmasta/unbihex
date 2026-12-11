//! The subscription JSON that unbihex-panel serves (`?format=xray`, an array of Xray client
//! configs) comes into the client as the same servers as its share links.
#![allow(clippy::unwrap_used)]

use unbihex_client_core::jsonsub::import_from_json;

const PANEL_XRAY: &str = r#"[
  { "remarks": "NL alice",
    "outbounds": [
      { "tag": "proxy", "protocol": "vless",
        "settings": { "vnext": [{ "address": "nl.example.com", "port": 443, "users": [{ "id": "6f1d7e2a-3b4c-4d5e-8f60-718293a4b5c6", "encryption": "none", "flow": "xtls-rprx-vision" }] }] },
        "streamSettings": { "network": "tcp", "security": "reality", "realitySettings": { "serverName": "www.example.com", "fingerprint": "chrome", "publicKey": "SMBvXvMa7ntWVnDvL6YhSs9jK1SxzXAsBdW7Ds0O3Hk", "shortId": "0123abcd" } } },
      { "tag": "direct", "protocol": "freedom" }, { "tag": "block", "protocol": "blackhole" } ] },
  { "remarks": "DE",
    "outbounds": [
      { "tag": "proxy", "protocol": "trojan",
        "settings": { "servers": [{ "address": "de.example.com", "port": 8443, "password": "pw" }] },
        "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "serverName": "vpn.example.com", "fingerprint": "firefox" } } },
      { "tag": "direct", "protocol": "freedom" } ] }
]"#;

#[test]
fn the_panels_xray_json_imports_as_two_servers() {
    let i = import_from_json(PANEL_XRAY).unwrap();
    assert_eq!(i.links.len(), 2, "{:?}", i.links);
    let (vless, trojan) = (&i.links[0], &i.links[1]);
    assert!(vless.starts_with("vless://6f1d7e2a%2D3b4c%2D4d5e%2D8f60%2D718293a4b5c6@nl.example.com:443?"), "{vless}");
    for part in ["security=reality", "pbk=SMBvXvMa7ntWVnDvL6YhSs9jK1SxzXAsBdW7Ds0O3Hk", "sid=0123abcd", "flow=xtls%2Drprx%2Dvision", "fp=chrome"] {
        assert!(vless.contains(part), "{part} in {vless}");
    }
    assert!(trojan.starts_with("trojan://pw@de.example.com:8443?"), "{trojan}");
    for part in ["security=tls", "sni=vpn%2Eexample%2Ecom"] {
        assert!(trojan.contains(part), "{part} in {trojan}");
    }
}
