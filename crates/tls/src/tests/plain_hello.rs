//! A plain TLS connection that keeps the browser hello (`CONCORD_TLS13_HELLO=1`).
//!
//! BoringSSL reorders its TLS 1.3 suites by `EVP_has_aes_hardware()`, and this SoC answers
//! false, so its hello leads with ChaCha20 and no kernel driver here can take the records.
//! This path writes the preset's own list instead, which is why the first test pins the
//! order and the second drives a real handshake through it.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::support::{Ca, ServerSpec, echo_server, server_config};
use crate::TlsOptions;
use crate::fingerprints::{ClientFingerprint, Tls13Fingerprint};
use crate::reality::RealityClient;

const AES128: u16 = 0x1301;
const AES256: u16 = 0x1302;
const CHACHA20: u16 = 0x1303;

/// The hello's cipher list, in the order it goes on the wire: a server that follows the
/// client's preference takes the first one it supports.
fn offered_suites(message: &[u8]) -> Vec<u16> {
    // Handshake header (4), legacy_version (2), random (32), session id (1 + 32).
    let start = 4 + 2 + 32 + 1 + 32;
    let len = usize::from(u16::from_be_bytes([message[start], message[start + 1]]));
    message[start + 2..start + 2 + len]
        .chunks_exact(2)
        .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
        .collect()
}

#[test]
fn the_hello_offers_aes_before_chacha() {
    use crate::reality::hello::{HelloAlpn, HelloParams, build_client_hello};

    let alpn = vec!["http/1.1".to_owned()];
    let spec = ClientFingerprint::Chrome.spec().unwrap();
    let message = build_client_hello(
        Tls13Fingerprint::new(spec).unwrap(),
        &HelloParams {
            server_name: Some("node.test"),
            alpn: HelloAlpn::Plain(&alpn),
            random: &[0x11; 32],
            x25519_public: &[0x22; 32],
            mlkem_encapsulation_key: None,
        },
    )
    .unwrap();

    let suites = offered_suites(&message);
    let at = |suite: u16| suites.iter().position(|entry| *entry == suite);
    let (Some(aes128), Some(aes256), Some(chacha)) = (at(AES128), at(AES256), at(CHACHA20)) else {
        panic!("the hello no longer offers all three TLS 1.3 suites: {suites:x?}");
    };
    assert!(
        aes128 < aes256 && aes256 < chacha,
        "the preset order was lost: {suites:x?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_connection_verifies_the_chain_and_echoes() {
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    let config = server_config(
        &leaf,
        &ServerSpec {
            alpn: vec![b"http/1.1"],
            tls13_only: true,
            ..ServerSpec::default()
        },
    );
    let (stream, server) = echo_server(config);

    let options = TlsOptions {
        server_name: Some("node.test".into()),
        alpn: vec!["http/1.1".into()],
        client_fingerprint: Some(ClientFingerprint::Chrome),
        ..TlsOptions::default()
    };
    let client = RealityClient::plain(&options, ca.trust()).unwrap();
    let name = rustls_pki_types::ServerName::try_from("node.test").unwrap();
    let mut conn = client.connect(stream, &name, false).await.unwrap();
    assert_ne!(conn.kind(), "boring", "the plain path must not fall back to BoringSSL");

    conn.write_all(b"ping").await.unwrap();
    conn.flush().await.unwrap();
    let mut back = [0u8; 4];
    conn.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"ping");

    let seen = server.await.unwrap().expect("the server side finished");
    assert_eq!(seen.sni.as_deref(), Some("node.test"));
    assert_eq!(seen.alpn.as_deref(), Some(&b"http/1.1"[..]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_outside_the_trust_store_is_refused() {
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    let config = server_config(
        &leaf,
        &ServerSpec {
            alpn: vec![b"http/1.1"],
            tls13_only: true,
            ..ServerSpec::default()
        },
    );
    let (stream, _server) = echo_server(config);

    // A different CA: the certificate is valid, just not ours.
    let other = Ca::new();
    let options = TlsOptions {
        server_name: Some("node.test".into()),
        alpn: vec!["http/1.1".into()],
        client_fingerprint: Some(ClientFingerprint::Chrome),
        ..TlsOptions::default()
    };
    let client = RealityClient::plain(&options, other.trust()).unwrap();
    let name = rustls_pki_types::ServerName::try_from("node.test").unwrap();
    assert!(client.connect(stream, &name, false).await.is_err());
}
