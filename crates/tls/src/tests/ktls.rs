use std::sync::Arc;

use concord_common::BoxStream;
use rustls::ServerConfig;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::support::Ca;
use crate::{CertPolicy, TlsConn, TlsOptions};

fn server_config(leaf: &super::support::Leaf) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(leaf.chain.clone(), leaf.key())
            .unwrap(),
    )
}

/// The whole point of the module: after the handshake the kernel decrypts the peer's
/// records and encrypts ours, and a round trip in both directions agrees with what the
/// userspace engine would have produced.
///
/// A kernel without the TLS ULP falls back to the record engine, which the connection
/// tests elsewhere already cover; this one says why it skipped instead of failing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ktls_carries_both_directions_once_the_kernel_takes_the_socket() {
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    let options = TlsOptions {
        server_name: Some("node.test".into()),
        ..TlsOptions::default()
    };
    let policy = Arc::new(CertPolicy::new(&options, ca.trust()).unwrap());
    let config = crate::rustls_backend::client_config(policy, Vec::new(), None, false, None).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config(&leaf));

    let (client, server) = concord_test_support::tcp_pair().await;
    let name = ServerName::try_from("node.test").unwrap();
    let (conn, accepted) = tokio::join!(
        crate::rustls_backend::connect_kernel(&config, name, Box::new(client) as BoxStream, true),
        acceptor.accept(server),
    );
    let mut conn = conn.unwrap();
    let mut server = accepted.unwrap();
    if !matches!(&conn, TlsConn::Kernel(_)) {
        eprintln!("ktls: this kernel has no TLS ULP; the connection fell back to userspace");
        return;
    }

    let echo = tokio::spawn(async move {
        let (mut read, mut write) = tokio::io::split(&mut server);
        tokio::io::copy(&mut read, &mut write).await.unwrap();
        write.shutdown().await.unwrap();
    });

    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    conn.write_all(&payload).await.unwrap();
    conn.flush().await.unwrap();
    conn.shutdown().await.unwrap();
    let mut back = Vec::new();
    conn.read_to_end(&mut back).await.unwrap();
    assert_eq!(back.len(), payload.len());
    assert_eq!(back, payload);
    echo.await.unwrap();
}

/// `/proc/net/tls_stat` counts what the kernel did, so a taken-over connection shows up
/// there: software or device records for both directions, and no decryption failures.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_kernel_counts_the_records_it_handled() {
    let before = crate::ktls_counters();
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    let options = TlsOptions {
        server_name: Some("node.test".into()),
        ..TlsOptions::default()
    };
    let policy = Arc::new(CertPolicy::new(&options, ca.trust()).unwrap());
    let config = crate::rustls_backend::client_config(policy, Vec::new(), None, false, None).unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config(&leaf));

    let (client, server) = concord_test_support::tcp_pair().await;
    let name = ServerName::try_from("node.test").unwrap();
    let (conn, accepted) = tokio::join!(
        crate::rustls_backend::connect_kernel(&config, name, Box::new(client) as BoxStream, true),
        acceptor.accept(server),
    );
    let mut conn = conn.unwrap();
    let mut server = accepted.unwrap();
    if !matches!(&conn, TlsConn::Kernel(_)) {
        eprintln!("ktls: this kernel has no TLS ULP; nothing to count");
        return;
    }
    server.write_all(b"tick").await.unwrap();
    server.flush().await.unwrap();
    let mut tick = [0u8; 4];
    conn.read_exact(&mut tick).await.unwrap();
    assert_eq!(&tick, b"tick");
    conn.write_all(b"tock").await.unwrap();
    conn.flush().await.unwrap();
    let mut tock = [0u8; 4];
    server.read_exact(&mut tock).await.unwrap();
    assert_eq!(&tock, b"tock");

    let after = crate::ktls_counters();
    assert!(after.connections > before.connections, "a takeover was not counted");
    assert!(
        after.tx_sw + after.tx_device > before.tx_sw + before.tx_device,
        "the kernel encrypted nothing"
    );
    assert!(
        after.rx_sw + after.rx_device > before.rx_sw + before.rx_device,
        "the kernel decrypted nothing"
    );
    assert_eq!(after.decrypt_error, before.decrypt_error, "a record failed to decrypt");
}

/// The fingerprint handshake is BoringSSL's, and its traffic secrets come from the keylog
/// rather than from rustls's `ExtractedSecrets`; both callers must still end up on the
/// kernel, one taking the socket from BoringSSL's record layer and one from the buffered
/// wrapper a proxy stack builds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fingerprint_handshake_reaches_the_kernel_too() {
    let ca = Ca::new();
    let leaf = ca.leaf(&["node.test"]);
    for buffered in [false, true] {
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config(&leaf));
        let options = TlsOptions {
            server_name: Some("node.test".into()),
            client_fingerprint: Some(crate::ClientFingerprint::Chrome),
            ..TlsOptions::default()
        };
        let connector = crate::TlsConnector::new(options, ca.trust()).unwrap();
        let (client, server) = concord_test_support::tcp_pair().await;
        let accepted = tokio::spawn(async move { acceptor.accept(server).await.unwrap() });
        let io = Box::new(client) as BoxStream;
        let conn = if buffered {
            connector.connect_unaligned(io, "node.test").await
        } else {
            connector.connect(io, "node.test").await
        };
        let mut conn = conn.unwrap();
        let mut server = accepted.await.unwrap();
        if !matches!(&conn, TlsConn::Kernel(_)) {
            eprintln!("ktls: this kernel has no TLS ULP; the fingerprint handshake stayed in userspace");
            return;
        }
        conn.write_all(b"ping").await.unwrap();
        conn.flush().await.unwrap();
        let mut ping = [0u8; 4];
        server.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");
        server.write_all(b"pong").await.unwrap();
        server.flush().await.unwrap();
        let mut pong = [0u8; 4];
        conn.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
    }
}
