//! QUIC (UDP + TLS 1.3 + built-in BBR) client transport for `lanfs-win`.
//!
//! Provides three explicit TLS 1.3 verification modes:
//! 1. **Pinned SHA-256 fingerprint (`tls_fingerprint`)**: Constant-time SHA-256 leaf cert pin
//!    combined with real TLS 1.3 handshake signature verification (ideal for raw VPS/Tailscale IPs).
//! 2. **Standard WebPKI CA verification** (default when `tls_fingerprint` is empty and
//!    `tls_insecure` is false): Validates full chain + SNI/IP SAN against Mozilla WebPKI roots.
//! 3. **Explicit testing bypass (`tls_insecure`)**: Skips cert chain/pin check while still
//!    verifying TLS 1.3 key-exchange signatures.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use lanfs_proto::{parse_sha256_fingerprint, LANFS_QUIC_ALPN};
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig as QuinnClientConfig, Connection, Endpoint, MtuDiscoveryConfig, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::net::RpcError;

#[derive(Debug, Clone, Default)]
pub struct QuicClientOptions {
    pub tls_fingerprint: String,
    pub tls_server_name: String,
    pub tls_insecure: bool,
}

#[derive(Debug)]
struct PinnedFingerprintVerifier {
    expected: [u8; 32],
    supported: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        let mut diff = 0u8;
        for (&a, &b) in actual.iter().zip(self.expected.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

#[derive(Debug)]
struct InsecureSkipVerifier {
    supported: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InsecureSkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

pub fn build_quinn_client_config(opts: &QuicClientOptions) -> Result<QuinnClientConfig, RpcError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let supported = provider.signature_verification_algorithms;

    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| RpcError::Protocol(format!("TLS 1.3 init failed: {e}")))?;

    let mut tls_cfg = if !opts.tls_fingerprint.trim().is_empty() {
        let expected = parse_sha256_fingerprint(&opts.tls_fingerprint)
            .map_err(|e| RpcError::Protocol(format!("invalid tls_fingerprint: {e}")))?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedFingerprintVerifier {
                expected,
                supported,
            }))
            .with_no_client_auth()
    } else if opts.tls_insecure {
        tracing::warn!("QUIC TLS certificate verification is disabled (--tls-insecure); use only for testing");
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerifier { supported }))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    tls_cfg.alpn_protocols = vec![LANFS_QUIC_ALPN.to_vec()];
    tls_cfg.enable_early_data = false;

    let quic_crypto = QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| RpcError::Protocol(format!("QUIC crypto config failed: {e}")))?;

    let mut transport = TransportConfig::default();
    // Real userspace BBR congestion control on both Windows uploads & downloads!
    transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(64));
    transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    transport.stream_receive_window(VarInt::from_u32(4 * 1024 * 1024));
    transport.receive_window(VarInt::from_u32(16 * 1024 * 1024));
    transport.send_window(16 * 1024 * 1024);
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    transport.max_idle_timeout(Some(
        Duration::from_secs(45)
            .try_into()
            .expect("valid QUIC idle timeout"),
    ));
    transport.initial_mtu(1200);
    transport.mtu_discovery_config(Some(MtuDiscoveryConfig::default()));

    let mut client_cfg = QuinnClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

fn extract_host_from_server_addr(server_addr: &str) -> &str {
    let s = server_addr.trim();
    if let Some(rest) = s.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if let Some((h, _)) = s.rsplit_once(':') {
        h
    } else {
        s
    }
}

fn is_literal_ip_or_scoped_v6(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    if let Some((v6_part, _scope)) = host.split_once('%') {
        if v6_part.parse::<Ipv6Addr>().is_ok() {
            return true;
        }
    }
    false
}

/// Derives the TLS `ServerName` string from explicit `tls_server_name`, DNS hostname in
/// `server_addr`, or the resolved `SocketAddr`'s IP literal (handling scoped IPv6 like
/// `[fe80::1%12]:7700` cleanly without falling back to a bogus `"localhost"` SNI).
pub fn resolve_sni_name(addr: SocketAddr, server_addr: &str, opts: &QuicClientOptions) -> String {
    let explicit = opts.tls_server_name.trim();
    if !explicit.is_empty() {
        return explicit.to_string();
    }
    let host = extract_host_from_server_addr(server_addr);
    if host.is_empty() || is_literal_ip_or_scoped_v6(host) {
        addr.ip().to_string()
    } else {
        host.to_string()
    }
}

/// Establishes a QUIC (TLS 1.3 + BBR) client connection to `addr` within `timeout`.
pub async fn connect_quic(
    addr: SocketAddr,
    server_addr: &str,
    opts: &QuicClientOptions,
    timeout: Duration,
) -> Result<(Endpoint, Connection), RpcError> {
    let client_cfg = build_quinn_client_config(opts)?;
    let bind_addr = match addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let mut endpoint = Endpoint::client(bind_addr)
        .map_err(|e| RpcError::Disconnected(format!("QUIC UDP bind failed: {e}")))?;
    endpoint.set_default_client_config(client_cfg);

    let sni = resolve_sni_name(addr, server_addr, opts);
    let connecting = endpoint
        .connect(addr, &sni)
        .map_err(|e| RpcError::Protocol(format!("QUIC connect config error (sni={sni}): {e}")))?;

    let conn = tokio::time::timeout(timeout, connecting)
        .await
        .map_err(|_| RpcError::Disconnected("QUIC TLS 1.3 handshake timeout".into()))?
        .map_err(|e| RpcError::Disconnected(format!("QUIC TLS 1.3 handshake failed: {e}")))?;

    Ok((endpoint, conn))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_sni_handles_literal_ips_scoped_ipv6_dns_and_override_s10() {
        let opts = QuicClientOptions {
            tls_fingerprint: lanfs_proto::format_sha256_fingerprint(&[0x11; 32]),
            tls_server_name: String::new(),
            tls_insecure: false,
        };

        // IPv4 literal -> IP ServerName (not "localhost")
        let v4: SocketAddr = "192.168.0.250:7700".parse().unwrap();
        let sni_v4 = resolve_sni_name(v4, "192.168.0.250:7700", &opts);
        assert_eq!(sni_v4, "192.168.0.250");
        assert!(matches!(
            ServerName::try_from(sni_v4.as_str()).unwrap(),
            ServerName::IpAddress(_)
        ));

        // Scoped IPv6 literal -> stripped IPv6 ServerName
        let v6: SocketAddr = "[fe80::1]:7700".parse().unwrap();
        let sni_v6 = resolve_sni_name(v6, "[fe80::1%12]:7700", &opts);
        assert_eq!(sni_v6, "fe80::1");
        assert!(matches!(
            ServerName::try_from(sni_v6.as_str()).unwrap(),
            ServerName::IpAddress(_)
        ));

        // DNS hostname preserved
        let sni_dns = resolve_sni_name(v4, "files.example.com:7700", &opts);
        assert_eq!(sni_dns, "files.example.com");
        assert!(matches!(
            ServerName::try_from(sni_dns.as_str()).unwrap(),
            ServerName::DnsName(_)
        ));

        // Explicit tls_server_name wins over everything
        let mut opts_explicit = opts;
        opts_explicit.tls_server_name = "custom.sni.example".into();
        assert_eq!(
            resolve_sni_name(v6, "[fe80::1%12]:7700", &opts_explicit),
            "custom.sni.example"
        );
    }
}
