use crate::types::TlsInfo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::ClientConfig as RustlsClientConfig;
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls;
use tokio_rustls::TlsConnector;
use tracing::debug;
use x509_parser::prelude::*;

#[derive(Debug)]
pub struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}

pub fn insecure_tls_config(alpn: &[&[u8]]) -> Arc<RustlsClientConfig> {
    let mut config = RustlsClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();

    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();

    Arc::new(config)
}

#[derive(Debug)]
pub struct TlsProbeResult {
    pub connected: bool,
    pub latency_ms: u64,
    pub tls_info: Option<TlsInfo>,
    pub negotiated_alpn: Option<String>,
}

///

pub async fn probe(
    host: &str,
    port: u16,
    connect_timeout: Duration,
    tls_timeout: Duration,
    extract_cert: bool,
) -> TlsProbeResult {
    let addr_str = format!("{}:{}", host.split(':').next().unwrap_or(host), port);

    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host(&addr_str).await {
        Ok(iter) => iter.collect(),
        Err(e) => {
            debug!("TLS lookup failed for {}: {}", addr_str, e);
            return TlsProbeResult {
                connected: false,
                latency_ms: 0,
                tls_info: None,
                negotiated_alpn: None,
            };
        }
    };

    if addrs.is_empty() {
        return TlsProbeResult {
            connected: false,
            latency_ms: 0,
            tls_info: None,
            negotiated_alpn: None,
        };
    }

    let tls_config = insecure_tls_config(&[b"h2", b"http/1.1"]);
    let connector = TlsConnector::from(tls_config);

    let server_name = host.split(':').next().unwrap_or(host);
    let server_name_owned: ServerName<'static> = match ServerName::try_from(server_name.to_string())
    {
        Ok(n) => n,
        Err(e) => {
            debug!("Invalid SNI name '{}': {}", server_name, e);
            return TlsProbeResult {
                connected: false,
                latency_ms: 0,
                tls_info: None,
                negotiated_alpn: None,
            };
        }
    };

    for addr in &addrs {
        let start = Instant::now();

        let tcp_stream = match timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => s,
            _ => continue,
        };

        let tls_stream = match timeout(
            tls_timeout,
            connector.connect(server_name_owned.clone(), tcp_stream),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                debug!("TLS handshake error to {}: {}", addr, e);
                continue;
            }
            Err(_) => {
                debug!("TLS handshake timeout to {}", addr);
                continue;
            }
        };

        let latency = start.elapsed().as_millis() as u64;
        debug!("TLS handshake succeeded to {} ({} ms)", addr, latency);

        let (_, conn) = tls_stream.get_ref();

        let alpn = conn
            .alpn_protocol()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(|s| s.to_string());

        let tls_info = if extract_cert {
            let version = conn
                .protocol_version()
                .map(|v| format!("{:?}", v))
                .unwrap_or_else(|| "Unknown".to_string());

            let certs = conn.peer_certificates().unwrap_or(&[]);
            let cert_info = certs.first().and_then(|c| parse_cert_info(c, &version));
            cert_info
        } else {
            None
        };

        return TlsProbeResult {
            connected: true,
            latency_ms: latency,
            tls_info,
            negotiated_alpn: alpn,
        };
    }

    TlsProbeResult {
        connected: false,
        latency_ms: 0,
        tls_info: None,
        negotiated_alpn: None,
    }
}

fn parse_cert_info(cert_der: &CertificateDer<'_>, tls_version: &str) -> Option<TlsInfo> {
    let (_, cert) = X509Certificate::from_der(cert_der.as_ref()).ok()?;

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let self_signed = subject == issuer;

    let not_before = cert.validity().not_before.to_datetime().to_string();
    let not_after = cert.validity().not_after.to_datetime().to_string();
    let expired = cert.validity().not_after.timestamp() < chrono::Utc::now().timestamp();

    let mut san = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(s) => san.push(s.to_string()),
                GeneralName::IPAddress(ip) => {
                    if ip.len() == 4 {
                        san.push(format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]));
                    } else if ip.len() == 16 {
                        let groups: Vec<String> = ip
                            .chunks(2)
                            .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
                            .collect();
                        san.push(groups.join(":"));
                    }
                }
                _ => {}
            }
        }
    }

    Some(TlsInfo {
        version: tls_version.to_string(),
        subject,
        issuer,
        san,
        not_before,
        not_after,
        expired,
        self_signed,
        cipher_suite: String::new(),
    })
}
