use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::debug;

#[derive(Debug, Clone)]
pub struct TcpProbeResult {
    pub connected: bool,
    pub latency_ms: u64,
    pub addr: Option<SocketAddr>,
}

///

pub async fn probe(host: &str, port: u16, connect_timeout: Duration) -> TcpProbeResult {
    let addr_str = if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    };

    let start = Instant::now();

    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host(&addr_str).await {
        Ok(iter) => iter.collect(),
        Err(e) => {
            debug!("TCP lookup failed for {}: {}", addr_str, e);
            return TcpProbeResult {
                connected: false,
                latency_ms: 0,
                addr: None,
            };
        }
    };

    if addrs.is_empty() {
        return TcpProbeResult {
            connected: false,
            latency_ms: 0,
            addr: None,
        };
    }

    for addr in &addrs {
        let t0 = Instant::now();
        match timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                drop(stream);
                let latency = t0.elapsed().as_millis() as u64;
                debug!("TCP connected: {} ({} ms)", addr, latency);
                return TcpProbeResult {
                    connected: true,
                    latency_ms: latency,
                    addr: Some(*addr),
                };
            }
            Ok(Err(e)) => {
                debug!("TCP connect error to {}: {}", addr, e);
            }
            Err(_) => {
                debug!("TCP connect timed out to {}", addr);
            }
        }
    }

    TcpProbeResult {
        connected: false,
        latency_ms: start.elapsed().as_millis() as u64,
        addr: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_tcp_probe_valid() {
        let result = probe("example.com", 80, Duration::from_secs(5)).await;
        assert!(result.connected, "Expected TCP connect to example.com:80");
    }

    #[tokio::test]
    async fn test_tcp_probe_invalid_port() {
        let result = probe("example.com", 19999, Duration::from_secs(2)).await;
        assert!(!result.connected, "Expected no TCP on closed port");
    }
}
