use crate::types::DnsResult;
use hickory_resolver::{
    config::{ResolverConfig, ResolverOpts},
    TokioAsyncResolver,
};
use once_cell::sync::Lazy;
use tracing::debug;

static RESOLVER: Lazy<TokioAsyncResolver> = Lazy::new(|| {
    let mut config = ResolverConfig::new();
    
    // Cloudflare
    config.add_name_server(hickory_resolver::config::NameServerConfig::new(
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53),
        hickory_resolver::config::Protocol::Udp,
    ));
    // Google
    config.add_name_server(hickory_resolver::config::NameServerConfig::new(
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 53),
        hickory_resolver::config::Protocol::Udp,
    ));
    // Quad9
    config.add_name_server(hickory_resolver::config::NameServerConfig::new(
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9)), 53),
        hickory_resolver::config::Protocol::Udp,
    ));

    let mut opts = ResolverOpts::default();
    opts.cache_size = 65536;
    opts.attempts = 1;
    opts.timeout = std::time::Duration::from_millis(1500);
    opts.num_concurrent_reqs = 1;

    TokioAsyncResolver::tokio(config, opts)
});

pub async fn resolve(host: &str) -> DnsResult {
    let mut result = DnsResult::default();

    let lookup_host = host.split(':').next().unwrap_or(host);

    let (a_res, aaaa_res, cname_res) = tokio::join!(
        resolve_a(lookup_host),
        resolve_aaaa(lookup_host),
        resolve_cname(lookup_host),
    );

    result.a = a_res;
    result.aaaa = aaaa_res;
    result.cnames = cname_res;

    debug!(
        host = host,
        a = ?result.a,
        aaaa = ?result.aaaa,
        cnames = ?result.cnames,
        "DNS resolved"
    );

    result
}

async fn resolve_a(host: &str) -> Vec<String> {
    match RESOLVER.ipv4_lookup(host).await {
        Ok(lookup) => lookup.iter().map(|r| r.to_string()).collect(),
        Err(e) => {
            debug!("A lookup failed for {}: {}", host, e);
            Vec::new()
        }
    }
}

async fn resolve_aaaa(host: &str) -> Vec<String> {
    match RESOLVER.ipv6_lookup(host).await {
        Ok(lookup) => lookup.iter().map(|r| r.to_string()).collect(),
        Err(e) => {
            debug!("AAAA lookup failed for {}: {}", host, e);
            Vec::new()
        }
    }
}

async fn resolve_cname(host: &str) -> Vec<String> {
    match RESOLVER
        .lookup(host, hickory_resolver::proto::rr::RecordType::CNAME)
        .await
    {
        Ok(lookup) => lookup
            .record_iter()
            .filter_map(|r| {
                r.data()
                    .and_then(|d| d.as_cname())
                    .map(|c| c.to_string().trim_end_matches('.').to_string())
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

pub fn primary_ip(dns: &DnsResult) -> Option<String> {
    dns.a.first().or_else(|| dns.aaaa.first()).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_resolve_known_host() {
        let result = resolve("example.com").await;
        assert!(
            !result.a.is_empty() || !result.aaaa.is_empty(),
            "expected at least one IP for example.com"
        );
    }

    #[tokio::test]
    async fn test_resolve_nonexistent() {
        let result = resolve("this-host-absolutely-does-not-exist-xyz123.invalid").await;
        assert!(
            result.a.is_empty(),
            "should get no A records for invalid host"
        );
    }
}
