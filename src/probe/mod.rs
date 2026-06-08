pub mod http;
pub mod http3;
pub mod retry;
pub mod tcp;
pub mod tls;

use std::time::Duration;
use tracing::debug;

use crate::config::Config;
use crate::dns;
use crate::enrich;
use crate::fingerprint;
use crate::probe::http::{get, probe_alternate_paths, CLIENT_POOL};
use crate::probe::retry::RetryConfig;
use crate::types::{HostResult, ProbeEvidence};

pub async fn probe_host(host: &str, config: &Config) -> HostResult {
    let mut result = HostResult::new(host.to_string());
    let hostname = host.split(':').next().unwrap_or(host);

    let dns_result = dns::resolve(hostname).await;

    result.ips = dns_result.a.clone();
    result.ips.extend(dns_result.aaaa.clone());
    result.cnames = dns_result.cnames.clone();
    result.ip = dns_result
        .a
        .first()
        .or_else(|| dns_result.aaaa.first())
        .cloned();

    let mut evidence = ProbeEvidence::default();
    let mut final_tls_info = None;

    let http_results = http::probe_all_schemes(
        hostname,
        config.timeout,
        config.connect_timeout,
        config.follow_redirects,
        0
    ).await;

    let mut best_http = None;
    for r in http_results {
        if r.success && r.status > 0 {
            evidence.http_ok = true;
            if r.status >= 300 && r.status < 400 {
                evidence.redirect_ok = true;
            }
            if r.http2 {
                evidence.h2_ok = true;
            }
            best_http = Some(r);
            break;
        }
    }

    if !evidence.http_ok {
        let (tcp80_result, tcp443_result) = tokio::join!(
            tcp::probe(hostname, 80, config.connect_timeout),
            tcp::probe(hostname, 443, config.connect_timeout)
        );
        evidence.tcp_80 = tcp80_result.connected;
        evidence.tcp_443 = tcp443_result.connected;

        if evidence.tcp_443 {
            let tls_result = tls::probe(
                hostname,
                443,
                config.connect_timeout,
                config.timeout,
                false,
            ).await;
            evidence.tls_ok = tls_result.connected;
        }
    }

    if config.probe_http3 {
        let h3_res = http3::probe(hostname, config.timeout, 0).await;
        evidence.h3_ok = h3_res.success;
    }

    if config.tls_grab && best_http.is_some() {
         let tls_result = tls::probe(
            hostname,
            443,
            config.connect_timeout,
            config.timeout,
            true,
        ).await;
        final_tls_info = tls_result.tls_info;
    }

    if !evidence.http_ok && !evidence.tls_ok && !evidence.tcp_80 && !evidence.tcp_443 {
        for attempt in 1..=config.retries {
            let retry = RetryConfig::for_attempt(attempt);
            let adjusted_timeout =
                Duration::from_secs_f64(config.timeout.as_secs_f64() * retry.timeout_multiplier);
            let adjusted_connect = Duration::from_secs_f64(
                config.connect_timeout.as_secs_f64() * retry.timeout_multiplier,
            );

            debug!("Retry {} for {} (UA: {})", attempt, host, retry.user_agent());

            let retry_results = http::probe_all_schemes(
                hostname,
                adjusted_timeout,
                adjusted_connect,
                config.follow_redirects,
                retry.ua_index,
            ).await;

            for r in retry_results {
                if r.success && r.status > 0 {
                    evidence.http_ok = true;
                    if r.status >= 300 && r.status < 400 {
                        evidence.redirect_ok = true;
                    }
                    best_http = Some(r);
                    break;
                }
            }

            if evidence.http_ok {
                break;
            }

            if !evidence.tls_ok {
                let tls_retry = tls::probe(
                    hostname,
                    443,
                    adjusted_connect,
                    adjusted_timeout,
                    config.tls_grab,
                )
                .await;
                evidence.tls_ok = tls_retry.connected;
                if evidence.tls_ok {
                    if let Some(info) = tls_retry.tls_info {
                        result.tls = Some(info);
                    }
                }
            }

            if evidence.http_ok || evidence.tls_ok {
                break;
            }
        }
    }

    if !evidence.http_ok && (evidence.tcp_443 || evidence.tcp_80 || evidence.tls_ok) {
        let pool = CLIENT_POOL.get().expect("pool");
        let client = &pool.default_no_redirect;
        let base = if evidence.tcp_443 {
            format!("https://{}", hostname)
        } else {
            format!("http://{}", hostname)
        };

        if let Some(alt_result) = probe_alternate_paths(&client, &base).await {
            if alt_result.success {
                evidence.alt_path_ok = true;
                evidence.http_ok = true;
                best_http = Some(alt_result);
            }
        }
    }

    if !config.extra_ports.is_empty() && !evidence.http_ok {
        let pool = CLIENT_POOL.get().expect("pool");
        let client = &pool.default_no_redirect;
        for &port in &config.extra_ports {
            let port_host = format!("{}:{}", hostname, port);
            for scheme in &["https", "http"] {
                let url = format!("{}://{}", scheme, port_host);
                let r = get(&client, &url, false).await;
                if r.success {
                    evidence.http_ok = true;
                    best_http = Some(r);
                    break;
                }
            }
            if evidence.http_ok {
                break;
            }
        }
    }

    if !dns_result.aaaa.is_empty() && !evidence.http_ok {
        if let Some(ipv6) = dns_result.aaaa.first() {
            let pool = CLIENT_POOL.get().expect("pool");
            let client = &pool.default_no_redirect;
            let ipv6_host = format!("[{}]", ipv6);
            let url = format!("https://{}/", ipv6_host);
            let r = get(&client, &url, false).await;
            if r.success {
                evidence.ipv6_ok = true;
                evidence.http_ok = true;
                best_http = Some(r);
            }
        }
    }

    result.apply_evidence(&evidence);

    if let Some(ref http) = best_http {
        result.status_code = Some(http.status);
        result.title = http.title.clone();
        result.server = http.server.clone();
        result.content_length = http.content_length;
        result.response_time_ms = Some(http.latency_ms);
        result.final_url = http.final_url.clone();

        result.redirects = http.redirects.clone();
    }

    if result.tls.is_none() && final_tls_info.is_some() {
        result.tls = final_tls_info;
    }

    if config.tech_detect && result.live {
        if let Some(ref http) = best_http {
            let tech =
                fingerprint::detect(&http.headers, http.body.as_deref().unwrap_or(""), &http.url)
                    .await;
            result.tech = tech
                .iter()
                .map(|t| {
                    if let Some(ref ver) = t.version {
                        format!("{}:{}", t.name, ver)
                    } else {
                        t.name.clone()
                    }
                })
                .collect();
        }
    }

    if config.favicon && result.live {
        if let Some(ref http) = best_http {
            let favicon_url = format!(
                "{}/favicon.ico",
                http.final_url
                    .as_deref()
                    .unwrap_or(&format!("https://{}", hostname))
                    .trim_end_matches('/')
            );
            let pool = CLIENT_POOL.get().expect("pool");
            let client = &pool.default_no_redirect;
            result.favicon_hash =
                crate::fingerprint::favicon::compute_favicon_hash(&client, &favicon_url).await;
        }
    }

    if let Some(ref ip) = result.ip {
        if let Some(ref http) = best_http {
            result.cdn = enrich::cdn::detect_from_headers(&http.headers);
        }

        if config.asn_lookup {
            result.asn = enrich::asn::lookup(ip).await;
        }
    }

    if let Some(ref http) = best_http {
        if let Some(ref body) = http.body {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(body.as_bytes());
            result.body_hash = Some(format!("{:x}", hasher.finalize()));
        }
    }

    result
}
