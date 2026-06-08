use crate::probe::http::{extract_title, HttpProbeResult};
use crate::probe::retry::USER_AGENTS;
use reqwest::ClientBuilder;
use std::time::{Duration, Instant};
use tracing::debug;

pub async fn probe(host: &str, timeout: Duration, ua_index: usize) -> HttpProbeResult {
    let start = Instant::now();
    let url = format!("https://{}", host);
    let ua = USER_AGENTS[ua_index % USER_AGENTS.len()];

    let mut result = HttpProbeResult {
        url: url.clone(),
        http2: false,
        ..Default::default()
    };

    let client_res = ClientBuilder::new()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .timeout(timeout)
        .user_agent(ua)
        .http3_prior_knowledge()
        .build();

    let client = match client_res {
        Ok(c) => c,
        Err(e) => {
            debug!("Failed to build HTTP/3 client for {}: {}", host, e);
            return result;
        }
    };

    let response = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            debug!("HTTP/3 probe failed for {}: {}", host, e);
            return result;
        }
    };

    result.latency_ms = start.elapsed().as_millis() as u64;
    result.status = response.status().as_u16();
    result.final_url = Some(response.url().to_string());
    result.http2 = false;

    let headers = response.headers().clone();
    if let Some(server) = headers.get("server") {
        result.server = server.to_str().ok().map(|s| s.to_string());
    }
    if let Some(cl) = headers.get("content-length") {
        result.content_length = cl.to_str().ok().and_then(|s| s.parse().ok());
    }

    for (k, v) in &headers {
        if let Ok(val) = v.to_str() {
            result.headers.insert(k.to_string(), val.to_string());
        }
    }

    result.success = true;

    if let Ok(bytes) = response.bytes().await {
        let body_str = String::from_utf8_lossy(&bytes[..bytes.len().min(512 * 1024)]).to_string();
        result.title = extract_title(&body_str);
        result.body = Some(body_str);
    }

    result
}
