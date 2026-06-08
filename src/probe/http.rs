use crate::probe::retry::USER_AGENTS;
use crate::types::RedirectEntry;
use reqwest::{redirect::Policy, Client, ClientBuilder};
use std::time::{Duration, Instant};
use tracing::debug;
use tokio::sync::OnceCell;

pub struct ClientPool {
    pub default_redirect: Client,
    pub default_no_redirect: Client,
    pub agents_redirect: Vec<Client>,
    pub agents_no_redirect: Vec<Client>,
}

pub static CLIENT_POOL: OnceCell<ClientPool> = OnceCell::const_new();

pub fn init_clients(timeout: Duration, connect_timeout: Duration) -> Result<(), anyhow::Error> {
    let mut agents_redirect = Vec::new();
    let mut agents_no_redirect = Vec::new();
    
    for i in 0..USER_AGENTS.len() {
        agents_redirect.push(build_client(timeout, connect_timeout, true, i));
        agents_no_redirect.push(build_client(timeout, connect_timeout, false, i));
    }
    
    let default_redirect = agents_redirect[0].clone();
    let default_no_redirect = agents_no_redirect[0].clone();

    let pool = ClientPool {
        default_redirect,
        default_no_redirect,
        agents_redirect,
        agents_no_redirect,
    };
    
    let _ = CLIENT_POOL.set(pool);
    Ok(())
}

#[derive(Debug, Default)]
pub struct HttpProbeResult {
    pub success: bool,
    pub status: u16,
    pub url: String,
    pub headers: std::collections::HashMap<String, String>,
    pub body: Option<String>,
    pub redirects: Vec<RedirectEntry>,
    pub final_url: Option<String>,
    pub latency_ms: u64,
    pub http2: bool,
    pub title: Option<String>,
    pub server: Option<String>,
    pub content_length: Option<u64>,
}

pub fn build_client(
    timeout: Duration,
    connect_timeout: Duration,
    follow_redirects: bool,
    ua_index: usize,
) -> Client {
    let ua = USER_AGENTS[ua_index % USER_AGENTS.len()];

    let redirect_policy = if follow_redirects {
        Policy::limited(10)
    } else {
        Policy::custom(|attempt| {
            let s = attempt.status().as_u16();
            if s == 302 || s == 303 || s == 307 {
                attempt.follow()
            } else {
                attempt.stop()
            }
        })
    };

    ClientBuilder::new()
        .danger_accept_invalid_certs(true)
        .danger_accept_invalid_hostnames(true)
        .timeout(timeout)
        .connect_timeout(connect_timeout)
        .user_agent(ua)
        .redirect(redirect_policy)
        .tcp_nodelay(true)
        .build()
        .expect("Failed to build HTTP client")
}

pub async fn get(client: &Client, url: &str, _follow_redirects: bool) -> HttpProbeResult {
    let start = Instant::now();
    let mut result = HttpProbeResult {
        url: url.to_string(),
        ..Default::default()
    };

    let response = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => {
            debug!("GET {} failed: {}", url, e);
            if e.is_redirect() {
                result.success = true;
                result.status = 302;
                result.redirects.push(RedirectEntry {
                    url: url.to_string(),
                    status: 302,
                });
            }
            return result;
        }
    };

    result.latency_ms = start.elapsed().as_millis() as u64;
    result.status = response.status().as_u16();
    result.final_url = Some(response.url().to_string());
    result.http2 = response.version() == reqwest::Version::HTTP_2;

    let headers = response.headers().clone();
    if let Some(server) = headers.get("server") {
        result.server = server.to_str().ok().map(|s| s.to_string());
    }
    if let Some(cl) = headers.get("content-length") {
        result.content_length = cl.to_str().ok().and_then(|s| s.parse().ok());
    }

    let mut current_key = String::new();
    for (key, value) in headers {
        if let Some(k) = key {
            current_key = k.as_str().to_lowercase();
        }
        if current_key.is_empty() { continue; }
        
        if let Ok(v) = value.to_str() {
            if let Some(existing) = result.headers.get_mut(&current_key) {
                existing.push_str("; ");
                existing.push_str(v);
            } else {
                result.headers.insert(current_key.clone(), v.to_string());
            }
        }
    }

    result.success = true;

    match response.bytes().await {
        Ok(bytes) => {
            let body_str =
                String::from_utf8_lossy(&bytes[..bytes.len().min(512 * 1024)]).to_string();
            result.title = extract_title(&body_str);
            result.body = Some(body_str);
        }
        Err(e) => {
            debug!("Body read error for {}: {}", url, e);
        }
    }

    result
}

pub async fn head_then_get(client: &Client, url: &str) -> HttpProbeResult {
    let start = Instant::now();

    if let Ok(resp) = client.head(url).send().await {
        if resp.status().as_u16() < 600 {
            return HttpProbeResult {
                success: true,
                status: resp.status().as_u16(),
                url: url.to_string(),
                latency_ms: start.elapsed().as_millis() as u64,
                ..Default::default()
            };
        }
    }

    let client2 = client.clone();
    get(&client2, url, false).await
}

pub async fn probe_alternate_paths(client: &Client, base_url: &str) -> Option<HttpProbeResult> {
    let paths = [
        "/",
        "/robots.txt",
        "/favicon.ico",
        "/sitemap.xml",
        "/index.html",
        "/.well-known/security.txt",
    ];

    for path in &paths {
        let url = format!("{}{}", base_url.trim_end_matches('/'), path);
        let result = get(client, &url, false).await;
        if result.success && result.status > 0 {
            return Some(result);
        }
    }
    None
}

pub async fn probe_all_schemes(
    host: &str,
    _timeout: Duration,
    _connect_timeout: Duration,
    follow_redirects: bool,
    ua_index: usize,
) -> Vec<HttpProbeResult> {
    let mut results = Vec::new();

    let pool = CLIENT_POOL.get().expect("Client pool not initialized");
    let client = if follow_redirects {
        &pool.agents_redirect[ua_index % pool.agents_redirect.len()]
    } else {
        &pool.agents_no_redirect[ua_index % pool.agents_no_redirect.len()]
    };

    let urls = vec![format!("https://{}", host), format!("http://{}", host)];

    for url in urls {
        let r = get(client, &url, follow_redirects).await;
        let success = r.success;
        results.push(r);
        if success {
            break;
        }
    }

    results
}

pub fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_lowercase();

    let title_tag_pos = lower.find("<title")?;

    let open_end = lower[title_tag_pos..].find('>')? + title_tag_pos + 1;

    let close_start = lower[open_end..].find("</title>").map(|e| e + open_end)?;

    let raw = html[open_end..close_start].trim().to_string();

    let clean: String = raw
        .replace('\n', " ")
        .replace('\r', "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_title() {
        let html = "<html><head><title>Hello World</title></head></html>";
        assert_eq!(extract_title(html), Some("Hello World".to_string()));

        let html2 = "<html><head><title>\n  Whitespace  \n</title></head></html>";
        assert_eq!(extract_title(html2), Some("Whitespace".to_string()));

        let html3 = "<html>No title</html>";
        assert_eq!(extract_title(html3), None);
    }
}
