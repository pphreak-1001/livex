use crate::types::TechMatch;
use regex::Regex;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use tokio::sync::OnceCell;
use tracing::{debug, info};

const SIG_URL: &str = "https://raw.githubusercontent.com/projectdiscovery/wappalyzergo/master/fingerprints_data.json";

#[derive(Debug, Deserialize)]
struct AppSig {
    #[serde(default)]
    headers: HashMap<String, String>,
    #[serde(default)]
    html: Vec<String>,
    #[serde(default)]
    cookies: HashMap<String, String>,
    #[serde(default)]
    meta: HashMap<String, Vec<String>>,
    #[serde(default)]
    #[serde(rename = "scriptSrc")]
    script_src: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Signatures {
    apps: HashMap<String, AppSig>,
}

struct CompiledSig {
    name: String,
    header_patterns: Vec<(String, Regex)>,
    html_patterns: Vec<Regex>,
    cookie_patterns: Vec<(String, Regex)>,
    meta_patterns: Vec<(String, Regex)>,
    script_patterns: Vec<Regex>,
}

static SIGNATURES: OnceCell<Vec<CompiledSig>> = OnceCell::const_new();

pub async fn init_signatures(force_update: bool) -> anyhow::Result<()> {
    SIGNATURES.get_or_try_init(|| async {
        let mut cache_dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        cache_dir.push(".livex");
        fs::create_dir_all(&cache_dir)?;
        
        let sig_file = cache_dir.join("fingerprints.json");

        if force_update || !sig_file.exists() {
            if !force_update {
                info!("Downloading latest technology signatures from ProjectDiscovery...");
            } else {
                info!("Updating technology signatures...");
            }
            
            let client = reqwest::Client::new();
            let resp = client.get(SIG_URL).send().await?.text().await?;
            fs::write(&sig_file, resp)?;
            info!("Signatures downloaded to {:?}", sig_file);
        }

        let raw = fs::read_to_string(&sig_file)?;
        let sigs: Signatures = serde_json::from_str(&raw).unwrap_or_else(|e| {
            debug!("Failed to parse JSON, falling back to empty. Error: {}", e);
            Signatures { apps: HashMap::new() }
        });

        let compiled: Vec<CompiledSig> = sigs.apps
            .into_iter()
            .map(|(name, sig)| {
                let header_patterns = sig.headers.into_iter().filter_map(|(hk, hv)| {
                    let pattern = if hv.is_empty() { ".+".to_string() } else { hv.split("\\;").next().unwrap_or(&hv).to_string() };
                    Regex::new(&format!("(?i){}", pattern.replace("(?i)", ""))).ok().map(|re| (hk.to_lowercase(), re))
                }).collect();

                let html_patterns = sig.html.iter().filter_map(|p| {
                    let pattern = p.split("\\;").next().unwrap_or(p);
                    Regex::new(&format!("(?i){}", pattern)).ok()
                }).collect();

                let cookie_patterns = sig.cookies.into_iter().filter_map(|(k, v)| {
                    let val_pattern = if v.is_empty() { ".*" } else { v.split("\\;").next().unwrap_or(&v) };
                    let pattern = format!(r"(?i){}\s*=\s*{}", regex::escape(&k), val_pattern);
                    Regex::new(&pattern).ok().map(|re| (k.to_lowercase(), re))
                }).collect();

                let mut meta_patterns = Vec::new();
                for (mk, mv_list) in sig.meta {
                    for mv in mv_list {
                        let pattern = mv.split("\\;").next().unwrap_or(&mv);
                        if let Ok(re) = Regex::new(&format!("(?i){}", pattern)) {
                            meta_patterns.push((mk.to_lowercase(), re));
                        }
                    }
                }

                let script_patterns = sig.script_src.iter().filter_map(|p| {
                    let pattern = p.split("\\;").next().unwrap_or(p);
                    Regex::new(&format!("(?i){}", pattern)).ok()
                }).collect();

                CompiledSig {
                    name,
                    header_patterns,
                    html_patterns,
                    cookie_patterns,
                    meta_patterns,
                    script_patterns,
                }
            })
            .collect();

        Ok::<_, anyhow::Error>(compiled)
    }).await?;
    
    Ok(())
}

pub async fn detect(headers: &HashMap<String, String>, body: &str, _url: &str) -> Vec<TechMatch> {
    let mut matches: Vec<TechMatch> = Vec::new();
    
    let sigs = match SIGNATURES.get() {
        Some(s) => s,
        None => return matches, // Should not happen if init_signatures is called
    };

    let body_lower = body.to_lowercase();
    
    let headers_lower: HashMap<String, String> = headers
        .iter()
        .map(|(k, v)| (k.to_lowercase(), v.clone()))
        .collect();

    for sig in sigs.iter() {
        let mut confidence: u8 = 0;

        for (header_name, pattern) in &sig.header_patterns {
            if let Some(header_val) = headers_lower.get(header_name) {
                if pattern.is_match(header_val) {
                    confidence = confidence.saturating_add(40);
                }
            }
        }

        for pattern in &sig.html_patterns {
            if pattern.is_match(&body_lower) {
                confidence = confidence.saturating_add(30);
            }
        }

        if let Some(cookie_header) = headers_lower.get("set-cookie") {
            for (_, pattern) in &sig.cookie_patterns {
                if pattern.is_match(cookie_header) {
                    confidence = confidence.saturating_add(30);
                }
            }
        }

        for pattern in &sig.script_patterns {
            if pattern.is_match(&body_lower) {
                confidence = confidence.saturating_add(40);
            }
        }

        for (meta_name, content_pattern) in &sig.meta_patterns {
            let meta_regex = format!(
                r#"(?i)<meta[^>]+name=["\']{}["\'][^>]+content=["\']([^"\']+)["\']"#,
                regex::escape(meta_name)
            );
            if let Ok(re) = Regex::new(&meta_regex) {
                if let Some(cap) = re.captures(body) {
                    let content = cap.get(1).map_or("", |m| m.as_str());
                    if content_pattern.is_match(content) {
                        confidence = confidence.saturating_add(50);
                    }
                }
            }
        }

        if confidence > 0 {
            matches.push(TechMatch {
                name: sig.name.clone(),
                version: None,
                confidence: confidence.min(100),
                category: "Technology".to_string(),
            });
        }
    }

    matches.sort_by(|a, b| b.confidence.cmp(&a.confidence));
    matches.dedup_by(|a, b| a.name == b.name);
    matches
}
