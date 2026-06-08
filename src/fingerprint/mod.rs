pub mod body;
pub mod favicon;
pub mod headers;
pub mod wappalyzer;

use crate::types::TechMatch;
pub use wappalyzer::init_signatures;
use std::collections::HashMap;

pub async fn detect(headers: &HashMap<String, String>, body: &str, url: &str) -> Vec<TechMatch> {
    let mut tech = wappalyzer::detect(headers, body, url).await;

    let header_tech = headers::detect_from_headers(headers);
    for t in header_tech {
        if !tech.iter().any(|existing| existing.name == t.name) {
            tech.push(t);
        }
    }

    let body_tech = body::detect_from_body(body);
    for t in body_tech {
        if !tech.iter().any(|existing| existing.name == t.name) {
            tech.push(t);
        }
    }

    tech.sort_by(|a, b| b.confidence.cmp(&a.confidence));
    tech
}
