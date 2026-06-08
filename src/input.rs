use anyhow::{Context, Result};
use std::io::{self, BufRead};
use tracing::debug;

pub fn normalize_host(raw: &str) -> String {
    let s = raw.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let s = s.split('/').next().unwrap_or(s);
    s.to_lowercase()
}

fn read_file(path: &str) -> Result<Vec<String>> {
    let file =
        std::fs::File::open(path).with_context(|| format!("Cannot open input file: {}", path))?;
    let reader = io::BufReader::new(file);
    let hosts = reader
        .lines()
        .filter_map(|l| l.ok())
        .map(|l| normalize_host(&l))
        .filter(|h| !h.is_empty() && !h.starts_with('#'))
        .collect();
    Ok(hosts)
}

fn read_stdin() -> Vec<String> {
    let stdin = io::stdin();
    stdin
        .lock()
        .lines()
        .filter_map(|l| l.ok())
        .map(|l| normalize_host(&l))
        .filter(|h| !h.is_empty() && !h.starts_with('#'))
        .collect()
}

pub async fn collect_hosts(target: Option<&str>, list_file: Option<&str>) -> Result<Vec<String>> {
    let mut hosts: Vec<String> = Vec::new();

    if let Some(t) = target {
        let norm = normalize_host(t);
        if !norm.is_empty() {
            hosts.push(norm);
        }
    }

    if let Some(path) = list_file {
        let file_hosts = read_file(path)?;
        debug!("Read {} hosts from file: {}", file_hosts.len(), path);
        hosts.extend(file_hosts);
    }

    if target.is_none() && list_file.is_none() {
        let stdin_hosts = tokio::task::spawn_blocking(read_stdin)
            .await
            .unwrap_or_default();
        debug!("Read {} hosts from stdin", stdin_hosts.len());
        hosts.extend(stdin_hosts);
    }

    let mut seen = std::collections::HashSet::new();
    hosts.retain(|h| seen.insert(h.clone()));

    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_host() {
        assert_eq!(normalize_host("https://example.com/path"), "example.com");
        assert_eq!(normalize_host("http://example.com"), "example.com");
        assert_eq!(normalize_host("EXAMPLE.COM"), "example.com");
        assert_eq!(normalize_host("  example.com  "), "example.com");
        assert_eq!(normalize_host("example.com:8080"), "example.com:8080");
        assert_eq!(normalize_host(""), "");
    }
}
