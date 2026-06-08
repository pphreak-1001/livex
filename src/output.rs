use crate::config::Config;
use crate::types::HostResult;
use colored::Colorize;
use anyhow::Result;
use std::fs::File;
use std::io::{BufWriter, Write};

pub struct OutputManager {
    config: Config,
    pub accumulated: Vec<HostResult>,
}

impl OutputManager {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            accumulated: Vec::new(),
        }
    }

    pub fn accumulate(&mut self, result: HostResult) {
        if result.live || self.config.include_dead {
            self.accumulated.push(result);
        }
    }

    pub fn emit_streaming(&self, result: &HostResult) {
        if !result.live && !self.config.include_dead {
            return;
        }

        if self.config.output_jsonl && self.config.output_file.is_none() {
            if let Ok(json) = serde_json::to_string(&result) {
                println!("{}", json);
            }
        } else if !self.config.silent && !self.config.output_json && !self.config.output_csv {
            if result.live && result.confidence >= self.config.min_confidence {
                let scheme = if result.final_url.as_ref().map_or(false, |u| u.starts_with("https")) || result.tls.is_some() { "https" } else { "http" };
                let base_url = if result.final_url.is_some() { format!("{}://{}", scheme, result.host) } else { result.host.clone() };
                
                let redirect_str = if let Some(ref f) = result.final_url {
                    if !f.contains(&result.host) && f != &format!("{}://{}/", scheme, result.host) {
                        format!(" -> {}", f.dimmed())
                    } else { "".to_string() }
                } else { "".to_string() };

                let url = format!("{}{}", base_url.bold(), redirect_str);
                let code = result.status_code.unwrap_or(0);
                
                let code_colored = match code {
                    200..=299 => code.to_string().green(),
                    300..=399 => code.to_string().yellow(),
                    400..=499 => code.to_string().red(),
                    500..=599 => code.to_string().red().bold(),
                    _ => code.to_string().dimmed(),
                };
                
                let title = result.title.as_deref().unwrap_or("");
                let title_block = if title.is_empty() { "".to_string() } else { format!(" [{}]", title.blue()) };
                
                let tech_str = if result.tech.is_empty() {
                    "".to_string()
                } else {
                    format!(" [{}]", result.tech.join(", ").cyan())
                };

                let conf = if result.confidence < 100 { format!(" [{}%]", result.confidence.to_string().yellow()) } else { "".to_string() };

                println!(
                    "{} [{}]{}{}{}",
                    url.green().bold(),
                    code_colored,
                    title_block,
                    tech_str,
                    conf
                );
            }
        }
    }

    pub fn flush_all(&self) -> Result<()> {
        let filtered: Vec<&HostResult> = self
            .accumulated
            .iter()
            .filter(|r| r.live || self.config.include_dead)
            .filter(|r| r.confidence >= self.config.min_confidence)
            .collect();

        if filtered.is_empty() {
            return Ok(());
        }

        if self.config.output_json {
            let json = serde_json::to_string_pretty(&filtered)?;
            if let Some(ref path) = self.config.output_file {
                std::fs::write(path, json)?;
            } else {
                println!("{}", json);
            }
            return Ok(());
        }

        if self.config.output_csv {
            let mut w: Box<dyn Write> = if let Some(ref path) = self.config.output_file {
                Box::new(BufWriter::new(File::create(path)?))
            } else {
                Box::new(std::io::stdout())
            };

            writeln!(w, "host,live,status,status_code,title,ip,asn,cdn,tech,tls_version,tls_expired,confidence,http2,http3,server,content_length,response_time_ms,final_url,redirects,cnames,favicon_hash,body_hash,timestamp")?;
            for r in &filtered {
                let status_str = r
                    .status
                    .as_ref()
                    .map(|s| format!("{:?}", s))
                    .unwrap_or_default();
                writeln!(
                    w,
                    "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                    r.host,
                    r.live,
                    status_str,
                    r.status_code.unwrap_or(0),
                    Self::escape_csv(r.title.as_deref().unwrap_or("")),
                    r.ip.as_deref().unwrap_or(""),
                    Self::escape_csv(&r.asn.as_ref().map(|a| a.to_string()).unwrap_or_default()),
                    Self::escape_csv(r.cdn.as_deref().unwrap_or("")),
                    Self::escape_csv(&r.tech.join(";")),
                    r.tls.as_ref().map(|t| t.version.as_str()).unwrap_or(""),
                    r.tls
                        .as_ref()
                        .map(|t| t.expired.to_string())
                        .unwrap_or_default(),
                    r.confidence,
                    r.http2,
                    r.http3,
                    Self::escape_csv(r.server.as_deref().unwrap_or("")),
                    r.content_length.unwrap_or(0),
                    r.response_time_ms.unwrap_or(0),
                    Self::escape_csv(r.final_url.as_deref().unwrap_or("")),
                    r.redirects.len(),
                    r.cnames.join(";"),
                    r.favicon_hash.as_deref().unwrap_or("0"),
                    r.body_hash.as_deref().unwrap_or(""),
                    r.timestamp
                )?;
            }
            return Ok(());
        }

        // Streaming output handles console display natively, no end-of-run table needed.

        Ok(())
    }

    pub fn print_stats(&self, total: usize, live: usize, elapsed_ms: u64) {
        if !self.config.silent {
            let secs = elapsed_ms as f64 / 1000.0;
            eprintln!(
                "\n[livex] Finished in {:.2}s. Total: {}, Live: {}",
                secs, total, live
            );
        }
    }

    fn escape_csv(s: &str) -> String {
        if s.contains(',') || s.contains('"') || s.contains('\n') {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    }
}
