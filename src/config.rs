use crate::cli::Cli;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Config {
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub retries: u32,

    pub threads: usize,

    pub probe_http2: bool,
    pub probe_http3: bool,
    pub follow_redirects: bool,
    pub extra_ports: Vec<u16>,

    pub tech_detect: bool,
    pub tls_grab: bool,
    pub asn_lookup: bool,
    pub favicon: bool,

    pub output_json: bool,
    pub output_jsonl: bool,
    pub output_csv: bool,
    pub output_file: Option<String>,
    pub silent: bool,
    pub verbose: bool,
    pub no_color: bool,
    pub progress: bool,
    pub include_dead: bool,

    pub min_confidence: u8,
}

impl From<&Cli> for Config {
    fn from(cli: &Cli) -> Self {
        Config {
            timeout: Duration::from_secs(cli.timeout),
            connect_timeout: Duration::from_millis(cli.connect_timeout),
            retries: cli.retries,
            threads: cli.threads,
            probe_http2: cli.http2,
            probe_http3: cli.http3,
            follow_redirects: cli.follow_redirects,
            extra_ports: cli.ports.clone(),
            tech_detect: cli.tech_detect,
            tls_grab: cli.tls_grab,
            asn_lookup: cli.asn,
            favicon: cli.favicon,
            output_json: cli.json,
            output_jsonl: cli.jsonl,
            output_csv: cli.csv,
            output_file: cli.output.clone(),
            silent: cli.silent,
            verbose: cli.verbose,
            no_color: cli.no_color,
            progress: cli.progress,
            include_dead: cli.include_dead,
            min_confidence: cli.confidence,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_millis(3000),
            retries: 3,
            threads: 50,
            probe_http2: true,
            probe_http3: true,
            follow_redirects: false,
            extra_ports: Vec::new(),
            tech_detect: false,
            tls_grab: false,
            asn_lookup: false,
            favicon: false,
            output_json: false,
            output_jsonl: false,
            output_csv: false,
            output_file: None,
            silent: false,
            verbose: false,
            no_color: false,
            progress: false,
            include_dead: false,
            min_confidence: 20,
        }
    }
}
