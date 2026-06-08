use clap::Parser;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "livex",
    version = "0.1.0",
    about = "High-accuracy live host detection",
    after_help = "EXAMPLES:\n  livex example.com\n  livex -l domains.txt --json --tech-detect\n  cat domains.txt | livex --jsonl -t 100"
)]
pub struct Cli {
    #[arg(value_name = "TARGET", help = "Single target host to probe (e.g. example.com)")]
    pub target: Option<String>,

    #[arg(short = 'l', long, value_name = "FILE", help = "File containing list of hosts to probe")]
    pub list: Option<String>,

    #[arg(short = 't', long, default_value = "50", value_name = "N", help = "Number of concurrent threads")]
    pub threads: usize,

    #[arg(long, default_value = "5", value_name = "SECS", help = "Timeout in seconds for HTTP/TLS probes")]
    pub timeout: u64,

    #[arg(long, default_value = "3000", value_name = "MS", help = "Connection timeout in milliseconds for raw TCP")]
    pub connect_timeout: u64,

    #[arg(short = 'r', long, default_value = "0", value_name = "N", help = "Number of retries for failed hosts")]
    pub retries: u32,

    #[arg(long, default_value = "true", action = clap::ArgAction::Set, value_name = "BOOL", help = "Enable HTTP/2 probing")]
    pub http2: bool,

    #[arg(long, default_value = "false", action = clap::ArgAction::Set, value_name = "BOOL", help = "Enable HTTP/3 (QUIC) probing")]
    pub http3: bool,

    #[arg(long, value_delimiter = ',', value_name = "PORTS", help = "Extra ports to probe (e.g. 8080,8443)")]
    pub ports: Vec<u16>,

    #[arg(long, help = "Follow HTTP 302/303/307 redirects")]
    pub follow_redirects: bool,

    #[arg(long, help = "Output results in formatted JSON")]
    pub json: bool,

    #[arg(long, help = "Output results in JSONL (streaming JSON)")]
    pub jsonl: bool,

    #[arg(long, help = "Output results in CSV format")]
    pub csv: bool,

    #[arg(short = 'o', long, value_name = "FILE", help = "Write output to a file instead of stdout")]
    pub output: Option<String>,

    #[arg(long, help = "Enable advanced technology detection (Wappalyzer signatures)")]
    pub tech_detect: bool,

    #[arg(long, help = "Grab and analyze TLS certificates")]
    pub tls_grab: bool,

    #[arg(long, help = "Enrich IPs with ASN details")]
    pub asn: bool,

    #[arg(long, help = "Calculate Favicon hashes to identify applications")]
    pub favicon: bool,

    #[arg(long, default_value = "20", value_name = "SCORE", help = "Minimum confidence score required to print technology (0-100)")]
    pub confidence: u8,

    #[arg(long, help = "Disable all logging and console output except results")]
    pub silent: bool,

    #[arg(short = 'v', long, help = "Enable verbose debug logging")]
    pub verbose: bool,

    #[arg(long, help = "Disable ANSI color output")]
    pub no_color: bool,

    #[arg(long, help = "Show progress bar during scan")]
    pub progress: bool,

    #[arg(long, help = "Include dead/unreachable hosts in the output")]
    pub include_dead: bool,

    #[arg(long, help = "Download and update the latest technology signatures from ProjectDiscovery")]
    pub update_sigs: bool,
}
