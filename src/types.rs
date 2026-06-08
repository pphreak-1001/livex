use chrono::Utc;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LiveStatus {
    LiveHttp,

    LiveTlsOnly,

    LiveTcp,

    LiveRedirect,

    Dead,
}

impl std::fmt::Display for LiveStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LiveStatus::LiveHttp => write!(f, "LIVE_HTTP"),
            LiveStatus::LiveTlsOnly => write!(f, "LIVE_TLS_ONLY"),
            LiveStatus::LiveTcp => write!(f, "LIVE_TCP"),
            LiveStatus::LiveRedirect => write!(f, "LIVE_REDIRECT"),
            LiveStatus::Dead => write!(f, "DEAD"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsInfo {
    pub version: String,
    pub subject: String,
    pub issuer: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub san: Vec<String>,
    pub not_before: String,
    pub not_after: String,
    pub expired: bool,
    pub self_signed: bool,
    pub cipher_suite: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectEntry {
    pub url: String,
    pub status: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AsnInfo {
    pub as_number: String,
    pub as_name: String,
    pub as_country: String,
}

impl std::fmt::Display for AsnInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.as_name, self.as_number)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechMatch {
    pub name: String,
    pub version: Option<String>,
    pub confidence: u8,
    pub category: String,
}

#[derive(Debug, Clone, Default)]
pub struct ProbeEvidence {
    pub tcp_80: bool,

    pub tcp_443: bool,

    pub tls_ok: bool,

    pub http_ok: bool,

    pub http_status: Option<u16>,

    pub h2_ok: bool,

    pub h3_ok: bool,

    pub redirect_ok: bool,

    pub alt_path_ok: bool,

    pub ipv6_ok: bool,
}

impl ProbeEvidence {
    pub fn confidence(&self) -> u8 {
        let mut score: u32 = 0;

        if self.h3_ok {
            score += 40;
        }
        if self.h2_ok {
            score += 35;
        }
        if self.http_ok {
            score += 35;
        }
        if self.redirect_ok {
            score += 20;
        }
        if self.tls_ok {
            score += 25;
        }
        if self.tcp_443 {
            score += 15;
        }
        if self.tcp_80 {
            score += 10;
        }
        if self.alt_path_ok {
            score += 10;
        }
        if self.ipv6_ok {
            score += 5;
        }

        score.min(100) as u8
    }

    pub fn live_status(&self) -> LiveStatus {
        if self.http_ok || self.h2_ok || self.h3_ok {
            return LiveStatus::LiveHttp;
        }
        if self.redirect_ok {
            return LiveStatus::LiveRedirect;
        }
        if self.alt_path_ok {
            return LiveStatus::LiveHttp;
        }
        if self.tls_ok {
            return LiveStatus::LiveTlsOnly;
        }
        if self.tcp_443 || self.tcp_80 {
            return LiveStatus::LiveTcp;
        }
        LiveStatus::Dead
    }

    pub fn is_live(&self) -> bool {
        self.http_ok
            || self.h2_ok
            || self.h3_ok
            || self.redirect_ok
            || self.alt_path_ok
            || self.tls_ok
            || self.tcp_443
            || self.tcp_80
    }
}

#[derive(Debug, Clone, Default)]
pub struct DnsResult {
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
    pub cnames: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostResult {
    pub host: String,
    pub live: bool,
    pub status: Option<LiveStatus>,
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cnames: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<AsnInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdn: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tech: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<RedirectEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsInfo>,
    pub confidence: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_time_ms: Option<u64>,
    pub http2: bool,
    pub http3: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub favicon_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub timestamp: String,
}

impl HostResult {
    pub fn new(host: String) -> Self {
        HostResult {
            host,
            live: false,
            status: None,
            status_code: None,
            title: None,
            ip: None,
            ips: Vec::new(),
            cnames: Vec::new(),
            asn: None,
            cdn: None,
            tech: Vec::new(),
            redirects: Vec::new(),
            tls: None,
            confidence: 0,
            server: None,
            content_length: None,
            response_time_ms: None,
            http2: false,
            http3: false,
            favicon_hash: None,
            body_hash: None,
            final_url: None,
            error: None,
            timestamp: Utc::now().to_rfc3339(),
        }
    }

    pub fn apply_evidence(&mut self, ev: &ProbeEvidence) {
        self.confidence = ev.confidence();
        let status = ev.live_status();
        self.live = status != LiveStatus::Dead;
        self.status = Some(status);
        self.http2 = ev.h2_ok;
        self.http3 = ev.h3_ok;
    }
}
