pub const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0",
    "Googlebot/2.1 (+http://www.google.com/bot.html)",
    "curl/8.7.1",
];

pub const ALPN_VARIANTS: &[&[&str]] = &[&["h2", "http/1.1"], &["http/1.1"], &["h2"], &[]];

#[derive(Debug, Clone)]
pub struct RetryConfig {
    pub attempt: u32,
    pub ua_index: usize,
    pub alpn_variant: usize,

    pub timeout_multiplier: f64,
}

impl RetryConfig {
    pub fn for_attempt(attempt: u32) -> Self {
        RetryConfig {
            attempt,
            ua_index: attempt as usize,
            alpn_variant: (attempt as usize) % ALPN_VARIANTS.len(),
            timeout_multiplier: 1.0 + (attempt as f64) * 0.5,
        }
    }

    pub fn user_agent(&self) -> &'static str {
        USER_AGENTS[self.ua_index % USER_AGENTS.len()]
    }

    pub fn alpn(&self) -> &'static [&'static str] {
        ALPN_VARIANTS[self.alpn_variant % ALPN_VARIANTS.len()]
    }
}
