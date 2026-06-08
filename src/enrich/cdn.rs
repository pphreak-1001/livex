use std::collections::HashMap;

pub fn detect_from_headers(headers: &HashMap<String, String>) -> Option<String> {
    let h = |key: &str| -> Option<String> {
        let key_lower = key.to_lowercase();
        headers
            .iter()
            .find(|(k, _)| k.to_lowercase() == key_lower)
            .map(|(_, v)| v.to_lowercase())
    };

    if h("cf-ray").is_some()
        || h("cf-cache-status").is_some()
        || h("server").map_or(false, |s| s.contains("cloudflare"))
    {
        return Some("Cloudflare".to_string());
    }

    if h("x-amz-cf-id").is_some()
        || h("x-amz-cf-pop").is_some()
        || h("via").map_or(false, |v| v.contains("cloudfront"))
    {
        return Some("AWS CloudFront".to_string());
    }

    if h("fastly-debug-digest").is_some()
        || h("x-served-by").map_or(false, |v| v.contains("cache-"))
        || h("x-fastly-request-id").is_some()
    {
        return Some("Fastly".to_string());
    }

    if h("x-akamai-transformed").is_some()
        || h("x-check-cacheable").is_some()
        || h("akamai-grn").is_some()
    {
        return Some("Akamai".to_string());
    }

    if h("x-azure-ref").is_some() || h("x-msedge-ref").is_some() || h("x-ec-custom-error").is_some()
    {
        return Some("Azure CDN".to_string());
    }

    if h("x-gfe-request-trace").is_some()
        || h("via").map_or(false, |v| v.contains("1.1 google"))
        || h("server").map_or(false, |s| s == "gws" || s == "gfe")
    {
        return Some("Google Cloud".to_string());
    }

    if h("x-vercel-id").is_some() || h("server").map_or(false, |s| s.contains("vercel")) {
        return Some("Vercel".to_string());
    }

    if h("x-netlify-cache-tag").is_some() || h("server").map_or(false, |s| s.contains("netlify")) {
        return Some("Netlify".to_string());
    }

    if h("x-sucuri-id").is_some() || h("x-sucuri-cache").is_some() {
        return Some("Sucuri WAF".to_string());
    }

    if h("x-iinfo").is_some() || h("incap-ses").is_some() || h("visid-incap").is_some() {
        return Some("Imperva Incapsula".to_string());
    }

    if h("x-varnish").is_some() || h("via").map_or(false, |v| v.contains("varnish")) {
        return Some("Varnish".to_string());
    }

    if h("via").map_or(false, |v| v.contains("vegur")) {
        return Some("Heroku".to_string());
    }

    if h("bunny-request-id").is_some() || h("bunny-cdn-request-id").is_some() {
        return Some("BunnyCDN".to_string());
    }

    if h("x-cache").map_or(false, |v| v.contains("keycdn")) {
        return Some("KeyCDN".to_string());
    }

    None
}
