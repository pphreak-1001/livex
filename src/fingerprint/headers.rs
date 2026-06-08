use crate::types::TechMatch;
use std::collections::HashMap;

pub fn detect_from_headers(headers: &HashMap<String, String>) -> Vec<TechMatch> {
    let mut matches = Vec::new();
    let _h = |key: &str| -> Option<&str> { headers.get(key).map(|v| v.as_str()) };

    let h_ci = |key: &str| -> Option<String> {
        let key_lower = key.to_lowercase();
        headers
            .iter()
            .find(|(k, _)| k.to_lowercase() == key_lower)
            .map(|(_, v)| v.to_lowercase())
    };

    if let Some(server) = h_ci("server") {
        if server.contains("nginx") {
            add(&mut matches, "Nginx", "Web Server", 90);
        } else if server.contains("apache") {
            add(&mut matches, "Apache", "Web Server", 90);
        } else if server.contains("microsoft-iis") {
            add(&mut matches, "IIS", "Web Server", 90);
        } else if server.contains("openresty") {
            add(&mut matches, "OpenResty", "Web Server", 90);
        } else if server.contains("litespeed") {
            add(&mut matches, "LiteSpeed", "Web Server", 90);
        } else if server.contains("caddy") {
            add(&mut matches, "Caddy", "Web Server", 90);
        } else if server.contains("cloudflare") {
            add(&mut matches, "Cloudflare", "CDN", 95);
        } else if server.contains("netlify") {
            add(&mut matches, "Netlify", "Hosting", 95);
        } else if server.contains("vercel") {
            add(&mut matches, "Vercel", "Hosting", 95);
        } else if server.contains("amazons3") {
            add(&mut matches, "AWS S3", "Cloud Storage", 95);
        } else if server.contains("kestrel") {
            add(&mut matches, "ASP.NET Core", "Web Framework", 85);
        }
    }

    if let Some(pb) = h_ci("x-powered-by") {
        if pb.contains("php") {
            add(&mut matches, "PHP", "Programming Language", 90);
        } else if pb.contains("express") {
            add(&mut matches, "Express.js", "Web Framework", 90);
        } else if pb.contains("asp.net") {
            add(&mut matches, "ASP.NET", "Web Framework", 90);
        } else if pb.contains("next.js") {
            add(&mut matches, "Next.js", "JavaScript Framework", 90);
        } else if pb.contains("nuxt.js") {
            add(&mut matches, "Nuxt.js", "JavaScript Framework", 90);
        } else if pb.contains("grafana") {
            add(&mut matches, "Grafana", "Analytics", 90);
        }
    }

    if h_ci("cf-ray").is_some() {
        add(&mut matches, "Cloudflare", "CDN", 99);
    }
    if h_ci("x-amz-cf-id").is_some() || h_ci("x-amz-cf-pop").is_some() {
        add(&mut matches, "AWS CloudFront", "CDN", 99);
    }
    if h_ci("x-served-by").map_or(false, |v| v.contains("cache-")) {
        add(&mut matches, "Fastly", "CDN", 95);
    }
    if h_ci("x-azure-ref").is_some() {
        add(&mut matches, "Azure", "Cloud Platform", 95);
    }
    if h_ci("x-netlify-cache-tag").is_some() {
        add(&mut matches, "Netlify", "Hosting", 99);
    }
    if h_ci("x-vercel-id").is_some() {
        add(&mut matches, "Vercel", "Hosting", 99);
    }

    if h_ci("x-aspnet-version").is_some() {
        add(&mut matches, "ASP.NET", "Web Framework", 95);
    }
    if h_ci("x-jenkins").is_some() || h_ci("x-hudson").is_some() {
        add(&mut matches, "Jenkins", "CI/CD", 99);
    }
    if h_ci("x-generator").map_or(false, |v| v.contains("drupal")) {
        add(&mut matches, "Drupal", "CMS", 99);
    }
    if h_ci("x-elastic-product").is_some() {
        add(&mut matches, "Elasticsearch", "Search Engine", 99);
    }
    if h_ci("x-hubspot-request-id").is_some() {
        add(&mut matches, "HubSpot", "Marketing", 99);
    }
    if h_ci("x-shopify-request-id").is_some() {
        add(&mut matches, "Shopify", "Ecommerce", 99);
    }
    if h_ci("x-kubernetes-pf-flowschema-uid").is_some() {
        add(&mut matches, "Kubernetes", "Container Orchestration", 99);
    }

    if h_ci("x-varnish").is_some() {
        add(&mut matches, "Varnish", "Cache", 95);
    }

    matches
}

fn add(matches: &mut Vec<TechMatch>, name: &str, category: &str, confidence: u8) {
    matches.push(TechMatch {
        name: name.to_string(),
        version: None,
        confidence,
        category: category.to_string(),
    });
}
