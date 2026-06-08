/// Unit tests for core livex modules.
///
/// Run with: cargo test
/// Run with output: cargo test -- --nocapture

mod dns_tests {
    use livex::dns::resolve;

    #[tokio::test]
    async fn resolve_example_com() {
        let result = resolve("example.com").await;
        assert!(!result.a.is_empty(), "example.com must have A records");
    }

    #[tokio::test]
    async fn resolve_nonexistent_returns_empty() {
        let r = resolve("this.host.absolutely.does.not.exist.invalid").await;
        assert!(r.a.is_empty() && r.aaaa.is_empty());
    }

    #[tokio::test]
    async fn resolve_ipv6_capable_host() {
        // google.com has AAAA records
        let r = resolve("google.com").await;
        assert!(!r.a.is_empty(), "google.com should have IPv4");
        // AAAA may or may not be available depending on network
    }
}

mod confidence_tests {
    use livex::types::ProbeEvidence;

    #[test]
    fn http_ok_gives_high_confidence() {
        let ev = ProbeEvidence {
            http_ok: true,
            ..Default::default()
        };
        assert!(ev.confidence() >= 35);
    }

    #[test]
    fn tls_only_gives_medium_confidence() {
        let ev = ProbeEvidence {
            tls_ok: true,
            tcp_443: true,
            ..Default::default()
        };
        assert!(ev.confidence() >= 30);
        assert!(ev.confidence() < 80); // not as high as HTTP
    }

    #[test]
    fn tcp_only_gives_low_confidence() {
        let ev = ProbeEvidence {
            tcp_80: true,
            ..Default::default()
        };
        assert!(ev.confidence() >= 10);
        assert!(ev.confidence() < 40);
    }

    #[test]
    fn nothing_gives_zero_confidence() {
        let ev = ProbeEvidence::default();
        assert_eq!(ev.confidence(), 0);
    }

    #[test]
    fn all_probes_give_max_confidence() {
        let ev = ProbeEvidence {
            http_ok: true,
            tls_ok: true,
            h2_ok: true,
            h3_ok: true,
            tcp_80: true,
            tcp_443: true,
            redirect_ok: true,
            alt_path_ok: true,
            ..Default::default()
        };
        assert_eq!(ev.confidence(), 100);
    }
}

mod live_status_tests {
    use livex::types::{LiveStatus, ProbeEvidence};

    #[test]
    fn http_ok_is_live_http() {
        let ev = ProbeEvidence {
            http_ok: true,
            ..Default::default()
        };
        assert_eq!(ev.live_status(), LiveStatus::LiveHttp);
    }

    #[test]
    fn h3_ok_is_live_http() {
        let ev = ProbeEvidence {
            h3_ok: true,
            ..Default::default()
        };
        assert_eq!(ev.live_status(), LiveStatus::LiveHttp);
    }

    #[test]
    fn tls_only_status() {
        let ev = ProbeEvidence {
            tls_ok: true,
            ..Default::default()
        };
        assert_eq!(ev.live_status(), LiveStatus::LiveTlsOnly);
    }

    #[test]
    fn tcp_only_status() {
        let ev = ProbeEvidence {
            tcp_443: true,
            ..Default::default()
        };
        assert_eq!(ev.live_status(), LiveStatus::LiveTcp);
    }

    #[test]
    fn nothing_is_dead() {
        let ev = ProbeEvidence::default();
        assert_eq!(ev.live_status(), LiveStatus::Dead);
    }
}

mod input_tests {
    use livex::input::normalize_host;

    #[test]
    fn strip_https_schema() {
        assert_eq!(normalize_host("https://example.com"), "example.com");
    }

    #[test]
    fn strip_http_schema() {
        assert_eq!(
            normalize_host("http://example.com/path/to/resource"),
            "example.com"
        );
    }

    #[test]
    fn lowercase() {
        assert_eq!(normalize_host("EXAMPLE.COM"), "example.com");
    }

    #[test]
    fn trim_whitespace() {
        assert_eq!(normalize_host("  example.com  "), "example.com");
    }

    #[test]
    fn preserve_port() {
        assert_eq!(normalize_host("example.com:8080"), "example.com:8080");
    }

    #[test]
    fn empty_returns_empty() {
        assert_eq!(normalize_host(""), "");
    }
}

mod fingerprint_tests {
    use livex::fingerprint::body::detect_from_body;
    use livex::fingerprint::headers::detect_from_headers;
    use std::collections::HashMap;

    #[test]
    fn cloudflare_detected_from_cf_ray_header() {
        let mut h = HashMap::new();
        h.insert("CF-Ray".to_string(), "abc123-LHR".to_string());
        let tech = detect_from_headers(&h);
        assert!(
            tech.iter().any(|t| t.name == "Cloudflare"),
            "Expected Cloudflare detection"
        );
    }

    #[test]
    fn nginx_detected_from_server_header() {
        let mut h = HashMap::new();
        h.insert("Server".to_string(), "nginx/1.24.0".to_string());
        let tech = detect_from_headers(&h);
        assert!(
            tech.iter().any(|t| t.name == "Nginx"),
            "Expected Nginx detection"
        );
    }

    #[test]
    fn nextjs_detected_from_body() {
        let body = r#"<script id="__NEXT_DATA__" type="application/json">{"props":{}}</script>"#;
        let tech = detect_from_body(body);
        assert!(
            tech.iter().any(|t| t.name == "Next.js"),
            "Expected Next.js detection"
        );
    }

    #[test]
    fn wordpress_detected_from_body() {
        let body = r#"<link rel="stylesheet" href="/wp-content/themes/test/style.css">"#;
        let tech = detect_from_body(body);
        assert!(
            tech.iter().any(|t| t.name == "WordPress"),
            "Expected WordPress detection"
        );
    }

    #[test]
    fn no_false_positives_on_empty_body() {
        let tech = detect_from_body("");
        assert!(tech.is_empty(), "Empty body should give no tech matches");
    }
}

mod cdn_tests {
    use livex::enrich::cdn::detect_from_headers;
    use std::collections::HashMap;

    #[test]
    fn cloudflare_detected() {
        let mut h = HashMap::new();
        h.insert("CF-Ray".to_string(), "abc".to_string());
        assert_eq!(detect_from_headers(&h), Some("Cloudflare".to_string()));
    }

    #[test]
    fn cloudfront_detected() {
        let mut h = HashMap::new();
        h.insert("X-Amz-Cf-Id".to_string(), "abc".to_string());
        assert_eq!(detect_from_headers(&h), Some("AWS CloudFront".to_string()));
    }

    #[test]
    fn no_cdn_detected_on_empty_headers() {
        assert_eq!(detect_from_headers(&HashMap::new()), None);
    }
}

mod favicon_tests {
    use livex::fingerprint::favicon::murmurhash3_x86_32;

    #[test]
    fn mmh3_hello() {
        // Python: mmh3.hash("hello") == 613153351
        let result = murmurhash3_x86_32(b"hello", 0) as i32;
        assert_eq!(result, 613153351);
    }

    #[test]
    fn mmh3_empty() {
        // Python: mmh3.hash("") == 0
        let result = murmurhash3_x86_32(b"", 0) as i32;
        assert_eq!(result, 0);
    }

    #[test]
    fn mmh3_short_string() {
        // Python: mmh3.hash("abc") == 1116542870
        let result = murmurhash3_x86_32(b"abc", 0) as i32;
        assert_eq!(result, 1116542870);
    }
}

mod asn_tests {
    use livex::enrich::asn::lookup;

    #[tokio::test]
    async fn private_ip_returns_none() {
        // Private IPs should not be looked up
        let result = lookup("192.168.1.1").await;
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn loopback_returns_none() {
        let result = lookup("127.0.0.1").await;
        assert!(result.is_none());
    }
}
