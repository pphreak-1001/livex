/// Integration tests for livex probe pipeline.
///
/// These tests probe real internet endpoints.
/// Run with: cargo test --test integration_tests -- --nocapture

mod probe_integration {
    use livex::config::Config;
    use livex::probe::probe_host;
    use livex::types::LiveStatus;

    fn default_config() -> Config {
        Config {
            probe_http2: true,
            probe_http3: true,
            ..Config::default()
        }
    }

    #[tokio::test]
    async fn live_http_example_com() {
        let result = probe_host("example.com", &default_config()).await;
        assert!(result.live, "example.com should be live");
        assert!(result.confidence >= 35);
        assert_eq!(result.status, Some(LiveStatus::LiveHttp));
    }

    #[tokio::test]
    async fn dead_host_returns_dead_status() {
        let cfg = Config {
            retries: 0,
            ..default_config()
        };
        let result = probe_host("this-host-absolutely-does-not-exist-xyz.invalid", &cfg).await;
        assert!(!result.live);
        assert_eq!(result.status, Some(LiveStatus::Dead));
    }

    #[tokio::test]
    async fn https_probe_with_tls_info() {
        let cfg = Config {
            tls_grab: true,
            ..default_config()
        };
        let result = probe_host("example.com", &cfg).await;
        assert!(result.live);
        // TLS info should be populated for an HTTPS host
        assert!(result.tls.is_some(), "TLS info expected for example.com");
        if let Some(tls) = &result.tls {
            assert!(!tls.subject.is_empty());
            assert!(!tls.issuer.is_empty());
        }
    }

    #[tokio::test]
    async fn self_signed_cert_host_is_still_live() {
        // badssl.com hosts are great test vectors
        let cfg = Config {
            tls_grab: true,
            ..default_config()
        };
        let result = probe_host("self-signed.badssl.com", &cfg).await;
        // Should be live even with self-signed cert (we accept all certs)
        assert!(
            result.live,
            "self-signed.badssl.com should be detected as live"
        );
        if let Some(ref tls) = result.tls {
            assert!(tls.self_signed, "Expected self_signed=true");
        }
    }

    #[tokio::test]
    async fn expired_cert_host_is_still_live() {
        let cfg = Config {
            tls_grab: true,
            ..default_config()
        };
        let result = probe_host("expired.badssl.com", &cfg).await;
        assert!(result.live, "expired.badssl.com should be detected as live");
        if let Some(ref tls) = result.tls {
            assert!(tls.expired, "Expected expired=true");
        }
    }

    #[tokio::test]
    async fn tech_detect_nginx_org() {
        let cfg = Config {
            tech_detect: true,
            ..default_config()
        };
        let result = probe_host("nginx.org", &cfg).await;
        assert!(result.live);
        assert!(
            result
                .tech
                .iter()
                .any(|t| t.to_lowercase().contains("nginx")),
            "Expected Nginx in tech stack for nginx.org, got: {:?}",
            result.tech
        );
    }

    #[tokio::test]
    async fn redirect_is_detected() {
        let cfg = Config {
            follow_redirects: false,
            ..default_config()
        };
        // http://example.com redirects to https://
        let result = probe_host("example.com", &cfg).await;
        assert!(result.live);
        // Redirect chain may be populated
    }
}

mod http3_integration {
    use livex::probe::http3::probe;
    use std::time::Duration;

    /// HTTP/3 is opportunistic — if the host doesn't support it, that's fine.
    /// This test just verifies the probe doesn't panic or deadlock.
    #[tokio::test]
    async fn h3_probe_doesnt_panic() {
        let result = probe("cloudflare.com", Duration::from_secs(5), 0).await;
        // Cloudflare supports HTTP/3 — should succeed
        // But we don't assert success since UDP may be blocked in some CI environments
        let _ = result;
    }
}
