use crate::types::AsnInfo;
use serde::Deserialize;
use std::time::Duration;
use tracing::debug;

#[derive(Debug, Deserialize)]
struct IpToAsnResponse {
    #[serde(default)]
    as_number: u64,
    #[serde(default)]
    as_description: String,
    #[serde(default)]
    as_country_code: String,
    #[serde(default)]
    announced: bool,
}

///

///

pub async fn lookup(ip: &str) -> Option<AsnInfo> {
    if is_private_ip(ip) {
        return None;
    }

    let clean_ip = ip.trim_matches('[').trim_matches(']');

    let url = format!("https://api.iptoasn.com/v1/as/ip/{}", clean_ip);
    debug!("ASN lookup: {}", url);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .ok()?;

    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            debug!("ASN lookup failed for {}: {}", ip, e);
            return None;
        }
    };

    let data: IpToAsnResponse = match resp.json().await {
        Ok(d) => d,
        Err(e) => {
            debug!("ASN JSON parse failed for {}: {}", ip, e);
            return None;
        }
    };

    if !data.announced || data.as_number == 0 {
        return None;
    }

    Some(AsnInfo {
        as_number: format!("AS{}", data.as_number),
        as_name: data.as_description,
        as_country: data.as_country_code,
    })
}

fn is_private_ip(ip: &str) -> bool {
    let ip = ip.trim_matches('[').trim_matches(']');

    ip.starts_with("10.")
        || ip.starts_with("192.168.")
        || ip.starts_with("127.")
        || ip.starts_with("::1")
        || ip.starts_with("fc00::")
        || ip.starts_with("fe80::")
        || ip.starts_with("169.254.")
        || {
            if let Some(second) = ip.split('.').nth(1) {
                if ip.starts_with("172.") {
                    if let Ok(n) = second.parse::<u8>() {
                        (16..=31).contains(&n)
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            }
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_private_ip_detection() {
        assert!(is_private_ip("192.168.1.1"));
        assert!(is_private_ip("10.0.0.1"));
        assert!(is_private_ip("172.16.0.1"));
        assert!(is_private_ip("127.0.0.1"));
        assert!(!is_private_ip("8.8.8.8"));
        assert!(!is_private_ip("1.1.1.1"));
    }

    #[tokio::test]
    async fn test_asn_lookup_public_ip() {
        let result = lookup("8.8.8.8").await;
        if let Some(info) = result {
            assert!(info.as_number.starts_with("AS"));
            assert!(!info.as_name.is_empty());
        }
    }
}
