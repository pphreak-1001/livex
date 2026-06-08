use csv::Writer;
use anyhow::Result;
use crate::types::HostResult;


pub fn to_csv(results: &[HostResult]) -> Result<String> {
    let mut wtr = Writer::from_writer(vec![]);

    wtr.write_record(&[
        "host", "live", "status", "status_code", "title",
        "ip", "asn", "cdn", "tech", "tls_version", "tls_expired",
        "confidence", "http2", "http3", "server",
        "content_length", "response_time_ms", "final_url",
        "redirects", "cnames", "favicon_hash", "body_hash", "timestamp",
    ])?;

    for r in results {
        let status = r.status.as_ref()
            .map(|s| s.to_string())
            .unwrap_or_default();
        let code = r.status_code.map(|c| c.to_string()).unwrap_or_default();
        let asn = r.asn.as_ref()
            .map(|a| format!("{} ({})", a.as_name, a.as_number))
            .unwrap_or_default();
        let tech = r.tech.join(";");
        let tls_version = r.tls.as_ref().map(|t| t.version.clone()).unwrap_or_default();
        let tls_expired = r.tls.as_ref().map(|t| t.expired.to_string()).unwrap_or_default();
        let redirects = r.redirects.iter()
            .map(|rd| format!("{}={}", rd.status, rd.url))
            .collect::<Vec<_>>()
            .join(";");
        let cnames = r.cnames.join(";");

        wtr.write_record(&[
            &r.host,
            &r.live.to_string(),
            &status,
            &code,
            r.title.as_deref().unwrap_or(""),
            r.ip.as_deref().unwrap_or(""),
            &asn,
            r.cdn.as_deref().unwrap_or(""),
            &tech,
            &tls_version,
            &tls_expired,
            &r.confidence.to_string(),
            &r.http2.to_string(),
            &r.http3.to_string(),
            r.server.as_deref().unwrap_or(""),
            &r.content_length.map(|c| c.to_string()).unwrap_or_default(),
            &r.response_time_ms.map(|t| t.to_string()).unwrap_or_default(),
            r.final_url.as_deref().unwrap_or(""),
            &redirects,
            &cnames,
            r.favicon_hash.as_deref().unwrap_or(""),
            r.body_hash.as_deref().unwrap_or(""),
            &r.timestamp,
        ])?;
    }

    wtr.flush()?;
    let data = String::from_utf8(wtr.into_inner()?)?;
    Ok(data)
}
