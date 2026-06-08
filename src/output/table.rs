use comfy_table::{Table, Cell, Color, Attribute, ContentArrangement};
use colored::Colorize;
use crate::types::{HostResult, LiveStatus};


pub fn render_table(results: &[HostResult], no_color: bool) -> String {
    let mut table = Table::new();
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.load_preset(comfy_table::presets::UTF8_FULL);

    table.set_header(vec![
        Cell::new("HOST").add_attribute(Attribute::Bold),
        Cell::new("STATUS").add_attribute(Attribute::Bold),
        Cell::new("CODE").add_attribute(Attribute::Bold),
        Cell::new("TITLE").add_attribute(Attribute::Bold),
        Cell::new("IP").add_attribute(Attribute::Bold),
        Cell::new("TECH").add_attribute(Attribute::Bold),
        Cell::new("TLS").add_attribute(Attribute::Bold),
        Cell::new("CDN").add_attribute(Attribute::Bold),
        Cell::new("CONF%").add_attribute(Attribute::Bold),
    ]);

    for r in results {
        let status_cell = if no_color {
            Cell::new(r.status.as_ref().map_or("DEAD", |s| match s {
                LiveStatus::LiveHttp     => "LIVE_HTTP",
                LiveStatus::LiveTlsOnly  => "LIVE_TLS",
                LiveStatus::LiveTcp      => "LIVE_TCP",
                LiveStatus::LiveRedirect => "LIVE_REDIR",
                LiveStatus::Dead         => "DEAD",
            }))
        } else {
            let (text, color) = match r.status.as_ref() {
                Some(LiveStatus::LiveHttp)     => ("LIVE_HTTP", Color::Green),
                Some(LiveStatus::LiveTlsOnly)  => ("LIVE_TLS", Color::Cyan),
                Some(LiveStatus::LiveTcp)      => ("LIVE_TCP", Color::Yellow),
                Some(LiveStatus::LiveRedirect) => ("LIVE_REDIR", Color::Blue),
                _                              => ("DEAD", Color::Red),
            };
            Cell::new(text).fg(color).add_attribute(Attribute::Bold)
        };

        let code_str = r.status_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_string());

        let title = r.title.as_deref()
            .map(|t| if t.len() > 40 { format!("{}…", &t[..39]) } else { t.to_string() })
            .unwrap_or_else(|| "-".to_string());

        let ip = r.ip.as_deref().unwrap_or("-");

        let tech = if r.tech.is_empty() {
            "-".to_string()
        } else {
            r.tech.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
        };

        let tls = match r.tls.as_ref() {
            Some(t) => {
                if t.expired { "⚠ Expired".to_string() }
                else if t.self_signed { "⚠ Self-sig".to_string() }
                else { "✓ Valid".to_string() }
            }
            None => "-".to_string(),
        };

        let cdn = r.cdn.as_deref().unwrap_or("-");
        let conf = format!("{}%", r.confidence);

        table.add_row(vec![
            Cell::new(&r.host),
            status_cell,
            Cell::new(&code_str),
            Cell::new(&title),
            Cell::new(ip),
            Cell::new(&tech),
            Cell::new(&tls),
            Cell::new(cdn),
            Cell::new(&conf),
        ]);
    }

    table.to_string()
}


pub fn print_live_line(r: &HostResult, no_color: bool) {
    let status = r.status.as_ref().map_or("DEAD", |s| match s {
        LiveStatus::LiveHttp     => "LIVE_HTTP",
        LiveStatus::LiveTlsOnly  => "LIVE_TLS_ONLY",
        LiveStatus::LiveTcp      => "LIVE_TCP",
        LiveStatus::LiveRedirect => "LIVE_REDIRECT",
        LiveStatus::Dead         => "DEAD",
    });

    let code = r.status_code.map_or("-".to_string(), |c| c.to_string());
    let ip = r.ip.as_deref().unwrap_or("-");
    let title = r.title.as_deref().unwrap_or("");
    let conf = r.confidence;

    if no_color {
        println!("[{}] {} [{}] {} ip={} conf={}%",
            status, r.host, code, title, ip, conf);
    } else {
        let colored_status = match r.status.as_ref() {
            Some(LiveStatus::LiveHttp)     => status.green().bold(),
            Some(LiveStatus::LiveTlsOnly)  => status.cyan().bold(),
            Some(LiveStatus::LiveTcp)      => status.yellow().bold(),
            Some(LiveStatus::LiveRedirect) => status.blue().bold(),
            _                              => status.red().bold(),
        };
        println!("[{}] {} [{}] {} ip={} conf={}%",
            colored_status, r.host.bold(), code.dimmed(), title, ip.dimmed(), conf);
    }
}
