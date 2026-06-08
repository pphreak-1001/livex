use livex::concurrency::ConcurrencyLimiter;
use livex::config::Config;
use livex::output::OutputManager;
use livex::{cli, input, probe};

use clap::Parser;
use colored::Colorize;
use std::io::IsTerminal;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::mpsc;
use tracing::debug;
use tracing_subscriber::{fmt, EnvFilter};

fn print_banner() {
    let banner = r#"
    __    _                
   / /   (_)   _____  _  __
  / /   / / | / / _ \| |/_/
 / /___/ /| |/ /  __/>  <  
/_____/_/ |___/\___/_/|_|  
"#;
    eprintln!("{}", banner.cyan().bold());
    eprintln!("  {}", "High-accuracy live host detection  v0.1.0".dimmed());
    eprintln!("  credits: {} | github: {} | linkedin: {}", 
        "@pphreak-1001".green(), 
        "https://github.com/pphreak-1001".blue(), 
        "https://linkedin.com/in/ehsks".blue());
    eprintln!("  inspired by: {} & {}\n", "httpx".magenta(), "httprobe".magenta());
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    #[cfg(windows)]
    let _ = colored::control::set_virtual_terminal(true);
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli_args = cli::Cli::parse();
    let config = Config::from(&cli_args);

    if cli_args.update_sigs || config.tech_detect {
        if let Err(e) = livex::fingerprint::init_signatures(cli_args.update_sigs).await {
            eprintln!("[livex] Warning: Failed to load technology signatures: {}", e);
        } else if cli_args.update_sigs {
            println!("[livex] Technology signatures updated successfully.");
        }
    }

    if cli_args.target.is_none() && cli_args.list.is_none() && std::io::stdin().is_terminal() {
        if cli_args.update_sigs {
            // User just wanted to update signatures
            std::process::exit(0);
        } else {
            eprintln!("\n[livex] Error: No targets provided. Provide a target, a -l file, or pipe via stdin.");
            eprintln!("Try 'livex --help' for more information.");
            std::process::exit(1);
        }
    }

    if let Err(e) = livex::probe::http::init_clients(config.timeout, config.connect_timeout) {
        eprintln!("[livex] Error: Failed to initialize HTTP clients: {}", e);
        std::process::exit(1);
    }

    let filter = if config.verbose {
        EnvFilter::new("livex=debug,error")
    } else {
        EnvFilter::new("livex=info,error")
    };

    if !config.silent || config.verbose {
        fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_thread_ids(false)
            .compact()
            .init();
    }

    if !config.silent {
        print_banner();
    }

    let hosts = input::collect_hosts(cli_args.target.as_deref(), cli_args.list.as_deref()).await?;

    if hosts.is_empty() {
        eprintln!("[livex] No hosts provided. Use: livex <domain>, -l <file>, or pipe via stdin.");
        std::process::exit(1);
    }

    if !config.silent {
        eprintln!(
            "[livex] Loaded {} host(s) | threads={} | timeout={}s | retries={} | h3={} | h2={}",
            hosts.len(),
            config.threads,
            config.timeout.as_secs(),
            config.retries,
            config.probe_http3,
            config.probe_http2,
        );
    }

    let show_progress = config.progress && !config.silent;

    let output_mgr = Arc::new(Mutex::new(OutputManager::new(config.clone())));

    let limiter = Arc::new(ConcurrencyLimiter::new(config.threads));
    let config_arc = Arc::new(config.clone());
    let start = Instant::now();
    let total = hosts.len();

    let (result_tx, mut result_rx) = mpsc::channel::<livex::types::HostResult>(config.threads * 2);

    let output_clone = Arc::clone(&output_mgr);
    let collect_handle = tokio::spawn(async move {
        let mut completed = 0;
        while let Some(result) = result_rx.recv().await {
            {
                let mut mgr = output_clone.lock().unwrap();
                mgr.emit_streaming(&result);
                mgr.accumulate(result);
            }
            if show_progress {
                completed += 1;
                if completed % 10 == 0 || completed == total {
                    eprintln!("[livex] Progress: {}/{}", completed, total);
                }
            }
        }
    });

    let mut handles = Vec::with_capacity(hosts.len());
    for host in hosts {
        let sem = limiter.clone_semaphore();
        let cfg = Arc::clone(&config_arc);
        let tx = result_tx.clone();

        let handle = tokio::spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore closed");
            debug!("Probing: {}", host);
            let result = probe::probe_host(&host, &cfg).await;
            let _ = tx.send(result).await;
        });
        handles.push(handle);
    }

    drop(result_tx);

    for h in handles {
        let _ = h.await;
    }
    let _ = collect_handle.await;

    let elapsed = start.elapsed().as_millis() as u64;
    let mgr = output_mgr.lock().unwrap();
    mgr.flush_all()?;

    let live_count = mgr.accumulated.iter().filter(|r| r.live).count();
    mgr.print_stats(total, live_count, elapsed);

    Ok(())
}
