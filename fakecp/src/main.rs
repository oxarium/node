//! `oxarium-fakecp`: runs the fake control plane (dev cluster, manual tests).
//!
//! ```text
//! oxarium-fakecp [--agent-bind ADDR] [--admin-bind ADDR] [--state FILE]
//!             [--host NAME]... [--cert-ttl SECONDS] [--service-cert-ttl SECONDS]
//!             [--report-interval SECONDS]
//! ```

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

fn parse(args: &[String]) -> Result<oxarium_fakecp::Options, String> {
    let mut o = oxarium_fakecp::Options {
        agent_bind: SocketAddr::from(([0, 0, 0, 0], 8443)),
        admin_bind: Some(SocketAddr::from(([0, 0, 0, 0], 8491))),
        hosts: vec![],
        ..Default::default()
    };
    let mut i = 0;
    while i < args.len() {
        // `--flag value` or `--flag=value`.
        let (flag, value) = match args[i].split_once('=') {
            Some((f, v)) => (f.to_owned(), v.to_owned()),
            None => {
                i += 1;
                (args[i - 1].clone(), args.get(i).cloned().ok_or_else(|| format!("{} needs a value", args[i - 1]))?)
            }
        };
        match flag.as_str() {
            "--agent-bind" => o.agent_bind = value.parse().map_err(|e| format!("--agent-bind: {e}"))?,
            "--admin-bind" => o.admin_bind = Some(value.parse().map_err(|e| format!("--admin-bind: {e}"))?),
            "--state" => o.state_path = Some(PathBuf::from(value)),
            "--host" => o.hosts.push(value),
            "--cert-ttl" => o.cert_ttl = Duration::from_secs(value.parse().map_err(|e| format!("--cert-ttl: {e}"))?),
            "--service-cert-ttl" => {
                o.service_cert_ttl =
                    Duration::from_secs(value.parse().map_err(|e| format!("--service-cert-ttl: {e}"))?);
            }
            "--report-interval" => {
                o.report_interval_seconds = value.parse().map_err(|e| format!("--report-interval: {e}"))?;
            }
            "--upload-base" => o.upload_base = Some(value.trim_end_matches('/').to_owned()),
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }
    if o.hosts.is_empty() {
        o.hosts = vec!["fakecp".into(), "localhost".into(), "127.0.0.1".into()];
    }
    Ok(o)
}

fn main() -> ExitCode {
    tracing_subscriber::fmt().with_target(false).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let options = match parse(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async {
        match oxarium_fakecp::start(options).await {
            Ok(handle) => {
                tracing::info!(agent = %handle.agent_addr, admin = ?handle.admin_addr, pin = %handle.ca_pin, "fake control plane listening");
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(mut term) => {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => {}
                            _ = term.recv() => {}
                        }
                    }
                    Err(_) => {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                }
                handle.shutdown().await;
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        }
    })
}
