//! `oxarium-node` binary: see [`oxarium_node::cli::USAGE`].

use std::process::ExitCode;
use std::time::Duration;

use oxarium_node::agent::daemon::{self, Exit};
use oxarium_node::agent::{AgentError, exit_code, join, status};
use oxarium_node::cli::{self, Command};
use oxarium_node::config::{Config, Overrides};
use oxarium_node::state::StateDir;
use rustix::mm::{MlockAllFlags, mlockall};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env_token = std::env::var("OXARIUM_NODE_JOIN_TOKEN").ok();
    let command = match cli::parse(&args, env_token) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}\n\n{}", cli::USAGE);
            return ExitCode::from(exit_code::USAGE);
        }
    };
    match command {
        Command::Inside(args) => oxarium_node::sandbox::inside::main(&args),
        Command::Disks => {
            // What it says goes to the agent's log.
            let _ = oxarium_node::telemetry::init(oxarium_node::telemetry::LogFormat::Pretty, "warn,oxarium_node=info");
            oxarium_node::disks::program::main()
        }
        Command::Help => {
            print!("{}", cli::USAGE);
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!(
                "oxarium-node {} ({}-{})",
                oxarium_node::AGENT_VERSION,
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            ExitCode::SUCCESS
        }
        Command::Status { json, overrides } => status_command(&overrides, json),
        Command::Join { server, token, ca_pin, overrides } => {
            let config = match load_config(&overrides) {
                Ok(c) => c,
                Err(code) => return code,
            };
            let result = block_on(join::join(&config, join::JoinArgs { server, token, ca_pin }));
            match result {
                Ok(Ok(node)) => {
                    println!(
                        "joined: node {} (pool {}), overlay {}, instance subnet {}\nstart the agent: systemctl enable --now oxarium-node",
                        node.node_id, node.pool, node.overlay_address, node.instance_subnet
                    );
                    ExitCode::SUCCESS
                }
                Ok(Err(e)) => fail(&e),
                Err(code) => code,
            }
        }
        Command::Run { overrides } => {
            let config = match load_config(&overrides) {
                Ok(c) => c,
                Err(code) => return code,
            };
            if let Err(e) = oxarium_node::telemetry::init(config.log_format, &config.log_level) {
                eprintln!("error: {e}");
                return ExitCode::from(exit_code::USAGE);
            }
            keep_program_in_memory();
            match block_on(daemon::run(config)) {
                Ok(Ok(Exit::Shutdown)) => ExitCode::SUCCESS,
                Ok(Ok(Exit::Fenced)) => ExitCode::from(exit_code::FENCED),
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "agent failed");
                    ExitCode::from(e.exit_code())
                }
                Err(code) => code,
            }
        }
    }
}

/// When a server has no memory left, the kernel takes the pages of all programs from them, and each reads its own from the
/// disk again and again. Nothing goes on then until somebody ends, and the agent is to see to that. So it keeps its own
/// pages, a few mebibytes: those that it uses, from then on.
fn keep_program_in_memory() {
    if let Err(e) = mlockall(MlockAllFlags::CURRENT | MlockAllFlags::ONFAULT) {
        tracing::warn!(error = %e, "cannot keep the agent's own program in memory");
    }
}

fn fail(e: &AgentError) -> ExitCode {
    eprintln!("error: {e}");
    ExitCode::from(e.exit_code())
}

fn load_config(overrides: &Overrides) -> Result<Config, ExitCode> {
    Config::load(overrides).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(exit_code::USAGE)
    })
}

/// One current-thread runtime: the agent is I/O bound and small; blocking
/// work (netns, files) goes to a few short-lived helper threads. Three of them may be at work on the
/// files of an app for minutes (measuring, copying, deleting): the others do not wait for them,
/// and neither does the agent's end.
fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, ExitCode> {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(8)
        .thread_keep_alive(Duration::from_secs(5))
        .build()
    {
        Ok(rt) => {
            let output = rt.block_on(future);
            rt.shutdown_timeout(Duration::from_secs(5));
            Ok(output)
        }
        Err(e) => {
            eprintln!("error: cannot start the async runtime: {e}");
            Err(ExitCode::from(exit_code::FAILURE))
        }
    }
}

fn status_command(overrides: &Overrides, json: bool) -> ExitCode {
    let config = match load_config(overrides) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let state = match StateDir::open(&config.state_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: cannot open {}: {e}", config.state_dir.display());
            return ExitCode::from(exit_code::FAILURE);
        }
    };
    match status::read(&state) {
        Ok(Some(s)) => {
            let alive = status::process_alive(s.pid);
            if json {
                match serde_json::to_string_pretty(&s) {
                    Ok(text) => println!("{text}"),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(exit_code::FAILURE);
                    }
                }
            } else {
                print!("{}", status::render(&s, alive));
            }
            if alive && s.phase == "running" { ExitCode::SUCCESS } else { ExitCode::from(exit_code::FAILURE) }
        }
        Ok(None) => {
            if state.is_joined() {
                println!("joined, but the agent has not written a status yet (is `oxarium-node run` running?)");
            } else {
                println!("not joined (run `oxarium-node join`)");
            }
            ExitCode::from(exit_code::FAILURE)
        }
        Err(e) => {
            eprintln!("error: cannot read status: {e}");
            ExitCode::from(exit_code::FAILURE)
        }
    }
}
