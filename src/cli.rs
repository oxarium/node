//! Command-line parsing (no external parser: four subcommands, a handful
//! of flags).

use std::path::PathBuf;

use crate::config::Overrides;

pub const USAGE: &str = "\
oxarium-node — node agent of the fleet

USAGE:
  oxarium-node join --server URL --token TOKEN --ca-pin sha256:HEX
                 [--advertise-address IP] [--label key=value]... [--state-dir DIR] [--config FILE]
  oxarium-node run [--state-dir DIR] [--config FILE]
  oxarium-node status [--json] [--state-dir DIR] [--config FILE]
  oxarium-node version

The join token may also be given in OXARIUM_NODE_JOIN_TOKEN (keeps it out of
the process list). Configuration: /etc/oxarium-node/config.toml and
OXARIUM_NODE_* environment variables (see README.md).

Exit codes: 0 ok, 1 failure, 2 usage, 3 node revoked (credentials wiped).
";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Join {
        server: String,
        token: String,
        ca_pin: String,
        overrides: Overrides,
    },
    Run {
        overrides: Overrides,
    },
    Status {
        json: bool,
        overrides: Overrides,
    },
    /// A backup, a restore or a check of an app's disks: the agent starts it, nobody else needs it.
    Disks,
    /// The first process of a sandbox, or one of its commands before it is one: what follows is read there.
    Inside(Vec<String>),
    Version,
    Help,
}

impl PartialEq for Overrides {
    fn eq(&self, other: &Self) -> bool {
        self.config_path == other.config_path
            && self.state_dir == other.state_dir
            && self.advertise_address == other.advertise_address
            && self.labels == other.labels
    }
}

impl Eq for Overrides {}

/// Parses `args` (without the program name). `env_token` is the value of
/// `OXARIUM_NODE_JOIN_TOKEN`.
pub fn parse(args: &[String], env_token: Option<String>) -> Result<Command, String> {
    let Some((sub, rest)) = args.split_first() else { return Ok(Command::Help) };
    if sub == "inside" {
        // They may be somebody's command, with flags of its own.
        return Ok(Command::Inside(rest.to_vec()));
    }
    let mut overrides = Overrides::default();
    let mut server = None;
    let mut token = None;
    let mut ca_pin = None;
    let mut json = false;

    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_owned())),
            _ => (arg, None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            i += 1;
            rest.get(i).cloned().ok_or_else(|| format!("{name} needs a value"))
        };
        match (sub.as_str(), flag) {
            (_, "-h" | "--help") => return Ok(Command::Help),
            ("join" | "run" | "status", "--state-dir") => overrides.state_dir = Some(PathBuf::from(value(flag)?)),
            ("join" | "run" | "status", "--config") => overrides.config_path = Some(PathBuf::from(value(flag)?)),
            ("join", "--server") => server = Some(value(flag)?),
            ("join", "--token") => token = Some(value(flag)?),
            ("join", "--ca-pin") => ca_pin = Some(value(flag)?),
            ("join", "--advertise-address") => overrides.advertise_address = Some(value(flag)?),
            ("join", "--label") => overrides.labels.push(value(flag)?),
            ("status", "--json") if inline.is_none() => json = true,
            _ => return Err(format!("unknown argument {arg:?} for `{sub}`")),
        }
        i += 1;
    }

    match sub.as_str() {
        "join" => {
            let server = server.ok_or("join needs --server")?;
            let token = token
                .or(env_token)
                .filter(|t| !t.is_empty())
                .ok_or("join needs --token (or OXARIUM_NODE_JOIN_TOKEN)")?;
            let ca_pin = ca_pin.ok_or("join needs --ca-pin")?;
            Ok(Command::Join { server, token, ca_pin, overrides })
        }
        "run" => Ok(Command::Run { overrides }),
        "status" => Ok(Command::Status { json, overrides }),
        "disks" => Ok(Command::Disks),
        "version" | "--version" | "-V" => Ok(Command::Version),
        "help" | "--help" | "-h" => Ok(Command::Help),
        other => Err(format!("unknown command {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn join_flags_and_env_token() {
        let cmd = parse(
            &args(&["join", "--server", "https://cp:8443", "--ca-pin=sha256:ab", "--label", "a=b", "--label=c=d"]),
            Some("oxj_x_y".into()),
        );
        let Ok(Command::Join { server, token, ca_pin, overrides }) = cmd else { panic!("{cmd:?}") };
        assert_eq!((server.as_str(), token.as_str(), ca_pin.as_str()), ("https://cp:8443", "oxj_x_y", "sha256:ab"));
        assert_eq!(overrides.labels, vec!["a=b".to_owned(), "c=d".to_owned()]);
    }

    #[test]
    fn errors() {
        assert!(parse(&args(&["join", "--server", "https://x"]), None).is_err());
        assert!(parse(&args(&["run", "--token", "x"]), None).is_err());
        assert!(parse(&args(&["frobnicate"]), None).is_err());
        assert!(parse(&args(&["join", "--server"]), None).is_err());
        assert_eq!(parse(&[], None), Ok(Command::Help));
        assert_eq!(parse(&args(&["version"]), None), Ok(Command::Version));
        assert_eq!(parse(&args(&["disks"]), None), Ok(Command::Disks));
        assert!(parse(&args(&["disks", "all"]), None).is_err());
        let command = args(&["start", "7", "sh", "--help", "--json=x"]);
        assert_eq!(parse(&[args(&["inside"]), command.clone()].concat(), None), Ok(Command::Inside(command)));
        assert!(matches!(parse(&args(&["status", "--json"]), None), Ok(Command::Status { json: true, .. })));
    }
}
