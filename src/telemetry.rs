//! Structured logging: JSON (default for the daemon under systemd) or
//! human-readable. Secrets (keys, tokens, certificates) are never passed to
//! the logger; join tokens are redacted before any error is formatted.

use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Json,
    Pretty,
}

impl std::str::FromStr for LogFormat {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "json" => Ok(Self::Json),
            "pretty" | "text" => Ok(Self::Pretty),
            other => Err(format!("invalid log format {other:?} (expected json or pretty)")),
        }
    }
}

/// Installs the global subscriber. `filter` uses the `target=level,...`
/// syntax (`info`, `warn,oxarium_node=debug`). Logs go to stderr.
pub fn init(format: LogFormat, filter: &str) -> Result<(), String> {
    let targets: Targets = filter.parse().map_err(|err| format!("invalid log level {filter:?}: {err}"))?;
    let result = match format {
        LogFormat::Json => {
            let subscriber = tracing_subscriber::fmt()
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .with_span_list(false)
                .with_writer(std::io::stderr)
                .finish()
                .with(targets);
            tracing::subscriber::set_global_default(subscriber)
        }
        LogFormat::Pretty => {
            let subscriber = tracing_subscriber::fmt().with_writer(std::io::stderr).finish().with(targets);
            tracing::subscriber::set_global_default(subscriber)
        }
    };
    result.map_err(|err| err.to_string())
}
