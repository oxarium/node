//! The agent: `join` (one-off) and the daemon (`run`).

pub mod daemon;
pub mod join;
pub mod kept;
pub mod status;

use std::fmt;

use crate::protocol::ApiError;

/// Process exit codes.
pub mod exit_code {
    pub const OK: u8 = 0;
    pub const FAILURE: u8 = 1;
    pub const USAGE: u8 = 2;
    /// The control plane revoked this node; credentials were wiped. A
    /// supervisor must not restart the agent (`RestartPreventExitStatus=3`).
    pub const FENCED: u8 = 3;
}

#[derive(Debug)]
pub enum AgentError {
    /// Bad arguments or configuration.
    Usage(String),
    /// The control plane refused (e.g. an invalid join token).
    Rejected(String),
    /// The control plane answered something that violates the protocol.
    Protocol(String),
    /// Network or server trouble.
    Unreachable(String),
    State(String),
    Runtime(String),
}

impl AgentError {
    pub fn from_api(e: &ApiError) -> Self {
        match e {
            ApiError::InvalidUrl(m) => Self::Usage(m.clone()),
            ApiError::Http { status: 422, code, .. } => {
                Self::Rejected(format!("the control plane rejected the request ({})", code.as_deref().unwrap_or("422")))
            }
            ApiError::Http { status: 403, code, .. } => {
                Self::Rejected(format!("forbidden ({})", code.as_deref().unwrap_or("403")))
            }
            ApiError::Decode(m) => Self::Protocol(m.clone()),
            other => Self::Unreachable(other.to_string()),
        }
    }

    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => exit_code::USAGE,
            _ => exit_code::FAILURE,
        }
    }
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(m) | Self::Rejected(m) | Self::State(m) | Self::Runtime(m) => f.write_str(m),
            Self::Protocol(m) => write!(f, "protocol error: {m}"),
            Self::Unreachable(m) => write!(f, "cannot reach the control plane: {m}"),
        }
    }
}

impl std::error::Error for AgentError {}
