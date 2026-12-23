//! Minimal PostgreSQL frontend (protocol 3.0) over the instance's Unix
//! socket: startup with peer authentication, the simple query protocol and
//! text results. That is all the agent needs (it is the container's local
//! superuser over the socket; see `database.md` "No tenant superuser"), so
//! no SQL driver dependency is pulled in.
//!
//! Every connection sets, in its startup packet, the session settings that
//! keep agent statements (which carry SCRAM verifiers) out of the server
//! log and out of `pg_stat_statements`.

use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const PROTOCOL_3_0: i32 = 196_608;
const MAX_MESSAGE: usize = 16 * 1024 * 1024;
const MAX_ROWS: usize = 100_000;

/// Startup `options`: nothing the agent sends is ever logged or tracked.
pub const AGENT_OPTIONS: &str = "-c log_statement=none -c log_min_error_statement=panic -c log_min_duration_statement=-1 \
     -c pg_stat_statements.track=none -c pg_stat_statements.track_utility=off -c statement_timeout=0 \
     -c lock_timeout=0 -c idle_in_transaction_session_timeout=0 -c standard_conforming_strings=on \
     -c default_transaction_read_only=off -c search_path=pg_catalog -c event_triggers=off";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PgError {
    /// Socket missing, connection refused, I/O failure.
    Io(String),
    /// `ErrorResponse` from the server.
    Server {
        code: String,
        message: String,
    },
    Protocol(String),
    Timeout,
}

impl PgError {
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Server { code, .. } => Some(code),
            _ => None,
        }
    }

    /// The server is up but not accepting connections yet (starting, in
    /// recovery, shutting down).
    pub fn is_starting(&self) -> bool {
        matches!(self.code(), Some("57P03"))
            || matches!(self, Self::Io(m) if m.contains("No such file") || m.contains("refused"))
    }

    /// The same error without the server's message (for statements that
    /// carry secrets: Postgres may quote part of the statement).
    pub fn redacted(self) -> Self {
        match self {
            Self::Server { code, .. } => Self::Server { code, message: "<redacted>".into() },
            other => other,
        }
    }
}

impl std::fmt::Display for PgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(m) => write!(f, "postgres connection: {m}"),
            Self::Server { code, message } => write!(f, "postgres error {code}: {message}"),
            Self::Protocol(m) => write!(f, "postgres protocol: {m}"),
            Self::Timeout => f.write_str("postgres: timed out"),
        }
    }
}

impl std::error::Error for PgError {}

pub type Row = Vec<Option<String>>;

pub struct PgConn {
    stream: BufReader<UnixStream>,
}

fn io(e: std::io::Error) -> PgError {
    PgError::Io(e.to_string())
}

fn put_cstr(buf: &mut Vec<u8>, s: &str) -> Result<(), PgError> {
    if s.contains('\0') {
        return Err(PgError::Protocol("NUL byte in a string".into()));
    }
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
    Ok(())
}

fn read_cstr(buf: &[u8], pos: &mut usize) -> Option<String> {
    let rest = buf.get(*pos..)?;
    let end = rest.iter().position(|b| *b == 0)?;
    let s = String::from_utf8_lossy(&rest[..end]).into_owned();
    *pos += end + 1;
    Some(s)
}

/// Parses an `ErrorResponse` body into (SQLSTATE, message).
fn parse_error(body: &[u8]) -> PgError {
    let mut code = String::new();
    let mut message = String::new();
    let mut pos = 0;
    while pos < body.len() && body[pos] != 0 {
        let field = body[pos];
        pos += 1;
        let Some(value) = read_cstr(body, &mut pos) else { break };
        match field {
            b'C' => code = value,
            b'M' => message = value.chars().take(500).collect(),
            _ => {}
        }
    }
    PgError::Server { code, message }
}

fn i16_at(buf: &[u8], pos: usize) -> Option<i16> {
    Some(i16::from_be_bytes(buf.get(pos..pos + 2)?.try_into().ok()?))
}

fn i32_at(buf: &[u8], pos: usize) -> Option<i32> {
    Some(i32::from_be_bytes(buf.get(pos..pos + 4)?.try_into().ok()?))
}

fn parse_data_row(body: &[u8]) -> Result<Row, PgError> {
    let bad = || PgError::Protocol("malformed DataRow".into());
    let count = i16_at(body, 0).ok_or_else(bad)?;
    let mut pos = 2;
    let mut row = Vec::with_capacity(count.max(0) as usize);
    for _ in 0..count {
        let len = i32_at(body, pos).ok_or_else(bad)?;
        pos += 4;
        if len < 0 {
            row.push(None);
            continue;
        }
        let end = pos.checked_add(len as usize).ok_or_else(bad)?;
        let value = body.get(pos..end).ok_or_else(bad)?;
        row.push(Some(String::from_utf8_lossy(value).into_owned()));
        pos = end;
    }
    Ok(row)
}

impl PgConn {
    /// Connects to the server's socket as `user` (peer authentication).
    pub async fn connect(socket: &Path, user: &str, database: &str, timeout: Duration) -> Result<Self, PgError> {
        Self::connect_with(socket, user, database, AGENT_OPTIONS, timeout).await
    }

    /// [`Self::connect`] with other startup `options` (the SQL tests' tenant sessions, which may
    /// not set the superuser settings of [`AGENT_OPTIONS`]).
    pub(crate) async fn connect_with(
        socket: &Path,
        user: &str,
        database: &str,
        options: &str,
        timeout: Duration,
    ) -> Result<Self, PgError> {
        tokio::time::timeout(timeout, Self::connect_inner(socket, user, database, options))
            .await
            .map_err(|_| PgError::Timeout)?
    }

    async fn connect_inner(socket: &Path, user: &str, database: &str, options: &str) -> Result<Self, PgError> {
        let stream = UnixStream::connect(socket).await.map_err(io)?;
        let mut conn = Self { stream: BufReader::with_capacity(16 * 1024, stream) };
        let mut body = Vec::with_capacity(512);
        body.extend_from_slice(&PROTOCOL_3_0.to_be_bytes());
        for (k, v) in
            [("user", user), ("database", database), ("application_name", "oxarium-node"), ("options", options)]
        {
            put_cstr(&mut body, k)?;
            put_cstr(&mut body, v)?;
        }
        body.push(0);
        let mut packet = Vec::with_capacity(body.len() + 4);
        packet.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
        packet.extend_from_slice(&body);
        conn.stream.get_mut().write_all(&packet).await.map_err(io)?;
        loop {
            let (kind, body) = conn.read_message().await?;
            match kind {
                b'R' => match i32_at(&body, 0) {
                    Some(0) => {}
                    Some(other) => {
                        return Err(PgError::Protocol(format!(
                            "server asked for authentication method {other}; only peer is supported"
                        )));
                    }
                    None => return Err(PgError::Protocol("malformed authentication request".into())),
                },
                b'E' => return Err(parse_error(&body)),
                b'Z' => return Ok(conn),
                // ParameterStatus, BackendKeyData, NoticeResponse,
                // NegotiateProtocolVersion: nothing to do.
                _ => {}
            }
        }
    }

    async fn read_message(&mut self) -> Result<(u8, Vec<u8>), PgError> {
        let kind = self.stream.read_u8().await.map_err(io)?;
        let len = self.stream.read_i32().await.map_err(io)?;
        if len < 4 || len as usize - 4 > MAX_MESSAGE {
            return Err(PgError::Protocol(format!("message of {len} bytes")));
        }
        let mut body = vec![0u8; len as usize - 4];
        self.stream.read_exact(&mut body).await.map_err(io)?;
        Ok((kind, body))
    }

    /// Runs `sql` (one or more statements; without an explicit `BEGIN`
    /// they form one implicit transaction) and returns the rows of every
    /// result set, in order.
    pub async fn query(&mut self, sql: &str, timeout: Duration) -> Result<Vec<Row>, PgError> {
        tokio::time::timeout(timeout, self.query_inner(sql)).await.map_err(|_| PgError::Timeout)?
    }

    async fn query_inner(&mut self, sql: &str) -> Result<Vec<Row>, PgError> {
        let mut packet = Vec::with_capacity(sql.len() + 6);
        packet.push(b'Q');
        packet.extend_from_slice(&((sql.len() + 5) as i32).to_be_bytes());
        put_cstr(&mut packet, sql)?;
        self.stream.get_mut().write_all(&packet).await.map_err(io)?;
        let mut rows = Vec::new();
        let mut error = None;
        loop {
            let (kind, body) = self.read_message().await?;
            match kind {
                b'D' => {
                    if rows.len() >= MAX_ROWS {
                        error.get_or_insert(PgError::Protocol("too many rows".into()));
                    } else {
                        rows.push(parse_data_row(&body)?);
                    }
                }
                b'E' => {
                    error.get_or_insert(parse_error(&body));
                }
                b'Z' => break,
                // RowDescription, CommandComplete, EmptyQueryResponse,
                // NoticeResponse, ParameterStatus, CopyIn/Out (refused by
                // the server for simple queries without COPY).
                _ => {}
            }
        }
        match error {
            Some(e) => Err(e),
            None => Ok(rows),
        }
    }

    /// First column of the first row.
    pub async fn query_one(&mut self, sql: &str, timeout: Duration) -> Result<Option<String>, PgError> {
        Ok(self.query(sql, timeout).await?.into_iter().next().and_then(|r| r.into_iter().next()).flatten())
    }

    pub async fn close(mut self) {
        let _ = self.stream.get_mut().write_all(&[b'X', 0, 0, 0, 4]).await;
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::UnixListener;

    use super::*;

    fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![kind];
        m.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
        m.extend_from_slice(body);
        m
    }

    /// A scripted server: answers the startup with AuthenticationOk and
    /// ReadyForQuery, then each query with the given replies.
    async fn serve(listener: UnixListener, replies: Vec<Vec<u8>>) -> Vec<u8> {
        let (mut s, _) = listener.accept().await.unwrap_or_else(|e| panic!("{e}"));
        let len = s.read_i32().await.unwrap_or_else(|e| panic!("{e}"));
        let mut startup = vec![0u8; len as usize - 4];
        s.read_exact(&mut startup).await.unwrap_or_else(|e| panic!("{e}"));
        let mut out = message(b'R', &0i32.to_be_bytes());
        out.extend(message(b'S', b"server_version\x0018.7\x00"));
        out.extend(message(b'Z', b"I"));
        s.write_all(&out).await.unwrap_or_else(|e| panic!("{e}"));
        for reply in replies {
            let kind = s.read_u8().await.unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(kind, b'Q');
            let len = s.read_i32().await.unwrap_or_else(|e| panic!("{e}"));
            let mut q = vec![0u8; len as usize - 4];
            s.read_exact(&mut q).await.unwrap_or_else(|e| panic!("{e}"));
            s.write_all(&reply).await.unwrap_or_else(|e| panic!("{e}"));
        }
        startup
    }

    #[tokio::test]
    async fn startup_query_and_errors() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join(".s.PGSQL.5432");
        let listener = UnixListener::bind(&path).unwrap_or_else(|e| panic!("{e}"));
        let mut row = Vec::new();
        row.extend_from_slice(&2i16.to_be_bytes());
        row.extend_from_slice(&1i32.to_be_bytes());
        row.push(b'3');
        row.extend_from_slice(&(-1i32).to_be_bytes());
        let mut ok = message(b'T', b"");
        ok.extend(message(b'D', &row));
        ok.extend(message(b'C', b"SELECT 1\x00"));
        ok.extend(message(b'Z', b"I"));
        let mut err = message(b'E', b"SERROR\x00C42601\x00Msyntax error at or near \"SCRAM\"\x00\x00");
        err.extend(message(b'Z', b"I"));
        let server = tokio::spawn(serve(listener, vec![ok, err]));

        let mut conn =
            PgConn::connect(&path, "postgres", "main", Duration::from_secs(5)).await.unwrap_or_else(|e| panic!("{e}"));
        let rows = conn.query("SELECT 3, NULL", Duration::from_secs(5)).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rows, vec![vec![Some("3".to_owned()), None]]);
        let e = conn.query("ALTER ROLE x PASSWORD 'v'", Duration::from_secs(5)).await.err();
        assert_eq!(e.as_ref().and_then(|e| e.code()), Some("42601"));
        let redacted = e.map(PgError::redacted).map(|e| e.to_string()).unwrap_or_default();
        assert!(!redacted.contains("SCRAM"), "{redacted}");
        conn.close().await;

        let startup = server.await.unwrap_or_else(|e| panic!("{e}"));
        let text = String::from_utf8_lossy(&startup);
        assert!(text.contains("log_statement=none") && text.contains("pg_stat_statements.track=none"));
        assert!(text.contains("database\0main"));
    }

    #[tokio::test]
    async fn missing_socket_means_starting() {
        let e =
            PgConn::connect(Path::new("/nonexistent/.s.PGSQL.5432"), "postgres", "postgres", Duration::from_secs(1))
                .await
                .err();
        assert!(e.is_some_and(|e| e.is_starting()));
    }
}
