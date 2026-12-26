//! The checks of a restored copy (fleet-protocol "Restore verification"): how many tables there
//! are, how large they are, an exact count of the largest ones (it reads every page of them), and
//! the pages whose checksum did not match.
//!
//! The agent's own session asks the catalogue. The rows are counted by [`READER`], a role that the
//! copy gets for this: the tables are a stranger's, so nobody reads them with more rights than their
//! owner has.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use super::instance::truncate;
use super::sql;
use super::wire::{PgConn, PgError};
use crate::protocol::types::{TableRows, VERIFY_TABLE_NAME_MAX, VERIFY_TABLES_MAX, VerificationReport};

/// Logs in over the socket, and only in a copy that is checked ([`super::files::pg_hba`]).
pub const READER: &str = "oxarium_reader";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SQL_TIMEOUT: Duration = Duration::from_secs(120);

/// The reader's startup options: what the database's owner set for every session does not change
/// what is counted. Each count has 60 s.
const READER_OPTIONS: &str = "-c search_path=pg_catalog -c default_transaction_read_only=on -c statement_timeout=60s \
     -c lock_timeout=0 -c transaction_timeout=0 -c idle_in_transaction_session_timeout=0 -c idle_session_timeout=0 \
     -c role=none";

/// The role; every row counts, whatever the table's policies say.
fn reader() -> String {
    let mut out = String::new();
    sql::create_role_if_missing(&mut out, READER, true);
    let _ = writeln!(
        out,
        "ALTER ROLE {READER} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS;\n\
         GRANT CONNECT ON DATABASE main TO {READER};"
    );
    out
}

/// Fills `report`; an error ends the checks (the verification failed).
pub(super) async fn check(socket: &Path, report: &mut VerificationReport) -> Result<(), String> {
    let mut agent = PgConn::connect(socket, "postgres", "main", CONNECT_TIMEOUT)
        .await
        .map_err(|e| format!("cannot connect to the restored database main: {e}"))?;
    let result = check_main(&mut agent, socket, report).await;
    agent.close().await;
    result
}

async fn check_main(agent: &mut PgConn, socket: &Path, report: &mut VerificationReport) -> Result<(), String> {
    let num = |v: Option<String>| v.and_then(|v| v.parse::<u64>().ok());
    agent.query(sql::VERIFY_STATEMENT_TIMEOUT, SQL_TIMEOUT).await.map_err(|e| e.to_string())?;
    report.tables = num(agent.query_one(sql::VERIFY_TABLES, SQL_TIMEOUT).await.map_err(|e| format!("tables: {e}"))?);
    report.size_bytes = num(agent.query_one(sql::VERIFY_SIZE, SQL_TIMEOUT).await.map_err(|e| format!("size: {e}"))?);
    let largest = agent.query(sql::VERIFY_LARGEST, SQL_TIMEOUT).await.map_err(|e| format!("largest tables: {e}"))?;
    agent.query(&reader(), SQL_TIMEOUT).await.map_err(|e| format!("reader: {e}"))?;
    for row in largest.into_iter().take(VERIFY_TABLES_MAX) {
        let mut cells = row.into_iter();
        let mut next = || cells.next().flatten();
        let (Some(schema), Some(table), Some(mut name), owner) = (next(), next(), next(), next()) else { continue };
        truncate(&mut name, VERIFY_TABLE_NAME_MAX);
        let rows = count(agent, socket, &schema, &table, owner.as_deref())
            .await
            .map_err(|e| format!("count of {name}: {e}"))?;
        report.rows.push(TableRows { table: name, rows });
    }
    let failures =
        num(agent.query_one(sql::VERIFY_CHECKSUMS, SQL_TIMEOUT).await.map_err(|e| format!("checksums: {e}"))?);
    report.checksum_failures = failures;
    match failures {
        Some(0) => Ok(()),
        Some(n) => Err(format!("{n} data pages failed their checksum")),
        None => Err("checksum failures unreadable".into()),
    }
}

/// Every row of one table, in a session of the [`READER`]'s own. It has the rights of the table's
/// `owner` for as long (an index may call a function that only the owner may), a superuser's never.
/// The names are quoted already.
async fn count(
    agent: &mut PgConn,
    socket: &Path,
    schema: &str,
    table: &str,
    owner: Option<&str>,
) -> Result<u64, PgError> {
    let mut grant =
        format!("GRANT USAGE ON SCHEMA {schema} TO {READER};\nGRANT SELECT ON TABLE {schema}.{table} TO {READER};");
    if let Some(owner) = owner {
        let _ = write!(grant, "\nGRANT {owner} TO {READER};");
    }
    agent.query(&grant, SQL_TIMEOUT).await?;
    let mut reader = PgConn::connect_with(socket, READER, "main", READER_OPTIONS, CONNECT_TIMEOUT).await?;
    let counted = reader.query_one(&format!("SELECT count(*) FROM {schema}.{table}"), SQL_TIMEOUT).await;
    reader.close().await;
    if let Some(owner) = owner {
        agent.query(&format!("REVOKE {owner} FROM {READER}"), SQL_TIMEOUT).await?;
    }
    Ok(counted?.and_then(|rows| rows.parse().ok()).unwrap_or(0))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use time::OffsetDateTime;

    use super::*;
    use crate::postgres::spec::parse_postgres_spec;
    use crate::postgres::spec::tests::sample;
    use crate::postgres::testserver::Cluster;

    const T: Duration = Duration::from_secs(60);

    async fn checked(pg: &Cluster) -> VerificationReport {
        let mut report = VerificationReport {
            result: "failed".into(),
            at: OffsetDateTime::UNIX_EPOCH,
            restore_ms: 0,
            check_ms: 0,
            size_bytes: None,
            tables: None,
            checksum_failures: None,
            rows: Vec::new(),
            error: None,
        };
        check(&pg.socket(), &mut report).await.unwrap();
        report
    }

    /// The tables are a stranger's, and so is what the server runs to read them.
    #[tokio::test]
    async fn the_rows_are_counted_with_the_rights_of_their_owner() {
        let Some(pg) = Cluster::start(&[], None) else { return };
        let mut spec = sample();
        spec["extensions"] = serde_json::json!([]);
        pg.bootstrap(&parse_postgres_spec(&spec).unwrap()).await;
        let mut owner =
            PgConn::connect_with(&pg.socket(), "migration", "main", "-c search_path=public", T).await.unwrap();
        for sql in [
            "CREATE FUNCTION who() RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$ BEGIN \
                IF current_user NOT IN ('migration', 'oxarium_reader') THEN RAISE EXCEPTION 'read by %', current_user; \
                END IF; RETURN true; END $$",
            "REVOKE ALL ON FUNCTION who() FROM PUBLIC",
            "CREATE TABLE \"Odd name\" AS SELECT generate_series(1, 9000) AS x",
            "CREATE INDEX ON \"Odd name\" (x) WHERE who()",
            "CREATE TABLE hidden AS SELECT generate_series(1, 5000) AS x",
            "ALTER TABLE hidden ENABLE ROW LEVEL SECURITY; ALTER TABLE hidden FORCE ROW LEVEL SECURITY",
        ] {
            owner.query(sql, T).await.unwrap();
        }
        let mut agent = pg.agent("main").await;
        let by_the_agent = agent.query("SELECT count(*) FROM public.\"Odd name\"", T).await;
        assert_eq!(by_the_agent.err().and_then(|e| e.code().map(str::to_owned)).as_deref(), Some("P0001"));

        // Twice: an agent that restarts meanwhile does it again.
        for _ in 0..2 {
            let report = checked(&pg).await;
            let rows: Vec<_> = report.rows.iter().take(2).map(|t| (t.table.as_str(), t.rows)).collect();
            assert_eq!(rows, [("public.Odd name", 9000), ("public.hidden", 5000)]);
            assert_eq!(report.checksum_failures, Some(0));
            assert!(report.tables >= Some(2) && report.size_bytes > Some(1_000_000), "{report:?}");
        }
        let rights = "SELECT format('%s %s %s', rolsuper, has_table_privilege(oid, 'pg_authid', 'SELECT'), \
             (SELECT count(*) FROM pg_auth_members m WHERE m.member = r.oid)) FROM pg_roles r WHERE rolname = 'oxarium_reader'";
        assert_eq!(agent.query_one(rights, T).await.unwrap().as_deref(), Some("f f 0"));
    }
}
