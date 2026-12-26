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

use super::apps::connect_to;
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
    let _ = writeln!(out, "ALTER ROLE {READER} NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS;");
    out
}

/// A table to count.
struct Table {
    database: String,
    /// Quoted by the server, as `table` and `owner`.
    schema: String,
    table: String,
    /// `None`: a superuser's.
    owner: Option<String>,
    /// For the report: `schema.table`, with the database before it when that is an app's.
    name: String,
    bytes: u64,
}

/// Fills `report`; an error ends the checks (the verification failed).
pub(super) async fn check(socket: &Path, report: &mut VerificationReport) -> Result<(), String> {
    let mut agent = PgConn::connect(socket, "postgres", "main", CONNECT_TIMEOUT)
        .await
        .map_err(|e| format!("cannot connect to the restored database main: {e}"))?;
    let result = check_all(&mut agent, socket, report).await;
    agent.close().await;
    result
}

fn number(cell: Option<String>) -> Option<u64> {
    cell.and_then(|v| v.parse().ok())
}

async fn check_all(agent: &mut PgConn, socket: &Path, report: &mut VerificationReport) -> Result<(), String> {
    let databases = agent.query(sql::VERIFY_DATABASES, SQL_TIMEOUT).await.map_err(|e| format!("databases: {e}"))?;
    let mut largest = Vec::new();
    for database in databases.into_iter().filter_map(|row| row.into_iter().next().flatten()) {
        let mut there =
            connect_to(socket, &database).await.map_err(|e| format!("cannot connect to {database}: {e}"))?;
        let found = look(&mut there, &database, report).await;
        there.close().await;
        largest.append(&mut found?);
    }
    largest.sort_by_key(|t| std::cmp::Reverse(t.bytes));
    largest.truncate(VERIFY_TABLES_MAX);
    if !largest.is_empty() {
        agent.query(&reader(), SQL_TIMEOUT).await.map_err(|e| format!("reader: {e}"))?;
    }
    for table in largest {
        let rows = count(socket, &table).await.map_err(|e| format!("count of {}: {e}", table.name))?;
        report.rows.push(TableRows { table: table.name, rows });
    }
    let failures = agent.query_one(sql::VERIFY_CHECKSUMS, SQL_TIMEOUT).await.map_err(|e| format!("checksums: {e}"))?;
    report.checksum_failures = number(failures);
    match report.checksum_failures {
        Some(0) => Ok(()),
        Some(n) => Err(format!("{n} data pages failed their checksum")),
        None => Err("checksum failures unreadable".into()),
    }
}

/// Adds what one database holds to `report`, and returns its largest tables.
async fn look(c: &mut PgConn, database: &str, report: &mut VerificationReport) -> Result<Vec<Table>, String> {
    c.query(sql::VERIFY_STATEMENT_TIMEOUT, SQL_TIMEOUT).await.map_err(|e| e.to_string())?;
    let tables = number(c.query_one(sql::VERIFY_TABLES, SQL_TIMEOUT).await.map_err(|e| format!("tables: {e}"))?);
    report.tables = Some(report.tables.unwrap_or(0) + tables.unwrap_or(0));
    let bytes = number(c.query_one(sql::VERIFY_SIZE, SQL_TIMEOUT).await.map_err(|e| format!("size: {e}"))?);
    report.size_bytes = Some(report.size_bytes.unwrap_or(0) + bytes.unwrap_or(0));
    let largest = c.query(sql::VERIFY_LARGEST, SQL_TIMEOUT).await.map_err(|e| format!("largest tables: {e}"))?;
    let largest = largest.into_iter().filter_map(|row| {
        let mut cells = row.into_iter();
        let mut next = || cells.next().flatten();
        let (schema, table, mut name) = (next()?, next()?, next()?);
        let (owner, bytes) = (next(), number(next()).unwrap_or(0));
        if database != "main" {
            name = format!("{database}.{name}");
        }
        truncate(&mut name, VERIFY_TABLE_NAME_MAX);
        Some(Table { database: database.to_owned(), schema, table, owner, name, bytes })
    });
    Ok(largest.collect())
}

/// Every row of one table, in a session of the [`READER`]'s own. It has the rights of the table's
/// owner for as long (an index may call a function that only the owner may), a superuser's never.
async fn count(socket: &Path, t: &Table) -> Result<u64, PgError> {
    let Table { database, schema, table, owner, .. } = t;
    let mut agent = connect_to(socket, database).await?;
    let mut grant = format!(
        "GRANT CONNECT ON DATABASE {} TO {READER};\nGRANT USAGE ON SCHEMA {schema} TO {READER};\n\
         GRANT SELECT ON TABLE {schema}.{table} TO {READER};",
        sql::ident(database)
    );
    if let Some(owner) = owner {
        let _ = write!(grant, "\nGRANT {owner} TO {READER};");
    }
    agent.query(&grant, SQL_TIMEOUT).await?;
    let mut reader = PgConn::connect_with(socket, READER, database, READER_OPTIONS, CONNECT_TIMEOUT).await?;
    let counted = reader.query_one(&format!("SELECT count(*) FROM {schema}.{table}"), SQL_TIMEOUT).await;
    reader.close().await;
    if let Some(owner) = owner {
        agent.query(&format!("REVOKE {owner} FROM {READER}"), SQL_TIMEOUT).await?;
    }
    agent.close().await;
    Ok(number(counted?).unwrap_or(0))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use time::OffsetDateTime;

    use super::*;
    use crate::postgres::spec::parse_postgres_spec;
    use crate::postgres::spec::tests::{apps_sample, sample};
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

    /// The apps' databases count as `main` does: opened, added up, and the largest tables of all read.
    #[tokio::test]
    async fn every_apps_database_is_checked() {
        let Some(pg) = Cluster::start(&[], None) else { return };
        let mut spec = apps_sample(serde_json::json!([]));
        spec["extensions"] = serde_json::json!([]);
        pg.bootstrap(&parse_postgres_spec(&spec).unwrap()).await;
        let empty = checked(&pg).await;
        let mut agent = pg.agent("template1").await;
        for (name, rows) in [("a_aaaaaaa1", 9000), ("a_bbbbbbb2", 5000)] {
            for sql in [
                format!("CREATE ROLE {name} LOGIN"),
                format!("CREATE DATABASE {name} OWNER {name} TEMPLATE template0"),
                format!("REVOKE ALL ON DATABASE {name} FROM PUBLIC"),
                format!("ALTER DATABASE {name} SET role = {name}"),
            ] {
                agent.query(&sql, T).await.unwrap();
            }
            let mut own = PgConn::connect_with(&pg.socket(), name, name, "-c search_path=public", T).await.unwrap();
            own.query(&format!("CREATE TABLE users AS SELECT generate_series(1, {rows}) AS id"), T).await.unwrap();
        }
        let report = checked(&pg).await;
        let rows: Vec<_> = report.rows.iter().take(2).map(|t| (t.table.as_str(), t.rows)).collect();
        assert_eq!(rows, [("a_aaaaaaa1.public.users", 9000), ("a_bbbbbbb2.public.users", 5000)]);
        assert_eq!(report.tables, empty.tables.map(|n| n + 2));
        assert!(report.size_bytes > empty.size_bytes.map(|b| b + 10_000_000), "{report:?}");
    }
}
