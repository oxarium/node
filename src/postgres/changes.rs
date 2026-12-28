//! Changes of tables for Realtime (`docs/data-api.md` section 10): the part that is in the project's
//! database. `changes.sql` says how it works.
//!
//! It is converged after the Data API and in a transaction of its own. A trigger needs a lock that
//! waits for whoever writes to its table: what cannot be had soon is tried again later, and the API
//! serves meanwhile.

/// The publication whose tables are listened to. Migrations name it as they do at Supabase, also
/// where nobody listens yet, so it is there as soon as the Data API is on. It is the project's.
pub const PUBLICATION: &str = "DO $do$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_publication WHERE pubname = 'supabase_realtime') THEN
        CREATE PUBLICATION supabase_realtime;
        ALTER PUBLICATION supabase_realtime OWNER TO migration;
    END IF;
END $do$;
";

/// The first lines of these scripts. The time is shorter than the one after which Postgres looks for a
/// deadlock: of two that wait for each other, this one gives up, and never a statement of the project's.
macro_rules! begin {
    () => {
        "BEGIN;\nSET LOCAL event_triggers = off;\nSET LOCAL lock_timeout = '900ms';\n"
    };
}
pub(super) use begin;

/// Switches it on, or converges it again (every start, every change of the spec). Run on `main`.
pub const ON: &str = concat!(begin!(), include_str!("changes.sql"), "COMMIT;\n");

/// Switches it off, all or nothing: as long as a trigger is left, its function follows the table's
/// key. Run on `main`. It does nothing where it has never been on.
pub const OFF: &str = concat!(
    begin!(),
    "DROP EVENT TRIGGER IF EXISTS oxarium_data_api_realtime;
DO $do$ BEGIN
    IF pg_catalog.to_regprocedure('_platform.changes_sync(boolean)') IS NOT NULL THEN
        PERFORM _platform.changes_sync(false);
    END IF;
END $do$;
COMMIT;
"
);

/// The report's error for a failure of [`ON`]: one sentence without values.
pub fn failure_sentence(sqlstate: Option<&str>) -> String {
    match sqlstate {
        Some("55P03") => {
            "Realtime waits for a table that is being written to; it sends no changes of tables yet.".into()
        }
        Some(code) if code.len() == 5 && code.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            format!("Realtime could not be set up in this database (SQLSTATE {code}); it sends no changes of tables.")
        }
        _ => "Realtime could not be set up in this database; it sends no changes of tables.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Those with a real server are in `data_api/tests/server/realtime.rs`.
    #[test]
    fn every_function_has_a_fixed_search_path() {
        let mut seen = 0;
        for f in ON.split("CREATE OR REPLACE FUNCTION _platform.changes_").skip(1) {
            let head = f.split(" AS $f$").next().unwrap_or_default();
            assert!(head.contains("SECURITY DEFINER SET search_path = pg_catalog, pg_temp"), "{head}");
            seen += 1;
        }
        assert_eq!(seen, 9);
        assert!(ON.starts_with("BEGIN;\n") && ON.ends_with("COMMIT;\n") && OFF.ends_with("COMMIT;\n"));
    }

    #[test]
    fn a_failure_says_nothing_of_the_projects() {
        assert!(failure_sentence(Some("55P03")).contains("being written to"));
        assert!(failure_sentence(Some("42501")).contains("SQLSTATE 42501"));
        assert!(!failure_sentence(Some("x'); DROP")).contains("DROP"));
    }
}
