//! Messages from the database and private channels for Realtime (`docs/data-api.md` section 10): the
//! part that is in the project's database. `messages.sql` says how it works.
//!
//! It is there as soon as the Data API is on, and in a transaction of its own: what fails here leaves
//! the API as it is.

use super::changes::begin;

/// Sets it up, or converges it again (every start, every change of the spec). Run on `main`, and only
/// where [`OURS`] holds.
pub const ON: &str = concat!(begin!(), include_str!("messages.sql"), "COMMIT;\n");

/// Whether the schema `realtime` is the platform's, or not there yet. One that the project has made is
/// left alone.
pub const OURS: &str = "SELECT NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace \
     WHERE nspname = 'realtime' AND nspowner <> 'postgres'::pg_catalog.regrole)";

/// The report's error where it is the project's and Realtime is on.
pub const TAKEN: &str = "A schema named realtime exists that the project owns; rename it to use private channels \
                         and to send messages from the database.";

/// The report's error for a failure of [`ON`]: one sentence without values.
pub fn failure_sentence(sqlstate: Option<&str>) -> String {
    match sqlstate {
        Some("55P03") => "Realtime waits for its table of messages, which is being changed; private channels and \
                          messages from the database may not work yet."
            .into(),
        Some(code) if code.len() == 5 && code.bytes().all(|b| b.is_ascii_alphanumeric()) => format!(
            "Realtime could not be set up in this database (SQLSTATE {code}); private channels and messages from \
             the database may not work."
        ),
        _ => "Realtime could not be set up in this database; private channels and messages from the database may \
              not work."
            .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Those with a real server are in `data_api/tests/server/messages.rs`.
    #[test]
    fn what_has_the_rights_of_another_role_has_a_fixed_search_path() {
        let mut seen = 0;
        for f in ON.split("CREATE OR REPLACE FUNCTION ").skip(1) {
            let head = f.split(" AS $f$").next().unwrap_or_default();
            if head.contains("SECURITY DEFINER") {
                assert!(head.contains("SECURITY DEFINER SET search_path = pg_catalog, pg_temp"), "{head}");
                seen += 1;
            }
        }
        assert_eq!(seen, 4);
        assert!(ON.starts_with("BEGIN;\n") && ON.ends_with("COMMIT;\n"));
    }

    #[test]
    fn a_failure_says_nothing_of_the_projects() {
        assert!(failure_sentence(Some("55P03")).contains("being changed"));
        assert!(failure_sentence(Some("42501")).contains("SQLSTATE 42501"));
        assert!(!failure_sentence(Some("x'); DROP")).contains("DROP"));
        assert!(
            TAKEN.len() < 300 && [None, Some("55P03"), Some("42501")].iter().all(|c| failure_sentence(*c).len() < 300)
        );
    }
}
