//! Changes of tables for Realtime (`docs/data-api.md` section 10): the part that is in the project's
//! database.

/// The publication whose tables are listened to. Migrations name it as they do at Supabase, also
/// where nobody listens yet, so it is there as soon as the Data API is on. It is the project's.
pub const PUBLICATION: &str = "DO $do$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_publication WHERE pubname = 'supabase_realtime') THEN
        CREATE PUBLICATION supabase_realtime;
        ALTER PUBLICATION supabase_realtime OWNER TO migration;
    END IF;
END $do$;
";
