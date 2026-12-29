//! Whether a project takes its PostgreSQL only with TLS, as code does that was written for a database somewhere on the
//! internet. Between an app and the database of its server there is none, but the router has a port that offers it, for
//! those (contract, "The DB router"). What only prefers TLS is not meant: it goes on without, and is faster.
//!
//! Saying it too often costs little: that port serves whoever does not ask for TLS as well.

/// What the settings of the drivers look like without quotes, spaces and capitals.
const SAID: [&str; 13] = [
    "sslmode=require",
    "sslmode=no-verify",
    "sslmode:require",
    "sslmode=>require",
    // What counts as long as nobody has set the variable: `env('DB_SSLMODE', 'require')`.
    "sslmode,require",
    "sslmode||require",
    "sslmode??require",
    "sslmode){require",
    // `PgSslMode::Require`, `SslMode.Require`.
    "sslmode::require",
    "sslmode.require",
    // Django's `dj_database_url`.
    "ssl_require=true",
    // A context that takes any certificate.
    "cert_none",
    "insecureskipverify:true",
];

/// How far a setting is read.
const MAX_VALUE: usize = 300;

pub fn insists(code: &str) -> bool {
    let is_note = |line: &str| ["//", "#", "/*", "*", "--"].iter().any(|sign| line.trim_start().starts_with(sign));
    let kept = |c: &char| !c.is_whitespace() && !matches!(c, '"' | '\'' | '`');
    let lines = code.lines().filter(|line| !is_note(line));
    let code: String = lines.flat_map(str::chars).filter(kept).map(|c| c.to_ascii_lowercase()).collect();
    SAID.iter().any(|said| code.contains(said))
        || (code.contains("ssl") && code.contains("rejectunauthorized:false"))
        || code.match_indices("ssl").any(|(at, word)| {
            let is_whole = !code[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_');
            is_whole && code[at + word.len()..].strip_prefix([':', '=']).is_some_and(|after| is_on(value(after)))
        })
}

/// `true`, `'require'`, `process.env.DB_SSL !== 'false'`, `inProduction ? true : false`.
fn is_on(value: &str) -> bool {
    !value.starts_with('=') && ["true", "require", "!==false", "!=false"].iter().any(|word| value.contains(word))
}

/// As far as it goes: up to the comma, the semicolon or the bracket that ends it.
fn value(code: &str) -> &str {
    let mut open = 0;
    let end = code.char_indices().take(MAX_VALUE).find(|(_, c)| match c {
        '{' | '(' | '[' => {
            open += 1;
            false
        }
        '}' | ')' | ']' => {
            open -= 1;
            open < 0
        }
        ',' | ';' => open == 0,
        _ => false,
    });
    let end = end.or_else(|| code.char_indices().nth(MAX_VALUE));
    &code[..end.map_or(code.len(), |(at, _)| at)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_that_insists() {
        for code in [
            // node-postgres, TypeORM, Knex.
            "new Pool({ connectionString: url, ssl: { rejectUnauthorized: false } })",
            "const ssl =\n  process.env.NODE_ENV === \"production\"\n    ? { rejectUnauthorized: false }\n    : false;\nnew Pool({ ssl })",
            "new DataSource({ type: 'postgres', url, ssl: true, entities: [User] })",
            "ssl: process.env.DB_SSL !== 'false',",
            // Sequelize.
            "dialectOptions: {\n  ssl: {\n    require: true,\n    rejectUnauthorized: false,\n  },\n}",
            // postgres.js, asyncpg.
            "postgres(process.env.DATABASE_URL!, { ssl: 'require' })",
            "await asyncpg.create_pool(dsn, ssl=\"require\")",
            "create_async_engine(url + '?ssl=require')",
            // SQLAlchemy, Django.
            "create_engine(URL, connect_args={\"sslmode\": \"require\"})",
            "DATABASES = {'default': dj_database_url.config(conn_max_age=600, ssl_require=True)}",
            "ctx.verify_mode = ssl.CERT_NONE",
            // Go.
            "dsn := fmt.Sprintf(\"host=%s user=%s password=%s sslmode=require\", host, user, password)",
            "config.TLSConfig = &tls.Config{InsecureSkipVerify: true}",
            // Rust, Rails, Laravel, Doctrine.
            "PgConnectOptions::from_str(&url)?.ssl_mode(PgSslMode::Require)",
            "production:\n  adapter: postgresql\n  sslmode: require\n",
            "sslmode: <%= ENV.fetch(\"DB_SSLMODE\") { \"require\" } %>",
            "'sslmode' => env('DB_SSLMODE', 'require'),",
            "\"Host=db;Username=me;SSL Mode=Require;Trust Server Certificate=true\"",
        ] {
            assert!(insists(code), "{code}");
        }
    }

    #[test]
    fn code_that_goes_without() {
        for code in [
            "new Pool({ connectionString: process.env.DATABASE_URL })",
            "new Pool({ connectionString: url, ssl: false })",
            "new Pool({ host, ssl: undefined, keepAlive: true })",
            "postgres(url, { ssl: 'prefer', prepare: true })",
            "// new Pool({ ssl: { rejectUnauthorized: false } })\nnew Pool({ connectionString: url })",
            "  # ssl: true,\n  url: database_url,",
            "'sslmode' => env('DB_SSLMODE', 'prefer'),",
            "sslmode=disable",
            "create_engine(URL, pool_pre_ping=True)",
            "transport({ host, secure: true, tls: { rejectUnauthorized: false } })",
            "const useSsl: boolean = false; const wssl = true",
            "",
        ] {
            assert!(!insists(code), "{code}");
        }
    }

    #[test]
    fn a_setting_that_never_ends() {
        assert!(!insists(&format!("ssl: {{{}", "a: { ".repeat(5_000))));
        assert!(!insists(&format!("ssl: {} true", "é".repeat(MAX_VALUE + 1))));
    }
}
