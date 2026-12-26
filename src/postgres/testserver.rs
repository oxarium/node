//! A throwaway PostgreSQL 18 for the tests. `OXA_TEST_PG_BIN` names the directory of its programs
//! (CI's `test` job installs them). Without it the tests that need a server pass without running,
//! unless `OXA_TEST_PG_REQUIRED` is set.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use super::spec::PostgresSpec;
use super::sql;
use super::wire::PgConn;

const TIMEOUT: Duration = Duration::from_secs(60);

pub struct Cluster {
    child: Child,
    bin: PathBuf,
    port: u16,
    dir: tempfile::TempDir,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Cluster {
    /// A fresh cluster with these settings (`name=value`). Everybody gets in through the socket.
    /// With `hba` the server listens on 127.0.0.1 too, and lets in there whom the file lets in.
    pub fn start(settings: &[&str], hba: Option<&str>) -> Option<Self> {
        let Some(bin) = std::env::var_os("OXA_TEST_PG_BIN") else {
            assert!(std::env::var_os("OXA_TEST_PG_REQUIRED").is_none(), "OXA_TEST_PG_BIN is not set");
            eprintln!("OXA_TEST_PG_BIN is not set: skipped");
            return None;
        };
        let bin = PathBuf::from(bin);
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let status = Command::new(bin.join("initdb"))
            .args(["-U", "postgres", "--auth=trust", "--no-sync", "-E", "UTF8", "--locale=C", "-D"])
            .arg(&data)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let mut port = 5432;
        let mut server = Command::new(bin.join("postgres"));
        server.arg("-D").arg(&data).arg("-k").arg(dir.path()).args(["-c", "fsync=off"]);
        match hba {
            Some(hba) => {
                let file = dir.path().join("pg_hba.conf");
                std::fs::write(&file, format!("local all all trust\n{hba}")).unwrap();
                port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
                server.arg("-c").arg(format!("hba_file={}", file.display()));
                server.args(["-c", "listen_addresses=127.0.0.1", "-c", &format!("port={port}")]);
            }
            None => {
                server.args(["-c", "listen_addresses="]);
            }
        }
        for setting in settings {
            server.args(["-c", setting]);
        }
        let log = std::fs::File::create(dir.path().join("server.log")).unwrap();
        let child = server.stdout(Stdio::null()).stderr(log).spawn().unwrap();
        Some(Self { child, bin, port, dir })
    }

    pub fn socket(&self) -> PathBuf {
        self.dir.path().join(format!(".s.PGSQL.{}", self.port))
    }

    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// The superuser's session as the agent opens it, once the server has started.
    pub async fn agent(&self, database: &str) -> PgConn {
        for _ in 0..300 {
            match PgConn::connect(&self.socket(), "postgres", database, TIMEOUT).await {
                Ok(c) => return c,
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        let log = std::fs::read_to_string(self.dir().join("server.log")).unwrap_or_default();
        panic!("the test server did not start: {log}");
    }

    /// The agent's base scripts (roles, `main`) for `spec`.
    pub async fn bootstrap(&self, spec: &PostgresSpec) {
        let mut admin = self.agent(sql::ADMIN_DB).await;
        admin.query(&sql::roles(spec), TIMEOUT).await.unwrap();
        if admin.query_one(sql::MAIN_EXISTS, TIMEOUT).await.unwrap().as_deref() == Some("0") {
            let postgres = admin.query_one(sql::POSTGRES_EXISTS, TIMEOUT).await.unwrap();
            admin.query(sql::make_main(postgres.as_deref() == Some("1")), TIMEOUT).await.unwrap();
        }
        admin.close().await;
        self.agent("main").await.query(&sql::main(spec), TIMEOUT).await.unwrap();
    }

    /// What `psql` says to `sql` from 127.0.0.1, with a password.
    pub fn over_tcp(&self, user: &str, password: &str, database: &str, sql: &str) -> Output {
        Command::new(self.bin.join("psql"))
            .args(["-h", "127.0.0.1", "-p", &self.port.to_string(), "-U", user, "-d", database, "-XAtw", "-c", sql])
            .env("PGPASSWORD", password)
            .output()
            .unwrap()
    }
}
