//! A PostgreSQL 18 in the place of a database's container: those of [`super::common::FakeRuntime`] run
//! nothing. It needs root, because a volume belongs to the image's user.

use std::os::unix::fs::{DirBuilderExt as _, chown};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime};

/// The user of the image, who owns what is in a volume.
const PG_UID: u32 = 999;
const STARTS: Duration = Duration::from_secs(20);

pub struct Cluster {
    child: Child,
    bin: PathBuf,
    socket_dir: PathBuf,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[allow(clippy::unwrap_used)]
impl Cluster {
    /// One that lets everybody in, with its socket in `volume`.
    pub fn start(tmp: &Path, volume: &Path) -> Self {
        let bin = PathBuf::from(std::env::var_os("OXA_TEST_PG_BIN").unwrap());
        let data = tmp.join("cluster");
        // `initdb` looks up its user, the server does not.
        let mut initdb = Command::new("runuser");
        initdb.current_dir("/").args(["-u", "postgres", "--"]).arg(bin.join("initdb"));
        initdb.args(["-U", "postgres", "--auth=trust", "--no-sync", "-E", "UTF8", "--locale=C", "-D"]).arg(&data);
        assert!(initdb.stdout(Stdio::null()).status().unwrap().success());
        assert!(
            Command::new("chown").arg("-R").arg(format!("{PG_UID}:{PG_UID}")).arg(&data).status().unwrap().success()
        );
        for dir in ["", "pg", "pg/data", "pg/run", "pg/state"] {
            let dir = volume.join(dir);
            std::fs::DirBuilder::new().recursive(true).mode(0o755).create(&dir).unwrap();
            chown(&dir, Some(PG_UID), Some(PG_UID)).unwrap();
        }
        let socket_dir = volume.join("pg/run");
        let mut server = Command::new(bin.join("postgres"));
        server.arg("-D").arg(&data).arg("-k").arg(&socket_dir).args(["-c", "listen_addresses=", "-c", "fsync=off"]);
        let child = server
            .current_dir("/")
            .uid(PG_UID)
            .gid(PG_UID)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let server = Self { child, bin, socket_dir };
        let began = SystemTime::now();
        while server.ask("template1", "SELECT 1") != "1" {
            assert!(began.elapsed().unwrap() < STARTS, "the server does not answer");
            std::thread::sleep(Duration::from_millis(100));
        }
        server
    }

    /// Leaves the marks in `volume` that the image's entry script and the server leave there.
    pub fn is_ready(&self, volume: &Path) {
        std::fs::write(volume.join("pg/state/initialized"), "").unwrap();
        let pid_file = std::fs::File::create(volume.join("pg/data/postmaster.pid")).unwrap();
        std::io::Write::write_all(&mut &pid_file, b"1\n\n\n\n\n\n\nready\n").unwrap();
        pid_file.set_modified(SystemTime::now() + Duration::from_secs(3600)).unwrap();
    }

    pub fn ask(&self, database: &str, sql: &str) -> String {
        let mut psql = Command::new(self.bin.join("psql"));
        psql.arg("-h").arg(&self.socket_dir).args(["-U", "postgres", "-d", database, "-XAtqc", sql]);
        String::from_utf8(psql.stderr(Stdio::null()).output().unwrap().stdout).unwrap().trim().to_owned()
    }
}
