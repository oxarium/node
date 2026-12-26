//! `oxarium-node disks`: one backup, one restore or one check, as a program of its own. The agent runs
//! it in a container that has the app's disks and nothing else of the server.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use serde_json::{Value, json};

use super::backup::{self, App};
use super::bucket::{Bucket, Limits};
use super::dump::Stream;
use super::list::{DISK, POSTGRES};
use super::order::{Backup, Order, Outcome, Places, Reply, Say, Work};
use super::pace::{Pace, Phase, Progress};
use super::restore::{self, Restored, Server};
use super::set::Set;
use super::summary::{Summary, TreeSummary};
use super::{Database, Disk, Error, clean};

/// In a second: from the disks while the app runs, and to or from the storage, when nobody waits.
const DISKS: u64 = 64 << 20;
const STORAGE: u64 = 32 << 20;
/// How long the agent may be away: it restarts when it is updated.
const AWAY: Duration = Duration::from_secs(600);
/// How long it takes for an answer at most. It may have to end the app first. An agent that goes away
/// is noticed at once.
const ANSWER: Duration = Duration::from_secs(900);
/// How long it may take until somebody reads what goes into a pipe.
const READS: Duration = Duration::from_secs(30);
/// So many bytes of a result are for the backups of the set that the control plane hears of, the newest
/// ones.
const TOLD: usize = 128 << 10;

/// Reads the order, does it, and writes what came of it.
pub fn main() -> ExitCode {
    let outcome = match Order::read(io::stdin().lock()) {
        Ok((order, places)) => match run(&order, &places) {
            Ok(result) => Outcome::Done(result),
            Err(e) => Outcome::Failed(format!("{}: {e}", e.code())),
        },
        Err(e) => Outcome::Failed(format!("invalid_operation: {e}")),
    };
    let failed = matches!(outcome, Outcome::Failed(_));
    let written = serde_json::to_string(&outcome).map_err(io::Error::from).and_then(|text| {
        let mut to = io::stdout().lock();
        writeln!(to, "{text}")?;
        to.flush()
    });
    if failed || written.is_err() { ExitCode::FAILURE } else { ExitCode::SUCCESS }
}

fn run(order: &Order, places: &Places) -> Result<Value, Error> {
    let key = order.key().map_err(|e| Error::disk("the key", e))?;
    let limits = match order.work {
        Work::Backup(_) => Limits { sent: Some(STORAGE), received: None },
        // Somebody waits for it.
        Work::Restore(_) => Limits::default(),
        Work::Check(_) => Limits { sent: None, received: Some(STORAGE) },
    };
    let bucket = Bucket::new(&order.storage, limits).map_err(|e| Error::store("its address", e))?;
    let set = Set { store: &bucket, key: &key };
    let disk = |(disk, path): (&super::order::Volume, &PathBuf)| Disk {
        name: disk.name.clone(),
        volume_id: disk.volume_id.clone(),
        path: path.clone(),
    };
    let disks: Vec<Disk> = order.disks.iter().zip(&places.disks).map(disk).collect();
    let database = |of: &super::order::Database| Database { name: of.name.clone(), database: of.database.clone() };
    let databases: Vec<Database> = order.databases.iter().map(database).collect();
    let mut agent = Agent::new(order, places);
    let progress = &Progress::default();
    std::thread::scope(|scope| {
        let (_running, ended) = channel::<()>();
        scope.spawn(move || tell(&places.agent, progress, &ended));
        match &order.work {
            Work::Backup(backup) => back_up(backup, &set, (&disks, &databases), &mut agent, places, progress),
            Work::Restore(id) => {
                let to = restore::To { disks: &disks, databases: &databases, server: &mut agent };
                let Restored { summary, left_out } =
                    restore::run(&set, *id, to, &places.work, places.reserve_bytes, progress)?;
                let is_back = |tree: &&TreeSummary| match tree.kind.as_str() {
                    DISK => disks.iter().any(|disk| disk.name == tree.name),
                    POSTGRES => databases.iter().any(|of| of.name == tree.name),
                    _ => false,
                };
                let back: Vec<&TreeSummary> = summary.trees.iter().filter(is_back).collect();
                let of = |kind: &str| names(back.iter().copied(), kind);
                Ok(json!({
                    "backup_id": summary.id, "moment": written(summary.moment),
                    "disks": of(DISK), "databases": of(POSTGRES),
                    "files": back.iter().filter(|tree| tree.kind == DISK).map(|tree| tree.files).sum::<u64>(),
                    "bytes": back.iter().map(|tree| tree.bytes).sum::<u64>(), "left_out": left_out,
                }))
            }
            Work::Check(id) => {
                let found = restore::check(&set, *id, &places.work, progress)?;
                let place = |(object, place): &(String, u64)| json!({ "object": object, "place": place });
                Ok(json!({
                    "backup_id": found.id, "blocks": found.blocks, "bytes_read": found.bytes_read,
                    "damaged": found.damaged.iter().map(place).collect::<Vec<_>>(),
                }))
            }
        }
    })
}

fn written(at: time::OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

fn names<'a>(trees: impl Iterator<Item = &'a TreeSummary>, kind: &str) -> Vec<&'a str> {
    trees.filter(|tree| tree.kind == kind).map(|tree| tree.name.as_str()).collect()
}

fn back_up(
    of: &Backup,
    set: &Set<'_>,
    (disks, databases): (&[Disk], &[Database]),
    agent: &mut Agent<'_>,
    places: &Places,
    progress: &Progress,
) -> Result<Value, Error> {
    let pace = Pace::new(DISKS);
    let order = backup::Order {
        id: of.id,
        why: &of.why,
        deployment_id: of.deployment_id.as_deref(),
        agent: crate::AGENT_VERSION,
        disks,
        databases,
        based_on: of.based_on,
        key: set.key,
        work: &places.work,
        reserve: places.reserve_bytes,
        pace: Some(&pace),
        progress,
    };
    let summary = backup::run(&order, set.store, agent)?;
    progress.begin(Phase::Deleting, 0);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let left = clean::run(set, of.keep, i64::try_from(now).unwrap_or(i64::MAX));
    let mut result = without_packs(summary);
    match left {
        Ok(left) => {
            let known = |of: &Summary| {
                let mut known = json!({
                    "id": of.id, "why": of.why, "moment": written(of.moment), "whole": of.whole,
                    "disks": names(of.trees.iter(), DISK), "bytes": of.bytes, "new_bytes": of.new_bytes,
                    "deployment_id": of.deployment_id,
                });
                let databases = names(of.trees.iter(), POSTGRES);
                if !databases.is_empty() {
                    known["databases"] = databases.into();
                }
                known
            };
            let told = newest(left.backups.iter().map(known), TOLD);
            let not_told = left.backups.len() - told.len();
            if not_told > 0 {
                result["not_told"] = not_told.into();
            }
            result["backups"] = told.into();
            result["stored_bytes"] = left.bytes.into();
        }
        Err(e) => {
            // The backup is there all the same. The next one tries it again.
            tracing::warn!(error = %e, "old backups could not be deleted");
            result["not_deleted"] = format!("{}: {e}", e.code()).into();
        }
    }
    Ok(result)
}

/// The last ones of `all` that take no more than `room` bytes together, in their order.
fn newest(all: impl DoubleEndedIterator<Item = Value>, mut room: usize) -> Vec<Value> {
    let fits = |of: &Value| {
        let left = room.checked_sub(of.to_string().len() + 1);
        room = left.unwrap_or(0);
        left.is_some()
    };
    let mut last: Vec<Value> = all.rev().take_while(fits).collect();
    last.reverse();
    last
}

fn without_packs(summary: Summary) -> Value {
    let mut value = serde_json::to_value(Summary { packs: Vec::new(), ..summary }).unwrap_or_default();
    if let Some(fields) = value.as_object_mut() {
        fields.remove("packs");
    }
    value
}

/// Says each second how far the run is, until it has ended.
fn tell(agent: &Path, progress: &Progress, ended: &Receiver<()>) {
    let (mut line, mut told) = (None, None);
    while let Err(RecvTimeoutError::Timeout) = ended.recv_timeout(Duration::from_secs(1)) {
        let point = progress.point();
        if told == Some(point) {
            continue;
        }
        let say = |to: &mut UnixStream| say(to, &Say::Progress(point));
        // The agent may be away: it will hear the next one.
        line = line.or_else(|| connect(agent).ok()).and_then(|mut to| say(&mut to).ok().map(|()| to));
        told = line.is_some().then_some(point);
    }
}

fn connect(agent: &Path) -> io::Result<UnixStream> {
    let line = UnixStream::connect(agent)?;
    line.set_read_timeout(Some(ANSWER))?;
    line.set_write_timeout(Some(ANSWER))?;
    Ok(line)
}

fn say(to: &mut UnixStream, what: &Say) -> io::Result<()> {
    let mut line = serde_json::to_vec(what)?;
    line.push(b'\n');
    to.write_all(&line)
}

/// The agent, who can stop the app for a moment, and gets to its databases.
struct Agent<'a> {
    socket: &'a Path,
    /// The app ends for its backup.
    ends: bool,
    /// The named pipes of the databases.
    pipes: Vec<(&'a str, &'a Path)>,
    line: Option<BufReader<UnixStream>>,
}

impl<'a> Agent<'a> {
    fn new(order: &'a Order, places: &'a Places) -> Self {
        let ends = matches!(&order.work, Work::Backup(backup) if backup.stop_app);
        let pipes = order.databases.iter().zip(&places.databases);
        let pipes = pipes.map(|(of, pipe)| (of.name.as_str(), pipe.as_path())).collect();
        Self { socket: &places.agent, ends, pipes, line: None }
    }

    fn pipe(&self, name: &str) -> Result<&'a Path, Error> {
        let pipe = self.pipes.iter().find(|(of, _)| *of == name);
        pipe.map(|(_, pipe)| *pipe).ok_or_else(|| Error::database(name, "it has no pipe"))
    }

    fn ask(&mut self, what: &Say) -> io::Result<Reply> {
        let mut line = match self.line.take() {
            Some(line) => line,
            None => BufReader::new(connect(self.socket)?),
        };
        say(line.get_mut(), what)?;
        let mut answer = String::new();
        if line.read_line(&mut answer)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.line = Some(line);
        Ok(serde_json::from_str(&answer)?)
    }

    /// Asks until somebody knows. The agent may be away for a while, and the next one knows as well.
    fn insist(&mut self, what: &Say) -> io::Result<Reply> {
        let mut since = Instant::now();
        loop {
            match self.ask(what) {
                Ok(Reply { failed: Some(failed), .. }) => return Err(Error::database(&failed.name, failed.why).into()),
                Ok(Reply { not_yet: true, .. }) => since = Instant::now(),
                Ok(reply) => return Ok(reply),
                Err(e) if since.elapsed() > AWAY => return Err(e),
                Err(e) => {
                    tracing::debug!(error = %e, "the agent is away");
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }

    /// Asks for something that nobody begins twice: when the answer is lost, so is the database.
    fn begin(&mut self, name: &str, what: &Say) -> Result<Reply, Error> {
        let reply = self.ask(what).map_err(|e| Error::database(name, format_args!("the agent went away: {e}")))?;
        match reply.failed {
            Some(failed) => Err(Error::database(&failed.name, failed.why)),
            None => Ok(reply),
        }
    }
}

/// Opens a named pipe without waiting for its other end. From then on whoever reads or writes waits.
fn open_pipe(path: &Path, write: bool) -> io::Result<File> {
    let pipe = File::options().read(!write).write(write).custom_flags(OFlag::O_NONBLOCK.bits()).open(path)?;
    fcntl(&pipe, FcntlArg::F_SETFL(OFlag::empty()))?;
    Ok(pipe)
}

impl App for Agent<'_> {
    fn ends(&self) -> bool {
        self.ends
    }

    fn stand_still(&mut self) -> io::Result<Instant> {
        self.insist(&Say::StandStill).map(|reply| Instant::now() + Duration::from_millis(reply.for_ms))
    }

    fn go_on(&mut self) -> io::Result<bool> {
        // An agent that went away has let the app go on when it came back.
        Ok(self.ask(&Say::GoOn).is_ok_and(|reply| reply.stood_still))
    }

    fn dump(&mut self, name: &str) -> Result<Stream, Error> {
        // Before it is asked for: whoever writes waits for somebody who reads, but not for long.
        let content = open_pipe(self.pipe(name)?, false).map_err(|e| Error::database(name, e))?;
        // Until somebody writes, a pipe looks as if it were at its end. After the answer somebody does.
        let reply = self.begin(name, &Say::Dump { name: name.to_owned() })?;
        let about = reply.about.unwrap_or_default();
        let about = serde_json::from_value(about).map_err(|e| Error::database(name, e))?;
        Ok(Stream { about, content: Box::new(content) })
    }

    fn dumped(&mut self, name: &str) -> Result<(), Error> {
        self.insist(&Say::Dumped { name: name.to_owned() }).map(|_| ()).map_err(|e| Error::disk("a database", e))
    }
}

impl Server for Agent<'_> {
    fn fill(&mut self, name: &str, was: &str, about: &[u8]) -> Result<Box<dyn Write>, Error> {
        let pipe = self.pipe(name)?;
        let about = serde_json::from_slice(about).map_err(|e| Error::database(name, e))?;
        self.begin(name, &Say::Fill { name: name.to_owned(), was: was.to_owned(), about })?;
        let since = Instant::now();
        loop {
            match open_pipe(pipe, true) {
                Ok(pipe) => return Ok(Box::new(pipe)),
                // Nobody reads there yet.
                Err(e) if e.raw_os_error() == Some(Errno::ENXIO as i32) && since.elapsed() < READS => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(Error::database(name, e)),
            }
        }
    }

    fn filled(&mut self, name: &str) -> Result<(), Error> {
        self.insist(&Say::Filled { name: name.to_owned() }).map(|_| ()).map_err(|e| Error::disk("a database", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_newest_backups_are_told_of_as_far_as_there_is_room() {
        let all = || (10..15).map(Value::from);
        assert_eq!(newest(all(), 100), all().collect::<Vec<_>>());
        // Two bytes each, and one between them.
        assert_eq!(newest(all(), 8), [13, 14]);
        assert_eq!(newest(all(), 2), [0; 0]);
        // Never one that is older than one that did not fit.
        let long = Value::from("a".repeat(50));
        assert_eq!(newest([Value::from(1), long, Value::from(3)].into_iter(), 40), [3]);
    }
}
