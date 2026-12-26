//! `oxarium-node disks`: one backup, one restore or one check, as a program of its own. The agent runs
//! it in a container that has the app's disks and nothing else of the server.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use super::backup::{self, App};
use super::bucket::{Bucket, Limits};
use super::list::DISK;
use super::order::{Backup, Order, Outcome, Places, Reply, Say, Work};
use super::pace::{Pace, Phase, Progress};
use super::restore::{self, Restored};
use super::set::Set;
use super::summary::{Summary, TreeSummary};
use super::{Disk, Error, clean};

/// In a second: from the disks while the app runs, and to or from the storage, when nobody waits.
const DISKS: u64 = 64 << 20;
const STORAGE: u64 = 32 << 20;
/// How long the agent may be away: it restarts when it is updated.
const AWAY: Duration = Duration::from_secs(600);
/// How long it takes for an answer at most. It may have to end the app first. An agent that goes away
/// is noticed at once.
const ANSWER: Duration = Duration::from_secs(900);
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
    let disk = |(disk, path): (&super::order::Volume, &std::path::PathBuf)| Disk {
        name: disk.name.clone(),
        volume_id: disk.volume_id.clone(),
        path: path.clone(),
    };
    let disks: Vec<Disk> = order.disks.iter().zip(&places.disks).map(disk).collect();
    let progress = &Progress::default();
    std::thread::scope(|scope| {
        let (_running, ended) = channel::<()>();
        scope.spawn(move || tell(&places.agent, progress, &ended));
        match &order.work {
            Work::Backup(backup) => back_up(backup, &set, &disks, places, progress),
            Work::Restore(id) => {
                let Restored { summary, left_out } =
                    restore::run(&set, *id, &disks, &places.work, places.reserve_bytes, progress)?;
                let back = |tree: &&TreeSummary| tree.kind == DISK && disks.iter().any(|disk| disk.name == tree.name);
                let back: Vec<_> = summary.trees.iter().filter(back).collect();
                Ok(json!({
                    "backup_id": summary.id, "moment": written(summary.moment),
                    "disks": back.iter().map(|tree| tree.name.as_str()).collect::<Vec<_>>(),
                    "files": back.iter().map(|tree| tree.files).sum::<u64>(),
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

fn back_up(of: &Backup, set: &Set<'_>, disks: &[Disk], places: &Places, progress: &Progress) -> Result<Value, Error> {
    let pace = Pace::new(DISKS);
    let order = backup::Order {
        id: of.id,
        why: &of.why,
        deployment_id: of.deployment_id.as_deref(),
        agent: crate::AGENT_VERSION,
        disks,
        based_on: of.based_on,
        key: set.key,
        work: &places.work,
        reserve: places.reserve_bytes,
        pace: Some(&pace),
        progress,
    };
    let summary = backup::run(&order, set.store, &mut Agent::new(&places.agent, of.stop_app))?;
    progress.begin(Phase::Deleting, 0);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let left = clean::run(set, of.keep, i64::try_from(now).unwrap_or(i64::MAX));
    let mut result = without_packs(summary);
    match left {
        Ok(left) => {
            let known = |of: &Summary| {
                let disks = of.trees.iter().filter(|tree| tree.kind == DISK).map(|tree| tree.name.as_str());
                json!({
                    "id": of.id, "why": of.why, "moment": written(of.moment), "whole": of.whole,
                    "disks": disks.collect::<Vec<_>>(), "bytes": of.bytes, "new_bytes": of.new_bytes,
                    "deployment_id": of.deployment_id,
                })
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

/// The agent, who can stop the app for a moment.
struct Agent<'a> {
    socket: &'a Path,
    /// The app ends for its backup.
    ends: bool,
    line: Option<BufReader<UnixStream>>,
}

impl<'a> Agent<'a> {
    fn new(socket: &'a Path, ends: bool) -> Self {
        Self { socket, ends, line: None }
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
}

impl App for Agent<'_> {
    fn ends(&self) -> bool {
        self.ends
    }

    fn stand_still(&mut self) -> io::Result<Instant> {
        let since = Instant::now();
        loop {
            match self.ask(&Say::StandStill) {
                Ok(reply) => return Ok(Instant::now() + Duration::from_millis(reply.for_ms)),
                Err(e) if since.elapsed() > AWAY => return Err(e),
                Err(e) => tracing::debug!(error = %e, "the agent is away"),
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    fn go_on(&mut self) -> io::Result<bool> {
        // An agent that went away has let the app go on when it came back.
        Ok(self.ask(&Say::GoOn).is_ok_and(|reply| reply.stood_still))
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
