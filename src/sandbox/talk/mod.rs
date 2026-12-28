//! How the agent talks to the first process in a sandbox ([`super::inside`]): over the two pipes that are its input and its
//! output. They outlive the agent, and so does the process: the agent after this one greets it anew and goes on.
//!
//! [`piece`] is what travels in the pipes, [`wire`] many matters at once, [`words`] what is said. Whoever is root in the
//! sandbox can write into them too. So nothing that comes from there has to be true, no length is believed, and what is no
//! answer ends the talk, and with it the sandbox.

pub mod piece;
pub mod wire;
pub mod words;

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::unix::pipe;
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep_until, timeout};

use self::piece::{HEAD, Kind, Piece, Reader, put};
use self::wire::{Broken, Call, Gone, Pieces, Side, To, Wire};
use self::words::{Answer, Ask, Begin, End, Found, How, More, OLDEST, Run, Size, VERSION, Want, Why};

/// The program in a sandbox is there within milliseconds, on a server that is busy too.
const ANSWERS: Duration = Duration::from_secs(10);
/// So much of each stream of a command is kept in the sandbox.
pub const KEPT: usize = 64 * 1024;
/// So long one waits for whoever does things with files there, until something moves,
const MOVES: Duration = Duration::from_secs(60);
/// and so long all in all.
const ENDS: Duration = Duration::from_secs(600);
const PAUSE: Duration = Duration::from_millis(8);
const BURST: u32 = 64;

/// All sandboxes together say no more than [`BURST`] pieces in each [`PAUSE`], 32 MiB in a second. Whatever they write, the
/// agent has its time for everything else. Each waits its turn with every piece, so nobody waits for one that says a lot.
pub struct Pace(Mutex<(Instant, u32)>);

impl Default for Pace {
    fn default() -> Self {
        Self(Mutex::new((Instant::now(), 0)))
    }
}

impl Pace {
    async fn turn(&self) {
        let mut turn = self.0.lock().await;
        let (since, pieces) = *turn;
        if since.elapsed() >= PAUSE {
            *turn = (Instant::now(), 1);
        } else if pieces < BURST {
            turn.1 += 1;
        } else {
            sleep_until(since + PAUSE).await;
            *turn = (Instant::now(), 1);
        }
    }
}

/// The first piece of a talk, and its answer. This never changes, so that both can always say which version they speak.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Greeting {
    /// Nobody in the sandbox can guess it. By it the answer is found, whatever else is left in the pipe.
    random: [u8; 16],
    pub version: u32,
}

impl Greeting {
    fn new() -> io::Result<Self> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|e| io::Error::other(format!("no randomness: {e}")))?;
        Ok(Self { random, version: VERSION })
    }

    /// The answer of the program that speaks `version`.
    pub fn answer(self, version: u32) -> Self {
        Self { version, ..self }
    }

    pub fn bytes(self) -> [u8; 20] {
        let mut bytes = [0; 20];
        bytes[..16].copy_from_slice(&self.random);
        bytes[16..].copy_from_slice(&self.version.to_be_bytes());
        bytes
    }

    pub fn read(content: &[u8]) -> Option<Self> {
        let (random, version) = content.split_first_chunk::<16>()?;
        Some(Self { random: *random, version: u32::from_be_bytes(version.try_into().ok()?) })
    }
}

/// Why there is no talk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoTalk {
    /// Nobody has answered.
    Silent,
    /// The program in the sandbox speaks this version, and this agent does not.
    Version(u32),
}

/// A talk with the program in one sandbox.
#[derive(Clone)]
pub struct Talk {
    wire: Arc<Wire>,
    /// What the program there speaks: this agent's version, or an older one.
    pub version: u32,
}

/// What a command has written of late, and how it stands.
#[derive(Debug, PartialEq, Eq)]
pub struct Seen {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub state: State,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Running {
        /// It has written more than that.
        cut: bool,
    },
    Ended(End),
    /// It has not run, or somebody was told of its end before.
    Unknown,
}

impl Talk {
    /// Whether nobody is there any more.
    pub fn is_over(&self) -> bool {
        self.wire.is_closed()
    }

    /// Greets the program in a sandbox. What an agent before this one had asked it for, and what that one had not read of
    /// the answers, is over then. The second value says what has ended the talk. There is one only while it is polled, and
    /// when it is dropped everybody who waits for an answer hears that there will be none.
    pub async fn open(
        to: pipe::Sender,
        from: pipe::Receiver,
        pace: Arc<Pace>,
    ) -> Result<(Self, impl Future<Output = Broken> + use<>), NoTalk> {
        let greeting = Greeting::new().map_err(|_| NoTalk::Silent)?;
        let (wire, tells) = Wire::new(Side::Agent, to);
        let mut from = Reader::new(from);
        let answer = timeout(ANSWERS, greet(&wire, &mut from, greeting)).await.ok().flatten().ok_or(NoTalk::Silent)?;
        if !(OLDEST..=VERSION).contains(&answer.version) {
            return Err(NoTalk::Version(answer.version));
        }
        let hears = Closes(wire.clone());
        let talks = async move {
            // All of it, whether this was polled or not.
            let hears = hears;
            tokio::select! {
                why = hear(&hears.0, from, &pace) => why,
                why = tells => why,
            }
        };
        Ok((Self { wire, version: answer.version }, talks))
    }

    async fn ask(&self, ask: &Ask) -> Result<Call, Gone> {
        let call = self.wire.open()?;
        call.to.say(ask).await?;
        Ok(call)
    }

    /// What is only told: it is over when the other side has left.
    async fn tell(&self, ask: &Ask) -> Result<(), Gone> {
        let call = self.ask(ask).await?;
        call.left.await;
        if self.wire.is_closed() { Err(Gone) } else { Ok(()) }
    }

    /// Before anything runs in a sandbox, and once more after each greeting: then it only says how long it may live.
    /// `false`: its folder cannot be made.
    pub async fn begin(&self, begin: Begin) -> Result<bool, Gone> {
        let mut call = self.ask(&Ask::Begin(begin)).await?;
        match answer(&self.wire, &mut call.from).await? {
            Answer::Begun { folder } => Ok(folder),
            _ => Err(no_answer(&self.wire)),
        }
    }

    /// It ends by itself so long from now, also without an agent.
    pub async fn life(&self, left: Duration) -> Result<(), Gone> {
        self.tell(&Ask::Life { left_ms: u64::try_from(left.as_millis()).unwrap_or(u64::MAX) }).await
    }

    /// Starts a command, at most once for each id. `Ok(Err(…))`: it has not run, and never will. `Err`: nobody can say. One
    /// without a stream goes on when what this returns is dropped.
    pub async fn run(&self, run: Run) -> Result<Result<Stream, End>, Gone> {
        // Of an order that has not arrived as a whole nothing is done.
        let Ok(mut call) = self.ask(&Ask::Run(run)).await else { return Ok(Err(How::NotStarted.into())) };
        match answer(&self.wire, &mut call.from).await? {
            Answer::Started => Ok(Ok(Stream { wire: self.wire.clone(), call })),
            Answer::Ended(end) => Ok(Err(end)),
            _ => Err(no_answer(&self.wire)),
        }
    }

    /// Returns when a command has ended, and how. With `end` it is told to. `None`: it has not run, or somebody was told of
    /// its end before.
    pub async fn ended(&self, id: &str, end: bool) -> Result<Option<End>, Gone> {
        let mut call = self.ask(&Ask::Wait { id: id.to_owned(), end }).await?;
        match answer(&self.wire, &mut call.from).await? {
            Answer::Ended(end) => Ok(Some(end)),
            Answer::Unknown => Ok(None),
            _ => Err(no_answer(&self.wire)),
        }
    }

    /// How a command stands, and what it has written of late when nobody is in front of it.
    pub async fn look(&self, id: &str) -> Result<Seen, Gone> {
        let mut call = self.ask(&Ask::Look { id: id.to_owned() }).await?;
        let mut kept = [Vec::new(), Vec::new()];
        let state = loop {
            let piece = call.from.next().await.ok_or(Gone)?;
            let stream = match piece.kind {
                Kind::Stdout => &mut kept[0],
                Kind::Stderr => &mut kept[1],
                _ => match said(&self.wire, piece.kind, &piece.content)? {
                    Answer::Running { cut } => break State::Running { cut },
                    Answer::Ended(end) => break State::Ended(end),
                    Answer::Unknown => break State::Unknown,
                    _ => return Err(no_answer(&self.wire)),
                },
            };
            if stream.len() + piece.content.len() > KEPT {
                self.wire.wrong("more than is kept of a command");
                return Err(Gone);
            }
            stream.extend_from_slice(&piece.content);
        };
        let [stdout, stderr] = kept;
        Ok(Seen { stdout, stderr, state })
    }

    /// The end of each detached command that nobody was told of yet, from the first one on.
    pub async fn news(&self) -> Result<News, Gone> {
        Ok(News { wire: self.wire.clone(), call: self.ask(&Ask::News).await? })
    }

    /// The end of this command is known: of one that somebody has waited for nothing is kept any more.
    pub async fn told(&self, id: &str) -> Result<(), Gone> {
        self.tell(&Ask::Told { id: id.to_owned() }).await
    }

    /// Somebody who does things with files as the user of the commands does. `folder`: where paths begin.
    pub async fn files(&self, folder: Option<String>) -> Result<Files, Gone> {
        Ok(Files { call: self.ask(&Ask::Files { folder }).await?, left: 0, time: ENDS })
    }
}

struct Closes(Arc<Wire>);

impl Drop for Closes {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Greets, and passes over whatever comes before the answer.
async fn greet(wire: &Wire, from: &mut Reader<pipe::Receiver>, greeting: Greeting) -> Option<Greeting> {
    let content = greeting.bytes();
    let mut begins = Vec::new();
    put(&mut begins, 0, Kind::Hello, &content);
    begins.truncate(HEAD + greeting.random.len());
    // At the same time: the program may wait for somebody who reads before it reads on.
    let (greeted, found) = tokio::join!(wire.greet(&content), from.pass_to(&begins));
    greeted.ok()?;
    found.ok().filter(|found| *found)?;
    let answer = from.next().await.ok()??;
    Greeting::read(&answer.content)
}

async fn hear(wire: &Arc<Wire>, mut from: Reader<pipe::Receiver>, pace: &Pace) -> Broken {
    loop {
        let piece = match from.next().await {
            Ok(Some(piece)) => piece,
            Ok(None) => return Broken("nobody is there any more"),
            Err(_) => return Broken("what comes is no piece"),
        };
        if let Err(why) = wire.take(piece) {
            return why;
        }
        pace.turn().await;
    }
}

/// Ends the talk.
fn no_answer(wire: &Wire) -> Gone {
    wire.wrong("what it says is no answer");
    Gone
}

fn said(wire: &Wire, kind: Kind, content: &[u8]) -> Result<Answer, Gone> {
    let answer = if kind == Kind::Word { serde_json::from_slice(content).ok() } else { None };
    answer.ok_or_else(|| no_answer(wire))
}

async fn answer(wire: &Wire, from: &mut Pieces) -> Result<Answer, Gone> {
    let piece = from.next().await.ok_or(Gone)?;
    said(wire, piece.kind, &piece.content)
}

/// A command that runs while somebody is there: when this is dropped it is told to end.
pub struct Stream {
    wire: Arc<Wire>,
    call: Call,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Said {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    /// That was all.
    Ended(End),
}

impl Stream {
    /// What it has written, as long as its end has not come. Nothing is lost when this is dropped.
    pub async fn next(&mut self) -> Result<Said, Gone> {
        let piece = self.call.from.next().await.ok_or(Gone)?;
        match piece.kind {
            Kind::Stdout => Ok(Said::Stdout(piece.content)),
            Kind::Stderr => Ok(Said::Stderr(piece.content)),
            kind => match said(&self.wire, kind, &piece.content)? {
                Answer::Ended(end) => Ok(Said::Ended(end)),
                _ => Err(no_answer(&self.wire)),
            },
        }
    }

    /// Where its input goes, beside whoever reads what it writes.
    pub fn input(&self) -> ToCommand {
        ToCommand(self.call.to.clone())
    }
}

#[derive(Clone)]
pub struct ToCommand(To);

impl ToCommand {
    /// Returns when it is on its way, and that is only when the command has read nearly all that came before.
    pub async fn write(&self, bytes: &[u8]) -> Result<(), Gone> {
        self.0.send(Kind::Stdin, bytes).await
    }

    /// There is no more to read.
    pub async fn eof(&self) -> Result<(), Gone> {
        self.0.say(&More::Eof).await
    }

    pub async fn size(&self, size: Size) -> Result<(), Gone> {
        self.0.say(&More::Size(size)).await
    }
}

/// Does one thing with files after the other. Whoever answers has no more rights in the sandbox than a command, and a command
/// can end or stop it. So nothing that goes wrong here ends the talk, but only this.
pub struct Files {
    call: Call,
    /// So much may come of the file that was said last.
    left: u64,
    /// So long it may be waited for.
    time: Duration,
}

/// What comes of files.
#[derive(Debug, PartialEq, Eq)]
pub enum Comes {
    Found(Found),
    /// Of the file that was found last, and never more than it was said to have.
    Bytes(Vec<u8>),
}

/// Does what it takes as long as something moves, and there is `time`.
async fn within<T>(time: &mut Duration, work: impl Future<Output = Result<T, Gone>>) -> Result<T, Gone> {
    let since = Instant::now();
    let done = timeout(MOVES.min(*time), work).await;
    *time = time.saturating_sub(since.elapsed());
    done.unwrap_or(Err(Gone))
}

impl Files {
    pub async fn want(&mut self, want: &Want) -> Result<(), Gone> {
        within(&mut self.time, self.call.to.say(want)).await
    }

    /// What is said next. No byte is lost when this is dropped.
    pub async fn next(&mut self) -> Result<Comes, Gone> {
        let comes = async { self.call.from.next().await.ok_or(Gone) };
        let Piece { kind, content, .. } = within(&mut self.time, comes).await?;
        if kind == Kind::File && !content.is_empty() {
            self.left = self.left.checked_sub(content.len() as u64).ok_or(Gone)?;
            return Ok(Comes::Bytes(content));
        }
        let found = if kind == Kind::Word { serde_json::from_slice(&content).ok() } else { None };
        let found = found.ok_or(Gone)?;
        self.left = if let Found::File { bytes, left_out: false, .. } = &found { *bytes } else { 0 };
        Ok(Comes::Found(found))
    }

    /// What has become of what was wanted last, when that is all that is to be said of it.
    pub async fn done(&mut self) -> Result<Result<(), Why>, Gone> {
        match self.next().await? {
            Comes::Found(Found::Done { .. }) => Ok(Ok(())),
            Comes::Found(Found::Not(why)) => Ok(Err(why)),
            _ => Err(Gone),
        }
    }

    /// Gives the next bytes of a file that is put there. `Ok(Err(…))`: it cannot be done, and no more of it is wanted.
    pub async fn give(&mut self, bytes: &[u8]) -> Result<Result<(), Why>, Gone> {
        let (to, since) = (self.call.to.clone(), Instant::now());
        let given = tokio::select! {
            biased;
            // Before all of it was given it can only be that. It also ends when nothing moves.
            done = self.done() => done?.map_or_else(|why| Ok(Err(why)), |()| Err(Gone)),
            given = to.send(Kind::File, bytes) => given.map(Ok),
        };
        self.time = self.time.saturating_sub(since.elapsed());
        given
    }
}

/// The ends of detached commands.
pub struct News {
    wire: Arc<Wire>,
    call: Call,
}

impl News {
    /// Nothing is lost when this is dropped.
    pub async fn next(&mut self) -> Result<(String, End), Gone> {
        match answer(&self.wire, &mut self.call.from).await? {
            Answer::Over { id, end } => Ok((id, end)),
            _ => Err(no_answer(&self.wire)),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::words::Mode;
    use super::*;

    fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e:?}"))
    }

    /// The agent's two pipes, and the other ends of them.
    fn pipes() -> ((pipe::Sender, pipe::Receiver), (pipe::Sender, pipe::Receiver)) {
        let ((to_inside, at_inside), (to_agent, at_agent)) = (ok(pipe::pipe()), ok(pipe::pipe()));
        ((to_inside, at_agent), (to_agent, at_inside))
    }

    /// What somebody inside answers a call with.
    pub(crate) type Says = fn(&Call) -> Vec<(Kind, Vec<u8>)>;

    /// Somebody inside who answers the greeting with `version`, and each first word with what `says` makes of it.
    async fn stranger(to: pipe::Sender, from: pipe::Receiver, version: u32, says: Says) {
        let (wire, tells) = Wire::new(Side::Inside, to);
        tokio::spawn(tells);
        let mut from = Reader::new(from);
        while let Ok(Some(piece)) = from.next().await {
            if piece.kind == Kind::Hello {
                let greeting = Greeting::read(&piece.content).unwrap_or_else(|| panic!("no greeting"));
                ok(wire.anew(&greeting.answer(version).bytes()).await);
            } else if let Ok(Some(call)) = wire.take(piece) {
                tokio::spawn(async move {
                    for (kind, content) in says(&call) {
                        // Of nothing `send` makes no piece.
                        let _ = if content.is_empty() {
                            call.to.piece(kind, &content).await
                        } else {
                            call.to.send(kind, &content).await
                        };
                    }
                    call.left.await;
                });
            }
        }
    }

    pub(crate) async fn talk_to(says: Says) -> (Talk, tokio::task::JoinHandle<Broken>) {
        let ((to, from), (to_agent, at_inside)) = pipes();
        tokio::spawn(stranger(to_agent, at_inside, VERSION, says));
        let (talk, talks) = ok(Talk::open(to, from, Arc::default()).await);
        (talk, tokio::spawn(talks))
    }

    pub(crate) fn word(text: &str) -> (Kind, Vec<u8>) {
        (Kind::Word, text.as_bytes().to_vec())
    }

    fn run() -> Run {
        Run {
            id: "a".to_owned(),
            words: None,
            env: Vec::new(),
            folder: None,
            stdin: None,
            timeout_ms: None,
            mode: Mode::Wait,
        }
    }

    #[tokio::test]
    async fn an_agent_talks_to_its_own_version_and_says_what_else_it_has_met() {
        for (version, answers) in [(VERSION, true), (VERSION + 1, false), (OLDEST - 1, false)] {
            let ((to, from), (to_agent, at_inside)) = pipes();
            tokio::spawn(stranger(to_agent, at_inside, version, |_| Vec::new()));
            match Talk::open(to, from, Arc::default()).await {
                Ok((talk, _)) => assert!(answers && talk.version == version),
                Err(why) => assert!(!answers && why == NoTalk::Version(version), "{why:?}"),
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_waits_for_a_program_that_says_nothing_or_something_else() {
        let ((to, from), _others) = pipes();
        assert_eq!(Talk::open(to, from, Arc::default()).await.err(), Some(NoTalk::Silent));
        // One that has ended.
        let ((to, from), (to_agent, at_inside)) = pipes();
        drop((to_agent, at_inside));
        assert_eq!(Talk::open(to, from, Arc::default()).await.err(), Some(NoTalk::Silent));
    }

    #[tokio::test]
    async fn what_is_no_answer_ends_the_talk() {
        let cases: [(&str, Says); 6] = [
            ("another word", |_| vec![word("\"unknown\"")]),
            ("no word that there is", |_| vec![word("{\"ended\":{\"how\":\"out_of_memory\"}}")]),
            ("no JSON", |_| vec![word("ended")]),
            ("an end that no program can have", |_| vec![word("{\"ended\":{\"how\":{\"exit_code\":300}}}")]),
            ("the bytes of a file", |_| vec![(Kind::File, vec![1; 100])]),
            ("what the agent alone sends", |_| vec![(Kind::Stdin, vec![1; 100])]),
        ];
        for (what, says) in cases {
            let (talk, talks) = talk_to(says).await;
            assert_eq!(talk.run(run()).await.err(), Some(Gone), "{what}");
            assert_eq!(ok(talks.await), Broken("what it says is no answer"), "{what}");
            // And nothing can be asked any more.
            assert_eq!(talk.look("a").await.err(), Some(Gone), "{what}");
            assert_eq!(talk.told("a").await, Err(Gone), "{what}");
        }
    }

    #[tokio::test]
    async fn no_more_is_taken_of_what_is_kept_than_there_can_be() {
        let (talk, talks) =
            talk_to(|_| vec![(Kind::Stderr, vec![1; KEPT]), (Kind::Stdout, vec![2; 5]), word("\"unknown\"")]).await;
        let seen = ok(talk.look("a").await);
        assert_eq!((seen.stdout.len(), seen.stderr.len(), seen.state), (5, KEPT, State::Unknown));
        assert!(!talks.is_finished());
        let (talk, talks) = talk_to(|_| vec![(Kind::Stdout, vec![1; KEPT + 1]), word("\"unknown\"")]).await;
        assert_eq!(talk.look("a").await.err(), Some(Gone));
        assert_eq!(ok(talks.await), Broken("more than is kept of a command"));
    }

    #[tokio::test]
    async fn who_leaves_without_an_answer_has_given_none() {
        let (talk, talks) = talk_to(|_| Vec::new()).await;
        // It has not said anything wrong, so it can be asked again.
        let asked = timeout(Duration::from_millis(100), talk.run(run())).await;
        assert!(asked.is_err(), "it stays there and says nothing");
        assert!(!talks.is_finished());
        let end = End::from(How::NotFound);
        let (talk, _talks) = talk_to(|_| vec![word("{\"ended\":{\"how\":\"not_found\"}}")]).await;
        assert_eq!(ok(talk.run(run()).await).err(), Some(end));
    }

    #[tokio::test]
    async fn what_is_wrong_with_files_ends_only_that() {
        let (talk, talks) = talk_to(|_| {
            let three = || word("{\"file\":{\"path\":\"a\",\"bytes\":3,\"left_out\":false}}");
            vec![three(), (Kind::File, vec![1; 2]), (Kind::File, vec![1]), three(), (Kind::File, vec![1; 4])]
        })
        .await;
        let mut files = ok(talk.files(None).await);
        let found = || Ok(Comes::Found(Found::File { path: "a".to_owned(), bytes: 3, left_out: false }));
        assert_eq!(files.next().await, found());
        assert_eq!(files.next().await, Ok(Comes::Bytes(vec![1; 2])));
        assert_eq!(files.next().await, Ok(Comes::Bytes(vec![1])));
        assert_eq!((files.next().await, files.next().await), (found(), Err(Gone)), "more than it has said");
        let says: [Says; 4] = [
            |_| vec![(Kind::File, vec![1])],
            |_| vec![(Kind::File, vec![])],
            |_| vec![(Kind::Stdout, vec![1])],
            |_| vec![word("\"unknown\"")],
        ];
        for says in says {
            let (talk, talks) = talk_to(says).await;
            assert_eq!(ok(talk.files(None).await).next().await, Err(Gone));
            assert!(!talk.is_over() && !talks.is_finished());
        }
        assert!(!talk.is_over() && !talks.is_finished());
    }

    #[tokio::test]
    async fn nobody_waits_for_ever_for_a_file() {
        let (talk, talks) = talk_to(|_| Vec::new()).await;
        let mut files = ok(talk.files(None).await);
        tokio::time::pause();
        let since = Instant::now();
        assert_eq!(files.next().await, Err(Gone));
        assert!((MOVES..2 * MOVES).contains(&since.elapsed()), "{:?}", since.elapsed());
        // Whoever moves only now and then has no more time than the others.
        let (mut time, since) = (Duration::from_secs(90), Instant::now());
        assert_eq!(
            within(&mut time, async {
                tokio::time::sleep(Duration::from_secs(50)).await;
                Ok(1)
            })
            .await,
            Ok(1)
        );
        assert_eq!(within(&mut time, std::future::pending::<Result<(), Gone>>()).await, Err(Gone));
        assert!((90..92).contains(&since.elapsed().as_secs()) && time < Duration::from_secs(1), "{time:?}");
        tokio::time::resume();
        assert!(!talk.is_over() && !talks.is_finished());
    }

    #[tokio::test]
    async fn one_who_says_a_lot_leaves_the_others_their_turn() {
        let pace = Arc::new(Pace::default());
        let since = Instant::now();
        let greedy: Vec<_> = (0..20)
            .map(|_| {
                let pace = pace.clone();
                tokio::spawn(async move {
                    for _ in 0..64 {
                        pace.turn().await;
                    }
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let asked = Instant::now();
        pace.turn().await;
        assert!(asked.elapsed() < Duration::from_millis(100), "{:?}", asked.elapsed());
        for one in greedy {
            ok(one.await);
        }
        // 1,280 pieces are 20 bursts, and the first of them waits for nothing.
        assert!(since.elapsed() >= PAUSE * 19, "{:?}", since.elapsed());
    }
}
