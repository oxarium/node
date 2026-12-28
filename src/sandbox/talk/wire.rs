//! Many matters at once over two pipes. Every order of the agent is a number of its own, and both sides have the same rules:
//!
//! 1. Only the agent opens a number, and its first piece is a word.
//! 2. Of each number so much may be on its way in one direction ([`WINDOW`]). More may come when the other side says that it
//!    has passed on what it had. So one who reads slowly holds up its own matter, and nobody else's.
//! 3. Each side says once that nobody is at its end any more ([`Kind::Over`]). What still comes there is thrown away, and
//!    after the other side has said it nothing comes. When both have said it the number is gone.
//!
//! Whoever reads never waits for whoever writes, so the two cannot wait for each other. And whoever does not keep to the
//! rules ends the talk: everybody who is root in a sandbox can write into these pipes.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use serde::Serialize;
use tokio::net::unix::pipe;
use tokio::sync::{Semaphore, mpsc, oneshot};
use zeroize::Zeroizing;

use super::piece::{Kind, MOST, Piece, put};

/// So much of one number may be on its way in one direction.
const WINDOW: usize = 64 * 1024;
/// A piece counts as so much at least: one without content takes its room too.
const LEAST: usize = 256;
/// So many numbers may be open. The agent leaves each of its own at some time, and hears soon that nobody is there either.
const MOST_OPEN: usize = 256;

fn cost(content: &[u8]) -> usize {
    content.len().max(LEAST)
}

/// What a [`Kind::Credit`] gives back. 0: it is none.
fn credit(content: &[u8]) -> usize {
    <[u8; 4]>::try_from(content).map_or(0, |bytes| u32::from_be_bytes(bytes) as usize)
}

/// Nobody is at the other end any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gone;

/// What the other side has done, and nobody does who keeps to the rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken(pub &'static str);

/// Whose end this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Agent,
    Inside,
}

pub struct Wire {
    side: Side,
    out: tokio::sync::Mutex<Out>,
    numbers: Mutex<Numbers>,
    events: mpsc::UnboundedSender<Event>,
}

enum Event {
    /// Nobody here is at this number any more.
    Left(Key),
    /// Somebody here has got what is no answer.
    Wrong(Broken),
}

struct Out {
    to: pipe::Sender,
    /// The piece that is written. It may be somebody's secret.
    buffer: Zeroizing<Vec<u8>>,
}

/// A number in one talk. After another greeting the same one means something else.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    talk: u32,
    number: u32,
}

#[derive(Default)]
struct Numbers {
    talk: u32,
    /// The last one that was opened here.
    last: u32,
    open: HashMap<u32, Number>,
    /// There is no talk any more.
    closed: bool,
}

struct Number {
    /// What the other side still takes.
    room: Arc<Semaphore>,
    /// Sent, and not said to be passed on.
    sent: usize,
    /// Arrived, and not passed on yet.
    arrived: usize,
    queue: Option<mpsc::UnboundedSender<Piece>>,
    /// It goes when nobody is there any more.
    there: Option<oneshot::Sender<()>>,
    over_here: bool,
    over_there: bool,
}

impl Drop for Number {
    /// Whoever waits for room hears that there will be none.
    fn drop(&mut self) {
        self.room.close();
    }
}

/// One end of a number. When it is dropped the other side hears that nobody is here any more.
pub struct Call {
    pub to: To,
    pub from: Pieces,
    pub left: Left,
    _end: End,
}

/// Sends to the other end.
#[derive(Clone)]
pub struct To {
    wire: Arc<Wire>,
    key: Key,
    room: Arc<Semaphore>,
}

/// What comes from the other end.
pub struct Pieces {
    wire: Arc<Wire>,
    key: Key,
    queue: mpsc::UnboundedReceiver<Piece>,
    /// What the last piece has cost, and all that were passed on before it since the other side was told of any.
    last: usize,
    passed: usize,
}

/// Ready when nobody is at the other end any more. There may be pieces left that it had sent before.
pub struct Left(oneshot::Receiver<()>);

impl Future for Left {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.0).poll(cx).map(|_| ())
    }
}

struct End {
    wire: Arc<Wire>,
    key: Key,
}

impl Drop for End {
    fn drop(&mut self) {
        let _ = self.wire.events.send(Event::Left(self.key));
    }
}

impl Wire {
    /// This end, and what tells the other side which numbers nobody here is at any more. That has to be polled for as long as
    /// they talk. It ends with what somebody here has found wrong ([`Self::wrong`]).
    pub fn new(side: Side, to: pipe::Sender) -> (Arc<Self>, impl Future<Output = Broken> + use<>) {
        let (events, mut next) = mpsc::unbounded_channel();
        let out = tokio::sync::Mutex::new(Out { to, buffer: Zeroizing::default() });
        let wire = Arc::new(Self { side, out, numbers: Mutex::default(), events });
        let tells = wire.clone();
        let tell = async move {
            loop {
                match next.recv().await {
                    Some(Event::Left(key)) => {
                        let _ = tells.write(key, Kind::Over, &[]).await;
                    }
                    Some(Event::Wrong(why)) => return why,
                    // It has a sender itself.
                    None => return Broken("nobody talks any more"),
                }
            }
        };
        (wire, tell)
    }

    /// Ends the talk: the other side has said something that is no answer.
    pub fn wrong(&self, why: &'static str) {
        let _ = self.events.send(Event::Wrong(Broken(why)));
    }

    fn numbers(&self) -> MutexGuard<'_, Numbers> {
        self.numbers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new number, for the agent.
    pub fn open(self: &Arc<Self>) -> Result<Call, Gone> {
        let mut numbers = self.numbers();
        if numbers.open.len() >= MOST_OPEN {
            self.wrong("it does not leave what everybody else has left");
            return Err(Gone);
        }
        let next = numbers.last.checked_add(1).filter(|_| !numbers.closed).ok_or(Gone)?;
        numbers.last = next;
        Ok(self.start(&mut numbers, next))
    }

    fn start(self: &Arc<Self>, numbers: &mut Numbers, number: u32) -> Call {
        let key = Key { talk: numbers.talk, number };
        let room = Arc::new(Semaphore::new(WINDOW));
        let (queue, pieces) = mpsc::unbounded_channel();
        let (there, left) = oneshot::channel();
        let of_both = Number {
            room: room.clone(),
            sent: 0,
            arrived: 0,
            queue: Some(queue),
            there: Some(there),
            over_here: false,
            over_there: false,
        };
        numbers.open.insert(number, of_both);
        Call {
            to: To { wire: self.clone(), key, room },
            from: Pieces { wire: self.clone(), key, queue: pieces, last: 0, passed: 0 },
            left: Left(left),
            _end: End { wire: self.clone(), key },
        }
    }

    /// What has arrived, for whoever is at this end of its number. A new number comes back as a call.
    pub fn take(self: &Arc<Self>, piece: Piece) -> Result<Option<Call>, Broken> {
        let mut numbers = self.numbers();
        let numbers = &mut *numbers;
        let mut call = None;
        if !numbers.open.contains_key(&piece.number) {
            let opens = piece.number > 0 && matches!(piece.kind, Kind::Word | Kind::Part);
            if self.side == Side::Agent || !opens {
                return Err(Broken("a piece of a number that nobody has opened"));
            }
            call = Some(self.start(numbers, piece.number));
        }
        let Some(number) = numbers.open.get_mut(&piece.number) else { return Ok(None) };
        if number.over_there {
            return Err(Broken("a piece after the last one of its number"));
        }
        match piece.kind {
            Kind::Hello => return Err(Broken("a greeting in the middle of the talk")),
            Kind::Part if self.side == Side::Agent => return Err(Broken("a word that is too long")),
            Kind::Credit => {
                let back = credit(&piece.content);
                if back == 0 || back > number.sent {
                    return Err(Broken("more passed on than was sent"));
                }
                number.sent -= back;
                number.room.add_permits(back);
            }
            Kind::Over => {
                number.over_there = true;
                (number.queue, number.there) = (None, None);
                number.room.close();
                if number.over_here {
                    numbers.open.remove(&piece.number);
                }
            }
            Kind::Stdin | Kind::Stdout | Kind::Stderr | Kind::Word | Kind::File | Kind::Part => {
                number.arrived += cost(&piece.content);
                if number.arrived > WINDOW {
                    return Err(Broken("more on its way than may be"));
                }
                if let Some(queue) = &number.queue {
                    // Whoever was to take it may have left.
                    let _ = queue.send(piece);
                }
            }
        }
        Ok(call)
    }

    /// Writes a piece and counts it. When this is dropped before it returns, nothing was written and nothing counted.
    async fn write(&self, key: Key, kind: Kind, content: &[u8]) -> Result<(), Gone> {
        let mut out = self.out.lock().await;
        let Out { to, buffer } = &mut *out;
        put(buffer, key.number, kind, content);
        loop {
            to.writable().await.map_err(|_| Gone)?;
            // Held until it is counted: the answer to it may be here already.
            let mut numbers = self.numbers();
            let numbers = &mut *numbers;
            if numbers.talk != key.talk {
                return Err(Gone);
            }
            let number = numbers.open.get_mut(&key.number).ok_or(Gone)?;
            if number.over_here || (number.over_there && kind != Kind::Over) {
                return Err(Gone);
            }
            match to.try_write(buffer) {
                Ok(written) if written == buffer.len() => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                _ => return Err(Gone),
            }
            match kind {
                Kind::Credit => number.arrived = number.arrived.saturating_sub(credit(content)),
                Kind::Over => {
                    number.over_here = true;
                    if number.over_there {
                        numbers.open.remove(&key.number);
                    }
                }
                _ => number.sent += cost(content),
            }
            return Ok(());
        }
    }

    /// Another agent has greeted. What the one before it had here ends, and nothing of that is written after the answer.
    pub async fn anew(&self, answer: &[u8]) -> Result<(), Gone> {
        {
            let mut numbers = self.numbers();
            numbers.talk = numbers.talk.wrapping_add(1);
            numbers.open.clear();
        }
        self.greet(answer).await
    }

    /// Writes a greeting, or the answer to one.
    pub async fn greet(&self, content: &[u8]) -> Result<(), Gone> {
        let mut out = self.out.lock().await;
        let Out { to, buffer } = &mut *out;
        put(buffer, 0, Kind::Hello, content);
        loop {
            to.writable().await.map_err(|_| Gone)?;
            match to.try_write(buffer) {
                Ok(written) if written == buffer.len() => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                _ => return Err(Gone),
            }
        }
    }

    /// There is no talk any more: all that are open end, and there will be no others.
    pub fn close(&self) {
        let mut numbers = self.numbers();
        numbers.closed = true;
        numbers.open.clear();
    }

    pub fn is_closed(&self) -> bool {
        self.numbers().closed
    }
}

impl To {
    /// Whether whoever was at the other end has left, or another one has greeted since.
    pub fn is_gone(&self) -> bool {
        self.room.is_closed()
    }

    /// Sends all of it, in as many pieces as that needs. What was not sent when this is dropped takes no room.
    pub async fn send(&self, kind: Kind, bytes: &[u8]) -> Result<(), Gone> {
        for content in bytes.chunks(MOST) {
            self.piece(kind, content).await?;
        }
        Ok(())
    }

    /// Says something. Only the agent says what is longer than a piece.
    pub async fn say(&self, word: &impl Serialize) -> Result<(), Gone> {
        let mut text = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *text, word).map_err(|_| Gone)?;
        let (parts, last) = text.split_at(text.len().saturating_sub(1) / MOST * MOST);
        self.send(Kind::Part, parts).await?;
        self.piece(Kind::Word, last).await
    }

    pub(super) async fn piece(&self, kind: Kind, content: &[u8]) -> Result<(), Gone> {
        let cost = u32::try_from(cost(content)).map_err(|_| Gone)?;
        let room = self.room.acquire_many(cost).await.map_err(|_| Gone)?;
        self.wire.write(self.key, kind, content).await?;
        // It comes back when the other side has passed it on.
        room.forget();
        Ok(())
    }
}

impl Pieces {
    /// The next one. The one before it counts as passed on now. `None`: nobody is there any more, and that was all. Nothing
    /// is lost when this is dropped.
    pub async fn next(&mut self) -> Option<Piece> {
        self.passed += std::mem::take(&mut self.last);
        if self.passed >= WINDOW / 2 {
            let back = u32::try_from(self.passed).unwrap_or(u32::MAX);
            // Whoever has left needs none.
            let _ = self.wire.write(self.key, Kind::Credit, &back.to_be_bytes()).await;
            self.passed = 0;
        }
        let piece = self.queue.recv().await?;
        self.last = cost(&piece.content);
        Some(piece)
    }

    /// The next word, put together from its parts, with `most` bytes at most. `None`: something else has come, or nothing.
    pub async fn word(&mut self, most: usize) -> Option<Zeroizing<Vec<u8>>> {
        let mut word = Zeroizing::new(Vec::new());
        loop {
            let piece = self.next().await?;
            if !matches!(piece.kind, Kind::Word | Kind::Part) || word.len() + piece.content.len() > most {
                return None;
            }
            word.extend_from_slice(&piece.content);
            if piece.kind == Kind::Word {
                return Some(word);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::super::piece::Reader;
    use super::*;

    fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e:?}"))
    }

    fn some<T>(option: Option<T>) -> T {
        option.unwrap_or_else(|| panic!("nothing"))
    }

    /// Nothing that a test waits for takes long, or it never comes.
    async fn soon<T>(what: impl Future<Output = T>) -> T {
        timeout(Duration::from_secs(20), what).await.unwrap_or_else(|_| panic!("it never comes"))
    }

    /// Whether it has something to say at once.
    async fn now<T>(what: impl Future<Output = T>) -> Option<T> {
        timeout(Duration::from_millis(100), what).await.ok()
    }

    /// The two ends, each of which hears what the other says. The calls that the agent opens come out inside.
    fn both() -> (Arc<Wire>, Arc<Wire>, mpsc::UnboundedReceiver<Call>) {
        let (to_inside, at_inside) = ok(pipe::pipe());
        let (to_agent, at_agent) = ok(pipe::pipe());
        let (opened, calls) = mpsc::unbounded_channel();
        let ends = [(Side::Agent, to_inside, at_agent), (Side::Inside, to_agent, at_inside)].map(|(side, to, from)| {
            let (wire, tell) = Wire::new(side, to);
            let (hears, opened) = (wire.clone(), opened.clone());
            tokio::spawn(tell);
            tokio::spawn(async move {
                let mut from = Reader::new(from);
                while let Some(piece) = ok(from.next().await) {
                    if let Some(call) = ok(hears.take(piece)) {
                        let _ = opened.send(call);
                    }
                }
            });
            wire
        });
        let [agent, inside] = ends;
        (agent, inside, calls)
    }

    fn open(wire: &Wire) -> usize {
        wire.numbers().open.len()
    }

    #[tokio::test]
    async fn a_word_goes_there_and_the_answer_comes_back() {
        let (agent, inside, mut calls) = both();
        // Longer than a piece, and longer than the window.
        for length in [1, MOST - 2, MOST - 1, 3 * MOST, 300_000] {
            let said = "x".repeat(length);
            let mut asks = ok(agent.open());
            let answers = async {
                let mut call = some(calls.recv().await);
                let word = some(call.from.word(1 << 20).await);
                assert_eq!(ok(serde_json::from_slice::<String>(&word)), said, "{length}");
                ok(call.to.say(&length).await);
                ok(call.to.send(Kind::Stdout, &vec![7; 200_000]).await);
            };
            let hears = async {
                ok(asks.to.say(&said).await);
                assert_eq!(some(asks.from.word(MOST).await).as_slice(), length.to_string().as_bytes());
                let mut stdout = 0;
                while let Some(piece) = asks.from.next().await {
                    assert_eq!(piece.kind, Kind::Stdout);
                    stdout += piece.content.len();
                }
                assert_eq!(stdout, 200_000, "all of it, also when nobody is there any more");
            };
            soon(async { tokio::join!(answers, hears) }).await;
            soon(asks.left).await;
        }
        // Both have left all of them.
        for _ in 0..100 {
            if open(&agent) + open(&inside) == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{} and {} are left", open(&agent), open(&inside));
    }

    #[tokio::test]
    async fn who_reads_nothing_holds_up_nobody_else() {
        let (agent, _inside, mut calls) = both();
        let slow = ok(agent.open());
        ok(slow.to.say(&"slow").await);
        let slow_inside = some(calls.recv().await);
        let sends =
            tokio::spawn(
                async move { slow_inside.to.send(Kind::Stdout, &vec![1; 1 << 20]).await.map(|()| slow_inside) },
            );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!sends.is_finished());

        let mut quick = ok(agent.open());
        ok(quick.to.say(&"quick").await);
        let quick_inside = some(calls.recv().await);
        let sent = tokio::spawn(async move {
            // All of it: the number ends here.
            let call = quick_inside;
            call.to.send(Kind::Stdout, &vec![2; 10 << 20]).await
        });
        let mut bytes = 0;
        while let Some(piece) = soon(quick.from.next()).await {
            assert!(piece.content.iter().all(|byte| *byte == 2));
            bytes += piece.content.len();
        }
        ok(ok(soon(sent).await));
        assert_eq!(bytes, 10 << 20);
        // The other one waits still, with no more than its window, until it hears that nobody is there any more.
        assert!(!sends.is_finished());
        assert!(agent.numbers().open.values().all(|number| number.arrived <= WINDOW));
        drop(slow);
        assert_eq!(ok(soon(sends).await).err(), Some(Gone));
    }

    #[tokio::test]
    async fn what_is_given_up_on_the_way_takes_no_room() {
        let (agent, inside, mut calls) = both();
        let mut asks = ok(agent.open());
        ok(asks.to.say(&0).await);
        let call = some(calls.recv().await);
        // Nobody reads: at most the window is on its way, and every further try is given up.
        for _ in 0..50 {
            let _ = timeout(Duration::from_millis(2), call.to.send(Kind::Stdout, &[0; 5 * MOST])).await;
        }
        let mut bytes = 0;
        while let Some(Some(piece)) = now(asks.from.next()).await {
            bytes += piece.content.len();
        }
        assert_eq!(bytes, WINDOW / MOST * MOST);
        // What is not on its way there is room for, and of what was read the most is said to be passed on.
        let sent = some(inside.numbers().open.get(&1).map(|number| number.sent));
        assert!(sent < WINDOW / 2, "{sent}");
        assert_eq!(call.to.room.available_permits() + sent, WINDOW);
    }

    #[tokio::test]
    async fn what_the_other_side_never_leaves_has_an_end() {
        let (to, _from) = ok(pipe::pipe());
        let (wire, tell) = Wire::new(Side::Agent, to);
        let _calls: Vec<Call> = (0..MOST_OPEN).map(|_| ok(wire.open())).collect();
        assert_eq!(wire.open().err(), Some(Gone));
        assert!(now(tell).await.is_some());
    }

    #[tokio::test]
    async fn another_greeting_ends_what_was_there_before() {
        let (to_agent, at_agent) = ok(pipe::pipe());
        let (inside, tell) = Wire::new(Side::Inside, to_agent);
        tokio::spawn(tell);
        let word = |number| Piece { number, kind: Kind::Word, content: b"{}".to_vec() };
        let mut before = some(ok(inside.take(word(1))));
        assert!(before.from.next().await.is_some());
        // It waits for room when the other one comes.
        let sends = tokio::spawn({
            let to = before.to.clone();
            async move { to.send(Kind::Stdout, &vec![1; 1 << 20]).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut agent = Reader::new(at_agent);
        let answer = [9; 20];
        let (greeted, found) = tokio::join!(inside.anew(&answer), async {
            let mut to_find = Vec::new();
            put(&mut to_find, 0, Kind::Hello, &answer);
            ok(soon(agent.pass_to(&to_find)).await)
        });
        assert!(greeted.is_ok() && found);
        assert_eq!(ok(soon(sends).await), Err(Gone));
        assert!(soon(before.from.next()).await.is_none());
        soon(before.left).await;
        assert_eq!(before.to.say(&1).await, Err(Gone));
        assert_eq!(some(ok(agent.next().await)).kind, Kind::Hello);
        // The same number is another one now, and the end of the first one says nothing about it.
        let after = some(ok(inside.take(word(1))));
        drop(before.from);
        drop(before._end);
        ok(after.to.say(&2).await);
        let piece = some(ok(soon(agent.next()).await));
        assert_eq!((piece.number, piece.kind, piece.content.as_slice()), (1, Kind::Word, &b"2"[..]));
        assert!(now(agent.next()).await.is_none());
        inside.close();
        soon(after.left).await;
    }

    /// What somebody in a sandbox can write into the pipe, each beside a number that is open and has sent 1,000 bytes.
    #[tokio::test]
    async fn who_does_not_keep_to_the_rules_ends_the_talk() {
        let piece = |number, kind, length: usize| Piece { number, kind, content: vec![0; length] };
        let back = |bytes: u32| Piece { number: 1, kind: Kind::Credit, content: bytes.to_be_bytes().to_vec() };
        let full = |more| (0..WINDOW / MOST).map(|_| piece(1, Kind::Stdout, MOST)).chain([more]).collect::<Vec<_>>();
        let empty: Vec<Piece> = (0..WINDOW / LEAST).map(|_| piece(1, Kind::Stdout, 0)).collect();
        let cases = [
            ("a number that was never opened", vec![piece(2, Kind::Word, 2)]),
            ("the one of the greeting", vec![piece(0, Kind::Word, 2)]),
            ("a greeting", vec![piece(1, Kind::Hello, 20)]),
            ("a greeting where it belongs", vec![piece(0, Kind::Hello, 20)]),
            ("a word that goes on", vec![piece(1, Kind::Part, 2)]),
            ("nothing given back", vec![back(0)]),
            ("half a number given back", vec![piece(1, Kind::Credit, 2)]),
            ("more given back than was sent", vec![back(1_001)]),
            ("all given back twice", vec![back(1_000), back(1_000)]),
            ("the end twice", vec![piece(1, Kind::Over, 0), piece(1, Kind::Over, 0)]),
            ("something after the end", vec![piece(1, Kind::Over, 0), piece(1, Kind::Stdout, 1)]),
            ("room after the end", vec![piece(1, Kind::Over, 0), back(1)]),
            ("more than the window", full(piece(1, Kind::Stdout, MOST))),
            ("more empty ones than the window has room for", [empty.clone(), vec![piece(1, Kind::Stdout, 0)]].concat()),
        ];
        for (what, pieces) in cases {
            let (to, _from) = ok(pipe::pipe());
            let (wire, _tell) = Wire::new(Side::Agent, to);
            let call = ok(wire.open());
            ok(call.to.send(Kind::Stdin, &[0; 1_000]).await);
            let (last, before) = some(pieces.split_last());
            for piece in before {
                assert!(ok(wire.take(piece.clone())).is_none(), "{what}: too early");
            }
            assert!(wire.take(last.clone()).is_err(), "{what}");
        }
        // Just what is allowed.
        for pieces in [full(back(1_000)), empty, vec![back(400), back(600), piece(1, Kind::Over, 0)]] {
            let (to, _from) = ok(pipe::pipe());
            let (wire, _tell) = Wire::new(Side::Agent, to);
            let call = ok(wire.open());
            ok(call.to.send(Kind::Stdin, &[0; 1_000]).await);
            for piece in pieces {
                ok(wire.take(piece));
            }
        }
    }
}
