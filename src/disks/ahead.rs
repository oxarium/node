//! Work that is done before its turn, by threads that help.
//!
//! One goes through everything in its order and comes to each [`Task`] once. Whoever begins a task first
//! does it: a helper that was early enough, or else the one whose turn it is. So nothing but the time that
//! it takes depends on the helpers.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Instant;

use super::Error;

/// Where a task stands in the order: the smallest place comes first.
pub type Place = Vec<u64>;

/// How much may lie ready before the helpers wait.
const READY: usize = 16 << 10;
/// More of them would only wait for the one whom they help.
const HELPERS: usize = 3;

/// What came of it, and how much that weighs while it lies ready.
type Work<T> = Box<dyn FnOnce(&Ahead) -> io::Result<(T, usize)> + Send>;

pub struct Task<T> {
    step: Mutex<Step<T>>,
    ended: Condvar,
}

enum Step<T> {
    Waits(Work<T>),
    Begun,
    Ready(io::Result<(T, Weight)>),
    /// Somebody has it, or whoever began it will not come to an end.
    Over,
}

/// So much lies ready, until this is dropped.
struct Weight {
    all: Arc<AtomicUsize>,
    own: usize,
}

impl Drop for Weight {
    fn drop(&mut self) {
        self.all.fetch_sub(self.own, Ordering::Relaxed);
    }
}

pub struct Ahead {
    queue: Mutex<Queue>,
    /// There is something to do again, or it is over.
    more: Condvar,
    ready: Arc<AtomicUsize>,
    helpers: usize,
    until: Option<Instant>,
    over: AtomicBool,
}

#[derive(Default)]
struct Queue {
    /// Those that nobody had begun when they were offered. One that is gone was not needed after all.
    tasks: BTreeMap<Place, Weak<dyn Help>>,
    /// With more of them than this, those that are gone are taken out.
    many: usize,
    idle: usize,
}

trait Help: Send + Sync {
    /// Does it, unless somebody has begun it.
    fn help(&self, ahead: &Ahead);
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How many can help here.
pub fn helpers() -> usize {
    std::thread::available_parallelism().map_or(0, |all| all.get() - 1).min(HELPERS)
}

/// Does something with so many helpers, and until then at the most.
pub fn with<T>(helpers: usize, until: Option<Instant>, what: impl FnOnce(&Ahead) -> T) -> T {
    let (queue, more, ready, over) = (Mutex::default(), Condvar::new(), Arc::default(), AtomicBool::new(false));
    let ahead = Ahead { queue, more, ready, helpers, until, over };
    std::thread::scope(|scope| {
        // Also when it comes to no good end.
        let _over = Over(&ahead);
        for _ in 0..helpers {
            // With one less it takes longer.
            let _ = std::thread::Builder::new().spawn_scoped(scope, || ahead.help());
        }
        what(&ahead)
    })
}

struct Over<'a>(&'a Ahead);

impl Drop for Over<'_> {
    fn drop(&mut self) {
        let _queue = lock(&self.0.queue);
        self.0.over.store(true, Ordering::Relaxed);
        self.0.more.notify_all();
    }
}

impl Ahead {
    /// For whoever is at something long.
    pub fn in_time(&self) -> Result<(), Error> {
        let late = self.over.load(Ordering::Relaxed) || self.until.is_some_and(|until| Instant::now() >= until);
        if late { Err(Error::Late) } else { Ok(()) }
    }

    /// Tasks that helpers may begin.
    pub fn offer<'t, T: Send + 'static>(&self, tasks: impl Iterator<Item = (Place, &'t Arc<Task<T>>)>) {
        let mut tasks = tasks.peekable();
        if self.helpers == 0 || tasks.peek().is_none() {
            return;
        }
        let mut queue = lock(&self.queue);
        if queue.tasks.len() > queue.many {
            queue.tasks.retain(|_, task| task.strong_count() > 0);
            queue.many = READY + 2 * queue.tasks.len();
        }
        for (place, task) in tasks {
            let task: Weak<Task<T>> = Arc::downgrade(task);
            queue.tasks.insert(place, task);
        }
        if queue.idle > 0 {
            self.more.notify_all();
        }
    }

    /// What came of a task. Nobody else takes it.
    pub fn take<T: Send + 'static>(&self, task: &Task<T>) -> io::Result<T> {
        loop {
            let mut step = lock(&task.step);
            match std::mem::replace(&mut *step, Step::Over) {
                Step::Waits(work) => {
                    drop(step);
                    return work(self).map(|(found, _)| found);
                }
                Step::Ready(found) => {
                    drop(step);
                    let found = found.map(|(found, _)| found);
                    self.wake();
                    return found;
                }
                Step::Over => return Err(io::Error::other("a thread has ended too early")),
                Step::Begun => *step = Step::Begun,
            }
            drop(step);
            // A helper is at it. Meanwhile there is what comes after it.
            let next = self.next(&mut lock(&self.queue));
            match next {
                Some(other) => other.help(self),
                None => {
                    let begun = |step: &mut Step<T>| matches!(step, Step::Begun);
                    drop(task.ended.wait_while(lock(&task.step), begun));
                }
            }
        }
    }

    /// The first one that somebody may begin.
    fn next(&self, queue: &mut Queue) -> Option<Arc<dyn Help>> {
        while self.ready.load(Ordering::Relaxed) < READY {
            let (_, task) = queue.tasks.pop_first()?;
            if let Some(task) = task.upgrade() {
                return Some(task);
            }
        }
        None
    }

    /// Something that lay ready was taken.
    fn wake(&self) {
        if self.helpers > 0 && self.ready.load(Ordering::Relaxed) < READY / 2 {
            let queue = lock(&self.queue);
            if queue.idle > 0 && !queue.tasks.is_empty() {
                self.more.notify_all();
            }
        }
    }

    fn help(&self) {
        let mut queue = lock(&self.queue);
        while !self.over.load(Ordering::Relaxed) {
            if let Some(task) = self.next(&mut queue) {
                drop(queue);
                task.help(self);
                queue = lock(&self.queue);
            } else {
                queue.idle += 1;
                queue = self.more.wait(queue).unwrap_or_else(PoisonError::into_inner);
                queue.idle -= 1;
            }
        }
    }
}

impl<T: Send + 'static> Task<T> {
    pub fn new(work: impl FnOnce(&Ahead) -> io::Result<(T, usize)> + Send + 'static) -> Arc<Self> {
        Arc::new(Self { step: Mutex::new(Step::Waits(Box::new(work))), ended: Condvar::new() })
    }
}

impl<T: Send + 'static> Help for Task<T> {
    fn help(&self, ahead: &Ahead) {
        let mut step = lock(&self.step);
        let work = match std::mem::replace(&mut *step, Step::Begun) {
            Step::Waits(work) => work,
            other => {
                *step = other;
                return;
            }
        };
        drop(step);
        let mut end = End { task: self, step: Step::Over };
        end.step = Step::Ready(work(ahead).map(|(found, own)| {
            ahead.ready.fetch_add(own, Ordering::Relaxed);
            (found, Weight { all: ahead.ready.clone(), own })
        }));
    }
}

/// Somebody may wait for the end of a task, whatever it is.
struct End<'a, T> {
    task: &'a Task<T>,
    step: Step<T>,
}

impl<T> Drop for End<'_, T> {
    fn drop(&mut self) {
        *lock(&self.task.step) = std::mem::replace(&mut self.step, Step::Over);
        self.task.ended.notify_all();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// A tree of numbers: each has its three children, down to a depth.
    struct Number {
        own: u64,
        inside: Vec<Arc<Task<Number>>>,
    }

    fn number(ahead: &Ahead, place: &Place, depth: usize, weight: usize) -> io::Result<(Number, usize)> {
        ahead.in_time()?;
        let child = |n: u64| -> (Place, Arc<Task<Number>>) {
            let place: Place = place.iter().copied().chain([n]).collect();
            (place.clone(), Task::new(move |ahead| number(ahead, &place, depth - 1, weight)))
        };
        let inside: Vec<_> = if depth == 0 { Vec::new() } else { (0..3).map(child).collect() };
        ahead.offer(inside.iter().map(|(place, task)| (place.clone(), task)));
        let own = place.iter().fold(1, |all, n| all * 3 + n);
        Ok((Number { own, inside: inside.into_iter().map(|(_, task)| task).collect() }, weight))
    }

    fn walk(ahead: &Ahead, from: &Number, all: &mut Vec<u64>) -> io::Result<()> {
        all.push(from.own);
        from.inside.iter().try_for_each(|task| walk(ahead, &ahead.take(task)?, all))
    }

    #[test]
    fn everything_comes_once_and_in_its_order() {
        let all = |helpers: usize, weight: usize| {
            with(helpers, None, |ahead| {
                let (top, _) = number(ahead, &vec![0], 7, weight).unwrap();
                let mut all = Vec::new();
                walk(ahead, &top, &mut all).unwrap();
                assert_eq!(ahead.ready.load(Ordering::Relaxed), 0);
                all
            })
        };
        let alone = all(0, 1);
        assert_eq!(alone.len(), (3_usize.pow(8) - 1) / 2);
        // With so much weight that they have to wait now and then, too.
        for weight in [1, READY / 4, 2 * READY] {
            assert!(all(3, weight) == alone, "{weight}");
        }
    }

    #[test]
    fn what_nobody_needs_any_more_takes_no_room() {
        with(1, None, |ahead| {
            // The helper waits, because enough lies ready.
            ahead.ready.store(READY, Ordering::Relaxed);
            for n in 0..4 * READY as u64 {
                ahead.offer([(vec![n], &Task::new(|_| Ok(((), 0))))].into_iter());
            }
            assert!(lock(&ahead.queue).tasks.len() <= READY + 1);
        });
    }

    #[test]
    fn the_helpers_end_with_the_one_that_they_help() {
        let since = Instant::now();
        let until = Some(since + Duration::from_millis(100));
        let late = with(3, until, |ahead| {
            let long = |ahead: &Ahead| -> io::Result<((), usize)> {
                loop {
                    ahead.in_time()?;
                    std::thread::sleep(Duration::from_millis(1));
                }
            };
            let tasks: Vec<Arc<Task<()>>> = (0..8).map(|_| Task::new(long)).collect();
            ahead.offer(tasks.iter().enumerate().map(|(n, task)| (vec![n as u64], task)));
            ahead.take(&tasks[7])
        });
        assert_eq!(Error::disk("a task", late.unwrap_err()).code(), "late");
        assert!(since.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_task_without_an_end_is_no_reason_to_wait() {
        let refused = AtomicBool::new(false);
        let ended = std::panic::catch_unwind(|| {
            with(1, None, |ahead| {
                let begun = Arc::new(AtomicBool::new(false));
                let said = begun.clone();
                let broken = Task::<()>::new(move |_| {
                    said.store(true, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(20));
                    panic!("on purpose");
                });
                ahead.offer([(vec![0], &broken)].into_iter());
                while !begun.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
                refused.store(ahead.take(&broken).is_err(), Ordering::SeqCst);
            });
        });
        assert!(ended.is_err() && refused.load(Ordering::SeqCst));
    }
}
