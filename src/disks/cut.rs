//! Cuts a stream into blocks where its content says so. At fixed lengths one more row in a dump would
//! move everything behind it into other blocks. Here the same content gets the same blocks again,
//! wherever it lies by now.
//!
//! A sum over the last bytes is looked at after each byte, and a block ends where the first bits of it
//! are zero. What each byte adds comes from the set's key, so that nobody without it can tell from the
//! lengths of the blocks what is in them.

use std::io;

use super::object::{Key, PART};

/// How long a block is, about. None but the last one is shorter than a quarter of it, and none longer
/// than four times as much.
const MEAN: usize = 64 << 10;
/// A longer stream gets longer blocks, so that it has not many more than this.
const COUNT: u64 = 1 << 18;
/// How many bits fewer or more than the mean asks for have to be zero, so that most blocks are about as
/// long as that.
const EVEN: u32 = 2;

pub struct Cutter {
    adds: Vec<u64>,
    mean: usize,
    sum: u64,
    /// How long the open block is by now.
    length: usize,
}

impl Cutter {
    /// For a stream of about this length.
    pub fn new(key: &Key, length: u64) -> io::Result<Self> {
        let adds = key.numbers(b"oxarium app backup cut v1\0", 256)?;
        let mean = usize::try_from((length / COUNT).next_power_of_two()).unwrap_or(usize::MAX);
        Ok(Self { adds, mean: mean.clamp(MEAN, PART / 4), sum: 0, length: 0 })
    }

    /// The most that a block has.
    pub fn longest(&self) -> usize {
        self.mean * 4
    }

    /// How many of the next bytes still belong to the open block, when it ends within them. The next
    /// byte after those begins another one.
    pub fn end(&mut self, bytes: &[u8]) -> Option<usize> {
        let bits = self.mean.trailing_zeros();
        let (least, most) = (self.mean / 4, self.longest());
        let zero = |bits: u32| !(u64::MAX >> bits);
        let (before, after) = (zero(bits + EVEN), zero(bits - EVEN));
        // What cannot be its end need not be looked at.
        let skipped = least.saturating_sub(self.length).min(bytes.len());
        self.length += skipped;
        for (at, byte) in bytes.iter().enumerate().skip(skipped) {
            self.sum = (self.sum << 1).wrapping_add(self.adds[usize::from(*byte)]);
            let mask = if self.length < self.mean { before } else { after };
            self.length += 1;
            if self.sum & mask == 0 || self.length == most {
                (self.sum, self.length) = (0, 0);
                return Some(at + 1);
            }
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Numbers that look like chance and are the same each time.
    fn noise(length: usize) -> Vec<u8> {
        let mut state = 7_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        (0..length).map(|_| (next() >> 32) as u8).collect()
    }

    /// The blocks of `content`, given in pieces of this length.
    fn cut(key: u8, content: &[u8], piece: usize) -> Vec<&[u8]> {
        let mut cutter = Cutter::new(&Key::new([key; 32]), content.len() as u64).unwrap();
        let (mut blocks, mut begin, mut at) = (Vec::new(), 0, 0);
        while at < content.len() {
            let next = &content[at..content.len().min(at + piece)];
            match cutter.end(next) {
                Some(n) => {
                    at += n;
                    blocks.push(&content[begin..at]);
                    begin = at;
                }
                None => at += next.len(),
            }
        }
        if begin < at {
            blocks.push(&content[begin..]);
        }
        blocks
    }

    #[test]
    fn what_is_added_moves_nothing_but_its_own_block() {
        let content = noise(20 << 20);
        let blocks = cut(1, &content, 1 << 16);
        assert_eq!(blocks.concat(), content);
        let (last, others) = blocks.split_last().unwrap();
        assert!(last.len() <= 4 * MEAN && others.iter().all(|b| (MEAN / 4..=4 * MEAN).contains(&b.len())));
        let mean = content.len() / blocks.len();
        assert!((MEAN / 2..2 * MEAN).contains(&mean), "{mean}");
        // It does not matter in which pieces the bytes come.
        assert_eq!(cut(1, &content, 4099), blocks);

        let mut longer = content.clone();
        longer.splice(5_000_000..5_000_000, *b"one more row");
        let known: std::collections::HashSet<&[u8]> = blocks.iter().copied().collect();
        let new = cut(1, &longer, 1 << 16).into_iter().filter(|block| !known.contains(block)).count();
        assert!((1..=3).contains(&new), "{new}");
        // Another key, other places.
        assert!(cut(2, &content, 1 << 16).iter().filter(|block| known.contains(*block)).count() <= 1);
    }

    #[test]
    fn a_stream_without_any_change_in_it_is_cut_all_the_same() {
        let blocks = cut(1, &vec![0; 10 << 20], 1 << 20).iter().map(|block| block.len()).collect::<Vec<_>>();
        assert!(blocks.iter().all(|length| (1..=4 * MEAN).contains(length)), "{blocks:?}");
        assert_eq!(blocks.iter().sum::<usize>(), 10 << 20);
        assert!(cut(1, b"", 1).is_empty());
        assert_eq!(cut(1, b"x", 1), [b"x"]);
    }

    #[test]
    fn a_very_long_stream_gets_longer_blocks() {
        let of = |length| Cutter::new(&Key::new([1; 32]), length).unwrap().longest();
        assert_eq!([of(0), of(1 << 34), of(1 << 36), of(u64::MAX)], [256 << 10, 256 << 10, 1 << 20, PART]);
    }
}
