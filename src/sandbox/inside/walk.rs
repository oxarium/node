//! Which files somebody means who says `out/*.png`. `*` and `?` stand for something within a name, `**` for any folders. As
//! in a shell they pass over names that begin with a dot. No link is followed.

use std::collections::BTreeSet;
use std::fs::{self, FileType};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// So many names are looked at, and for so long.
const LOOKS: usize = 1_000_000;
const LASTS: Duration = Duration::from_secs(20);
/// A path that is longer cannot be told.
pub const LONGEST: usize = 1024;

/// The first files in the order of their names, `most` at most. Those of a pattern that begins with `/` do so too, and the
/// others begin in `here`. The second value: there are more, or nobody has looked whether there are.
pub fn find(here: &Path, patterns: &[String], most: usize) -> (BTreeSet<String>, bool) {
    let parts = patterns.iter().map(|pattern| pattern.split('/').filter(|part| !matches!(*part, "" | ".")).collect());
    let mut walk = Walk {
        here,
        patterns: parts.collect(),
        most,
        found: BTreeSet::new(),
        more: false,
        looks: 0,
        until: Instant::now() + LASTS,
    };
    for root in ["", "/"] {
        let mut places = Vec::new();
        for (pattern, text) in patterns.iter().enumerate() {
            if text.starts_with('/') != root.is_empty() && !walk.patterns[pattern].is_empty() {
                walk.enter(Place { pattern, part: 0 }, &mut places);
            }
        }
        if !walk.go(root, places) {
            walk.more = true;
            break;
        }
    }
    (walk.found, walk.more)
}

struct Walk<'a> {
    here: &'a Path,
    /// Each by its parts.
    patterns: Vec<Vec<&'a str>>,
    most: usize,
    found: BTreeSet<String>,
    more: bool,
    looks: usize,
    until: Instant,
}

/// How far one has come in a pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Place {
    pattern: usize,
    part: usize,
}

/// One that is to be looked at, for all patterns at once.
struct Folder {
    path: String,
    places: Vec<Place>,
    /// The file system that it is in.
    device: u64,
}

impl Walk<'_> {
    /// Adds a place, and those behind it that need no name more: `**` stands for no folder too.
    fn enter(&self, mut place: Place, to: &mut Vec<Place>) {
        let parts = &self.patterns[place.pattern];
        loop {
            if !to.contains(&place) {
                to.push(place);
            }
            if parts[place.part] != "**" || place.part + 1 == parts.len() {
                return;
            }
            place.part += 1;
        }
    }

    /// `false`: there was too much to look at.
    fn go(&mut self, root: &str, places: Vec<Place>) -> bool {
        let Ok(device) = self.device(root) else { return true };
        let mut folders = vec![Folder { path: root.to_owned(), places, device }];
        while let Some(folder) = folders.pop() {
            if folder.places.is_empty() {
                continue;
            }
            for (name, kind) in self.names(&folder) {
                self.looks += 1;
                if self.looks > LOOKS || Instant::now() > self.until {
                    return false;
                }
                let path = join(&folder.path, &name);
                let Some((is_meant, places, by_name)) =
                    self.look(&folder.places, &name).filter(|_| path.len() <= LONGEST)
                else {
                    continue;
                };
                if kind.is_file() && is_meant {
                    self.found.insert(path);
                    if self.found.len() > self.most {
                        self.found.pop_last();
                        self.more = true;
                    }
                } else if kind.is_dir()
                    && !places.is_empty()
                    && let Ok(device) = self.device(&path)
                    // Who means `/proc` says so.
                    && (by_name || device == folder.device)
                {
                    folders.push(Folder { path, places, device });
                }
            }
        }
        true
    }

    /// Whether a file of this name is meant, where one is in a folder of this name, and whether a part says that very name.
    fn look(&self, places: &[Place], name: &str) -> Option<(bool, Vec<Place>, bool)> {
        let (mut is_meant, mut next, mut by_name) = (false, Vec::new(), false);
        for place in places {
            let parts = &self.patterns[place.pattern];
            let (part, is_last) = (parts[place.part], place.part + 1 == parts.len());
            if part == "**" {
                if !name.starts_with('.') {
                    is_meant |= is_last;
                    self.enter(*place, &mut next);
                }
            } else if goes_with(part, name) {
                is_meant |= is_last;
                by_name |= !is_wild(part);
                if !is_last {
                    self.enter(Place { part: place.part + 1, ..*place }, &mut next);
                }
            }
        }
        (is_meant || !next.is_empty()).then_some((is_meant, next, by_name))
    }

    /// What is in a folder. When every part says a name nothing else is looked at: the folder may be large, or say nothing.
    fn names(&self, folder: &Folder) -> Box<dyn Iterator<Item = (String, FileType)>> {
        let here = self.here.join(&folder.path);
        let parts: BTreeSet<&str> = folder.places.iter().map(|at| self.patterns[at.pattern][at.part]).collect();
        if parts.iter().any(|part| is_wild(part)) {
            let entries = fs::read_dir(here).into_iter().flatten().flatten();
            return Box::new(entries.filter_map(|entry| Some((sayable(entry.file_name())?, entry.file_type().ok()?))));
        }
        let kind =
            |part: &&str| fs::symlink_metadata(here.join(part)).map(|is| ((*part).to_owned(), is.file_type())).ok();
        Box::new(parts.iter().filter(|part| **part != "..").filter_map(kind).collect::<Vec<_>>().into_iter())
    }

    fn device(&self, path: &str) -> io::Result<u64> {
        Ok(fs::metadata(self.here.join(path))?.dev())
    }
}

fn join(folder: &str, name: &str) -> String {
    match folder {
        "" => name.to_owned(),
        "/" => format!("/{name}"),
        folder => format!("{folder}/{name}"),
    }
}

/// `None`: somebody could mistake it for something else.
pub fn sayable(name: impl AsRef<std::ffi::OsStr>) -> Option<String> {
    name.as_ref().to_str().filter(|name| !name.contains(char::is_control)).map(str::to_owned)
}

fn is_wild(part: &str) -> bool {
    part.contains(['*', '?'])
}

fn goes_with(part: &str, name: &str) -> bool {
    if name.starts_with('.') && !part.starts_with('.') {
        return false;
    }
    let (part, name): (Vec<char>, Vec<char>) = (part.chars().collect(), name.chars().collect());
    // Behind the last `*`, and what that one stands for so far.
    let mut star = None;
    let (mut p, mut n) = (0, 0);
    while n < name.len() {
        match part.get(p) {
            Some('*') => {
                p += 1;
                star = Some((p, n));
            }
            Some(one) if *one == '?' || *one == name[n] => (p, n) = (p + 1, n + 1),
            _ => match star {
                // It stands for one more.
                Some((behind, until)) => {
                    star = Some((behind, until + 1));
                    (p, n) = (behind, until + 1);
                }
                None => return false,
            },
        }
    }
    part[p..].iter().all(|one| *one == '*')
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn ok<T, E: std::fmt::Display>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn what_a_part_of_a_pattern_stands_for() {
        for (part, name, goes) in [
            ("a.png", "a.png", true),
            ("a.png", "a_png", false),
            ("*.png", "a.png", true),
            ("*.png", ".png", false),
            (".*", ".env", true),
            ("*", ".env", false),
            ("*", "a", true),
            ("a*", "a", true),
            ("a?", "a", false),
            ("a?c", "aéc", true),
            ("*a*b*c", "xxaxxbxxcxc", true),
            ("*a*b*c", "xxaxxbxxcx", false),
            ("**x", "aax", true),
            ("*", "*", true),
            ("[a]", "a", false),
            ("", "a", false),
        ] {
            assert_eq!(goes_with(part, name), goes, "{part} {name}");
        }
        // It takes no longer the more stars there are.
        assert!(!goes_with(&"*a".repeat(400), &"a".repeat(255)));
    }

    #[test]
    fn the_files_that_patterns_name() {
        let dir = ok(tempfile::tempdir());
        let here = dir.path();
        let files = [
            "main.py",
            "out/a.png",
            "out/b.png",
            "out/b.txt",
            "out/deep/c.png",
            "out/deep/er/d.png",
            ".git/x.png",
            "out/.hidden/y.png",
            "other/deep/z.png",
        ];
        for file in files {
            let file = here.join(file);
            ok(fs::create_dir_all(file.parent().unwrap_or(here)));
            ok(fs::write(file, ""));
        }
        ok(symlink(here.join("out/a.png"), here.join("out/link.png")));
        ok(symlink(here.join("out"), here.join("linked")));
        ok(fs::write(here.join("out/new\nline.png"), ""));
        let find = |patterns: &[&str], most: usize| {
            let patterns: Vec<String> = patterns.iter().map(|pattern| (*pattern).to_owned()).collect();
            let (found, more) = find(here, &patterns, most);
            (found.into_iter().collect::<Vec<_>>().join(" "), more)
        };
        let deep = "out/a.png out/b.png out/deep/c.png out/deep/er/d.png";
        for (patterns, found) in [
            (&["main.py"][..], "main.py"),
            (&["out/*.png"], "out/a.png out/b.png"),
            (&["./out//*.png", "out/a.*"], "out/a.png out/b.png"),
            (&["*"], "main.py"),
            (&["*/*.png"], "out/a.png out/b.png"),
            (&["out/**/*.png"], deep),
            (&["out/**/**/*.png"], deep),
            (&["**/deep/**"], "other/deep/z.png out/deep/c.png out/deep/er/d.png"),
            (&["**/d*/*.png", "main.py"], "main.py other/deep/z.png out/deep/c.png"),
            (&[".git/*.png", "out/.hidden/**"], ".git/x.png out/.hidden/y.png"),
            (&["linked/*.png", "out/link.png", "out", "nothing", "out/../main.py", "", "/"], ""),
        ] {
            assert_eq!(find(patterns, 100), (found.to_owned(), false), "{patterns:?}");
        }
        assert_eq!(
            find(&["out/**"], 2),
            ("out/a.png out/b.png".to_owned(), true),
            "the first ones, and there are more"
        );
        // From somewhere else, and by its whole name.
        let whole = format!("{}/out/*.txt", here.display());
        assert_eq!(find(&[&whole], 1), (format!("{}/out/b.txt", here.display()), false));
    }

    #[test]
    fn other_file_systems_are_only_for_those_who_name_them() {
        let find = |pattern: &str| find(Path::new("/nowhere"), &[pattern.to_owned()], 10_000).0;
        assert!(find("/proc/sys/kernel/hostname").contains("/proc/sys/kernel/hostname"));
        assert!(find("/proc/sys/kernel/host*").contains("/proc/sys/kernel/hostname"));
        assert!(find("/pro?/sys/kernel/hostname").is_empty());
        assert!(find("no/such/folder/*").is_empty());
    }
}
