//! Stacks: the containers of one app find each other by name (contract: `fleet-protocol.md`
//! "Containers of a compose file"). The names are in every one's hosts file. The agent gives the
//! addresses they lead to before anything starts, so a container finds also those that come later.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::sync::Arc;

use super::container::Stack;

/// Names, each with the address it leads to.
pub type Names = BTreeMap<String, Ipv4Addr>;

/// What the names of a stack have together at most. A container reads its hosts file for every
/// name that it looks up.
const MAX_BYTES: usize = 64 * 1024;

/// An instance of a stack.
pub struct Member<'a> {
    pub stack: &'a Stack,
    pub instance: &'a str,
    pub address: Ipv4Addr,
    pub ready: bool,
}

/// The names of each stack, by its id. One that several instances have (two versions of a
/// service) leads to one that is ready, of these to the newest: ids are in the order of time.
pub fn names(mut members: Vec<Member<'_>>) -> HashMap<&str, Arc<Names>> {
    members.sort_unstable_by_key(|m| Reverse((m.ready, m.instance)));
    let mut stacks: HashMap<&str, (usize, Names)> = HashMap::new();
    for member in members {
        let (bytes, names) = stacks.entry(&member.stack.id).or_default();
        for name in &member.stack.names {
            if !names.contains_key(name) && *bytes + name.len() <= MAX_BYTES {
                *bytes += name.len();
                names.insert(name.clone(), member.address);
            }
        }
    }
    stacks.into_iter().map(|(id, (_, names))| (id, Arc::new(names))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stack(id: &str, names: &[&str]) -> Stack {
        Stack { id: id.to_owned(), names: names.iter().map(|n| (*n).to_owned()).collect(), joins: names.is_empty() }
    }

    fn at(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 96, 7, last)
    }

    #[test]
    fn a_name_leads_to_the_newest_that_is_ready() {
        let (web, db, other) = (stack("one", &["web"]), stack("one", &["db", "wp_db"]), stack("two", &["db"]));
        let joins = stack("one", &[]);
        let of = |ready: [bool; 2]| {
            let member = |stack, instance, address, ready| Member { stack, instance, address: at(address), ready };
            names(vec![
                member(&web, "a", 5, false),
                member(&db, "b", 6, ready[0]),
                member(&db, "c", 7, ready[1]),
                member(&other, "d", 8, true),
                member(&joins, "e", 9, true),
            ])
        };
        let one = |db| {
            let names = [("web", 5), ("db", db), ("wp_db", db)];
            Arc::new(names.into_iter().map(|(name, last)| (name.to_owned(), at(last))).collect::<Names>())
        };
        for (ready, db) in [([true, false], 6), ([true, true], 7), ([false, true], 7), ([false, false], 7)] {
            let names = of(ready);
            assert_eq!(names.get("one"), Some(&one(db)), "{ready:?}");
            assert_eq!(names.get("two").and_then(|two| two.get("db")), Some(&at(8)));
        }
    }

    #[test]
    fn the_names_of_a_stack_have_an_end() {
        let stacks: Vec<Stack> = (0..20)
            .map(|i| {
                let names: Vec<String> = (0..32).map(|n| format!("{i}-{n}-{}", "x".repeat(200))).collect();
                Stack { id: "one".to_owned(), names, joins: false }
            })
            .collect();
        let member = |stack| Member { stack, instance: "a", address: at(5), ready: true };
        let names = names(stacks.iter().map(member).collect());
        let bytes: usize = names.get("one").map_or(0, |names| names.keys().map(String::len).sum());
        assert!((MAX_BYTES - 256..=MAX_BYTES).contains(&bytes), "{bytes}");
    }
}
