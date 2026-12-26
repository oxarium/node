//! Locks by name. One is there for as long as somebody has it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

#[derive(Default)]
pub struct Named<L>(Mutex<HashMap<String, Weak<L>>>);

impl<L: Default> Named<L> {
    pub fn get(&self, name: &str) -> Arc<L> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|_, lock| lock.strong_count() > 0);
        let lock = all.get(name).and_then(Weak::upgrade).unwrap_or_default();
        all.insert(name.to_owned(), Arc::downgrade(&lock));
        lock
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_has_one_lock_and_nothing_stays_of_it() {
        let named = Named::<Mutex<()>>::default();
        let (one, same, other) = (named.get("a"), named.get("a"), named.get("b"));
        assert!(Arc::ptr_eq(&one, &same) && !Arc::ptr_eq(&one, &other));
        drop((one, same, other));
        drop(named.get("c"));
        assert_eq!(named.0.lock().unwrap_or_else(PoisonError::into_inner).len(), 1, "only the last one");
    }
}
