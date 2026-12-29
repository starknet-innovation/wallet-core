//! When the wallet first saw each site: the extension's
//! `packages/features/permissions/src/origin-history.ts`. Plain data outside the vault, one JSON
//! object of origin to first-seen milliseconds, kept to the newest `max_origins`. Times are the
//! host's wall clock, as `PriceBook`'s are: a wrong clock only mislabels a site's age.

use std::cell::{OnceCell, RefCell};
use std::rc::Rc;
use std::sync::Mutex;

use serde_json::{Map, Value};

use super::blocklist::origin_host;
use crate::host::Storage;
use crate::Error;

/// `createOriginHistoryStore` over the wallet's file and cap.
pub struct OriginHistory<'a> {
    pub storage: &'a dyn Storage,
    pub file: &'static str,
    pub max_origins: usize,
}

// Hosts can construct a fresh storage adapter for every visit. Serialize the entire
// read/modify/replace across threads, even when the adapters have different addresses.
static WRITER: Mutex<()> = Mutex::new(());

struct Visits {
    entries: Vec<(String, f64)>,
    revision: usize,
}

struct Active {
    // Only compared while the enclosing record call still borrows the storage.
    storage: *const (),
    file: &'static str,
    visits: Rc<OnceCell<RefCell<Visits>>>,
}

thread_local! {
    static ACTIVE: RefCell<Vec<Active>> = const { RefCell::new(Vec::new()) };
}

struct Scope;

impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|stack| stack.pop());
    }
}

impl OriginHistory<'_> {
    // `readMap`: a missing or malformed file reads as empty; an entry that is not a wallet origin
    // with a whole, non-negative, safe time is dropped.
    fn read(&self) -> Result<Vec<(String, f64)>, Error> {
        let Some(bytes) = self.storage.read(self.file)? else {
            return Ok(Vec::new());
        };
        let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&bytes) else {
            return Ok(Vec::new());
        };
        Ok(map
            .into_iter()
            .filter_map(|(origin, at)| {
                let at = at.as_f64().filter(|at| is_timestamp(*at))?;
                origin_host(&origin).is_some().then_some((origin, at))
            })
            .collect())
    }

    /// When `origin` was first seen, or `None` for never.
    pub fn first_seen(&self, origin: &str) -> Result<Option<f64>, Error> {
        Ok(self
            .read()?
            .into_iter()
            .find(|(seen, _)| seen == origin)
            .map(|(_, at)| at))
    }

    /// `record`: the first-seen time, written now if there was none. An origin that is not a
    /// wallet origin is not kept, and reads as seen now.
    pub fn record(&self, origin: &str, now_ms: f64) -> Result<f64, Error> {
        if origin_host(origin).is_none() || !is_timestamp(now_ms) {
            return Ok(now_ms);
        }
        let storage = std::ptr::from_ref(self.storage).cast::<()>();
        let (outermost, active) = ACTIVE.with_borrow(|stack| {
            let active = stack
                .iter()
                .find(|a| a.storage == storage && a.file == self.file);
            (stack.is_empty(), active.map(|a| Rc::clone(&a.visits)))
        });
        // A synchronous storage callback must not wait on its own lock. Share the
        // pending map only with callbacks on this same store and file.
        if let Some(visits) = active {
            // During the initial read there is no safe base to extend yet.
            let current = visits
                .get()
                .ok_or_else(|| Error::storage("origin history busy"))?;
            return self.insert(current, origin, now_ms);
        }
        let _lock = outermost.then(|| WRITER.lock().unwrap_or_else(|e| e.into_inner()));
        let visits = Rc::new(OnceCell::new());
        ACTIVE.with_borrow_mut(|stack| {
            stack.push(Active {
                storage,
                file: self.file,
                visits: Rc::clone(&visits),
            })
        });
        let _scope = Scope;
        let entries = self.read()?;
        let current = visits.get_or_init(|| {
            RefCell::new(Visits {
                entries,
                revision: 0,
            })
        });
        self.insert(current, origin, now_ms)
    }

    fn insert(&self, visits: &RefCell<Visits>, origin: &str, now_ms: f64) -> Result<f64, Error> {
        {
            let mut visits = visits.borrow_mut();
            let seen = &mut visits.entries;
            if let Some((_, at)) = seen.iter().find(|(known, _)| known == origin) {
                return Ok(*at);
            }
            seen.push((origin.to_owned(), now_ms));
            // `pruneOldest`: the newest `max_origins` stay.
            if seen.len() > self.max_origins {
                seen.sort_by(|a, b| b.1.total_cmp(&a.1));
                seen.truncate(self.max_origins);
            }
            visits.revision += 1;
        }
        loop {
            let (body, revision) = {
                let visits = visits.borrow();
                let map: Map<String, Value> = visits
                    .entries
                    .iter()
                    // A safe integer, so whole in `u64` and written without a `.0`.
                    .map(|(origin, at)| (origin.clone(), Value::from(*at as u64)))
                    .collect();
                (
                    serde_json::to_vec(&map).map_err(|_| Error::storage("origin history"))?,
                    visits.revision,
                )
            };
            self.storage.write(self.file, &body)?;
            // A nested write may have landed just before this replacement.
            if visits.borrow().revision == revision {
                break;
            }
        }
        Ok(now_ms)
    }
}

// `isTimestamp`: `Number.isSafeInteger(value) && value >= 0`.
fn is_timestamp(value: f64) -> bool {
    value.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(&value)
}

#[cfg(test)]
#[path = "origin_history_tests.rs"]
mod tests;
