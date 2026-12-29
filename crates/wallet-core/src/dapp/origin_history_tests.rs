//! Ported from the extension's `packages/features/permissions/tests/origin-history.test.ts` and
//! `origin-history-prune.test.ts`.

use super::*;
use crate::host::testing::Memory;

const FILE: &str = "origin-history.json";

fn history(storage: &Memory) -> OriginHistory<'_> {
    OriginHistory {
        storage,
        file: FILE,
        max_origins: 500,
    }
}

#[test]
fn records_the_first_seen_time_once_and_keeps_it() {
    let storage = Memory::default();
    let h = history(&storage);
    assert_eq!(h.first_seen("https://dapp.example").ok(), Some(None));
    assert_eq!(
        h.record("https://dapp.example", 5_000.0).ok(),
        Some(5_000.0)
    );
    assert_eq!(
        h.record("https://dapp.example", 15_000.0).ok(),
        Some(5_000.0)
    );
    // Another instance over the same file reads it back.
    assert_eq!(
        history(&storage).first_seen("https://dapp.example").ok(),
        Some(Some(5_000.0))
    );
    let stored = storage.0.borrow().get(FILE).cloned().unwrap_or_default();
    assert_eq!(stored, br#"{"https://dapp.example":5000}"#);
}

#[test]
fn ignores_invalid_origins_without_writing() {
    let storage = Memory::default();
    let h = history(&storage);
    assert_eq!(h.record("not-an-origin", 42.0).ok(), Some(42.0));
    assert_eq!(h.first_seen("not-an-origin").ok(), Some(None));
    assert!(storage.0.borrow().is_empty());
}

#[test]
fn drops_corrupt_entries_and_reads_a_corrupt_file_as_empty() {
    let storage = Memory::default();
    let entries = br#"{"bad key":1,"https://neg.example":-5,"https://half.example":1.5,"https://ok.example":42}"#;
    storage.0.borrow_mut().insert(FILE.into(), entries.to_vec());
    let h = history(&storage);
    assert_eq!(h.first_seen("https://ok.example").ok(), Some(Some(42.0)));
    assert_eq!(h.first_seen("https://neg.example").ok(), Some(None));
    assert_eq!(h.first_seen("https://half.example").ok(), Some(None));
    storage.0.borrow_mut().insert(FILE.into(), b"[1]".to_vec());
    assert_eq!(h.first_seen("https://ok.example").ok(), Some(None));
}

#[test]
fn keeps_the_newest_five_hundred() {
    let storage = Memory::default();
    let h = history(&storage);
    for index in 0..502_u32 {
        let origin = format!("https://d{index}.example");
        assert!(h.record(&origin, f64::from(index + 1)).is_ok());
    }
    let stored = storage.0.borrow().get(FILE).cloned().unwrap_or_default();
    let map: Map<String, Value> = serde_json::from_slice(&stored).unwrap_or_default();
    assert_eq!(map.len(), 500);
    assert_eq!(h.first_seen("https://d0.example").ok(), Some(None));
    assert_eq!(h.first_seen("https://d1.example").ok(), Some(None));
    assert_eq!(h.first_seen("https://d2.example").ok(), Some(Some(3.0)));
    assert_eq!(h.first_seen("https://d501.example").ok(), Some(Some(502.0)));
}

#[derive(Default)]
struct Interleaved {
    store: Memory,
    during_read: std::cell::Cell<bool>,
    during_write: std::cell::Cell<bool>,
}

impl Interleaved {
    fn history(&self) -> OriginHistory<'_> {
        OriginHistory {
            storage: self,
            ..history(&self.store)
        }
    }
}

impl Storage for Interleaved {
    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        if self.during_read.replace(false) {
            assert!(self.history().record("https://b.example", 2.0).is_err());
        }
        self.store.read(key)
    }

    fn write(&self, key: &str, body: &[u8]) -> Result<(), Error> {
        if self.during_write.replace(false) {
            self.history().record("https://b.example", 2.0)?;
        }
        self.store.write(key, body)
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), Error> {
        self.store.rename(from, to)
    }
}

#[test]
fn a_visit_during_replacement_survives_the_outer_write() {
    let storage = Interleaved::default();
    storage.during_write.set(true);
    assert_eq!(
        storage.history().record("https://a.example", 1.0).ok(),
        Some(1.0)
    );
    let reopened = history(&storage.store);
    assert_eq!(
        reopened.first_seen("https://a.example").ok(),
        Some(Some(1.0))
    );
    assert_eq!(
        reopened.first_seen("https://b.example").ok(),
        Some(Some(2.0))
    );
}

#[test]
fn reentry_before_the_history_is_loaded_cannot_replace_it() {
    let storage = Interleaved::default();
    let h = storage.history();
    assert!(h.record("https://a.example", 1.0).is_ok());
    storage.during_read.set(true);
    assert!(h.record("https://c.example", 3.0).is_ok());
    assert_eq!(h.first_seen("https://a.example").ok(), Some(Some(1.0)));
    assert_eq!(h.record("https://b.example", 4.0).ok(), Some(4.0));
}

#[test]
fn parallel_adapters_keep_all_visits() {
    struct Adapter<'a>(&'a Mutex<Option<Vec<u8>>>);
    impl Storage for Adapter<'_> {
        fn read(&self, _: &str) -> Result<Option<Vec<u8>>, Error> {
            let bytes = self.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
            std::thread::yield_now();
            Ok(bytes)
        }

        fn write(&self, _: &str, body: &[u8]) -> Result<(), Error> {
            *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(body.to_vec());
            Ok(())
        }

        fn rename(&self, _: &str, _: &str) -> Result<(), Error> {
            unreachable!()
        }
    }

    let file = Mutex::new(None);
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for i in 0..8 {
            let adapter = Adapter(&file);
            let start = &start;
            scope.spawn(move || {
                let h = OriginHistory {
                    storage: &adapter,
                    file: FILE,
                    max_origins: 8,
                };
                start.wait();
                assert!(h
                    .record(&format!("https://d{i}.example"), f64::from(i))
                    .is_ok());
            });
        }
    });
    let h = OriginHistory {
        storage: &Adapter(&file),
        file: FILE,
        max_origins: 8,
    };
    for i in 0..8 {
        assert_eq!(
            h.first_seen(&format!("https://d{i}.example")).ok(),
            Some(Some(f64::from(i)))
        );
    }
}
