//! The post-quantum half of a scan batch (the extension's `scanPqRecoveryIndex`). It starts only
//! once the batch's plain shapes are judged, so the two never burst a node together (Bramble
//! #1193), and derives nothing from the phrase before then.
//!
//! Each index has one address per scheme and class: the plain `OpenZeppelin` key of the
//! `Account` ladder, hybrid, with that scheme's key. Each address's class is probed; an
//! undeployed one reads its balances and is listed only when funded, at its creation signer; a
//! deployed one under a post-quantum class reads its signer at one pinned block
//! (`PqObservationRead`) and is listed only when protected. Another class, or an unprotected
//! account, is never listed: the wallet could not sign for it. Any failure pauses the scan.

use std::collections::HashMap;

use super::pq::{account_address, pq_public_key, PqMode, PqScheme};
use super::pq_read::{PqObservation, PqObservationRead, MAX_REQUESTS};
use super::scan::{class_hash_request, judge_class_hash, matched, paused};
use super::scan_rules::{Found, PqPick, ScanConfig};
use super::{AccountFamily, Ladder};
use crate::kms::account_public_key;
use crate::rpc::{self, Request, Response};
use crate::{felt, Error};

struct Probe {
    found: Found,
    address_scheme: PqScheme,
    read: Option<PqObservationRead>,
}

#[derive(Debug, Clone, Copy)]
enum Slot {
    Class(usize),
    Balance(usize),
    Read(usize),
}

/// One batch's post-quantum reads in flight.
pub(super) struct PqStage {
    probes: Vec<Probe>,
    outstanding: HashMap<u64, Slot>,
}

/// Where the stage stands after a round.
pub(super) enum PqProgress {
    More(PqStage, Vec<Request>),
    /// The candidates to list.
    Done(Vec<Found>),
}

fn take_id(next_id: &mut u64, count: u64) -> u64 {
    let id = *next_id;
    *next_id += count;
    id
}

/// Derives the batch's protected addresses and returns their class probes, or `None` when the
/// wallet scans none.
pub(super) fn start(
    phrase: &str,
    passphrase: Option<&str>,
    config: &ScanConfig,
    indexes: &[u32],
    next_id: &mut u64,
) -> Result<Option<(PqStage, Vec<Request>)>, Error> {
    if config.pq_classes.is_empty() {
        return Ok(None);
    }
    let mut probes = Vec::new();
    for &account_index in indexes {
        let stark_key = account_public_key(phrase, passphrase, Ladder::Account, account_index)?;
        for address_scheme in PqScheme::ALL {
            let key = pq_public_key(phrase, passphrase, address_scheme, account_index)?;
            for class_hash in &config.pq_classes {
                let mode = PqMode::Hybrid;
                let address = account_address(&stark_key, address_scheme, mode, &key, class_hash)?;
                probes.push(Probe {
                    found: Found {
                        family: AccountFamily::OpenZeppelin,
                        ladder: Ladder::Account,
                        class_hash: *class_hash,
                        account_index,
                        address,
                        deployed: false,
                        funded: false,
                        live_class: None,
                        restriction: None,
                        privacy_elsewhere: false,
                        pq: None,
                    },
                    address_scheme,
                    read: None,
                });
            }
        }
    }
    Ok(Some(stage(probes, next_id)))
}

/// The class probe of each address.
fn stage(probes: Vec<Probe>, next_id: &mut u64) -> (PqStage, Vec<Request>) {
    let mut outstanding = HashMap::new();
    let mut requests = Vec::new();
    for (position, probe) in probes.iter().enumerate() {
        let id = take_id(next_id, 1);
        outstanding.insert(id, Slot::Class(position));
        requests.push(Request::new(
            id,
            class_hash_request(id, &probe.found.address),
        ));
    }
    (
        PqStage {
            probes,
            outstanding,
        },
        requests,
    )
}

impl PqStage {
    /// Judges a round's responses: the next round's requests, or the candidates once every
    /// read has finished.
    pub(super) fn submit(
        mut self,
        config: &ScanConfig,
        responses: &[Response],
        next_id: &mut u64,
    ) -> Result<PqProgress, Error> {
        let mut requests = Vec::new();
        let mut outstanding = HashMap::new();
        for (slot, response) in matched(&self.outstanding, responses)? {
            let (body, id) = (&response.body, response.id);
            match slot {
                Slot::Class(position) => {
                    let probe = &mut self.probes[position];
                    match judge_class_hash(body, id)? {
                        None => {
                            for token in &config.tokens {
                                let id = take_id(next_id, 1);
                                let account = felt::canonical(&probe.found.address);
                                let body =
                                    rpc::balance_of_request(id, &felt::canonical(token), &account)?;
                                outstanding.insert(id, Slot::Balance(position));
                                requests.push(Request::new(id, body));
                            }
                        }
                        Some(class) if config.pq_classes.contains(&class) => {
                            probe.found.live_class = Some(class);
                            let first = take_id(next_id, MAX_REQUESTS);
                            let classes = config.pq_classes.clone();
                            let address = probe.found.address;
                            let read = PqObservationRead::starting_at(
                                config.network,
                                address,
                                classes,
                                first,
                            );
                            probe.read = Some(read);
                        }
                        // Another class: never a protected account this wallet signs for.
                        Some(_) => {}
                    }
                }
                Slot::Balance(position) => {
                    let balance = rpc::parse_balance_of(body, id).map_err(|_| paused())?;
                    if balance != "0" {
                        let probe = &mut self.probes[position];
                        probe.found.funded = true;
                        probe.found.pq = Some(PqPick {
                            address_scheme: probe.address_scheme,
                            scheme: probe.address_scheme,
                            mode: PqMode::Hybrid,
                        });
                    }
                }
                Slot::Read(position) => {
                    let probe = &mut self.probes[position];
                    let read = probe.read.as_mut().ok_or_else(paused)?;
                    read.accept_response(id, body).map_err(|_| paused())?;
                    if let Some(outcome) = read.outcome() {
                        if let PqObservation::Protected { scheme, mode, .. } =
                            outcome.map_err(|_| paused())?
                        {
                            probe.found.deployed = true;
                            probe.found.pq = Some(PqPick {
                                address_scheme: probe.address_scheme,
                                scheme,
                                mode,
                            });
                        }
                    }
                }
            }
        }
        // Every read in flight answered this round (`matched` holds the round to its ids), so
        // each unfinished one has its next request ready.
        for (position, probe) in self.probes.iter_mut().enumerate() {
            let Some(read) = probe.read.as_mut() else {
                continue;
            };
            if let Some(request) = read.next_request() {
                outstanding.insert(request.id, Slot::Read(position));
                requests.push(request);
            } else if let Some(Err(_)) = read.outcome() {
                return Err(paused());
            }
        }
        if requests.is_empty() {
            let listed = self.probes.into_iter().map(|probe| probe.found);
            return Ok(PqProgress::Done(
                listed.filter(|found| found.pq.is_some()).collect(),
            ));
        }
        self.outstanding = outstanding;
        Ok(PqProgress::More(self, requests))
    }
}

#[cfg(test)]
#[path = "scan_pq_tests.rs"]
mod tests;
