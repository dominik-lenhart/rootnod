//! The owner's recent decisions on sudo requests that reached `ask` by the default (P8-03), for
//! `rootnod admin sudo suggest`. Built from the journal like [`crate::history`]: replayed at start and fed every record
//! appended since, so it survives a restart and needs nothing new in the journal. In memory and bounded: the last
//! [`DECISIONS_KEPT`] decisions and [`OPEN_KEPT`] open requests.

use std::collections::{HashMap, VecDeque};

use rootnod_core::{Action, Request};
use rootnod_policy::DEFAULT_RULE_ID;
use rootnod_policy::suggest::Decision;

use crate::journal::{Event, Record};

pub const DECISIONS_KEPT: usize = 4096;
pub const OPEN_KEPT: usize = 1024;

#[derive(Debug, Default)]
pub struct SudoLog {
    /// Requests of the default rule still open: id → the full sudo command line; `order` bounds it.
    open: HashMap<String, Vec<Vec<u8>>>,
    order: VecDeque<String>,
    decisions: VecDeque<Decision>,
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

impl SudoLog {
    fn decide(&mut self, id: &str, at: u64, approved: bool) {
        let Some(argv) = self.open.remove(id) else { return };
        if self.decisions.len() == DECISIONS_KEPT {
            self.decisions.pop_front();
        }
        self.decisions.push_back(Decision { at, argv, approved });
    }

    pub fn observe(&mut self, rec: &Record) {
        match &rec.event {
            // Only what reached ask by the default: a rule's ask or deny is the owner's choice already.
            Event::Requested { id, c, rule, verdict } if rule == DEFAULT_RULE_ID && verdict == "ask" => {
                let Some(req) = unhex(c).and_then(|c| Request::decode(&c).ok()) else { return };
                let Action::Sudo(s) = req.action else { return };
                if s.service != "sudo" {
                    return;
                }
                if self.order.len() == OPEN_KEPT
                    && let Some(old) = self.order.pop_front()
                {
                    self.open.remove(&old);
                }
                self.order.push_back(id.clone());
                self.open.insert(id.clone(), s.argv);
            }
            // The owner said yes: with a passkey, an unlocked device key, or at root's terminal. A grant is not a new
            // decision on this command line, so it is not counted.
            Event::Allowed { id, via, .. } if matches!(via.as_str(), "approval" | "unlock" | "terminal") => {
                self.decide(id, rec.ts, true);
            }
            // Expired or abandoned is no decision; every other denial (the owner, the hub, invalid) counts against it.
            Event::Denied { id, via, .. } => {
                if matches!(via.as_str(), "expired" | "abandoned") {
                    self.open.remove(id);
                } else {
                    self.decide(id, rec.ts, false);
                }
            }
            Event::Recovered { id } => {
                self.open.remove(id);
            }
            Event::Allowed { id, .. } => {
                self.open.remove(id);
            }
            _ => {}
        }
    }

    /// The decisions kept, oldest first.
    pub fn decisions(&self) -> Vec<Decision> {
        self.decisions.iter().cloned().collect()
    }
}
