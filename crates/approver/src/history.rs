//! The recent requests and what became of them, for the hub's history (P2-04). Built from the journal: replayed at
//! start and fed every record appended since, so it covers every path (the hub, the root terminal, policy, grants,
//! expiry, recovery) and survives restarts. In memory, bounded to [`HISTORY_LEN`] requests.

use std::collections::VecDeque;

use serde::Serialize;

use crate::journal::{Event, Record};

pub const HISTORY_LEN: usize = 200;

/// What became of a request so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryState {
    /// Waiting for a decision.
    Pending,
    /// Approved; sudo has not picked it up yet.
    Approved,
    /// Allowed and consumed: the command ran (or was handed to sudo to run).
    Ran,
    /// Denied by policy, the owner or root, expired, abandoned or invalid (see `via` and `reason`).
    Denied,
    /// Still open when the approver restarted; never allowable.
    Recovered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistoryItem {
    /// Journal sequence of the request record: the order, and the paging cursor.
    pub seq: u64,
    pub id: String,
    /// The canonical encoding C, hex, as journaled.
    pub c: String,
    pub rule: String,
    /// The policy's verdict at admission: allow, ask or deny.
    pub verdict: String,
    pub requested_at: u64,
    pub state: HistoryState,
    /// Who decided: policy, grant, hub, terminal, expired, abandoned, invalid, ...
    pub via: Option<String>,
    /// The scope of an approval (once, command:N, rule:N).
    pub scope: Option<String>,
    pub reason: Option<String>,
    pub decided_at: Option<u64>,
    /// `c` was left out: too large to send (see `crate::hub::SHOW_LIMIT`).
    pub too_large: bool,
    /// The judge's verdict from `auto.log` (ADR-0016 §5), details only: whether the request ran, and how, is the
    /// journal's (`via: "auto"` marks an automatic approval).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub judgement: Option<serde_json::Value>,
}

#[derive(Debug, Default)]
pub struct History(VecDeque<HistoryItem>);

impl History {
    pub fn observe(&mut self, rec: &Record) {
        let ts = rec.ts;
        match &rec.event {
            Event::Requested { id, c, rule, verdict } => {
                if self.0.len() == HISTORY_LEN {
                    self.0.pop_front();
                }
                self.0.push_back(HistoryItem {
                    seq: rec.seq,
                    id: id.clone(),
                    c: c.clone(),
                    rule: rule.clone(),
                    verdict: verdict.clone(),
                    requested_at: ts,
                    state: HistoryState::Pending,
                    via: None,
                    scope: None,
                    reason: None,
                    decided_at: None,
                    too_large: false,
                    judgement: None,
                });
            }
            Event::Allowed { id, via, scope, .. } => self.update(id, |h| {
                h.state = HistoryState::Approved;
                h.via = Some(via.clone());
                h.scope = scope.clone();
                h.decided_at = Some(ts);
            }),
            Event::Consumed { id } => self.update(id, |h| h.state = HistoryState::Ran),
            Event::Denied { id, via, reason } => self.update(id, |h| {
                h.state = HistoryState::Denied;
                h.via = Some(via.clone());
                h.reason = Some(reason.clone());
                h.decided_at = Some(ts);
            }),
            Event::Recovered { id } => self.update(id, |h| {
                h.state = HistoryState::Recovered;
                h.decided_at = Some(ts);
            }),
            _ => {}
        }
    }

    fn update(&mut self, id: &str, f: impl FnOnce(&mut HistoryItem)) {
        // Newest first: a final record follows its request closely.
        if let Some(h) = self.0.iter_mut().rev().find(|h| h.id == id) {
            f(h);
        }
    }

    /// Up to `limit` decided requests older than `before` (a `seq`), newest first, and whether more remain. Pending
    /// ones are the pending feed's. An encoding over `show_limit` bytes is left out (`c` empty, `too_large`).
    pub fn page(&self, before: Option<u64>, limit: usize, show_limit: usize) -> (Vec<HistoryItem>, bool) {
        let mut rest = self
            .0
            .iter()
            .rev()
            .filter(|h| h.state != HistoryState::Pending && before.is_none_or(|b| h.seq < b))
            .peekable();
        let mut out = Vec::new();
        while out.len() < limit
            && let Some(h) = rest.next()
        {
            let mut h = h.clone();
            if h.c.len() / 2 > show_limit {
                h.c.clear();
                h.too_large = true;
            }
            out.push(h);
        }
        (out, rest.peek().is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(seq: u64, event: Event) -> Record {
        Record { seq, ts: 1000 + seq, event }
    }

    fn requested(seq: u64, id: &str) -> Record {
        rec(seq, Event::Requested { id: id.into(), c: "00".into(), rule: "r".into(), verdict: "ask".into() })
    }

    #[test]
    fn follows_each_request_to_its_end() {
        let mut h = History::default();
        h.observe(&requested(1, "a"));
        h.observe(&requested(2, "b"));
        h.observe(&requested(3, "c"));
        h.observe(&requested(4, "d"));
        h.observe(&rec(
            5,
            Event::Allowed { id: "a".into(), via: "hub".into(), scope: Some("once".into()), credential: Some(0) },
        ));
        h.observe(&rec(6, Event::Consumed { id: "a".into() }));
        h.observe(&rec(
            7,
            Event::Denied { id: "b".into(), via: "expired".into(), reason: "no decision in time".into() },
        ));
        h.observe(&rec(8, Event::Recovered { id: "c".into() }));
        let (items, more) = h.page(None, 10, 1 << 20);
        assert!(!more);
        let got: Vec<(&str, HistoryState, Option<&str>)> =
            items.iter().map(|i| (i.id.as_str(), i.state, i.via.as_deref())).collect();
        assert_eq!(
            got,
            [
                ("c", HistoryState::Recovered, None),
                ("b", HistoryState::Denied, Some("expired")),
                ("a", HistoryState::Ran, Some("hub")),
            ],
            "newest first, pending (d) left to the pending feed"
        );
        assert_eq!((items[2].scope.as_deref(), items[2].decided_at), (Some("once"), Some(1005)));
    }

    #[test]
    fn bounded_and_paged() {
        let mut h = History::default();
        for i in 0..(HISTORY_LEN as u64 + 10) {
            h.observe(&requested(i, &format!("{i:016x}")));
            h.observe(&rec(i, Event::Denied { id: format!("{i:016x}"), via: "policy".into(), reason: "x".into() }));
        }
        assert_eq!(h.0.len(), HISTORY_LEN);
        let (first, more) = h.page(None, 20, 1 << 20);
        assert!(more && first.len() == 20 && first[0].seq == HISTORY_LEN as u64 + 9);
        let (next, _) = h.page(Some(first[19].seq), 20, 1 << 20);
        assert_eq!(next[0].seq, first[19].seq - 1);
        // An encoding over the limit is left out, never sent in full.
        let (small, _) = h.page(None, 1, 0);
        assert!(small[0].too_large && small[0].c.is_empty());
    }
}
