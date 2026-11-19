//! Connections that have not yet proved they hold the token, and how many of them there may be.
//!
//! They used to draw on the one budget every session shares: 256 connections that sent nothing held
//! every place for ten seconds each, and while they did, no caller that did hold the token could
//! open a session. Now a connection is only pending until its handshake completes, pending
//! connections have a budget of their own, and that budget cannot be held: when it is full the
//! OLDEST pending connection is closed to admit the new one. A caller that proves itself in
//! milliseconds is therefore always admitted, and a crowd of silent connections only replaces
//! itself. Nothing here can tell callers apart before they have proved anything - every one of them
//! arrives from loopback - so age is the only fair order there is.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use tokio::sync::oneshot;

/// Pending handshakes this daemon holds at once. Small on purpose: each is a socket and a task
/// held for a caller that has proved nothing, and a full budget turns the oldest away rather than
/// the newest, so its size bounds what silent connections cost and not who gets in.
pub const CAPACITY: usize = 64;

#[derive(Default)]
struct Queue {
    next: u64,
    /// Oldest first. Dropping a sender is how its connection learns it was turned away.
    waiting: VecDeque<(u64, oneshot::Sender<()>)>,
}

pub struct Pending {
    capacity: usize,
    queue: Mutex<Queue>,
}

/// One connection's place among the pending. Dropped when its handshake ends, however it ends.
pub struct Place {
    id: u64,
    pending: Arc<Pending>,
    turned_away: oneshot::Receiver<()>,
}

impl Pending {
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self { capacity: capacity.max(1), queue: Mutex::new(Queue::default()) })
    }

    /// Takes a place for a new connection, closing the oldest pending one first if there is none.
    pub fn admit(self: &Arc<Self>) -> Place {
        let (turn_away, turned_away) = oneshot::channel();
        let mut queue = self.queue.lock().unwrap();
        while queue.waiting.len() >= self.capacity {
            queue.waiting.pop_front();
        }
        let id = queue.next;
        queue.next += 1;
        queue.waiting.push_back((id, turn_away));
        Place { id, pending: Arc::clone(self), turned_away }
    }

    #[cfg(test)]
    fn waiting(&self) -> usize {
        self.queue.lock().unwrap().waiting.len()
    }
}

impl Place {
    /// Resolves when a newer connection has taken this one's place.
    pub async fn turned_away(&mut self) {
        // Err is the sender being dropped, which is the only way this ever resolves.
        let _ = (&mut self.turned_away).await;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.pending.queue.lock().unwrap().waiting.retain(|(id, _)| *id != self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn was_turned_away(place: &mut Place) -> bool {
        tokio::time::timeout(Duration::from_millis(50), place.turned_away()).await.is_ok()
    }

    /// The control is the third line: inside the budget nobody is turned away.
    #[tokio::test]
    async fn a_full_budget_turns_the_oldest_away_and_never_the_newest() {
        let pending = Pending::new(2);
        let (mut first, mut second) = (pending.admit(), pending.admit());
        assert!(!was_turned_away(&mut first).await && !was_turned_away(&mut second).await);

        let mut third = pending.admit();
        assert!(was_turned_away(&mut first).await, "the oldest gives up its place");
        assert!(!was_turned_away(&mut second).await && !was_turned_away(&mut third).await);
        assert_eq!(pending.waiting(), 2, "the budget is never exceeded");

        let mut fourth = pending.admit();
        assert!(was_turned_away(&mut second).await, "then the next oldest");
        assert!(!was_turned_away(&mut third).await && !was_turned_away(&mut fourth).await);
    }

    /// A handshake that completed is no longer pending: it frees its place, and it is not the one
    /// a later crowd turns away.
    #[tokio::test]
    async fn a_finished_handshake_frees_its_place() {
        let pending = Pending::new(2);
        let first = pending.admit();
        let mut second = pending.admit();
        drop(first);
        assert_eq!(pending.waiting(), 1);

        let mut third = pending.admit();
        assert!(!was_turned_away(&mut second).await && !was_turned_away(&mut third).await, "there was room");
        drop(second);
        drop(third);
        assert_eq!(pending.waiting(), 0);
    }

    /// 256 silent connections used to shut every caller out for ten seconds. Whatever arrives
    /// last is admitted, however many arrived before it.
    #[tokio::test]
    async fn a_crowd_of_silent_connections_cannot_keep_a_new_one_out() {
        let pending = Pending::new(CAPACITY);
        let mut crowd: Vec<Place> = (0..300).map(|_| pending.admit()).collect();
        let mut caller = pending.admit();
        assert!(!was_turned_away(&mut caller).await);
        assert_eq!(pending.waiting(), CAPACITY);
        assert!(was_turned_away(&mut crowd[0]).await && was_turned_away(&mut crowd[200]).await);
    }
}
