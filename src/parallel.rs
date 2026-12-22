//! Processing numbered jobs on several threads with the results in order.

use std::collections::BTreeMap;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

use crate::error::{Error, Result};

/// Which jobs are started and which results are already used.
struct Progress {
    started: usize,
    finished: usize,
    stopped: bool,
}

struct Queue {
    progress: Mutex<Progress>,
    changed: Condvar,
    total: usize,
    /// How far the started jobs may get ahead of the used results: this bounds the memory.
    window: usize,
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the next job, or `None` when there is nothing left to do.
    fn take(&self) -> Option<usize> {
        let mut progress = self
            .changed
            .wait_while(self.lock(), |progress| {
                !progress.stopped
                    && progress.started < self.total
                    && progress.started >= progress.finished + self.window
            })
            .unwrap_or_else(PoisonError::into_inner);
        if progress.stopped || progress.started >= self.total {
            return None;
        }
        progress.started += 1;
        Some(progress.started - 1)
    }

    fn update(&self, change: impl FnOnce(&mut Progress)) {
        change(&mut self.lock());
        self.changed.notify_all();
    }
}

/// Runs `work` for the numbers from 0 to `total` and passes the results to `sink` in order.
///
/// Stops at the first error.
pub(crate) fn in_order<T: Send>(
    total: usize,
    threads: usize,
    work: impl Fn(usize) -> Result<T> + Sync,
    mut sink: impl FnMut(T) -> Result<()>,
) -> Result<()> {
    let queue = Queue {
        progress: Mutex::new(Progress {
            started: 0,
            finished: 0,
            stopped: false,
        }),
        changed: Condvar::new(),
        total,
        window: threads * 2,
    };
    let (sender, results) = sync_channel(threads);
    thread::scope(|scope| {
        for _ in 0..threads {
            let (queue, work, sender) = (&queue, &work, sender.clone());
            scope.spawn(move || worker(queue, work, &sender));
        }
        drop(sender);
        let mut waiting = BTreeMap::new();
        let mut next = 0;
        let mut outcome = Ok(());
        for (index, result) in results {
            if outcome.is_err() {
                continue;
            }
            waiting.insert(index, result);
            while let Some(result) = waiting.remove(&next) {
                outcome = result.and_then(&mut sink);
                next += 1;
                if outcome.is_err() {
                    break;
                }
            }
            queue.update(|progress| {
                progress.finished = next;
                progress.stopped = outcome.is_err();
            });
        }
        if outcome.is_ok() && next < total {
            outcome = Err(Error::Invalid(
                "обробку перервано через внутрішню помилку".to_owned(),
            ));
        }
        outcome
    })
}

fn worker<T>(
    queue: &Queue,
    work: &impl Fn(usize) -> Result<T>,
    sender: &SyncSender<(usize, Result<T>)>,
) {
    while let Some(index) = queue.take() {
        if sender.send((index, work(index))).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_come_in_order() {
        let mut found = Vec::new();
        let sink = |value| {
            found.push(value);
            Ok(())
        };
        in_order(500, 8, |index| Ok(index * 2), sink).unwrap();
        assert_eq!(found, (0..500).map(|index| index * 2).collect::<Vec<_>>());
    }

    #[test]
    fn the_first_error_stops_the_work() {
        let work = |index| {
            if index == 5 {
                Err(Error::Invalid("five".to_owned()))
            } else {
                Ok(index)
            }
        };
        let mut count = 0;
        let result = in_order(100_000, 4, work, |_| {
            count += 1;
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(count, 5);
    }
}
