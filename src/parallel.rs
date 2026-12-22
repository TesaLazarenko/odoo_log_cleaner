//! Processing a sequence of jobs on several threads with the results in order.

use std::collections::BTreeMap;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

use crate::error::Result;

/// The jobs that nobody has taken yet.
struct Jobs<I> {
    iterator: I,
    started: usize,
}

/// Which results are already used.
struct Progress {
    finished: usize,
    stopped: bool,
}

struct Queue<I> {
    jobs: Mutex<Jobs<I>>,
    progress: Mutex<Progress>,
    changed: Condvar,
    /// How far the started jobs may get ahead of the used results: this bounds the memory.
    window: usize,
}

/// Locks the mutex even if another thread has panicked.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<J, I: Iterator<Item = J>> Queue<I> {
    /// Returns the next job with its number, or `None` when there is nothing left to do.
    fn take(&self) -> Option<(usize, J)> {
        let mut jobs = lock(&self.jobs);
        let is_far = |progress: &mut Progress| {
            !progress.stopped && jobs.started >= progress.finished + self.window
        };
        let progress = self
            .changed
            .wait_while(lock(&self.progress), is_far)
            .unwrap_or_else(PoisonError::into_inner);
        if progress.stopped {
            return None;
        }
        drop(progress);
        let job = jobs.iterator.next()?;
        jobs.started += 1;
        Some((jobs.started - 1, job))
    }
}

impl<I> Queue<I> {
    fn update(&self, change: impl FnOnce(&mut Progress)) {
        change(&mut lock(&self.progress));
        self.changed.notify_all();
    }
}

/// Stops the others when its thread panics: they would wait for the missing result forever.
struct Alarm<'a, I>(&'a Queue<I>);

impl<I> Drop for Alarm<'_, I> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.update(|progress| progress.stopped = true);
        }
    }
}

/// Runs `work` for every job and passes the results to `sink` in the order of the jobs.
///
/// The jobs are taken one at a time. Stops at the first error.
pub(crate) fn in_order<J: Send, T: Send>(
    jobs: impl Iterator<Item = Result<J>> + Send,
    threads: usize,
    work: impl Fn(J) -> Result<T> + Sync,
    mut sink: impl FnMut(T) -> Result<()>,
) -> Result<()> {
    let queue = Queue {
        jobs: Mutex::new(Jobs {
            iterator: jobs.fuse(),
            started: 0,
        }),
        progress: Mutex::new(Progress {
            finished: 0,
            stopped: false,
        }),
        changed: Condvar::new(),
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
                progress.stopped |= outcome.is_err();
            });
        }
        outcome
    })
}

fn worker<J, T, I: Iterator<Item = Result<J>>>(
    queue: &Queue<I>,
    work: &impl Fn(J) -> Result<T>,
    sender: &SyncSender<(usize, Result<T>)>,
) {
    let _alarm = Alarm(queue);
    while let Some((index, job)) = queue.take() {
        if sender.send((index, job.and_then(work))).is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;

    #[test]
    fn results_come_in_order() {
        let mut found = Vec::new();
        let sink = |value| {
            found.push(value);
            Ok(())
        };
        in_order((0..500).map(Ok), 8, |index| Ok(index * 2), sink).unwrap();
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
        let result = in_order((0..100_000).map(Ok), 4, work, |_| {
            count += 1;
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(count, 5);
    }

    #[test]
    #[should_panic(expected = "panicked")]
    fn a_panic_does_not_block_the_others() {
        let work = |index| {
            assert_ne!(index, 5);
            Ok(index)
        };
        let _ = in_order((0..100_000).map(Ok), 4, work, |_| Ok(()));
    }
}
