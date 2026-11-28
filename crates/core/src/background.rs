use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::runtime::Handle;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tracing::Instrument;

use crate::error::{Error, Result};
use crate::lifetime::Lifetime;

#[allow(clippy::panic)]
const fn non_zero(value: u32) -> NonZeroU32 {
    match NonZeroU32::new(value) {
        Some(value) => value,
        None => panic!("background limit constant must be non-zero"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackgroundConfig {
    pub max_queued: NonZeroU32,
    pub max_concurrent: NonZeroU32,
    pub task_timeout: Option<Lifetime>,
}

impl BackgroundConfig {
    pub const DEFAULT_MAX_QUEUED: NonZeroU32 = non_zero(256);
    pub const DEFAULT_MAX_CONCURRENT: NonZeroU32 = non_zero(16);
    pub const DEFAULT_TASK_TIMEOUT: Lifetime = Lifetime::from_secs(30);
}

impl Default for BackgroundConfig {
    fn default() -> Self {
        Self {
            max_queued: Self::DEFAULT_MAX_QUEUED,
            max_concurrent: Self::DEFAULT_MAX_CONCURRENT,
            task_timeout: Some(Self::DEFAULT_TASK_TIMEOUT),
        }
    }
}

#[derive(Clone)]
pub(crate) struct BackgroundTasks {
    inner: Arc<Inner>,
}

struct Inner {
    queued: Arc<Semaphore>,
    active: Arc<Semaphore>,
    task_timeout: Option<Lifetime>,
    in_flight: AtomicUsize,
    idle: Notify,
}

impl BackgroundTasks {
    pub(crate) fn new(config: BackgroundConfig) -> Self {
        let permits = |limit: NonZeroU32| {
            usize::try_from(limit.get())
                .unwrap_or(usize::MAX)
                .min(Semaphore::MAX_PERMITS)
        };
        Self {
            inner: Arc::new(Inner {
                queued: Arc::new(Semaphore::new(permits(config.max_queued))),
                active: Arc::new(Semaphore::new(permits(config.max_concurrent))),
                task_timeout: config.task_timeout,
                in_flight: AtomicUsize::new(0),
                idle: Notify::new(),
            }),
        }
    }

    pub(crate) fn dispatch<F>(&self, name: &'static str, fut: F) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let handle = Handle::try_current()
            .map_err(|_| Error::Internal("background tasks require a tokio runtime".to_owned()))?;
        let Ok(queued_permit) = self.inner.queued.clone().try_acquire_owned() else {
            tracing::warn!(task = name, "background task dropped: queue full");
            return Ok(());
        };
        let guard = InFlightGuard::acquire(&self.inner, queued_permit);
        let active = self.inner.active.clone();
        let timeout = self.inner.task_timeout;
        let span = tracing::Span::current();
        handle.spawn(
            async move {
                let _guard = guard;
                let Ok(_active) = active.acquire_owned().await else {
                    return;
                };
                match timeout {
                    Some(limit) => {
                        if tokio::time::timeout(limit.get(), fut).await.is_err() {
                            tracing::warn!(
                                task = name,
                                timeout = ?limit.get(),
                                "background task timed out",
                            );
                        }
                    }
                    None => fut.await,
                }
            }
            .instrument(span),
        );
        Ok(())
    }

    pub(crate) async fn drain(&self) {
        loop {
            let notified = self.inner.idle.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inner.in_flight.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

struct InFlightGuard {
    inner: Arc<Inner>,
    queued: Option<OwnedSemaphorePermit>,
}

impl InFlightGuard {
    fn acquire(inner: &Arc<Inner>, queued: OwnedSemaphorePermit) -> Self {
        inner.in_flight.fetch_add(1, Ordering::AcqRel);
        Self {
            inner: inner.clone(),
            queued: Some(queued),
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        // Release the queue slot before signalling idle so a caller waking from `drain` sees the
        // full queue capacity available right away.
        drop(self.queued.take());
        if self.inner.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.inner.idle.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use tokio::sync::Notify;

    use super::*;

    #[tokio::test]
    async fn drain_waits_for_dispatched_tasks_and_can_be_called_repeatedly() {
        let tasks = BackgroundTasks::new(BackgroundConfig::default());
        let gate = Arc::new(Notify::new());
        let done = Arc::new(AtomicUsize::new(0));

        let gate_task = gate.clone();
        let done_task = done.clone();
        tasks
            .dispatch("test", async move {
                gate_task.notified().await;
                done_task.fetch_add(1, Ordering::SeqCst);
            })
            .expect("dispatch");

        let drainer = {
            let tasks = tasks.clone();
            tokio::spawn(async move { tasks.drain().await })
        };
        tokio::task::yield_now().await;
        assert!(!drainer.is_finished(), "drain waits while a task is live");

        gate.notify_one();
        drainer.await.expect("drain joins");
        assert_eq!(done.load(Ordering::SeqCst), 1);

        // Calling drain when already idle returns at once.
        tasks.drain().await;
    }

    #[tokio::test]
    async fn drops_work_without_blocking_when_the_queue_is_full() {
        let tasks = BackgroundTasks::new(BackgroundConfig {
            max_queued: non_zero(1),
            max_concurrent: non_zero(1),
            task_timeout: None,
        });
        let gate = Arc::new(Notify::new());
        let ran = Arc::new(AtomicUsize::new(0));

        let gate_first = gate.clone();
        let ran_first = ran.clone();
        tasks
            .dispatch("first", async move {
                gate_first.notified().await;
                ran_first.fetch_add(1, Ordering::SeqCst);
            })
            .expect("first accepted");

        let ran_second = ran.clone();
        tasks
            .dispatch("second", async move {
                ran_second.fetch_add(1, Ordering::SeqCst);
            })
            .expect("second dropped silently without blocking");

        gate.notify_one();
        tasks.drain().await;
        assert_eq!(ran.load(Ordering::SeqCst), 1, "only the first task ran");

        let ran_third = ran.clone();
        tasks
            .dispatch("third", async move {
                ran_third.fetch_add(1, Ordering::SeqCst);
            })
            .expect("slot freed after drain");
        tasks.drain().await;
        assert_eq!(ran.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn hung_task_times_out_and_frees_its_slot() {
        let tasks = BackgroundTasks::new(BackgroundConfig {
            max_queued: non_zero(1),
            max_concurrent: non_zero(1),
            task_timeout: Some(Lifetime::new(Duration::from_millis(50)).expect("lifetime")),
        });

        tasks
            .dispatch("hung", std::future::pending())
            .expect("dispatched");
        tokio::time::advance(Duration::from_millis(100)).await;
        tasks.drain().await;

        let ran = Arc::new(AtomicUsize::new(0));
        let ran_next = ran.clone();
        tasks
            .dispatch("next", async move {
                ran_next.fetch_add(1, Ordering::SeqCst);
            })
            .expect("slot released after timeout");
        tasks.drain().await;
        assert_eq!(ran.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn dispatch_outside_a_runtime_returns_an_internal_error() {
        let tasks = BackgroundTasks::new(BackgroundConfig::default());
        let err = tasks
            .dispatch("outside", async {})
            .expect_err("requires runtime");
        assert!(matches!(err, Error::Internal(_)), "got {err:?}");
    }
}
