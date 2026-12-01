//! Ordered delivery of memory buffers and contiguous extents of one temporary file.
use super::{Reader, spool::Spool};
use hyper::body::Bytes;
use std::{
    collections::VecDeque,
    fs::File,
    future::Future,
    io,
    ops::Range,
    os::unix::fs::FileExt,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};
use tokio::{sync::Notify, task::JoinHandle};

enum Entry {
    Memory(Bytes),
    Disk(Arc<File>, Range<usize>),
}

#[derive(Default)]
struct State {
    entries: VecDeque<Entry>,
    memory: usize,
    waiter: Option<Waker>,
}

#[derive(Default)]
struct Queue {
    state: Mutex<State>,
    space: Notify,
}

impl Queue {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn push(&self, entry: Entry) {
        let mut state = self.state();
        match entry {
            Entry::Disk(_, range) if let Some(Entry::Disk(_, last)) = state.entries.back_mut() => {
                last.end = range.end;
            }
            Entry::Memory(bytes) => {
                state.memory += 1;
                state.entries.push_back(Entry::Memory(bytes));
            }
            disk @ Entry::Disk(..) => state.entries.push_back(disk),
        }
        let wake = state.waiter.take();
        drop(state);
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    async fn allowance(
        &self,
        count: usize,
        size: usize,
        mut spool: Option<&mut Spool>,
    ) -> (usize, bool) {
        loop {
            if self.state().memory < count {
                return (size, false);
            }
            if let Some(disk) = spool.as_deref_mut().filter(|s| s.remaining() > 0) {
                if *disk.blocked.borrow_and_update() {
                    return (size.min(disk.remaining()), true);
                }
                tokio::select! {
                    () = self.space.notified() => {}
                    result = disk.blocked.changed() => if result.is_err() { spool = None; }
                }
            } else {
                self.space.notified().await;
            }
        }
    }
}

async fn fill(
    mut reader: Reader,
    count: usize,
    size: usize,
    mut spool: Option<Spool>,
    queue: Arc<Queue>,
) -> io::Result<()> {
    loop {
        let (batch, disk) = queue.allowance(count, size, spool.as_mut()).await;
        let bytes = match reader.transfer.read(batch).await {
            Ok(bytes) => bytes,
            Err(error) => {
                let prefix = reader.transfer.interrupted_prefix();
                if !prefix.is_empty() {
                    queue.push(Entry::Memory(prefix));
                }
                return Err(io::Error::other(error));
            }
        };
        if !bytes.is_empty() {
            if disk && let Some(spool) = &mut spool {
                let (file, range) = spool.append(bytes).await?;
                queue.push(Entry::Disk(file, range));
            } else {
                queue.push(Entry::Memory(bytes));
            }
        }
        if reader.transfer.finished() {
            reader.finish();
            return Ok(());
        }
    }
}

pub(super) struct Buffered {
    queue: Arc<Queue>,
    writer: JoinHandle<io::Result<()>>,
    read: Option<JoinHandle<io::Result<Bytes>>>,
    size: usize,
}

impl Buffered {
    pub(super) fn new(
        reader: Reader,
        buffers: barbican_config::ProxyBuffers,
        spool: Option<Spool>,
    ) -> Self {
        let queue = Arc::new(Queue::default());
        let writer = tokio::spawn(fill(
            reader,
            buffers.count,
            buffers.size,
            spool,
            queue.clone(),
        ));
        Self {
            queue,
            writer,
            read: None,
            size: buffers.size.min(64 * 1024),
        }
    }

    pub(super) fn reading_file(&self) -> bool {
        self.read.is_some()
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<io::Result<Bytes>>> {
        loop {
            if let Some(read) = self.read.as_mut() {
                let Poll::Ready(result) = Pin::new(read).poll(cx) else {
                    return Poll::Pending;
                };
                self.read = None;
                return Poll::Ready(Some(
                    result.map_err(io::Error::other).and_then(|bytes| bytes),
                ));
            }
            let mut state = self.queue.state();
            match state.entries.pop_front() {
                Some(Entry::Memory(bytes)) => {
                    state.memory -= 1;
                    drop(state);
                    self.queue.space.notify_one();
                    return Poll::Ready(Some(Ok(bytes)));
                }
                Some(Entry::Disk(file, mut range)) => {
                    let offset = range.start;
                    let len = self.size.min(range.len());
                    range.start += len;
                    if range.start < range.end {
                        state
                            .entries
                            .push_front(Entry::Disk(Arc::clone(&file), range));
                    }
                    self.read = Some(tokio::task::spawn_blocking(move || {
                        let mut bytes = vec![0; len];
                        file.read_exact_at(&mut bytes, offset as u64)?;
                        Ok(bytes.into())
                    }));
                }
                None => {
                    state.waiter = Some(cx.waker().clone());
                    return Pin::new(&mut self.writer)
                        .poll(cx)
                        .map(|result| match result {
                            Ok(Ok(())) => None,
                            Ok(Err(err)) => Some(Err(err)),
                            Err(err) => Some(Err(io::Error::other(err))),
                        });
                }
            }
        }
    }
}

impl Drop for Buffered {
    fn drop(&mut self) {
        self.writer.abort();
    }
}
