// SPDX-License-Identifier: MIT OR Apache-2.0

//! Outbox for messages which are written into a space before we can publish them.
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{Stream, StreamExt};
use p2panda_core::cbor::{EncodeError, encode_cbor};
use p2panda_core::{Hash, Timestamp, Topic, VerifyingKey};
use p2panda_spaces::SpaceId;
use p2panda_store::logs::LogStore;
use p2panda_store::outbox::{OutboxEntry, OutboxStore};
use p2panda_store::{SqliteError, SqliteStore, tx};
use serde::Serialize;
use thiserror::Error;
use tokio::sync::{Notify, broadcast};
use tokio::task::AbortHandle;
use tokio_stream::wrappers::BroadcastStream;
use tracing::{debug, warn};

use crate::egress::EgressHandle;
use crate::operation::{LogId, Operation};
use crate::spaces::forge::application_log_id;
use crate::spaces::repair::RepairTask;
use crate::spaces::space::{PublishSpaceError, publish_bytes};
use crate::spaces::types::{SpacesManager, SpacesManagerError};

/// Time to wait before trying again after publishing a message from the outbox failed.
const RETRY_DELAY: Duration = Duration::from_secs(5);

/// Identifier of a message waiting in an outbox.
pub type OutboxId = u64;

/// Message waiting in the outbox of a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxMessage {
    /// Identifier of the message in the outbox.
    pub id: OutboxId,

    /// Point in time the message was written, the operation will be dated with it.
    pub timestamp: Timestamp,

    /// Encoded message.
    pub body: Vec<u8>,
}

/// A message from the outbox was published into the space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxPublished {
    /// Identifier the message had in the outbox.
    pub id: OutboxId,

    /// Hash of the operation the message was published with.
    pub hash: Hash,
}

/// Outbox of a space, holding messages which were written before we could publish them.
///
/// We can only publish into a space after we've been added to it with write access. Messages
/// written earlier are kept in the outbox instead. As soon as we're able to, they are published in
/// the order they were written, each dated with the time it was written.
///
/// The outbox is persisted. Messages which are still waiting when the node shuts down are picked
/// up again the next time we subscribe to the space.
///
/// Since a waiting message is not encrypted and signed yet, the hash of its operation is not
/// known before it got published. Use [`Outbox::published`] to learn about it.
#[derive(Debug)]
pub struct Outbox<M> {
    space_id: SpaceId,
    store: SqliteStore,
    wake: Arc<Notify>,
    published_tx: broadcast::Sender<OutboxPublished>,
    task: AbortHandle,
    _marker: PhantomData<M>,
}

impl<M> Drop for Outbox<M> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl<M> Outbox<M> {
    /// Spawns the task publishing messages from the outbox of the given space.
    ///
    /// The task ends when the returned handle is dropped.
    pub(crate) fn spawn(
        space_id: SpaceId,
        manager: SpacesManager,
        store: SqliteStore,
        egress_handle: EgressHandle,
        repair_task: RepairTask,
    ) -> Self {
        let wake = Arc::new(Notify::new());
        let (published_tx, _) = broadcast::channel(256);

        let task = OutboxTask {
            space_id,
            manager,
            store: store.clone(),
            egress_handle,
            repair_task,
            wake: wake.clone(),
            published_tx: published_tx.clone(),
        };

        let task = tokio::spawn(task.run()).abort_handle();

        Self {
            space_id,
            store,
            wake,
            published_tx,
            task,
            _marker: PhantomData,
        }
    }

    /// Puts an already encoded message into the outbox.
    pub(crate) async fn queue_bytes(
        &self,
        body: &[u8],
        timestamp: Timestamp,
    ) -> Result<OutboxId, SqliteError> {
        let topic = Topic::from(self.space_id);
        let id = tx!(
            self.store,
            self.store
                .enqueue_outbox_tx(&topic, timestamp, body)
                .await?
        );
        self.wake.notify_one();
        Ok(id)
    }

    /// Returns all messages currently waiting in the outbox, in the order they were written.
    pub async fn messages(&self) -> Result<Vec<OutboxMessage>, SqliteError> {
        let entries = self
            .store
            .outbox_entries(&Topic::from(self.space_id))
            .await?;
        Ok(entries
            .into_iter()
            .map(|entry| OutboxMessage {
                id: entry.id,
                timestamp: entry.timestamp,
                body: entry.body,
            })
            .collect())
    }

    /// Removes a message from the outbox, it will not be published.
    ///
    /// Returns `false` if the message is not in the outbox, for example because it was published
    /// already.
    pub async fn discard(&self, id: OutboxId) -> Result<bool, SqliteError> {
        let topic = Topic::from(self.space_id);
        let removed = tx!(
            self.store,
            self.store.remove_outbox_entry_tx(&topic, id).await?
        );
        Ok(removed)
    }

    /// Stream informing about every message from the outbox which got published into the space.
    ///
    /// Only messages published after calling this method are reported.
    pub fn published(&self) -> impl Stream<Item = OutboxPublished> + Send + Unpin + 'static {
        BroadcastStream::new(self.published_tx.subscribe())
            .filter_map(|event| std::future::ready(event.ok()))
    }
}

impl<M> Outbox<M>
where
    M: Serialize,
{
    /// Puts a message into the outbox, to be published as soon as we have write access to the
    /// space.
    ///
    /// The operation will be dated with the current time, no matter when it gets published.
    pub async fn queue(&self, message: M) -> Result<OutboxId, OutboxError> {
        self.queue_at(message, Timestamp::now()).await
    }

    /// Puts a message into the outbox which was written at the given point in time.
    pub async fn queue_at(
        &self,
        message: M,
        timestamp: Timestamp,
    ) -> Result<OutboxId, OutboxError> {
        let body = encode_cbor(&message)?;
        Ok(self.queue_bytes(&body, timestamp).await?)
    }
}

/// Background task publishing the messages of one outbox.
struct OutboxTask {
    space_id: SpaceId,
    manager: SpacesManager,
    store: SqliteStore,
    egress_handle: EgressHandle,
    repair_task: RepairTask,
    wake: Arc<Notify>,
    published_tx: broadcast::Sender<OutboxPublished>,
}

impl OutboxTask {
    async fn run(self) {
        loop {
            match self.flush().await {
                Ok(()) => {
                    // Nothing left to do until a new message arrives. Messages which were added
                    // while we were busy left a permit, in that case this returns right away.
                    self.wake.notified().await;
                }
                Err(err) => {
                    warn!(
                        space_id = %self.space_id,
                        "failed publishing messages from outbox, try again later: {err}"
                    );
                    tokio::time::sleep(RETRY_DELAY).await;
                }
            }
        }
    }

    /// Publishes all messages in the outbox, waiting for write access to the space if required.
    #[allow(clippy::result_large_err)]
    async fn flush(&self) -> Result<(), FlushError> {
        let topic = Topic::from(self.space_id);

        if self.store.outbox_entries(&topic).await?.is_empty() {
            return Ok(());
        }

        // This can take a very long time, or forever if we're never added.
        let space = self.manager.space(self.space_id).writable().await?;

        let me = space.me();
        let log_id = application_log_id(self.space_id);

        // Read the outbox again, messages might have been added or discarded in the meantime.
        for entry in self.store.outbox_entries(&topic).await? {
            // Publishing a message and removing it from the outbox does not happen atomically. If
            // an earlier attempt was interrupted in between, the message is in our log already.
            let hash = match self.find_published(me, log_id, &entry).await? {
                Some(hash) => hash,
                None => {
                    // Remember where the operation will end up in our log if we succeed.
                    let marked = tx!(self.store, {
                        let next_seq_num = self
                            .store
                            .get_latest_entry_tx(&me, &log_id)
                            .await?
                            .map(|operation| operation.header.seq_num + 1)
                            .unwrap_or(0);
                        self.store
                            .mark_outbox_attempt_tx(&topic, entry.id, next_seq_num.into())
                            .await?
                    });

                    // Message got discarded.
                    if !marked {
                        continue;
                    }

                    publish_bytes(
                        &space,
                        &self.egress_handle,
                        &self.repair_task,
                        &entry.body,
                        Some(entry.timestamp),
                    )
                    .await?
                    .hash()
                }
            };

            tx!(
                self.store,
                self.store.remove_outbox_entry_tx(&topic, entry.id).await?
            );

            debug!(
                space_id = %self.space_id,
                id = entry.id,
                %hash,
                "published message from outbox"
            );

            let _ = self
                .published_tx
                .send(OutboxPublished { id: entry.id, hash });
        }

        Ok(())
    }

    /// Looks for the operation of an outbox message which was published in an earlier,
    /// interrupted attempt.
    ///
    /// Before every attempt we note down the height of our log. Did the attempt succeed, then one
    /// of the operations from there on carries the timestamp of the message.
    async fn find_published(
        &self,
        me: VerifyingKey,
        log_id: LogId,
        entry: &OutboxEntry,
    ) -> Result<Option<Hash>, SqliteError> {
        let Some(attempt) = entry.attempt else {
            return Ok(None);
        };

        // All operations from the noted sequence number on.
        let after = attempt
            .checked_sub(1)
            .map(|seq_num| u32::try_from(seq_num).unwrap_or(u32::MAX));
        let mut operations = self.store.log_entries(&me, &log_id, after, None)?;

        while let Some(result) = operations.next().await {
            let operation: Operation = result?
                .entry
                .try_into()
                .expect("operations from database have already validated extensions");
            if operation.header.extensions.timestamp() == entry.timestamp {
                return Ok(Some(operation.hash));
            }
        }

        Ok(None)
    }
}

/// Error occurred when putting a message into the outbox.
#[derive(Debug, Error)]
pub enum OutboxError {
    #[error(transparent)]
    Encode(#[from] EncodeError),

    #[error(transparent)]
    Store(#[from] SqliteError),
}

#[derive(Debug, Error)]
#[allow(clippy::large_enum_variant)] // TODO: Reduce size of spaces error types.
enum FlushError {
    #[error(transparent)]
    Store(#[from] SqliteError),

    #[error(transparent)]
    Manager(#[from] SpacesManagerError),

    #[error(transparent)]
    Publish(#[from] PublishSpaceError),
}
