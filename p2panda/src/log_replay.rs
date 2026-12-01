// SPDX-License-Identifier: MIT OR Apache-2.0

//! Replay the messages of one of our logs onto another log.
//!
//! Operations are bound to the log they were published in, they can not be moved. To bring the
//! messages of a log into another topic or space they are published again: for every operation in
//! the source log a new operation with the same message is created in the target, dated with the
//! timestamp of the original.
//!
//! Only our own logs can be replayed, as the new operations are signed by us.
use std::fmt::Debug;

use futures_util::StreamExt;
use p2panda_core::{Hash, SeqNum, Timestamp, Topic, VerifyingKey};
use p2panda_spaces::SpaceId;
use p2panda_store::logs::LogStore;
use p2panda_store::{SqliteError, SqliteStore};
use serde::Serialize;
use thiserror::Error;

use crate::operation::{ExtensionsVariantV1, LogId, Operation, SpacesHeaderArgs};
use crate::spaces::types::{InnerSpace, InnerSpaceError, SpacesManager, SpacesManagerError};
use crate::spaces::{Outbox, OutboxId, PublishSpaceError, Space, application_log_id};
use crate::streams::{PublishError, StreamPublisher};

/// The log to replay messages from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogReplaySource {
    /// Our messages in a topic stream.
    Topic(Topic),

    /// Our application messages in a space.
    ///
    /// The messages are decrypted again for the replay. Messages which were encrypted with a group
    /// secret we don't hold are skipped.
    Space(SpaceId),
}

/// Where a replayed message ended up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replayed {
    /// The message was published with an operation of this hash.
    Published(Hash),

    /// The message was put into the outbox of a space we can not write to yet.
    Queued(OutboxId),
}

/// Operation which was replayed onto the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayedOperation {
    /// Hash of the operation in the source log.
    pub source: Hash,

    /// Sequence number of the operation in the source log.
    pub seq_num: SeqNum,

    /// Where the message ended up in the target.
    pub target: Replayed,
}

/// Operation which could not be replayed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedOperation {
    /// Hash of the operation in the source log.
    pub source: Hash,

    /// Sequence number of the operation in the source log.
    pub seq_num: SeqNum,

    /// Why the operation was skipped.
    pub reason: SkipReason,
}

/// Reason why an operation of the source log was not replayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// The operation carries no message, or the message got deleted.
    NoBody,

    /// The operation is not an application message.
    NotApplication,

    /// We don't hold the group secret the message was encrypted with.
    UnknownSecret,

    /// The message could not be decrypted.
    DecryptFailed,
}

/// Outcome of replaying a log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogReplayReport {
    /// All replayed operations, in the order of the source log.
    pub replayed: Vec<ReplayedOperation>,

    /// All operations which could not be replayed.
    pub skipped: Vec<SkippedOperation>,

    /// Sequence number of the last operation of the source log which was looked at.
    ///
    /// Hand it in again to continue a replay after this point, for example to also bring over
    /// messages which were published in the source log later.
    pub last_seq_num: Option<SeqNum>,
}

/// Something messages of a log can be replayed onto.
///
/// This is implemented for topic streams ([`StreamPublisher`]), spaces we've joined ([`Space`])
/// and the outbox of a space we can not write to yet ([`Outbox`]).
pub trait LogReplayTarget: sealed::Sealed {
    /// Publishes an already encoded message dated with the given timestamp.
    #[doc(hidden)]
    fn replay(
        &self,
        body: &[u8],
        timestamp: Timestamp,
    ) -> impl Future<Output = Result<Replayed, LogReplayErrorKind>>;
}

mod sealed {
    pub trait Sealed {}
}

impl<M> sealed::Sealed for StreamPublisher<M> {}

impl<M> LogReplayTarget for StreamPublisher<M>
where
    M: Serialize,
{
    async fn replay(
        &self,
        body: &[u8],
        timestamp: Timestamp,
    ) -> Result<Replayed, LogReplayErrorKind> {
        let published = self
            .publish_bytes(Some(body.to_vec()), false, Some(timestamp))
            .await?;
        Ok(Replayed::Published(published.hash()))
    }
}

impl<M> sealed::Sealed for Space<M> where M: Serialize {}

impl<M> LogReplayTarget for Space<M>
where
    M: Serialize,
{
    async fn replay(
        &self,
        body: &[u8],
        timestamp: Timestamp,
    ) -> Result<Replayed, LogReplayErrorKind> {
        let published = self
            .publish_bytes(body, Some(timestamp))
            .await
            .map_err(Box::new)?;
        Ok(Replayed::Published(published.hash()))
    }
}

impl<M> sealed::Sealed for Outbox<M> {}

impl<M> LogReplayTarget for Outbox<M> {
    async fn replay(
        &self,
        body: &[u8],
        timestamp: Timestamp,
    ) -> Result<Replayed, LogReplayErrorKind> {
        let id = self.queue_bytes(body, timestamp).await?;
        Ok(Replayed::Queued(id))
    }
}

/// Replays all messages of one of our logs onto the target, starting after the given sequence
/// number.
pub(crate) async fn replay_log(
    store: &SqliteStore,
    manager: &SpacesManager,
    me: VerifyingKey,
    source: LogReplaySource,
    target: &impl LogReplayTarget,
    after: Option<SeqNum>,
) -> Result<LogReplayReport, LogReplayError> {
    let mut report = LogReplayReport {
        last_seq_num: after,
        ..Default::default()
    };

    // Any failure hands back what has been replayed so far, to allow continuing from there.
    match replay_log_inner(store, manager, me, source, target, after, &mut report).await {
        Ok(()) => Ok(report),
        Err(kind) => Err(LogReplayError { report, kind }),
    }
}

async fn replay_log_inner(
    store: &SqliteStore,
    manager: &SpacesManager,
    me: VerifyingKey,
    source: LogReplaySource,
    target: &impl LogReplayTarget,
    after: Option<SeqNum>,
    report: &mut LogReplayReport,
) -> Result<(), LogReplayErrorKind> {
    let (log_id, space) = match source {
        LogReplaySource::Topic(topic) => (LogId::from_topic(topic), None),
        LogReplaySource::Space(space_id) => {
            if !manager.has_space(space_id).await? {
                return Err(LogReplayErrorKind::UnknownSpace(space_id));
            }

            // Returns right away as the space is known.
            let space = manager.space(space_id).created().await?;
            (application_log_id(space_id), Some(space))
        }
    };

    // Load the whole log range first. The target can be the source log itself, we don't want to
    // replay what we're about to publish.
    let operations: Vec<Operation> = {
        let mut entries = store.log_entries(&me, &log_id, after, None)?;
        let mut operations = Vec::new();
        while let Some(result) = entries.next().await {
            operations.push(
                result?
                    .entry
                    .try_into()
                    .expect("operations from database have already validated extensions"),
            );
        }
        operations
    };

    for operation in operations {
        let seq_num = operation.header.seq_num;

        match plaintext(&operation, space.as_ref()).await? {
            Ok(body) => {
                let timestamp = operation.header.extensions.timestamp();
                let replayed = target.replay(&body, timestamp).await?;
                report.replayed.push(ReplayedOperation {
                    source: operation.hash,
                    seq_num,
                    target: replayed,
                });
            }
            Err(reason) => report.skipped.push(SkippedOperation {
                source: operation.hash,
                seq_num,
                reason,
            }),
        }

        report.last_seq_num = Some(seq_num);
    }

    Ok(())
}

/// Returns the encoded message of an operation, as the application handed it in.
async fn plaintext(
    operation: &Operation,
    space: Option<&InnerSpace>,
) -> Result<Result<Vec<u8>, SkipReason>, LogReplayErrorKind> {
    let Some(body) = &operation.body else {
        return Ok(Err(SkipReason::NoBody));
    };

    match (&operation.header.extensions.variant, space) {
        // Messages in topic streams are not encrypted.
        (ExtensionsVariantV1::Basic(_), None) => Ok(Ok(body.to_bytes())),

        // Application messages in spaces need to be decrypted again.
        (ExtensionsVariantV1::Space(extensions), Some(space)) => {
            let SpacesHeaderArgs::Application {
                group_secret_id,
                nonce,
                ..
            } = &extensions.args
            else {
                return Ok(Err(SkipReason::NotApplication));
            };

            match space
                .decrypt(*group_secret_id, *nonce, body.as_bytes())
                .await
            {
                Ok(plaintext) => Ok(Ok(plaintext)),
                Err(InnerSpaceError::UnknownSecret(_)) => Ok(Err(SkipReason::UnknownSecret)),
                Err(InnerSpaceError::Decrypt(_)) => Ok(Err(SkipReason::DecryptFailed)),
                Err(err) => Err(Box::new(err).into()),
            }
        }

        _ => Ok(Err(SkipReason::NotApplication)),
    }
}

/// Replaying a log failed.
///
/// Operations might have been replayed before the failure occurred, they are listed in the
/// report. Use the sequence number in the report to continue after them, starting over would
/// publish them a second time.
#[derive(Debug, Error)]
#[error("replaying log failed after {} operations: {kind}", report.replayed.len())]
pub struct LogReplayError {
    /// What has been replayed until the failure occurred.
    pub report: LogReplayReport,

    /// What went wrong.
    #[source]
    pub kind: LogReplayErrorKind,
}

/// Reason why replaying a log failed.
#[derive(Debug, Error)]
#[allow(clippy::large_enum_variant)] // TODO: Reduce size of spaces error types.
pub enum LogReplayErrorKind {
    #[error("tried to replay log of unknown space {0}")]
    UnknownSpace(SpaceId),

    #[error(transparent)]
    Store(#[from] SqliteError),

    #[error(transparent)]
    Manager(#[from] SpacesManagerError),

    #[error(transparent)]
    Space(#[from] Box<InnerSpaceError>),

    #[error(transparent)]
    Publish(#[from] PublishError),

    #[error(transparent)]
    PublishSpace(#[from] Box<PublishSpaceError>),
}
