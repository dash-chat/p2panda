// SPDX-License-Identifier: MIT OR Apache-2.0

use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::{FutureExt, Stream, StreamExt};
use p2panda_auth::validation::{
    AddMemberError, DemoteMemberError, PromoteMemberError, RemoveMemberError, WriteError,
    can_add_member, can_demote_member, can_promote_member, can_remove_member, can_write,
};
use p2panda_auth::{Access, AccessLevel};
use p2panda_core::cbor::{EncodeError, encode_cbor};
use p2panda_core::traits::ShortFormat;
use p2panda_core::{Hash, Timestamp};
use p2panda_spaces::{ActorId, MemberId, SpaceId};
use p2panda_store::{SqliteError, SqliteStore};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::egress::{EgressError, EgressHandle, SubmitError, SubmitFuture};
use crate::spaces::is_group;
use crate::spaces::message::SpacesMessage;
use crate::spaces::repair::{RepairCommandError, RepairTask};
use crate::spaces::types::{
    InnerPendingSpace, InnerSpace, InnerSpaceError, SpacesEvent, SpacesManagerError,
};
use crate::streams::{AckedError, CloseError, StreamEvent, StreamPublisher, StreamSubscription};

/// Wraps topic stream and returns the pub/sub pair of a more specialised spaces stream.
pub(crate) fn spaces_stream<M>(
    inner: InnerSpace,
    store: SqliteStore,
    egress_handle: EgressHandle,
    repair_task: RepairTask,
    tx: StreamPublisher<M>,
    rx: StreamSubscription<M>,
) -> (Space<M>, SpaceSubscription<M>)
where
    M: Serialize,
{
    (
        Space {
            inner,
            store,
            egress_handle,
            repair_task,
            tx,
        },
        SpaceSubscription { rx },
    )
}

/// Wraps topic stream and returns the pub/sub pair of a space which might not be joined yet.
pub(crate) fn pending_spaces_stream<M>(
    inner: InnerPendingSpace,
    store: SqliteStore,
    egress_handle: EgressHandle,
    repair_task: RepairTask,
    tx: StreamPublisher<M>,
    rx: StreamSubscription<M>,
) -> (PendingSpace<M>, SpaceSubscription<M>)
where
    M: Serialize,
{
    (
        PendingSpace {
            inner,
            store,
            egress_handle,
            repair_task,
            tx,
        },
        SpaceSubscription { rx },
    )
}

/// Handle to a subscribed space which might not be joined yet.
///
/// Use `joined` to wait until we've been added to the space and can read and publish messages.
#[derive(Debug)]
pub struct PendingSpace<M>
where
    M: Serialize,
{
    inner: InnerPendingSpace,
    store: SqliteStore,
    egress_handle: EgressHandle,
    repair_task: RepairTask,
    tx: StreamPublisher<M>,
}

impl<M> PendingSpace<M>
where
    M: Serialize,
{
    pub fn id(&self) -> SpaceId {
        self.inner.id()
    }

    /// Topic stream publishing handle (tx).
    ///
    /// Available before we've joined, so that operations can be imported into the space's topic
    /// (for example from a relay) while we're still waiting for the control messages that admit
    /// us. Publishing our own messages through it fails until then.
    pub fn publisher(&self) -> &StreamPublisher<M> {
        &self.tx
    }

    /// Wait until we've joined the space with read access or higher.
    pub async fn joined(self) -> Result<Space<M>, SpacesManagerError> {
        let inner = self.inner.joined().await?;
        Ok(Space {
            inner,
            store: self.store,
            egress_handle: self.egress_handle,
            repair_task: self.repair_task,
            tx: self.tx,
        })
    }

    /// Gracefully close the space and any associated sync sessions.
    pub async fn close(self) -> Result<(), CloseError> {
        self.tx.close().await
    }
}

#[cfg(any(test, feature = "test_utils"))]
impl<M> PendingSpace<M>
where
    M: Serialize,
{
    /// Inner topic stream publishing handle (tx).
    pub fn inner_tx(&self) -> &StreamPublisher<M> {
        &self.tx
    }
}

/// Space API with methods to publish messages and query and update membership.
///
/// A space represents an encrypted group context where all published messages are encrypted
/// towards current group members. Spaces automatically perform key rotation when members are
/// removed to ensure that only current members can read new messages.
///
/// The `Space` type acts as a handle to publish messages into the space and represents the
/// primary API for managing space membership. It is returned from the [`Node::create_space()`].
///
/// The [`Node::space()`] and [`Node::space_from()`] methods return a [`PendingSpace`] which
/// exposes a `joined` method; messages can be read from and published to the space once the
/// `joined` method has successfully returned.
///
/// ## Example
///
/// ```rust
/// # use std::time::Duration;
/// #
/// # use p2panda_core::SigningKey;
/// # use p2panda::streams::StreamEvent;
/// # use p2panda::Topic;
/// # use p2panda::spaces::AccessLevel;
/// # use serde::{Deserialize, Serialize};
/// # use tokio_stream::StreamExt;
/// #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
/// struct SecretData {
///     title: String,
///     content: String,
/// }
///
/// # #[tokio::main]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Spawn a p2panda node.
/// let panda = p2panda::spawn().await?;
///
/// // Create a space with only us inside. Spaces behave like topic-streams, just
/// // that they're encrypted towards members.
/// let (space, mut panda_rx) = panda.create_space::<SecretData>().await?;
/// let space_id = space.id();
///
/// let penguin_id = {
///     // The space id is shared with Penguin over a secure side-channel. They subscribe
///     // to the space, automatically share their key-bundle with us, await being added as
///     // a member and then publish their own message.
///     //
///     // We also assume here that they have shared their verifying key with us.
///     # let penguin = p2panda::spawn().await?;
///     # let penguin_id = penguin.id();
///     # let _handle = tokio::spawn(async move {
///     #     // Penguin subscribes to the space.
///     #     let (pending, _space_rx) = penguin.space(space_id).await.unwrap();
///     #
///     #     // And awaits being added.
///     #     let space = pending.joined().await.unwrap();
///     #
///     #     // Then publishes a message.
///     #     let processing = space
///     #         .publish(SecretData {
///     #             title: "Greetings".to_string(),
///     #             content: "Nice to be here".to_string(),
///     #         })
///     #         .await
///     #         .unwrap();
///     #
///     #     // Wait for the message to be processed by the local pipeline.
///     #     processing.await.unwrap();
///     #
///     #     // Leave time for the message to sync with panda.
///     #     tokio::time::sleep(Duration::from_secs(10)).await;
///     # });
///     # penguin_id  
/// };
///
/// // Panda waits for penguin subscribe to space and send there Member message which is
/// // needed before they can be added as a member.
/// while let Some(event) = panda_rx.next().await {
///     let StreamEvent::Member { id: member, .. } = event else {
///         continue;
///     };
///
///     if member == penguin_id {
///         break;
///     }
/// }
///
/// // Add penguin as a member of the space with write access.
/// space.add(penguin_id, AccessLevel::Write).await?;
///
/// let message = SecretData {
///     title: "Yo Penguin".to_string(),
///     content: "I know where all the tasty fish live.".to_string(),
/// };
///
/// // Publish a message into the space (this will be encrypted toward penguin).
/// //
/// // The message will be decrypted by penguin's node before they receive it from their space
/// // subscription handle. In this way, the encryption and decryption processes are automatic; the
/// // message is published in plaintext on one node, undergoes transport as encrypted bytes, and
/// // emerges decrytped from the space subscription handle of all other active space members.
/// let processing = space.publish(message).await?;
///
/// // Wait for the message to be processed by the local pipeline.
/// processing.await?;
///
/// while let Some(event) = panda_rx.next().await {
///     let StreamEvent::Processed { operation, .. } = event else {
///         continue;
///     };
///
///     if operation.author() == penguin_id {
///         // We received a message from penguin.
///         break;
///     }
/// }
/// #
/// # Ok(())
/// # }
/// ```
///
/// [`Node::create_space()`]: crate::Node::create_space()
/// [`Node::space()`]: crate::Node::space()
/// [`Node::space_from()`]: crate::Node::space_from()
/// [`PendingSpace`]: crate::spaces::PendingSpace
#[derive(Debug)]
pub struct Space<M>
where
    M: Serialize,
{
    inner: InnerSpace,
    store: SqliteStore,
    egress_handle: EgressHandle,
    repair_task: RepairTask,
    tx: StreamPublisher<M>,
}

impl<M> Space<M>
where
    M: Serialize,
{
    pub fn id(&self) -> SpaceId {
        self.inner.id()
    }

    pub fn publisher(&self) -> &StreamPublisher<M> {
        &self.tx
    }

    /// Publishes a message into the space.
    ///
    ///  Every message published into a space can be decrypted by it's members.
    #[allow(clippy::result_large_err)]
    pub async fn publish(&self, message: M) -> Result<SpaceFuture, PublishSpaceError> {
        self.publish_with(message, |_| {}).await
    }

    /// Publish an encrypted message into the space, calling `before_send` with the operation's
    /// hash before the operation enters the processing pipeline.
    ///
    /// The operation can reach a subscription stream before [`publish`](Self::publish) returns
    /// its [`SpaceFuture`], so this is the only point at which an application can register
    /// interest in the operation's hash and be sure to see it before it is processed.
    #[allow(clippy::result_large_err)]
    pub async fn publish_with(
        &self,
        message: M,
        before_send: impl FnOnce(Hash),
    ) -> Result<SpaceFuture, PublishSpaceError> {
        // TODO: We'll remove custom `M` types in the future, users will only provide bytes on this
        // level.
        let body_bytes = encode_cbor(&message)?;
        self.publish_bytes(&body_bytes, None, before_send).await
    }

    /// Publishes a message into the space, dated with the given timestamp instead of the current
    /// time.
    ///
    /// This is for a message which was written at an earlier point in time than it can be
    /// published at, for example before we were a member of the space. The timestamp is claimed
    /// by the author like any other.
    #[allow(clippy::result_large_err)]
    pub async fn publish_at(
        &self,
        message: M,
        timestamp: Timestamp,
    ) -> Result<SpaceFuture, PublishSpaceError> {
        let body_bytes = encode_cbor(&message)?;
        self.publish_bytes(&body_bytes, Some(timestamp), |_| {})
            .await
    }

    /// Publishes an already encoded message into the space, dated with the given timestamp.
    ///
    /// This is for publishing a message again which was first published somewhere else: its
    /// bytes arrive in the space exactly as they were written back then. They need to decode as
    /// the message type of the space.
    #[allow(clippy::result_large_err)]
    pub async fn publish_bytes_at(
        &self,
        body_bytes: &[u8],
        timestamp: Timestamp,
    ) -> Result<SpaceFuture, PublishSpaceError> {
        self.publish_bytes(body_bytes, Some(timestamp), |_| {})
            .await
    }

    #[allow(clippy::result_large_err)]
    async fn publish_bytes(
        &self,
        body_bytes: &[u8],
        timestamp: Option<Timestamp>,
        before_send: impl FnOnce(Hash),
    ) -> Result<SpaceFuture, PublishSpaceError> {
        let members = self.actors().await.map_err(Box::new)?;

        can_write(self.inner.me(), &members).map_err(|err| PublishSpaceError::Validation {
            space_id: self.id(),
            err,
        })?;

        self.repair(None).await.map_err(Box::new)?;

        // TODO: This should _not_ encrypt the message (yet), instead the processor will deal with
        // it. The only thing we want from here is a marker that this will be encrypted.
        //
        // We could also handle this outside of p2panda-spaces, simply by coming up with an argument
        // in the extensions for the spaces processor in p2panda-stream.
        let published = match timestamp {
            Some(timestamp) => self.inner.publish_at(body_bytes, timestamp).await,
            None => self.inner.publish(body_bytes).await,
        };
        let (message, _) = published.map_err(Box::new)?;
        let operation = message.into_operation();
        let hash = operation.hash;
        before_send(hash);

        // We don't need to persist state or pass enriched events through the pipeline as the spaces
        // processor can re-process this event.
        let processed = self
            .egress_handle
            .dispatch(operation, self.id().into())
            .await?;

        Ok(SpaceFuture {
            processed,
            space_id: self.inner.id(),
            hash,
        })
    }

    /// Adds a member to the space with an associated access level.
    ///
    /// Returns the hashes of the control operations this change published, in dispatch order.
    /// The last one is the space membership operation itself; any before it are group
    /// operations pushed into the space along with it.
    pub async fn add(
        &self,
        actor: impl Into<ActorId>,
        access: AccessLevel,
    ) -> Result<Vec<Hash>, AddSpaceMemberError> {
        let me = self.inner.me();
        let space_id = self.id();
        let actor = actor.into();
        let members = self.actors().await?;

        can_add_member(me, actor, &members).map_err(|err| AddSpaceMemberError::Validation {
            actor,
            space_id,
            err,
        })?;

        self.repair(Some(actor)).await?;

        let output = self
            .inner
            .add(
                actor,
                Access {
                    conditions: None,
                    level: access,
                },
            )
            .await?;

        Ok(dispatch_spaces_events(&self.egress_handle, self.id(), output.messages).await?)
    }

    /// Removes a member from the space.
    ///
    /// Returns the hashes of the published control operations, see [`Space::add`].
    pub async fn remove(
        &self,
        actor: impl Into<ActorId>,
    ) -> Result<Vec<Hash>, RemoveSpaceMemberError> {
        let me = self.inner.me();
        let actor = actor.into();
        let members = self.actors().await?;

        can_remove_member(me, actor, &members).map_err(|err| {
            RemoveSpaceMemberError::Validation {
                actor,
                space_id: self.id(),
                err,
            }
        })?;

        self.repair(None).await?;

        let output = self.inner.remove(actor).await?;
        Ok(dispatch_spaces_events(&self.egress_handle, self.id(), output.messages).await?)
    }

    /// Promotes an existing member to the assigned access level.
    ///
    /// Returns the hashes of the published control operations, see [`Space::add`].
    pub async fn promote(
        &self,
        actor: impl Into<ActorId>,
        access: AccessLevel,
    ) -> Result<Vec<Hash>, PromoteSpaceMemberError> {
        let me = self.inner.me();
        let actor = actor.into();
        let members = self.actors().await?;

        can_promote_member(me, actor, access, &members).map_err(|err| {
            PromoteSpaceMemberError::Validation {
                actor,
                access,
                space_id: self.id(),
                err,
            }
        })?;

        self.repair(None).await?;

        let output = self
            .inner
            .promote(
                actor,
                Access {
                    conditions: None,
                    level: access,
                },
            )
            .await?;

        Ok(dispatch_spaces_events(&self.egress_handle, self.id(), output.messages).await?)
    }

    /// Demotes an existing member to the assigned access level.
    ///
    /// Returns the hashes of the published control operations, see [`Space::add`].
    pub async fn demote(
        &self,
        actor: impl Into<ActorId>,
        access: AccessLevel,
    ) -> Result<Vec<Hash>, DemoteSpaceMemberError> {
        let me = self.inner.me();
        let actor = actor.into();
        let members = self.actors().await?;

        can_demote_member(me, actor, access, &members).map_err(|err| {
            DemoteSpaceMemberError::Validation {
                actor,
                access,
                space_id: self.id(),
                err,
            }
        })?;

        self.repair(None).await?;

        let output = self
            .inner
            .demote(
                actor,
                Access {
                    conditions: None,
                    level: access,
                },
            )
            .await?;

        Ok(dispatch_spaces_events(&self.egress_handle, self.id(), output.messages).await?)
    }

    async fn repair(&self, new_member: Option<ActorId>) -> Result<(), RepairError> {
        let space_id = self.id();

        // Repair the space to account for any unprocessed changes which may have occurred due to
        // concurrent actions or repair errors. If the new actor is a group then additionally
        // request that the group is incorporated into the space.
        if let Some(actor) = new_member
            && is_group(&self.store, actor).await?
        {
            self.repair_task.repair_space_with(space_id, actor).await?;
        } else {
            self.repair_task.repair_space(space_id).await?;
        }

        Ok(())
    }

    /// Returns all space members and their access level.
    ///
    /// These members are all the individuals in the space after nested groups have been
    /// flattened.
    pub async fn members(&self) -> Result<Vec<(MemberId, AccessLevel)>, SpaceMembersError> {
        let result = self.inner.members().await.map(|members| {
            members
                .iter()
                .map(|(actor, access)| (*actor, access.level))
                .collect()
        })?;

        Ok(result)
    }

    /// Returns all space actors (groups and individuals) and their access levels.
    pub async fn actors(&self) -> Result<Vec<(MemberId, AccessLevel)>, SpaceActorsError> {
        let result = self.inner.actors().await.map(|actors| {
            actors
                .iter()
                .map(|(actor, access)| (*actor, access.level))
                .collect()
        })?;

        Ok(result)
    }

    pub async fn group_id(&self) -> Result<ActorId, SpaceGroupIdError> {
        let group_id = self.inner.group_id().await?;
        Ok(group_id)
    }

    /// Run `f` with access to this space's current encryption secrets, for encrypting and
    /// decrypting auxiliary application data towards the space.
    ///
    /// See [`SpaceSecrets`](p2panda_spaces::SpaceSecrets) for the operations available inside the
    /// closure.
    pub async fn with_secrets<T>(
        &self,
        f: impl FnOnce(&p2panda_spaces::SpaceSecrets<'_>) -> T,
    ) -> Result<T, InnerSpaceError> {
        self.inner.with_secrets(f).await
    }

    /// Gracefully close the space and any associated sync sessions.
    pub async fn close(self) -> Result<(), CloseError> {
        self.tx.close().await
    }
}

/// Dispatch the control operations of a space change, returning their hashes in dispatch order.
pub(crate) async fn dispatch_spaces_events(
    egress_handle: &EgressHandle,
    space_id: SpaceId,
    events: Vec<(SpacesMessage, Vec<SpacesEvent>)>,
) -> Result<Vec<Hash>, SpaceEgressError> {
    let topic = space_id.into();
    let mut hashes = Vec::with_capacity(events.len());

    for (message, events) in events {
        let operation = message.into_operation();
        hashes.push(operation.hash);
        let processed = if events.is_empty() {
            egress_handle.dispatch(operation, topic).await?
        } else {
            egress_handle
                .dispatch_with_spaces_events(operation, topic, Some(events))
                .await?
        };

        processed.await?;
    }

    Ok(hashes)
}

#[cfg(any(test, feature = "test_utils"))]
impl<M> Space<M>
where
    M: Serialize,
{
    /// Inner topic stream publishing handle (tx).
    pub fn inner_tx(&self) -> &StreamPublisher<M> {
        &self.tx
    }
}

/// Subscription to events arriving from a space.
pub struct SpaceSubscription<M> {
    rx: StreamSubscription<M>,
}

impl<M> SpaceSubscription<M> {
    /// Explicitly acknowledge operation.
    ///
    /// See [`StreamSubscription::ack`].
    pub async fn ack(&self, id: Hash) -> Result<(), AckedError> {
        self.rx.ack(id).await
    }
}

impl<M> Stream for SpaceSubscription<M>
where
    M: std::fmt::Debug + Serialize + for<'a> Deserialize<'a> + Send + 'static,
{
    type Item = StreamEvent<M>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_next_unpin(cx)
    }
}

/// Future to await processing completion of a message published to a space.
pub struct SpaceFuture {
    pub space_id: SpaceId,
    pub processed: SubmitFuture,
    hash: Hash,
}

impl SpaceFuture {
    /// Returns the identifier (32-byte BLAKE3 hash) for the associated space.
    pub fn id(&self) -> SpaceId {
        self.space_id
    }

    /// Returns hash of the published operation.
    pub fn hash(&self) -> Hash {
        self.hash
    }
}

impl Future for SpaceFuture {
    type Output = Result<(), EgressError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.processed.poll_unpin(cx)
    }
}

/// Error occurred when querying the actors of a space.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct SpaceActorsError(#[from] InnerSpaceError);

/// Error occurred when querying the members of a space.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct SpaceMembersError(#[from] InnerSpaceError);

/// Error occurred when querying the identifier of a space.
#[derive(Debug, Error)]
#[error(transparent)]
pub struct SpaceGroupIdError(#[from] InnerSpaceError);

/// Error occurred when dispatching spaces events for delivery and processing.
#[derive(Debug, Error)]
#[allow(clippy::large_enum_variant)] // TODO: Reduce size of spaces error types.
pub enum SpaceEgressError {
    #[error(transparent)]
    Submit(#[from] SubmitError),

    #[error(transparent)]
    Egress(#[from] EgressError),
}

/// Error occurred when adding a member to a space.
#[derive(Debug, Error)]
pub enum AddSpaceMemberError {
    #[error(
        "failed validation adding {actor} to space {space_id}: {err}",
        actor = actor.fmt_short(),
        space_id = space_id.fmt_short()
    )]
    Validation {
        actor: ActorId,
        space_id: SpaceId,
        err: AddMemberError,
    },

    #[error(transparent)]
    Repair(#[from] RepairError),

    #[error(transparent)]
    Space(#[from] InnerSpaceError),

    #[error(transparent)]
    Egress(#[from] SpaceEgressError),

    #[error(transparent)]
    SpaceActors(#[from] SpaceActorsError),

    #[error(transparent)]
    SpaceMembers(#[from] SpaceMembersError),
}

/// Error occurred when removing a member from a space.
#[derive(Debug, Error)]
pub enum RemoveSpaceMemberError {
    #[error(
        "failed validation removing {actor} to space {space_id}: {err}",
        actor = actor.fmt_short(),
        space_id = space_id.fmt_short()
    )]
    Validation {
        actor: ActorId,
        space_id: SpaceId,
        err: RemoveMemberError,
    },

    #[error(transparent)]
    Repair(#[from] RepairError),

    #[error(transparent)]
    Space(#[from] InnerSpaceError),

    #[error(transparent)]
    Egress(#[from] SpaceEgressError),

    #[error(transparent)]
    SpaceActors(#[from] SpaceActorsError),

    #[error(transparent)]
    SpaceMembers(#[from] SpaceMembersError),
}

/// Error occurred when promoting a member in a space.
#[derive(Debug, Error)]
pub enum PromoteSpaceMemberError {
    #[error(
        "failed validation promoting {actor} to {access} access in space {space_id}: {err}",
        actor = actor.fmt_short(),
        space_id = space_id.fmt_short()
    )]
    Validation {
        actor: ActorId,
        access: AccessLevel,
        space_id: SpaceId,
        err: PromoteMemberError,
    },

    #[error(transparent)]
    Repair(#[from] RepairError),

    #[error(transparent)]
    Space(#[from] InnerSpaceError),

    #[error(transparent)]
    Egress(#[from] SpaceEgressError),

    #[error(transparent)]
    SpaceActors(#[from] SpaceActorsError),

    #[error(transparent)]
    SpaceMembers(#[from] SpaceMembersError),
}

/// Error occurred when demoting a member in a space.
#[derive(Debug, Error)]
pub enum DemoteSpaceMemberError {
    #[error(
        "failed validation demoting {actor} to {access} access in space {space_id}: {err}",
        actor = actor.fmt_short(),
        space_id = space_id.fmt_short()
    )]
    Validation {
        actor: ActorId,
        access: AccessLevel,
        space_id: SpaceId,
        err: DemoteMemberError,
    },

    #[error(transparent)]
    Repair(#[from] RepairError),

    #[error(transparent)]
    Space(#[from] InnerSpaceError),

    #[error(transparent)]
    Egress(#[from] SpaceEgressError),

    #[error(transparent)]
    SpaceActors(#[from] SpaceActorsError),

    #[error(transparent)]
    SpaceMembers(#[from] SpaceMembersError),
}

/// Error occurred when processing a change to the membership of a space.
#[derive(Debug, Error)]
pub enum RepairError {
    #[error(transparent)]
    Repair(#[from] RepairCommandError),

    #[error(transparent)]
    Sqlite(#[from] SqliteError),
}

#[derive(Debug, Error)]
pub enum PublishSpaceError {
    #[error(
        "failed validation to space {space_id}: {err}",
        space_id = space_id.fmt_short()
    )]
    Validation { space_id: SpaceId, err: WriteError },

    #[error(transparent)]
    Repair(#[from] Box<RepairError>),

    #[error(transparent)]
    Space(#[from] Box<InnerSpaceError>),

    #[error(transparent)]
    SpaceActors(#[from] Box<SpaceActorsError>),

    #[error(transparent)]
    SpaceMembers(#[from] Box<SpaceMembersError>),

    #[error(transparent)]
    Encode(#[from] EncodeError),

    #[error(transparent)]
    Submit(#[from] SubmitError),
}
