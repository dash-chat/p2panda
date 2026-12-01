// SPDX-License-Identifier: MIT OR Apache-2.0

use std::error::Error;

use p2panda_core::Timestamp;

/// Message waiting in the outbox to be published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxEntry {
    /// Identifier of this entry, unique across all topics and increasing with every new entry.
    pub id: u64,

    /// Point in time the message was written.
    pub timestamp: Timestamp,

    /// Encoded message, as it was handed in by the application.
    pub body: Vec<u8>,

    /// Marker set right before an attempt to publish the message.
    ///
    /// Publishing a message and removing it from the outbox are two separate steps. The marker
    /// allows finding out after a crash in between them if the message was published already. Its
    /// meaning is up to the publisher.
    pub attempt: Option<u64>,
}

/// Trait for storing messages until they can be published.
pub trait OutboxStore<T> {
    type Error: Error;

    /// Appends a message to the outbox of a topic.
    ///
    /// Returns the identifier of the new entry.
    fn enqueue_outbox_tx(
        &self,
        topic: &T,
        timestamp: Timestamp,
        body: &[u8],
    ) -> impl Future<Output = Result<u64, Self::Error>>;

    /// Returns all entries in the outbox of a topic, in the order they were added.
    fn outbox_entries(
        &self,
        topic: &T,
    ) -> impl Future<Output = Result<Vec<OutboxEntry>, Self::Error>>;

    /// Sets the attempt marker of an entry.
    ///
    /// Returns `true` if the entry exists.
    fn mark_outbox_attempt_tx(
        &self,
        topic: &T,
        id: u64,
        attempt: u64,
    ) -> impl Future<Output = Result<bool, Self::Error>>;

    /// Removes an entry from the outbox of a topic.
    ///
    /// Returns `true` if the entry was removed and `false` if it does not exist.
    fn remove_outbox_entry_tx(
        &self,
        topic: &T,
        id: u64,
    ) -> impl Future<Output = Result<bool, Self::Error>>;
}
