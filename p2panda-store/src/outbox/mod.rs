// SPDX-License-Identifier: MIT OR Apache-2.0

//! Outbox for messages which can not be published yet.
//!
//! Messages wait in the outbox, in the order they were written, until they can be published into
//! their topic. This is the case for example when writing into an encrypted space before we got
//! added to it.
//!
//! An implementation of the [`OutboxStore`] trait is provided for [`SqliteStore`].
//!
//! [`SqliteStore`]: crate::SqliteStore
#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(test)]
mod tests;
mod traits;

pub use traits::{OutboxEntry, OutboxStore};
