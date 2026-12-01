// SPDX-License-Identifier: MIT OR Apache-2.0

use std::borrow::Borrow;

use p2panda_core::traits::{Digest, Provenance};
use p2panda_core::{Hash, Timestamp, VerifyingKey};

use crate::message::SpacesArgs;

/// Interface for wrapping forge args in custom message types.
pub trait Forge<C> {
    type Message: Provenance<VerifyingKey> + Digest<Hash> + Borrow<SpacesArgs<C>>;

    type Error: std::error::Error;

    /// Public key of the local peer.
    fn verifying_key(&self) -> VerifyingKey;

    /// Forge and persist a new message.
    ///
    /// The message is dated with `timestamp` if one is given and with the current time otherwise.
    /// A timestamp is only given when a message is published again which was first written at an
    /// earlier point in time.
    fn forge(
        &self,
        args: SpacesArgs<C>,
        timestamp: Option<Timestamp>,
    ) -> impl Future<Output = Result<Self::Message, Self::Error>>;
}
