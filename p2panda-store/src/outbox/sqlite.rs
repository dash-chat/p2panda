// SPDX-License-Identifier: MIT OR Apache-2.0

use p2panda_core::Timestamp;
use p2panda_core::cbor::encode_cbor;
use serde::{Deserialize, Serialize};
use sqlx::{query, query_as};

use crate::outbox::{OutboxEntry, OutboxStore};
use crate::sqlite::DecodeError;
use crate::{SqliteError, SqliteStore};

impl<T> OutboxStore<T> for SqliteStore
where
    T: Serialize + for<'de> Deserialize<'de>,
{
    type Error = SqliteError;

    async fn enqueue_outbox_tx(
        &self,
        topic: &T,
        timestamp: Timestamp,
        body: &[u8],
    ) -> Result<u64, Self::Error> {
        let result = self
            .tx(async |tx| {
                query(
                    "
                    INSERT
                        INTO
                            outbox_v1(topic, timestamp, body)
                        VALUES
                            (?, ?, ?)
                    ",
                )
                .bind(encode_topic(topic)?)
                .bind(u64::from(timestamp).to_string())
                .bind(body)
                .execute(&mut **tx)
                .await
                .map_err(SqliteError::Sqlite)
            })
            .await?;

        Ok(result.last_insert_rowid() as u64)
    }

    async fn outbox_entries(&self, topic: &T) -> Result<Vec<OutboxEntry>, Self::Error> {
        let rows: Vec<(i64, String, Vec<u8>, Option<String>)> = self
            .execute(async |pool| {
                query_as(
                    "
                    SELECT
                        id,
                        timestamp,
                        body,
                        attempt
                    FROM
                        outbox_v1
                    WHERE
                        topic = ?
                    ORDER BY
                        id
                    ",
                )
                .bind(encode_topic(topic)?)
                .fetch_all(pool)
                .await
                .map_err(SqliteError::Sqlite)
            })
            .await?;

        rows.into_iter()
            .map(|(id, timestamp, body, attempt)| {
                Ok(OutboxEntry {
                    id: id as u64,
                    timestamp: Timestamp::new(decode_u64("timestamp", &timestamp)?),
                    body,
                    attempt: attempt
                        .map(|attempt| decode_u64("attempt", &attempt))
                        .transpose()?,
                })
            })
            .collect()
    }

    async fn mark_outbox_attempt_tx(
        &self,
        topic: &T,
        id: u64,
        attempt: u64,
    ) -> Result<bool, Self::Error> {
        let result = self
            .tx(async |tx| {
                query(
                    "
                    UPDATE
                        outbox_v1
                    SET
                        attempt = ?
                    WHERE
                        topic = ?
                        AND id = ?
                    ",
                )
                .bind(attempt.to_string())
                .bind(encode_topic(topic)?)
                .bind(id as i64)
                .execute(&mut **tx)
                .await
                .map_err(SqliteError::Sqlite)
            })
            .await?;

        Ok(result.rows_affected() > 0)
    }

    async fn remove_outbox_entry_tx(&self, topic: &T, id: u64) -> Result<bool, Self::Error> {
        let result = self
            .tx(async |tx| {
                query(
                    "
                    DELETE FROM
                        outbox_v1
                    WHERE
                        topic = ?
                        AND id = ?
                    ",
                )
                .bind(encode_topic(topic)?)
                .bind(id as i64)
                .execute(&mut **tx)
                .await
                .map_err(SqliteError::Sqlite)
            })
            .await?;

        Ok(result.rows_affected() > 0)
    }
}

fn encode_topic<T: Serialize>(topic: &T) -> Result<Vec<u8>, SqliteError> {
    encode_cbor(topic).map_err(|err| SqliteError::Encode("topic".to_string(), err))
}

/// Unsigned 64-bit integers are stored as text since SQLite integers are signed.
fn decode_u64(column: &str, value: &str) -> Result<u64, SqliteError> {
    value
        .parse()
        .map_err(|_| SqliteError::Decode(column.into(), DecodeError::FromStr))
}
