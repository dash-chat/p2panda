-- SPDX-License-Identifier: MIT OR Apache-2.0

CREATE TABLE IF NOT EXISTS outbox_v1 (
    id                      INTEGER         NOT NULL    PRIMARY KEY AUTOINCREMENT,
    topic                   BLOB            NOT NULL,
    timestamp               TEXT            NOT NULL,
    body                    BLOB            NOT NULL,
    attempt                 TEXT            NULL
);

CREATE INDEX IF NOT EXISTS idx_outbox_v1_topic ON outbox_v1 (topic, id);
