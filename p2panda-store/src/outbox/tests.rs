// SPDX-License-Identifier: MIT OR Apache-2.0

use p2panda_core::{Timestamp, Topic};

use crate::outbox::OutboxStore;
use crate::{SqliteStore, tx_unwrap};

#[tokio::test]
async fn enqueue_mark_and_remove() {
    let store = SqliteStore::temporary().await;

    let topic_1 = Topic::random();
    let topic_2 = Topic::random();

    // Entries are kept per topic, in the order they were added.
    let (id_1, id_2, id_3) = tx_unwrap!(store, {
        let id_1 = store
            .enqueue_outbox_tx(&topic_1, Timestamp::new(30), b"first")
            .await
            .unwrap();
        let id_2 = store
            .enqueue_outbox_tx(&topic_2, Timestamp::new(20), b"other")
            .await
            .unwrap();
        let id_3 = store
            .enqueue_outbox_tx(&topic_1, Timestamp::new(u64::MAX), b"second")
            .await
            .unwrap();
        (id_1, id_2, id_3)
    });
    assert!(id_1 < id_2 && id_2 < id_3);

    let entries = store.outbox_entries(&topic_1).await.unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].id, id_1);
    assert_eq!(entries[0].timestamp, Timestamp::new(30));
    assert_eq!(entries[0].body, b"first");
    assert_eq!(entries[0].attempt, None);
    assert_eq!(entries[1].id, id_3);
    assert_eq!(entries[1].timestamp, Timestamp::new(u64::MAX));

    // Marking an attempt only works for entries of that topic.
    tx_unwrap!(store, {
        assert!(
            store
                .mark_outbox_attempt_tx(&topic_1, id_1, 7)
                .await
                .unwrap()
        );
        assert!(
            !store
                .mark_outbox_attempt_tx(&topic_2, id_1, 7)
                .await
                .unwrap()
        );
    });
    let entries = store.outbox_entries(&topic_1).await.unwrap();
    assert_eq!(entries[0].attempt, Some(7));
    assert_eq!(entries[1].attempt, None);

    // Removing as well.
    tx_unwrap!(store, {
        assert!(!store.remove_outbox_entry_tx(&topic_2, id_1).await.unwrap());
        assert!(store.remove_outbox_entry_tx(&topic_1, id_1).await.unwrap());
        assert!(!store.remove_outbox_entry_tx(&topic_1, id_1).await.unwrap());
    });

    let entries = store.outbox_entries(&topic_1).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, id_3);
    assert_eq!(store.outbox_entries(&topic_2).await.unwrap().len(), 1);
}
