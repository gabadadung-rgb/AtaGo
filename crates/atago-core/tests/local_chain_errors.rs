//! Irisan 4E-2b (Red): new local chain errors (SAD 4.2, 4.6). User-facing text is neutral
//! Indonesian, no-blame (CLAUDE.md section 1).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use atago_core::error::DomainError;

const PLACEHOLDER: &str = "STUB";
/// Words that blame the user. None may appear in a user-facing message.
const BLAMING_WORDS: &[&str] = &["salah anda", "kesalahan anda", "anda salah", "gagal total"];

fn new_variants() -> [DomainError; 6] {
    [
        DomainError::LocalDeviceHeadMismatch,
        DomainError::EventIdMismatch,
        DomainError::LocalDeviceIdMismatch,
        DomainError::ActorKeyUnavailable,
        DomainError::SameActorAndApprover,
        DomainError::InvalidTimestamp,
    ]
}

#[test]
fn messages_are_real_indonesian_text_and_not_placeholders() {
    for error in new_variants() {
        let text = error.to_string();
        assert_ne!(text, PLACEHOLDER, "{error:?}");
        assert!(text.len() > 30, "{error:?}: too short: {text}");
        assert!(text.ends_with('.'), "{error:?}: {text}");
    }
}

#[test]
fn head_mismatch_message_names_the_chain_and_asks_nothing_of_the_user_blame() {
    let text = DomainError::LocalDeviceHeadMismatch
        .to_string()
        .to_lowercase();
    assert!(text.contains("rantai"), "{text}");
    assert!(text.contains("belum"), "{text}");
}

#[test]
fn event_id_mismatch_message_names_the_event_identity() {
    let text = DomainError::EventIdMismatch.to_string().to_lowercase();
    assert!(text.contains("event"), "{text}");
    assert!(text.contains("belum"), "{text}");
}

#[test]
fn messages_do_not_blame_the_user() {
    for error in new_variants() {
        let text = error.to_string().to_lowercase();
        for word in BLAMING_WORDS {
            assert!(!text.contains(word), "{error:?} contains {word:?}");
        }
    }
}

#[test]
fn the_two_messages_differ_from_each_other_and_from_existing_ones() {
    let variants = new_variants();
    for (idx_a, a) in variants.iter().enumerate() {
        for (idx_b, b) in variants.iter().enumerate() {
            if idx_a != idx_b {
                assert_ne!(a.to_string(), b.to_string());
            }
        }
        for old in [
            DomainError::DatabaseFailed,
            DomainError::DatabaseCorrupt,
            DomainError::DatabaseUnavailable,
            DomainError::VaultLocked,
        ] {
            assert_ne!(a.to_string(), old.to_string());
        }
    }
}

#[test]
fn the_two_variants_are_distinct_values() {
    let [head, id, dev, actor, approver, ts] = new_variants();
    assert_ne!(head, id);
    assert_ne!(dev, actor);
    assert_ne!(approver, ts);
    assert_eq!(head.clone(), DomainError::LocalDeviceHeadMismatch);
    assert_eq!(id.clone(), DomainError::EventIdMismatch);
    assert_eq!(dev.clone(), DomainError::LocalDeviceIdMismatch);
    assert_eq!(actor.clone(), DomainError::ActorKeyUnavailable);
    assert_eq!(approver.clone(), DomainError::SameActorAndApprover);
    assert_eq!(ts.clone(), DomainError::InvalidTimestamp);
}
