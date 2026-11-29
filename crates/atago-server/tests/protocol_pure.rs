#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use atago_core::constants::{ED25519_SIG_LEN, HASH_LEN, MLDSA65_SIG_LEN, UUID_LEN};
use atago_core::decision::RejectCode;
use atago_server::api_error::ServerError;
use atago_server::protocol::{
    validate_raw_submission, DeviceHorizon, EventStatusEntry, InboxEventSubmission,
    RawInboxEventSubmission, ServerEventStatus, SyncStatusReply, MAX_SYNC_BATCH_LEN,
};

fn sample_raw<'a>(
    event_id: &'a [u8],
    device_id: &'a [u8],
    prev: &'a [u8],
    payload: &'a [u8],
    dev_sig: &'a [u8],
    mldsa: &'a [u8],
    act_sig: &'a [u8],
) -> RawInboxEventSubmission<'a> {
    RawInboxEventSubmission {
        event_id,
        device_id,
        device_prev_hash: prev,
        occurred_at_us: 1_793_491_200_000_000,
        payload,
        sig_ed25519: dev_sig,
        sig_mldsa65: mldsa,
        sig_actor_ed25519: act_sig,
        approver_actor_id: None,
        sig_approver_ed25519: None,
    }
}

#[test]
fn validate_raw_submission_checks_all_fixed_lengths_and_paired_approver() {
    let eid = [0x11u8; UUID_LEN];
    let did = [0x22u8; UUID_LEN];
    let prev = [0x33u8; HASH_LEN];
    let payload = [0x44u8; 8];
    let sig64 = [0x55u8; ED25519_SIG_LEN];
    let mldsa = vec![0x66u8; MLDSA65_SIG_LEN];

    let ok = validate_raw_submission(&sample_raw(
        &eid, &did, &prev, &payload, &sig64, &mldsa, &sig64,
    ))
    .unwrap();
    assert_eq!(ok.event_id, eid);
    assert_eq!(ok.sig_mldsa65.len(), MLDSA65_SIG_LEN);

    assert_eq!(
        validate_raw_submission(&sample_raw(&eid, &did, &prev, &[], &sig64, &mldsa, &sig64)),
        Err(ServerError::InvalidFieldLength { field: "payload" })
    );
    assert_eq!(
        validate_raw_submission(&sample_raw(
            &eid,
            &did,
            &prev,
            &payload,
            &sig64,
            &[0x66u8; 10],
            &sig64
        )),
        Err(ServerError::InvalidFieldLength {
            field: "sig_mldsa65"
        })
    );

    let mut unpaired = sample_raw(&eid, &did, &prev, &payload, &sig64, &mldsa, &sig64);
    unpaired.approver_actor_id = Some(&eid);
    assert_eq!(
        validate_raw_submission(&unpaired),
        Err(ServerError::UnpairedApproverFields)
    );
}

#[test]
fn sync_status_reply_splits_acked_rejected_pending_and_missing() {
    let reply = SyncStatusReply {
        horizon: DeviceHorizon {
            device_head_hash: [0xaa; HASH_LEN],
            last_accepted_occurred_at: Some(42),
        },
        statuses: vec![
            EventStatusEntry {
                event_id: [1; UUID_LEN],
                status: ServerEventStatus::Acked,
            },
            EventStatusEntry {
                event_id: [2; UUID_LEN],
                status: ServerEventStatus::Rejected(RejectCode::Unbalanced),
            },
            EventStatusEntry {
                event_id: [3; UUID_LEN],
                status: ServerEventStatus::Rejected(RejectCode::DeviceChainGap),
            },
            EventStatusEntry {
                event_id: [4; UUID_LEN],
                status: ServerEventStatus::Pending,
            },
            EventStatusEntry {
                event_id: [5; UUID_LEN],
                status: ServerEventStatus::Missing,
            },
        ],
        server_now_micros: 1_732_752_000_000_000,
    };

    assert_eq!(reply.acked_ids(), vec![[1; UUID_LEN]]);
    assert_eq!(
        reply.rejected_entries(),
        vec![
            ([2; UUID_LEN], RejectCode::Unbalanced),
            ([3; UUID_LEN], RejectCode::DeviceChainGap),
        ]
    );
    assert_eq!(reply.pending_ids(), vec![[4; UUID_LEN]]);
    assert_eq!(reply.missing_ids(), vec![[5; UUID_LEN]]);
    assert_eq!(MAX_SYNC_BATCH_LEN, 250);
    let _ = InboxEventSubmission {
        event_id: [0; UUID_LEN],
        device_id: [0; UUID_LEN],
        device_prev_hash: [0; HASH_LEN],
        occurred_at_us: 0,
        payload: vec![1],
        sig_ed25519: [0; ED25519_SIG_LEN],
        sig_mldsa65: vec![0; MLDSA65_SIG_LEN],
        sig_actor_ed25519: [0; ED25519_SIG_LEN],
        approver_actor_id: None,
        sig_approver_ed25519: None,
    };
}
