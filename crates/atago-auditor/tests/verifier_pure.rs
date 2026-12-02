use std::collections::{BTreeMap, BTreeSet};

use atago_auditor::error::AuditorError;
use atago_auditor::verifier::{
    verify_audit_snapshot, verify_worm_anchors_against_report, AuditActor, AuditChainHead,
    AuditDevice, AuditEpochCheckpoint, AuditExpirationRecord, AuditInboxRow, AuditInput,
    AuditJournalEntry, AuditLedgerRow, AuditOptions, AuditParkedEvent, AuditParkedTimestamp,
    AuditReport, AuditSealKey, AuditWebAuthnCred, AuditWitness, DeviceKind, JournalPolicyKind,
    WitnessRole,
};
use atago_auditor::webauthn_verify::{base64url_encode_nopad, COSE_ALG_EDDSA, COSE_ALG_ES256};
use atago_auditor::worm_s3::{
    encode_worm_anchor_payload, format_worm_object_key, tenant_worm_key_prefix, WormAnchorReceipt,
    WormAnchorStore, WORM_ANCHOR_PAYLOAD_LEN,
};
use atago_core::cbor::{encode, CborValue};
use atago_core::chain_hash::compute_event_hash;
use atago_core::constants::QUARANTINE_TTL_MICROS;
use atago_core::constants::{
    DIRECTION_CREDIT, DIRECTION_DEBIT, ED25519_SIG_LEN, GENESIS_DEVICE_HEAD, HASH_LEN,
    KEY_ACCOUNT_CODE, KEY_ACTOR_ID, KEY_AMOUNT_MINOR, KEY_DIRECTION, KEY_ENTRIES, KEY_ENTRY_ID,
    KEY_REVERSAL_OF, MIN_SCHEMA_VERSION, MLDSA65_RND_LEN, MLDSA65_SEED_LEN, UUID_LEN,
};
use atago_core::decision::Decision;
use atago_core::device_head::next_device_head;
use atago_core::epoch_checkpoint::{compute_checkpoint_snapshot_hash, EpochSnapshotHeader};
use atago_core::error::DomainError;
use atago_core::ids::{ActorId, DeviceId, EventId, Hash32};
use atago_core::payload::encode_validated_payload;
use atago_core::ports::EntropyPort;
use atago_core::preimage::{approve_preimage, chain_preimage, device_preimage};
use atago_core::seal::seal_preimage;
use atago_core::signer::{DeviceMldsaSignerPort, SoftwareMldsa65DeviceSigner};
use ed25519_dalek::{Signer, SigningKey};
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sha::sha256;
use openssl::sign::Signer as OpenSslSigner;
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct FixedEntropy([u8; MLDSA65_RND_LEN]);

impl EntropyPort for FixedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), DomainError> {
        for (idx, dst) in out.iter_mut().enumerate() {
            let src_idx = idx % self.0.len();
            *dst = self.0.get(src_idx).copied().unwrap_or(0x5a);
        }
        Ok(())
    }
}

struct InMemoryWormStore {
    objects: BTreeMap<String, Vec<u8>>,
}

impl InMemoryWormStore {
    fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
        }
    }
}

impl WormAnchorStore for InMemoryWormStore {
    fn put_anchor(
        &self,
        _key: &str,
        _payload: &[u8; WORM_ANCHOR_PAYLOAD_LEN],
    ) -> Result<WormAnchorReceipt, AuditorError> {
        Err(AuditorError::WormAnchorError {
            detail: "read-only test store".to_owned(),
        })
    }

    fn list_anchor_keys(&self, prefix: &str) -> Result<Vec<String>, AuditorError> {
        Ok(self
            .objects
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn get_anchor(&self, key: &str) -> Result<Vec<u8>, AuditorError> {
        self.objects
            .get(key)
            .cloned()
            .ok_or_else(|| AuditorError::WormAnchorError {
                detail: format!("object tidak ada: {key}"),
            })
    }
}

fn id_with(tag: u8) -> [u8; UUID_LEN] {
    let mut b = [0x10u8; UUID_LEN];
    b[0] = tag;
    b[15] = tag;
    b
}

fn build_es256_keypair(seed_byte: u8) -> TestResult<(PKey<Private>, Vec<u8>)> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let mut ctx = BigNumContext::new()?;
    let priv_bn = BigNum::from_slice(&[seed_byte; 32])?;
    let mut pub_point = EcPoint::new(&group)?;
    pub_point.mul_generator2(&group, &priv_bn, &mut ctx)?;
    let mut x_bn = BigNum::new()?;
    let mut y_bn = BigNum::new()?;
    pub_point.affine_coordinates(&group, &mut x_bn, &mut y_bn, &mut ctx)?;
    let x = x_bn.to_vec_padded(32)?;
    let y = y_bn.to_vec_padded(32)?;
    let ec_key = EcKey::from_private_components(&group, &priv_bn, &pub_point)?;
    let pkey = PKey::from_ec_key(ec_key)?;

    // Canonical CBOR COSE_Key (EC2, ES256=-7, crv=P-256)
    let mut cose = Vec::with_capacity(80);
    cose.push(0xa5);
    cose.extend_from_slice(&[0x01, 0x02]);
    cose.extend_from_slice(&[0x03, 0x26]);
    cose.extend_from_slice(&[0x20, 0x01]);
    cose.extend_from_slice(&[0x21, 0x58, 0x20]);
    cose.extend_from_slice(&x);
    cose.extend_from_slice(&[0x22, 0x58, 0x20]);
    cose.extend_from_slice(&y);
    Ok((pkey, cose))
}

fn build_eddsa_cose(pub_key: &[u8; 32]) -> Vec<u8> {
    let mut cose = Vec::with_capacity(42);
    cose.push(0xa4);
    cose.extend_from_slice(&[0x01, 0x01]);
    cose.extend_from_slice(&[0x03, 0x27]);
    cose.extend_from_slice(&[0x20, 0x06]);
    cose.extend_from_slice(&[0x21, 0x58, 0x20]);
    cose.extend_from_slice(pub_key);
    cose
}

enum WitnessSigner<'a> {
    Es256(&'a PKey<Private>),
    EdDsa(&'a SigningKey),
}

struct MakeWitnessArgs<'a> {
    witness_id: [u8; UUID_LEN],
    event_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    actor_id: [u8; UUID_LEN],
    role: WitnessRole,
    credential_id: Vec<u8>,
    rp_id: &'a str,
    origin: &'a str,
    challenge_id: [u8; UUID_LEN],
    challenge_bytes: [u8; HASH_LEN],
    sign_count: u32,
    up_uv_flags: u8,
    signer: WitnessSigner<'a>,
}

fn build_fido2_witness(args: MakeWitnessArgs<'_>) -> TestResult<AuditWitness> {
    let rp_hash = sha256(args.rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(args.up_uv_flags);
    auth_data.extend_from_slice(&args.sign_count.to_be_bytes());

    let ch_b64 = base64url_encode_nopad(&args.challenge_bytes);
    let client_json = format!(
        r#"{{"type":"webauthn.get","challenge":"{ch_b64}","origin":"{}","crossOrigin":false}}"#,
        args.origin
    )
    .into_bytes();

    let client_hash = sha256(&client_json);
    let mut signed = Vec::with_capacity(auth_data.len() + client_hash.len());
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&client_hash);

    let signature = match args.signer {
        WitnessSigner::Es256(pkey) => {
            let mut signer = OpenSslSigner::new(MessageDigest::sha256(), pkey)?;
            signer.sign_oneshot_to_vec(&signed)?
        }
        WitnessSigner::EdDsa(sk) => sk.sign(&signed).to_bytes().to_vec(),
    };

    Ok(AuditWitness {
        witness_id: args.witness_id,
        event_id: args.event_id,
        device_id: args.device_id,
        actor_id: args.actor_id,
        witness_role: args.role,
        credential_id: args.credential_id,
        rp_id: args.rp_id.to_owned(),
        challenge_id: args.challenge_id,
        challenge_bytes: args.challenge_bytes,
        authenticator_data: auth_data,
        client_data_json: client_json,
        signature,
        sign_count_after: args.sign_count,
        user_verified: (args.up_uv_flags & 0x04) != 0,
    })
}

struct EventSpec<'a> {
    event_id: [u8; UUID_LEN],
    device_id: [u8; UUID_LEN],
    device_ed: &'a SigningKey,
    device_mldsa: &'a SoftwareMldsa65DeviceSigner,
    device_prev_hash: [u8; HASH_LEN],
    actor_id: [u8; UUID_LEN],
    actor_ed: &'a SigningKey,
    approver: Option<([u8; UUID_LEN], &'a SigningKey)>,
    occurred_at_us: i64,
    event_type: &'a str,
    reversal_of: Option<[u8; UUID_LEN]>,
    entries: Vec<([u8; UUID_LEN], &'a str, &'a str, u64)>,
}

fn build_signed_inbox_event(
    spec: &EventSpec<'_>,
) -> TestResult<(AuditInboxRow, [u8; HASH_LEN], Vec<AuditJournalEntry>)> {
    let mut map_items = vec![(KEY_ACTOR_ID, CborValue::Bytes(&spec.actor_id))];
    let mut db_entries = Vec::with_capacity(spec.entries.len());
    if !spec.entries.is_empty() {
        let mut cbor_list = Vec::with_capacity(spec.entries.len());
        for (idx, (entry_id, account, side, amount)) in spec.entries.iter().enumerate() {
            cbor_list.push(vec![
                (KEY_ENTRY_ID, CborValue::Bytes(entry_id.as_slice())),
                (KEY_ACCOUNT_CODE, CborValue::Text(account)),
                (KEY_DIRECTION, CborValue::Text(side)),
                (KEY_AMOUNT_MINOR, CborValue::Uint(*amount)),
            ]);
            db_entries.push(AuditJournalEntry {
                event_id: spec.event_id,
                entry_id: *entry_id,
                line_no: i32::try_from(idx)?,
                account_code: (*account).to_owned(),
                side: (*side).to_owned(),
                amount_minor: i64::try_from(*amount)?,
            });
        }
        map_items.push((KEY_ENTRIES, CborValue::MapList(cbor_list)));
    }
    if let Some(ref parent) = spec.reversal_of {
        map_items.push((KEY_REVERSAL_OF, CborValue::Bytes(parent.as_slice())));
    }

    let body_cbor = encode(&CborValue::Map(map_items))?;
    let payload = encode_validated_payload(
        MIN_SCHEMA_VERSION,
        spec.event_type,
        &body_cbor,
        &ActorId::from_bytes(spec.actor_id),
    )?;
    let dev_pre = device_preimage(
        &DeviceId::from_bytes(spec.device_id),
        &EventId::from_bytes(spec.event_id),
        &Hash32::from_bytes(spec.device_prev_hash),
        spec.occurred_at_us,
        &payload,
    );
    let mut entropy = FixedEntropy([0x3c; MLDSA65_RND_LEN]);
    let sig_mldsa = spec
        .device_mldsa
        .sign_device_preimage_mldsa65(&dev_pre, &mut entropy)?;
    let sig_ed25519 = spec.device_ed.sign(&dev_pre).to_bytes();
    let sig_actor_ed25519 = spec.actor_ed.sign(&dev_pre).to_bytes();

    let (approver_actor_id, sig_approver_ed25519) = match spec.approver {
        Some((appr_id, appr_key)) => {
            let app_pre = approve_preimage(&dev_pre);
            (Some(appr_id), Some(appr_key.sign(&app_pre).to_bytes()))
        }
        None => (None, None),
    };

    let dev_next_head = *next_device_head(&dev_pre)?.as_bytes();
    let row = AuditInboxRow {
        event_id: spec.event_id,
        device_id: spec.device_id,
        device_prev_hash: spec.device_prev_hash,
        occurred_at_us: spec.occurred_at_us,
        payload,
        sig_ed25519,
        sig_mldsa65: sig_mldsa.to_vec(),
        sig_actor_ed25519,
        approver_actor_id,
        sig_approver_ed25519,
    };
    Ok((row, dev_next_head, db_entries))
}

struct AdmitSpec<'a> {
    tenant_id: [u8; UUID_LEN],
    seq: i64,
    prev_event_hash: [u8; HASH_LEN],
    inbox: &'a AuditInboxRow,
    reversal_of: Option<[u8; UUID_LEN]>,
    journal_policy: JournalPolicyKind,
    seal_key_id: &'a str,
    seal_key: &'a SigningKey,
}

fn admit_to_ledger(spec: &AdmitSpec<'_>) -> TestResult<AuditLedgerRow> {
    let pre = chain_preimage(
        &Hash32::from_bytes(spec.prev_event_hash),
        &Hash32::from_bytes(spec.inbox.device_prev_hash),
        &EventId::from_bytes(spec.inbox.event_id),
        &spec.inbox.payload,
        spec.inbox.occurred_at_us,
    );
    let event_hash = *compute_event_hash(&pre).as_bytes();
    let seal_bytes = seal_preimage(
        Decision::AdmitLedger,
        &spec.tenant_id,
        &DeviceId::from_bytes(spec.inbox.device_id),
        &EventId::from_bytes(spec.inbox.event_id),
        &Hash32::from_bytes(spec.prev_event_hash),
        &Hash32::from_bytes(event_hash),
    )
    .ok_or("seal_preimage failed")?;
    let seal_sig: [u8; ED25519_SIG_LEN] = spec.seal_key.sign(&seal_bytes).to_bytes();

    Ok(AuditLedgerRow {
        seq: spec.seq,
        event_id: spec.inbox.event_id,
        device_id: spec.inbox.device_id,
        prev_event_hash: spec.prev_event_hash,
        event_hash,
        occurred_at_us: spec.inbox.occurred_at_us,
        payload: spec.inbox.payload.clone(),
        reversal_of: spec.reversal_of,
        seal_key_id: spec.seal_key_id.to_owned(),
        seal_sig,
        journal_policy: spec.journal_policy,
    })
}

fn build_mixed_valid_snapshot() -> TestResult<(AuditInput, AuditOptions)> {
    let tenant_id = id_with(0x01);
    let seal_k1 = SigningKey::from_bytes(&[0x11u8; 32]);
    let seal_k2 = SigningKey::from_bytes(&[0x12u8; 32]);

    let ov_dev_id = id_with(0x21);
    let ov_dev_ed = SigningKey::from_bytes(&[0x21u8; 32]);
    let ov_dev_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(ov_dev_id),
        Zeroizing::new([0x31u8; MLDSA65_SEED_LEN]),
    )?;

    let vt_dev_id = id_with(0x22);
    let vt_dev_ed = SigningKey::from_bytes(&[0x22u8; 32]);
    let vt_dev_mldsa = SoftwareMldsa65DeviceSigner::new(
        DeviceId::from_bytes(vt_dev_id),
        Zeroizing::new([0x32u8; MLDSA65_SEED_LEN]),
    )?;

    let cashier_id = id_with(0x41);
    let cashier_ed = SigningKey::from_bytes(&[0x41u8; 32]);
    let owner_id = id_with(0x42);
    let owner_ed = SigningKey::from_bytes(&[0x42u8; 32]);

    let (es256_pkey, es256_cose) = build_es256_keypair(0x55)?;
    let eddsa_sk = SigningKey::from_bytes(&[0x66u8; 32]);
    let eddsa_cose = build_eddsa_cose(&eddsa_sk.verifying_key().to_bytes());

    let rp_id = "vt.atago.example";
    let origin = "https://vt.atago.example";
    let cashier_cred_id = b"cred-cashier-p256".to_vec();
    let owner_cred_id = b"cred-owner-ed25519".to_vec();

    // Seq 1: OFFLINE_VAULT sale (REQUIRED, rotated inactive seal_v1)
    let ev1_id = id_with(0xa1);
    let (in1, ov_h1, mut entries) = build_signed_inbox_event(&EventSpec {
        event_id: ev1_id,
        device_id: ov_dev_id,
        device_ed: &ov_dev_ed,
        device_mldsa: &ov_dev_mldsa,
        device_prev_hash: GENESIS_DEVICE_HEAD,
        actor_id: cashier_id,
        actor_ed: &cashier_ed,
        approver: None,
        occurred_at_us: 1_700_000_000_000_000,
        event_type: "sale",
        reversal_of: None,
        entries: vec![
            (id_with(0xe1), "CASH", DIRECTION_DEBIT, 15_000),
            (id_with(0xe2), "REV_SALES", DIRECTION_CREDIT, 15_000),
        ],
    })?;
    let led1 = admit_to_ledger(&AdmitSpec {
        tenant_id,
        seq: 1,
        prev_event_hash: [0u8; HASH_LEN],
        inbox: &in1,
        reversal_of: None,
        journal_policy: JournalPolicyKind::Required,
        seal_key_id: "seal_v1",
        seal_key: &seal_k1,
    })?;

    // Seq 2: OFFLINE_VAULT shift_close (FORBIDDEN journal policy, 0 rows)
    let ev2_id = id_with(0xa2);
    let (in2, ov_h2, _) = build_signed_inbox_event(&EventSpec {
        event_id: ev2_id,
        device_id: ov_dev_id,
        device_ed: &ov_dev_ed,
        device_mldsa: &ov_dev_mldsa,
        device_prev_hash: ov_h1,
        actor_id: cashier_id,
        actor_ed: &cashier_ed,
        approver: None,
        occurred_at_us: 1_700_000_001_000_000,
        event_type: "shift_close",
        reversal_of: None,
        entries: vec![],
    })?;
    let led2 = admit_to_ledger(&AdmitSpec {
        tenant_id,
        seq: 2,
        prev_event_hash: led1.event_hash,
        inbox: &in2,
        reversal_of: None,
        journal_policy: JournalPolicyKind::Forbidden,
        seal_key_id: "seal_v2",
        seal_key: &seal_k2,
    })?;

    // Parked event on OFFLINE_VAULT (PENDING_CAUSAL/QUARANTINE occupies ov_h2 -> ov_h3)
    let parked_id = id_with(0xa3);
    let (in_parked, ov_h3, _) = build_signed_inbox_event(&EventSpec {
        event_id: parked_id,
        device_id: ov_dev_id,
        device_ed: &ov_dev_ed,
        device_mldsa: &ov_dev_mldsa,
        device_prev_hash: ov_h2,
        actor_id: cashier_id,
        actor_ed: &cashier_ed,
        approver: None,
        occurred_at_us: 1_700_000_002_000_000,
        event_type: "sale",
        reversal_of: None,
        entries: vec![
            (id_with(0xe3), "CASH", DIRECTION_DEBIT, 2_000),
            (id_with(0xe4), "REV_SALES", DIRECTION_CREDIT, 2_000),
        ],
    })?;
    let parked_row = AuditParkedEvent {
        event_id: parked_id,
        device_id: ov_dev_id,
        occurred_at_us: in_parked.occurred_at_us,
        payload: in_parked.payload.clone(),
    };

    // Seq 3: OFFLINE_VAULT follow-up event chained AFTER parked event (ov_h3 -> ov_h4)
    let ev3_id = id_with(0xa4);
    let (in3, ov_h4, e3) = build_signed_inbox_event(&EventSpec {
        event_id: ev3_id,
        device_id: ov_dev_id,
        device_ed: &ov_dev_ed,
        device_mldsa: &ov_dev_mldsa,
        device_prev_hash: ov_h3,
        actor_id: cashier_id,
        actor_ed: &cashier_ed,
        approver: None,
        occurred_at_us: 1_700_000_003_000_000,
        event_type: "sale",
        reversal_of: None,
        entries: vec![
            (id_with(0xe5), "CASH", DIRECTION_DEBIT, 5_000),
            (id_with(0xe6), "REV_SALES", DIRECTION_CREDIT, 5_000),
        ],
    })?;
    entries.extend(e3);
    let led3 = admit_to_ledger(&AdmitSpec {
        tenant_id,
        seq: 3,
        prev_event_hash: led2.event_hash,
        inbox: &in3,
        reversal_of: None,
        journal_policy: JournalPolicyKind::Required,
        seal_key_id: "seal_v2",
        seal_key: &seal_k2,
    })?;

    // Seq 4: WEB_VIRTUAL_TERMINAL sale with ES256 ACTOR FIDO2 witness
    let ev4_id = id_with(0xa5);
    let (in4, vt_h1, e4) = build_signed_inbox_event(&EventSpec {
        event_id: ev4_id,
        device_id: vt_dev_id,
        device_ed: &vt_dev_ed,
        device_mldsa: &vt_dev_mldsa,
        device_prev_hash: GENESIS_DEVICE_HEAD,
        actor_id: cashier_id,
        actor_ed: &cashier_ed,
        approver: None,
        occurred_at_us: 1_700_000_004_000_000,
        event_type: "sale",
        reversal_of: None,
        entries: vec![
            (id_with(0xe7), "CASH", DIRECTION_DEBIT, 8_000),
            (id_with(0xe8), "REV_SALES", DIRECTION_CREDIT, 8_000),
        ],
    })?;
    entries.extend(e4);
    let led4 = admit_to_ledger(&AdmitSpec {
        tenant_id,
        seq: 4,
        prev_event_hash: led3.event_hash,
        inbox: &in4,
        reversal_of: None,
        journal_policy: JournalPolicyKind::Required,
        seal_key_id: "seal_v2",
        seal_key: &seal_k2,
    })?;
    let w4 = build_fido2_witness(MakeWitnessArgs {
        witness_id: id_with(0xb1),
        event_id: ev4_id,
        device_id: vt_dev_id,
        actor_id: cashier_id,
        role: WitnessRole::Actor,
        credential_id: cashier_cred_id.clone(),
        rp_id,
        origin,
        challenge_id: id_with(0xc1),
        challenge_bytes: [0xc1u8; HASH_LEN],
        sign_count: 10,
        up_uv_flags: 0x05,
        signer: WitnessSigner::Es256(&es256_pkey),
    })?;

    // Seq 5: WEB_VIRTUAL_TERMINAL step-up sale_reversal (ACTOR ES256 sign_count=11 + APPROVER EdDSA sign_count=0)
    let ev5_id = id_with(0xa6);
    let (in5, vt_h2, e5) = build_signed_inbox_event(&EventSpec {
        event_id: ev5_id,
        device_id: vt_dev_id,
        device_ed: &vt_dev_ed,
        device_mldsa: &vt_dev_mldsa,
        device_prev_hash: vt_h1,
        actor_id: cashier_id,
        actor_ed: &cashier_ed,
        approver: Some((owner_id, &owner_ed)),
        occurred_at_us: 1_700_000_005_000_000,
        event_type: "sale_reversal",
        reversal_of: Some(ev4_id),
        entries: vec![
            (id_with(0xe9), "REV_SALES", DIRECTION_DEBIT, 8_000),
            (id_with(0xea), "CASH", DIRECTION_CREDIT, 8_000),
        ],
    })?;
    entries.extend(e5);
    let led5 = admit_to_ledger(&AdmitSpec {
        tenant_id,
        seq: 5,
        prev_event_hash: led4.event_hash,
        inbox: &in5,
        reversal_of: Some(ev4_id),
        journal_policy: JournalPolicyKind::Required,
        seal_key_id: "seal_v2",
        seal_key: &seal_k2,
    })?;
    let w5_actor = build_fido2_witness(MakeWitnessArgs {
        witness_id: id_with(0xb2),
        event_id: ev5_id,
        device_id: vt_dev_id,
        actor_id: cashier_id,
        role: WitnessRole::Actor,
        credential_id: cashier_cred_id.clone(),
        rp_id,
        origin,
        challenge_id: id_with(0xc2),
        challenge_bytes: [0xc2u8; HASH_LEN],
        sign_count: 11,
        up_uv_flags: 0x05,
        signer: WitnessSigner::Es256(&es256_pkey),
    })?;
    let w5_approver = build_fido2_witness(MakeWitnessArgs {
        witness_id: id_with(0xb3),
        event_id: ev5_id,
        device_id: vt_dev_id,
        actor_id: owner_id,
        role: WitnessRole::Approver,
        credential_id: owner_cred_id.clone(),
        rp_id,
        origin,
        challenge_id: id_with(0xc3),
        challenge_bytes: [0xc3u8; HASH_LEN],
        sign_count: 0,
        up_uv_flags: 0x05,
        signer: WitnessSigner::EdDsa(&eddsa_sk),
    })?;

    let input = AuditInput {
        tenant_id,
        chain_head: Some(AuditChainHead {
            head_event_id: led5.event_id,
            head_event_hash: led5.event_hash,
        }),
        ledger: vec![led1, led2, led3, led4, led5],
        inbox_rows: vec![in1, in2, in_parked, in3, in4, in5],
        journal_entries: entries,
        seal_keys: vec![
            AuditSealKey {
                key_id: "seal_v1".to_owned(),
                ed25519_pub: seal_k1.verifying_key().to_bytes(),
                is_active: false,
            },
            AuditSealKey {
                key_id: "seal_v2".to_owned(),
                ed25519_pub: seal_k2.verifying_key().to_bytes(),
                is_active: true,
            },
        ],
        devices: vec![
            AuditDevice {
                device_id: ov_dev_id,
                ed25519_pub: ov_dev_ed.verifying_key().to_bytes(),
                mldsa65_pub: Some(ov_dev_mldsa.public_key_bytes().to_vec()),
                device_head_hash: ov_h4,
                device_kind: DeviceKind::OfflineVault,
            },
            AuditDevice {
                device_id: vt_dev_id,
                ed25519_pub: vt_dev_ed.verifying_key().to_bytes(),
                mldsa65_pub: Some(vt_dev_mldsa.public_key_bytes().to_vec()),
                device_head_hash: vt_h2,
                device_kind: DeviceKind::WebVirtualTerminal,
            },
        ],
        actors: vec![
            AuditActor {
                actor_id: cashier_id,
                ed25519_pub: cashier_ed.verifying_key().to_bytes(),
            },
            AuditActor {
                actor_id: owner_id,
                ed25519_pub: owner_ed.verifying_key().to_bytes(),
            },
        ],
        webauthn_creds: vec![
            AuditWebAuthnCred {
                credential_id: cashier_cred_id,
                actor_id: cashier_id,
                rp_id: rp_id.to_owned(),
                cose_pubkey: es256_cose,
                cose_alg: COSE_ALG_ES256,
                sign_count: 11,
            },
            AuditWebAuthnCred {
                credential_id: owner_cred_id,
                actor_id: owner_id,
                rp_id: rp_id.to_owned(),
                cose_pubkey: eddsa_cose,
                cose_alg: COSE_ALG_EDDSA,
                sign_count: 0,
            },
        ],
        witnesses: vec![w4, w5_actor, w5_approver],
        parked_events: vec![parked_row],
        epoch_checkpoints: Vec::new(),
        quarantine_expirations: Vec::new(),
        pending_expirations: Vec::new(),
        active_pending_timestamps: Vec::new(),
        active_releasable_quarantine_timestamps: Vec::new(),
    };

    let mut step_up_types = BTreeSet::new();
    step_up_types.insert("sale_reversal".to_owned());
    let options = AuditOptions {
        expected_webauthn_origin: Some(origin.to_owned()),
        step_up_types,
    };

    Ok((input, options))
}

#[test]
fn happy_path_mixed_offline_vt_parked_and_worm_anchors() -> TestResult {
    let (input, options) = build_mixed_valid_snapshot()?;
    let report: AuditReport = verify_audit_snapshot(&input, &options)?;
    assert_eq!(report.total_ledger_events, 5);
    assert_eq!(report.offline_vault_events, 3);
    assert_eq!(report.web_virtual_terminal_events, 2);
    assert_eq!(report.parked_device_events, 1);
    assert_eq!(report.last_seq, 5);
    assert_eq!(
        report.head_event_id,
        input.ledger.last().map(|r| r.event_id)
    );
    assert_eq!(
        report.head_event_hash,
        input
            .ledger
            .last()
            .map(|r| r.event_hash)
            .unwrap_or([0u8; 32])
    );

    let mut store = InMemoryWormStore::new();
    for (idx, row) in input.ledger.iter().enumerate() {
        let key = format_worm_object_key(
            "worm-anchors",
            &input.tenant_id,
            row.seq,
            1_700_000_000_000_000 + u64::try_from(idx)?,
            &row.event_hash,
        )?;
        let payload = encode_worm_anchor_payload(&input.tenant_id, &row.event_hash);
        store.objects.insert(key, payload.to_vec());
    }
    let count = verify_worm_anchors_against_report(&store, "worm-anchors", &report)?;
    assert_eq!(count, 5);

    // Tambah jangkar historis palsu yang tidak ada di ledger -> terdeteksi sebagai rewrite/truncation
    let forged_key = format_worm_object_key(
        "worm-anchors",
        &input.tenant_id,
        6,
        1_700_000_000_000_999,
        &[0xfe; HASH_LEN],
    )?;
    store.objects.insert(
        forged_key,
        encode_worm_anchor_payload(&input.tenant_id, &[0xfe; HASH_LEN]).to_vec(),
    );
    let err = verify_worm_anchors_against_report(&store, "worm-anchors", &report)
        .err()
        .ok_or("expected WormContinuityViolation")?;
    assert!(matches!(err, AuditorError::WormContinuityViolation { .. }));

    // Verifikasi key prefix helper konsisten
    let prefix = tenant_worm_key_prefix("worm-anchors", &input.tenant_id);
    assert!(prefix.starts_with("worm-anchors/"));
    Ok(())
}

#[test]
fn rejects_tampered_ledger_hash_and_forged_seal_and_missing_inbox() -> TestResult {
    let (mut input, options) = build_mixed_valid_snapshot()?;
    input.ledger[2].event_hash[0] ^= 0xff;
    let err = verify_audit_snapshot(&input, &options)
        .err()
        .ok_or("expected BrokenGlobalChain")?;
    assert!(matches!(
        err,
        AuditorError::BrokenGlobalChain { seq: 3, .. }
    ));

    let (mut input2, options2) = build_mixed_valid_snapshot()?;
    input2.ledger[0].seal_sig[5] ^= 0xff;
    let err2 = verify_audit_snapshot(&input2, &options2)
        .err()
        .ok_or("expected InvalidSealSignature")?;
    assert!(matches!(
        err2,
        AuditorError::InvalidSealSignature { seq: 1, .. }
    ));

    let (mut input3, options3) = build_mixed_valid_snapshot()?;
    input3.inbox_rows.remove(1);
    let err3 = verify_audit_snapshot(&input3, &options3)
        .err()
        .ok_or("expected MissingInboxEvidence")?;
    assert!(matches!(err3, AuditorError::MissingInboxEvidence { .. }));
    Ok(())
}

#[test]
fn rejects_invalid_device_actor_and_approver_signatures() -> TestResult {
    let (mut input, options) = build_mixed_valid_snapshot()?;
    input.inbox_rows[0].sig_ed25519[0] ^= 0x01;
    let err = verify_audit_snapshot(&input, &options)
        .err()
        .ok_or("expected InvalidDeviceSignature Ed25519")?;
    assert!(matches!(
        err,
        AuditorError::InvalidDeviceSignature {
            scheme: "Ed25519",
            ..
        }
    ));

    let (mut input2, options2) = build_mixed_valid_snapshot()?;
    input2.inbox_rows[0].sig_mldsa65[10] ^= 0x01;
    let err2 = verify_audit_snapshot(&input2, &options2)
        .err()
        .ok_or("expected InvalidDeviceSignature ML-DSA-65")?;
    assert!(matches!(
        err2,
        AuditorError::InvalidDeviceSignature {
            scheme: "ML-DSA-65",
            ..
        }
    ));

    let (mut input3, options3) = build_mixed_valid_snapshot()?;
    input3.inbox_rows[0].sig_actor_ed25519[2] ^= 0x80;
    let err3 = verify_audit_snapshot(&input3, &options3)
        .err()
        .ok_or("expected InvalidActorSignature")?;
    assert!(matches!(
        err3,
        AuditorError::InvalidActorSignature { role: "ACTOR", .. }
    ));

    let (mut input4, options4) = build_mixed_valid_snapshot()?;
    let rev_pos = input4
        .inbox_rows
        .iter()
        .position(|r| r.event_id == id_with(0xa6))
        .ok_or("missing reversal")?;
    input4.inbox_rows[rev_pos].approver_actor_id = None;
    input4.inbox_rows[rev_pos].sig_approver_ed25519 = None;
    let err4 = verify_audit_snapshot(&input4, &options4)
        .err()
        .ok_or("expected StepUpApproverViolation")?;
    assert!(matches!(err4, AuditorError::StepUpApproverViolation { .. }));
    Ok(())
}

#[test]
fn rejects_device_chain_fork_and_journal_policy_violations() -> TestResult {
    let (mut input, options) = build_mixed_valid_snapshot()?;
    input.devices[0].device_head_hash[0] ^= 0xff;
    let err = verify_audit_snapshot(&input, &options)
        .err()
        .ok_or("expected DeviceChainBroken")?;
    assert!(matches!(err, AuditorError::DeviceChainBroken { .. }));

    let (mut input2, options2) = build_mixed_valid_snapshot()?;
    input2.journal_entries[0].amount_minor += 1;
    let err2 = verify_audit_snapshot(&input2, &options2)
        .err()
        .ok_or("expected LedgerEntriesMismatch")?;
    assert!(matches!(err2, AuditorError::LedgerEntriesMismatch { .. }));

    let (mut input3, options3) = build_mixed_valid_snapshot()?;
    input3.journal_entries.push(AuditJournalEntry {
        event_id: id_with(0xa2),
        entry_id: id_with(0xef),
        line_no: 1,
        account_code: "CASH".to_owned(),
        side: DIRECTION_DEBIT.to_owned(),
        amount_minor: 100,
    });
    let err3 = verify_audit_snapshot(&input3, &options3)
        .err()
        .ok_or("expected LedgerEntriesMismatch FORBIDDEN")?;
    assert!(matches!(err3, AuditorError::LedgerEntriesMismatch { .. }));
    Ok(())
}

#[test]
fn rejects_fido2_witness_anomalies_and_offline_vault_cross_contamination() -> TestResult {
    // 1. OFFLINE_VAULT tidak boleh membawa witness FIDO2 VT
    let (mut input, options) = build_mixed_valid_snapshot()?;
    let mut stray = input.witnesses[0].clone();
    stray.witness_id = id_with(0xbd);
    stray.event_id = id_with(0xa1);
    stray.device_id = id_with(0x21);
    stray.challenge_id = id_with(0xcd);
    stray.challenge_bytes = [0xcdu8; HASH_LEN];
    input.witnesses.push(stray);
    let err = verify_audit_snapshot(&input, &options)
        .err()
        .ok_or("expected WebAuthnEvidenceViolation for OFFLINE_VAULT")?;
    assert!(matches!(
        err,
        AuditorError::WebAuthnEvidenceViolation { .. }
    ));

    // 2. WEB_VIRTUAL_TERMINAL tanpa witness
    let (mut input2, options2) = build_mixed_valid_snapshot()?;
    input2.witnesses.remove(0);
    let err2 = verify_audit_snapshot(&input2, &options2)
        .err()
        .ok_or("expected WebAuthnEvidenceViolation missing witness")?;
    assert!(matches!(
        err2,
        AuditorError::WebAuthnEvidenceViolation { .. }
    ));

    // 3. Signature FIDO2 ES256 dipalsukan
    let (mut input3, options3) = build_mixed_valid_snapshot()?;
    input3.witnesses[0].signature[4] ^= 0xff;
    let err3 = verify_audit_snapshot(&input3, &options3)
        .err()
        .ok_or("expected WebAuthnEvidenceViolation invalid sig")?;
    assert!(matches!(
        err3,
        AuditorError::WebAuthnEvidenceViolation { .. }
    ));

    // 4. Origin mismatch
    let (input4, mut options4) = build_mixed_valid_snapshot()?;
    options4.expected_webauthn_origin = Some("https://phishing.evil.example".to_owned());
    let err4 = verify_audit_snapshot(&input4, &options4)
        .err()
        .ok_or("expected WebAuthnEvidenceViolation origin mismatch")?;
    assert!(matches!(
        err4,
        AuditorError::WebAuthnEvidenceViolation { .. }
    ));

    // 5. Reuse challenge_bytes lintas event
    let (mut input5, options5) = build_mixed_valid_snapshot()?;
    input5.witnesses[1].challenge_bytes = input5.witnesses[0].challenge_bytes;
    let err5 = verify_audit_snapshot(&input5, &options5)
        .err()
        .ok_or("expected WebAuthnEvidenceViolation challenge reuse")?;
    assert!(matches!(
        err5,
        AuditorError::WebAuthnEvidenceViolation { .. }
    ));

    // 6. Non-monotonic sign_count_after (10 lalu mundur/sama)
    let (mut input6, options6) = build_mixed_valid_snapshot()?;
    let (es256_pkey, _) = build_es256_keypair(0x55)?;
    let stale_w = build_fido2_witness(MakeWitnessArgs {
        witness_id: id_with(0xb2),
        event_id: id_with(0xa6),
        device_id: id_with(0x22),
        actor_id: id_with(0x41),
        role: WitnessRole::Actor,
        credential_id: b"cred-cashier-p256".to_vec(),
        rp_id: "vt.atago.example",
        origin: "https://vt.atago.example",
        challenge_id: id_with(0xc2),
        challenge_bytes: [0xc2u8; HASH_LEN],
        sign_count: 10,
        up_uv_flags: 0x05,
        signer: WitnessSigner::Es256(&es256_pkey),
    })?;
    input6.witnesses[1] = stale_w;
    let err6 = verify_audit_snapshot(&input6, &options6)
        .err()
        .ok_or("expected WebAuthnEvidenceViolation stale sign_count")?;
    assert!(matches!(
        err6,
        AuditorError::WebAuthnEvidenceViolation { .. }
    ));
    Ok(())
}

#[test]
fn epoch_checkpoint_audit_passes_valid_and_rejects_ttl_or_dual_coordinate_violations() -> TestResult
{
    let (mut input, options) = build_mixed_valid_snapshot()?;
    let frontier_us = 1_750_000_000_000_000_i64;
    let sealed_at_us = frontier_us + QUARANTINE_TTL_MICROS;
    // Gunakan last_server_seq: 0 untuk menguji invariant epoch terhadap fixture non-POS.
    let hash = compute_checkpoint_snapshot_hash(
        &EpochSnapshotHeader {
            tenant_id: &input.tenant_id,
            projector_name: "pos_m1_catalog",
            epoch_seq: 1,
            frontier_us,
            offline_window_us: QUARANTINE_TTL_MICROS,
            last_server_seq: 0,
        },
        &[],
        &[],
    )?;
    let cp1 = AuditEpochCheckpoint {
        projector_name: "pos_m1_catalog".to_owned(),
        epoch_seq: 1,
        frontier_us,
        offline_window_us: QUARANTINE_TTL_MICROS,
        last_server_seq: 0,
        snapshot_hash: *hash.as_bytes(),
        sealed_at_us,
        items: Vec::new(),
        sales: Vec::new(),
    };
    input.epoch_checkpoints.push(cp1.clone());
    verify_audit_snapshot(&input, &options)?;

    // Violation 1: DualCoordinateConsistency gagal (active pending di bawah frontier_us)
    let mut bad_dc = input.clone();
    bad_dc.active_pending_timestamps.push(AuditParkedTimestamp {
        event_id: id_with(0xee),
        occurred_at_us: frontier_us - 1,
    });
    assert!(matches!(
        verify_audit_snapshot(&bad_dc, &options),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    // Violation 2: quarantine_expirations prematur (kurang 1us dari TTL 90 hari sejak occurred_at_us)
    let mut bad_ttl = input.clone();
    bad_ttl.quarantine_expirations.push(AuditExpirationRecord {
        event_id: id_with(0xef),
        occurred_at_us: 1_000_000_000_000,
        expired_at_us: 1_000_000_000_000 + QUARANTINE_TTL_MICROS - 1,
    });
    assert!(matches!(
        verify_audit_snapshot(&bad_ttl, &options),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    // Violation 3: snapshot_hash dipalsukan
    let mut bad_hash = input.clone();
    bad_hash.epoch_checkpoints[0].snapshot_hash[0] ^= 0xff;
    assert!(matches!(
        verify_audit_snapshot(&bad_hash, &options),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    // Violation 4: frontier checkpoint kedua mundur terhadap epoch 1
    let mut non_mono = input;
    let h2 = compute_checkpoint_snapshot_hash(
        &EpochSnapshotHeader {
            tenant_id: &non_mono.tenant_id,
            projector_name: "pos_m1_catalog",
            epoch_seq: 2,
            frontier_us: frontier_us - 1,
            offline_window_us: QUARANTINE_TTL_MICROS,
            last_server_seq: 0,
        },
        &[],
        &[],
    )?;
    non_mono.epoch_checkpoints.push(AuditEpochCheckpoint {
        epoch_seq: 2,
        frontier_us: frontier_us - 1,
        snapshot_hash: *h2.as_bytes(),
        ..cp1
    });
    assert!(matches!(
        verify_audit_snapshot(&non_mono, &options),
        Err(AuditorError::EpochCheckpointViolation { .. })
    ));

    Ok(())
}
