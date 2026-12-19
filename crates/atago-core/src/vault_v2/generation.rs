//! Pure generation detection for V1 vs V2 vault files.

/// Magic classification of an on-disk `pin_state.bin` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinStateMagic {
    Absent,
    V1,
    V2,
    Unknown,
}

/// Detected vault generation state before verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringGeneration {
    NotEnrolled,
    V1,
    V2,
    LegacyPinState,
    MixedGenerations,
}

/// Classifies local vault generation from presence flags and `pin_state.bin` magic.
pub fn detect_generation(
    has_v1_blob: bool,
    has_v2_keyring: bool,
    pin_state_magic: PinStateMagic,
) -> KeyringGeneration {
    if has_v1_blob && (has_v2_keyring || pin_state_magic == PinStateMagic::V2) {
        return KeyringGeneration::MixedGenerations;
    }
    if has_v2_keyring {
        return match pin_state_magic {
            PinStateMagic::V1 => KeyringGeneration::LegacyPinState,
            _ => KeyringGeneration::V2,
        };
    }
    if has_v1_blob {
        return KeyringGeneration::V1;
    }
    match pin_state_magic {
        PinStateMagic::V1 => KeyringGeneration::LegacyPinState,
        PinStateMagic::V2 => KeyringGeneration::NotEnrolled,
        PinStateMagic::Absent | PinStateMagic::Unknown => KeyringGeneration::NotEnrolled,
    }
}
