use latch_protocol::VaultItemKind;

pub const CIPHER_TYPE_LOGIN: u8 = 1;
pub const CIPHER_TYPE_SECURE_NOTE: u8 = 2;
pub const CIPHER_TYPE_CARD: u8 = 3;
pub const CIPHER_TYPE_IDENTITY: u8 = 4;
pub const CIPHER_TYPE_SSH_KEY: u8 = 5;

pub const fn cipher_type_for_kind(kind: VaultItemKind) -> u8 {
    match kind {
        VaultItemKind::Login => CIPHER_TYPE_LOGIN,
        VaultItemKind::SecureNote | VaultItemKind::Secret => CIPHER_TYPE_SECURE_NOTE,
    }
}

pub const fn kind_from_cipher_type(cipher_type: u8, has_login: bool) -> VaultItemKind {
    if cipher_type == CIPHER_TYPE_LOGIN || has_login {
        VaultItemKind::Login
    } else {
        VaultItemKind::SecureNote
    }
}

pub const fn cipher_kind_label(cipher_type: u8) -> &'static str {
    match cipher_type {
        CIPHER_TYPE_LOGIN => "login",
        CIPHER_TYPE_SECURE_NOTE => "secure_note",
        CIPHER_TYPE_CARD => "card",
        CIPHER_TYPE_IDENTITY => "identity",
        CIPHER_TYPE_SSH_KEY => "ssh_key",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip_through_cipher_types() {
        assert_eq!(cipher_type_for_kind(VaultItemKind::Login), 1);
        assert_eq!(cipher_type_for_kind(VaultItemKind::SecureNote), 2);
        assert_eq!(cipher_type_for_kind(VaultItemKind::Secret), 2);

        assert_eq!(kind_from_cipher_type(1, false), VaultItemKind::Login);
        assert_eq!(kind_from_cipher_type(1, true), VaultItemKind::Login);
        assert_eq!(kind_from_cipher_type(2, false), VaultItemKind::SecureNote);
        assert_eq!(kind_from_cipher_type(2, true), VaultItemKind::Login);
        for other in 3..=6 {
            assert_eq!(
                kind_from_cipher_type(other, false),
                VaultItemKind::SecureNote
            );
        }
    }

    #[test]
    fn labels_match_vault_store_legacy_kinds() {
        let labels: Vec<_> = (0..=6).map(cipher_kind_label).collect();
        assert_eq!(
            labels,
            [
                "unknown",
                "login",
                "secure_note",
                "card",
                "identity",
                "ssh_key",
                "unknown"
            ]
        );
    }
}
