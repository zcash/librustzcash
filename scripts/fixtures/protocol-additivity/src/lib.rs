//! A downstream dependency graph in which only a sibling adds protocol features.

#![no_std]

pub use protocol_subject as subject;

#[cfg(all(test, feature = "runtime"))]
mod tests {
    extern crate std;

    use protocol_subject::{acceptance, runtime};
    use std::fmt::Write;

    fn native_support() -> acceptance::NativeSupport {
        acceptance::NativeSupport::new(
            cfg!(any(
                feature = "subject-sapling",
                feature = "sibling-sapling"
            )),
            cfg!(any(
                feature = "subject-orchard",
                feature = "sibling-orchard"
            )),
        )
    }

    #[test]
    fn custom_part_can_account_and_digest_v7() {
        runtime::custom_part_can_account_and_digest_v7();
        let mut fingerprint = std::string::String::new();
        for byte in acceptance::populated_fingerprint().as_bytes() {
            write!(&mut fingerprint, "{byte:02x}").unwrap();
        }
        std::println!("PROTOCOL_FINGERPRINT={fingerprint}");
    }

    #[test]
    fn absent_part_rejects_a_present_bundle() {
        runtime::absent_part_rejects_a_present_bundle();
    }

    #[test]
    fn legacy_mapping_rejects_v7_effects() {
        runtime::legacy_mapping_rejects_v7_effects();
    }

    #[test]
    fn invalid_money_is_preserved_only_in_raw_bytes() {
        runtime::invalid_money_is_preserved_only_in_raw_bytes();
    }

    #[test]
    fn authorized_transparent_workflow() {
        acceptance::authorized_transparent_workflow();
    }

    #[test]
    fn conversion_preserves_authorization_accounting_coinbase_and_retention() {
        acceptance::conversion_preserves_authorization_accounting_coinbase_and_retention();
    }

    #[test]
    fn conversion_rejects_effect_or_authorization_changes() {
        acceptance::conversion_rejects_effect_or_authorization_changes();
    }

    #[test]
    fn projection_rejects_unsupported_signing_declarations() {
        acceptance::projection_rejects_unsupported_signing_declarations();
    }

    #[test]
    fn validation_distinguishes_available_and_unavailable_checks() {
        acceptance::validation_distinguishes_available_and_unavailable_checks(native_support());
    }

    #[cfg(feature = "subject-sapling")]
    #[test]
    fn authorized_sapling_workflow() {
        acceptance::authorized_sapling_workflow();
    }

    #[cfg(feature = "subject-sapling")]
    #[test]
    fn native_sapling_byte_orchard_family_workflow() {
        acceptance::native_sapling_byte_orchard_family_workflow(native_support());
    }

    #[cfg(feature = "subject-orchard")]
    #[test]
    fn authorized_orchard_family_workflow() {
        acceptance::authorized_orchard_family_workflow();
    }

    #[cfg(feature = "subject-orchard")]
    #[test]
    fn native_orchard_byte_ironwood_workflow() {
        acceptance::native_orchard_byte_ironwood_workflow(native_support());
    }

    #[cfg(feature = "subject-orchard")]
    #[test]
    fn byte_orchard_native_ironwood_workflow() {
        acceptance::byte_orchard_native_ironwood_workflow(native_support());
    }
}
