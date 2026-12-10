use std::sync::OnceLock;

use orchard::circuit::{OrchardCircuitVersion, ProvingKey};

/// Returns a process-wide cached Orchard proving key for the given circuit version.
///
/// Callers share one key per circuit version. Keys from different versions are
/// not interchangeable.
pub fn cached_orchard_proving_key(circuit_version: OrchardCircuitVersion) -> &'static ProvingKey {
    static INSECURE_PRE_NU6_2: OnceLock<ProvingKey> = OnceLock::new();
    static FIXED_POST_NU6_2: OnceLock<ProvingKey> = OnceLock::new();
    static POST_NU6_3: OnceLock<ProvingKey> = OnceLock::new();

    let cell = match circuit_version {
        OrchardCircuitVersion::InsecurePreNu6_2 => &INSECURE_PRE_NU6_2,
        OrchardCircuitVersion::FixedPostNu6_2 => &FIXED_POST_NU6_2,
        OrchardCircuitVersion::PostNu6_3 => &POST_NU6_3,
    };
    cell.get_or_init(|| ProvingKey::build(circuit_version))
}
