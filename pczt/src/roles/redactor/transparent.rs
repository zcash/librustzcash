use crate::transparent::{Bundle, Input, Output};
#[cfg(feature = "unstable-pczt-v3")]
use crate::transparent::{PqInput, PqOutput};

impl super::Redactor {
    /// Redacts the transparent bundle with the given closure.
    pub fn redact_transparent_with<F>(mut self, f: F) -> Self
    where
        F: FnOnce(TransparentRedactor<'_>),
    {
        f(TransparentRedactor(&mut self.pczt.transparent));
        self
    }
}

/// A Redactor for the transparent bundle.
pub struct TransparentRedactor<'a>(&'a mut Bundle);

impl TransparentRedactor<'_> {
    /// Redacts every PQ input in the same way.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn redact_pq_inputs<F>(&mut self, f: F)
    where
        F: FnOnce(PqInputRedactor<'_>),
    {
        f(PqInputRedactor(PqInputs::All(&mut self.0.pq_inputs)));
    }

    /// Redacts the PQ input at `index`, if present.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn redact_pq_input<F>(&mut self, index: usize, f: F)
    where
        F: FnOnce(PqInputRedactor<'_>),
    {
        if let Some(input) = self.0.pq_inputs.get_mut(index) {
            f(PqInputRedactor(PqInputs::One(input)));
        }
    }

    /// Redacts every PQ output in the same way.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn redact_pq_outputs<F>(&mut self, f: F)
    where
        F: FnOnce(PqOutputRedactor<'_>),
    {
        f(PqOutputRedactor(PqOutputs::All(&mut self.0.pq_outputs)));
    }

    /// Redacts the PQ output at `index`, if present.
    #[cfg(feature = "unstable-pczt-v3")]
    pub fn redact_pq_output<F>(&mut self, index: usize, f: F)
    where
        F: FnOnce(PqOutputRedactor<'_>),
    {
        if let Some(output) = self.0.pq_outputs.get_mut(index) {
            f(PqOutputRedactor(PqOutputs::One(output)));
        }
    }

    /// Redacts all inputs in the same way.
    pub fn redact_inputs<F>(&mut self, f: F)
    where
        F: FnOnce(InputRedactor<'_>),
    {
        f(InputRedactor(Inputs::All(&mut self.0.inputs)));
    }

    /// Redacts the input at the given index.
    ///
    /// Does nothing if the index is out of range.
    pub fn redact_input<F>(&mut self, index: usize, f: F)
    where
        F: FnOnce(InputRedactor<'_>),
    {
        if let Some(input) = self.0.inputs.get_mut(index) {
            f(InputRedactor(Inputs::One(input)));
        }
    }

    /// Redacts all outputs in the same way.
    pub fn redact_outputs<F>(&mut self, f: F)
    where
        F: FnOnce(OutputRedactor<'_>),
    {
        f(OutputRedactor(Outputs::All(&mut self.0.outputs)));
    }

    /// Redacts the output at the given index.
    ///
    /// Does nothing if the index is out of range.
    pub fn redact_output<F>(&mut self, index: usize, f: F)
    where
        F: FnOnce(OutputRedactor<'_>),
    {
        if let Some(output) = self.0.outputs.get_mut(index) {
            f(OutputRedactor(Outputs::One(output)));
        }
    }
}

/// A Redactor for one or all PQ transparent inputs.
#[cfg(feature = "unstable-pczt-v3")]
pub struct PqInputRedactor<'a>(PqInputs<'a>);

#[cfg(feature = "unstable-pczt-v3")]
enum PqInputs<'a> {
    All(&'a mut [PqInput]),
    One(&'a mut PqInput),
}

#[cfg(feature = "unstable-pczt-v3")]
impl PqInputRedactor<'_> {
    fn redact(&mut self, f: impl Fn(&mut PqInput)) {
        match &mut self.0 {
            PqInputs::All(inputs) => {
                for input in inputs.iter_mut() {
                    f(input);
                }
            }
            PqInputs::One(input) => f(input),
        }
    }

    /// Removes the finalized input script.
    pub fn clear_input_script(&mut self) {
        self.redact(|input| input.input_script = None);
    }

    /// Removes the spent coin's body. Its commitment and spent coin remain available
    /// for all transaction signers.
    pub fn clear_body(&mut self) {
        self.redact(|input| input.body = None);
    }

    /// Removes the signature associated with `pubkey`.
    pub fn redact_partial_signature(&mut self, pubkey: [u8; 40]) {
        self.redact(|input| {
            input.partial_signatures.remove(&pubkey);
        });
    }

    /// Removes all partial signatures.
    pub fn clear_partial_signatures(&mut self) {
        self.redact(|input| input.partial_signatures.clear());
    }

    /// Removes the key origin associated with `pubkey`.
    pub fn redact_key_origin(&mut self, pubkey: [u8; 40]) {
        self.redact(|input| {
            input.key_origins.remove(&pubkey);
        });
    }

    /// Removes all key origins.
    pub fn clear_key_origins(&mut self) {
        self.redact(|input| input.key_origins.clear());
    }

    /// Removes one proprietary value.
    pub fn redact_proprietary(&mut self, key: &str) {
        self.redact(|input| {
            input.proprietary.remove(key);
        });
    }

    /// Removes all proprietary values.
    pub fn clear_proprietary(&mut self) {
        self.redact(|input| input.proprietary.clear());
    }
}

/// A Redactor for one or all PQ transparent outputs.
#[cfg(feature = "unstable-pczt-v3")]
pub struct PqOutputRedactor<'a>(PqOutputs<'a>);

#[cfg(feature = "unstable-pczt-v3")]
enum PqOutputs<'a> {
    All(&'a mut [PqOutput]),
    One(&'a mut PqOutput),
}

#[cfg(feature = "unstable-pczt-v3")]
impl PqOutputRedactor<'_> {
    fn redact(&mut self, f: impl Fn(&mut PqOutput)) {
        match &mut self.0 {
            PqOutputs::All(outputs) => {
                for output in outputs.iter_mut() {
                    f(output);
                }
            }
            PqOutputs::One(output) => f(output),
        }
    }

    /// Removes the output's body.
    pub fn clear_body(&mut self) {
        self.redact(|output| output.body = None);
    }

    /// Removes the key origin associated with `pubkey`.
    pub fn redact_key_origin(&mut self, pubkey: [u8; 40]) {
        self.redact(|output| {
            output.key_origins.remove(&pubkey);
        });
    }

    /// Removes all key origins.
    pub fn clear_key_origins(&mut self) {
        self.redact(|output| output.key_origins.clear());
    }

    /// Removes the user-facing address.
    pub fn clear_user_address(&mut self) {
        self.redact(|output| output.user_address = None);
    }

    /// Removes one proprietary value.
    pub fn redact_proprietary(&mut self, key: &str) {
        self.redact(|output| {
            output.proprietary.remove(key);
        });
    }

    /// Removes all proprietary values.
    pub fn clear_proprietary(&mut self) {
        self.redact(|output| output.proprietary.clear());
    }
}

/// A Redactor for transparent inputs.
pub struct InputRedactor<'a>(Inputs<'a>);

enum Inputs<'a> {
    All(&'a mut [Input]),
    One(&'a mut Input),
}

impl InputRedactor<'_> {
    fn redact<F>(&mut self, f: F)
    where
        F: Fn(&mut Input),
    {
        match &mut self.0 {
            Inputs::All(inputs) => {
                for input in inputs.iter_mut() {
                    f(input);
                }
            }
            Inputs::One(input) => {
                f(input);
            }
        }
    }

    /// Removes the `script_sig`.
    pub fn clear_script_sig(&mut self) {
        self.redact(|input| {
            input.script_sig = None;
        });
    }

    /// Removes the `redeem_script`.
    pub fn clear_redeem_script(&mut self) {
        self.redact(|input| {
            input.redeem_script = None;
        });
    }

    /// Redacts the signature for the given pubkey.
    pub fn redact_partial_signature(&mut self, pubkey: [u8; 33]) {
        self.redact(|input| {
            input.partial_signatures.remove(&pubkey);
        });
    }

    /// Removes all signatures.
    pub fn clear_partial_signatures(&mut self) {
        self.redact(|input| {
            input.partial_signatures.clear();
        });
    }

    /// Redacts the BIP 32 derivation path for the given pubkey.
    pub fn redact_bip32_derivation(&mut self, pubkey: [u8; 33]) {
        self.redact(|input| {
            input.bip32_derivation.remove(&pubkey);
        });
    }

    /// Removes all BIP 32 derivation paths.
    pub fn clear_bip32_derivation(&mut self) {
        self.redact(|input| {
            input.bip32_derivation.clear();
        });
    }

    /// Redacts the RIPEMD160 preimage for the given hash.
    pub fn redact_ripemd160_preimage(&mut self, hash: [u8; 20]) {
        self.redact(|input| {
            input.ripemd160_preimages.remove(&hash);
        });
    }

    /// Removes all RIPEMD160 preimages.
    pub fn clear_ripemd160_preimages(&mut self) {
        self.redact(|input| {
            input.ripemd160_preimages.clear();
        });
    }

    /// Redacts the SHA256 preimage for the given hash.
    pub fn redact_sha256_preimage(&mut self, hash: [u8; 32]) {
        self.redact(|input| {
            input.sha256_preimages.remove(&hash);
        });
    }

    /// Removes all SHA256 preimages.
    pub fn clear_sha256_preimages(&mut self) {
        self.redact(|input| {
            input.sha256_preimages.clear();
        });
    }

    /// Redacts the HASH160 preimage for the given hash.
    pub fn redact_hash160_preimage(&mut self, hash: [u8; 20]) {
        self.redact(|input| {
            input.hash160_preimages.remove(&hash);
        });
    }

    /// Removes all HASH160 preimages.
    pub fn clear_hash160_preimages(&mut self) {
        self.redact(|input| {
            input.hash160_preimages.clear();
        });
    }

    /// Redacts the HASH256 preimage for the given hash.
    pub fn redact_hash256_preimage(&mut self, hash: [u8; 32]) {
        self.redact(|input| {
            input.hash256_preimages.remove(&hash);
        });
    }

    /// Removes all HASH256 preimages.
    pub fn clear_hash256_preimages(&mut self) {
        self.redact(|input| {
            input.hash256_preimages.clear();
        });
    }

    /// Redacts the proprietary value at the given key.
    pub fn redact_proprietary(&mut self, key: &str) {
        self.redact(|input| {
            input.proprietary.remove(key);
        });
    }

    /// Removes all proprietary values.
    pub fn clear_proprietary(&mut self) {
        self.redact(|input| {
            input.proprietary.clear();
        });
    }
}

/// A Redactor for transparent outputs.
pub struct OutputRedactor<'a>(Outputs<'a>);

enum Outputs<'a> {
    All(&'a mut [Output]),
    One(&'a mut Output),
}

impl OutputRedactor<'_> {
    fn redact<F>(&mut self, f: F)
    where
        F: Fn(&mut Output),
    {
        match &mut self.0 {
            Outputs::All(outputs) => {
                for output in outputs.iter_mut() {
                    f(output);
                }
            }
            Outputs::One(output) => {
                f(output);
            }
        }
    }

    /// Removes the `redeem_script`.
    pub fn clear_redeem_script(&mut self) {
        self.redact(|output| {
            output.redeem_script = None;
        });
    }

    /// Redacts the BIP 32 derivation path for the given pubkey.
    pub fn redact_bip32_derivation(&mut self, pubkey: [u8; 33]) {
        self.redact(|output| {
            output.bip32_derivation.remove(&pubkey);
        });
    }

    /// Removes all BIP 32 derivation paths.
    pub fn clear_bip32_derivation(&mut self) {
        self.redact(|output| {
            output.bip32_derivation.clear();
        });
    }

    /// Removes the user-facing address to which this output is being sent, if any.
    pub fn clear_user_address(&mut self) {
        self.redact(|output| {
            output.user_address = None;
        });
    }

    /// Redacts the proprietary value at the given key.
    pub fn redact_proprietary(&mut self, key: &str) {
        self.redact(|output| {
            output.proprietary.remove(key);
        });
    }

    /// Removes all proprietary values.
    pub fn clear_proprietary(&mut self) {
        self.redact(|output| {
            output.proprietary.clear();
        });
    }
}
