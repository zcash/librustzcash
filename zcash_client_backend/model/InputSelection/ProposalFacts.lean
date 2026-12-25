import InputSelection.RunResults

/-!
# The facts of a sound proposal

This module holds the facts of a sound proposal (`SearchContext.ProposalSound` of the module
`RunResults`) that follow from the structure alone.

* A sound proposal from a call of the balance function that returns a balance
  (`SearchContext.ProposalSound.of_balanceCall`), and a sound proposal has a note in each source
  value pool of its attempt (`SearchContext.ProposalSound.notes_ne_nil`).
* The facts that follow from the balance: rule V1 for the mode fee and the surplus returns the
  change values and the fee of the balance (`SearchContext.ruleV1Result?_of_balanceCall`,
  `SearchContext.ProposalSound.ruleV1`); each change output of a change mode with two or more change
  outputs is worth at least its least value (`SearchContext.ProposalSound.leastValues`); without a
  change memo, no change output is worth 0 (`SearchContext.ProposalSound.changeValues_pos`); and the
  facts of the fee (`SearchContext.FeeFacts`, `SearchContext.feeFacts_of_balanceCall`,
  `SearchContext.ProposalSound.fee`). The fee of the balance is at least the mode fee. The excess of
  the fee over the mode fee is at most `maxSurplusToFee`, and it is positive exactly in one of two
  cases: under the conditions of rule V1 for one shielded change output, a change memo and the dust
  action `addDustToFee`, or without a change output and with a positive surplus.
* The condition for listing a split: when every change mode of the list satisfies the condition for
  listing a change mode (`ChangeOutputs.Listable`), and the dust action is not `allowDustChange`,
  each change output of a split of a sound proposal is worth at least the policy dust threshold
  (`SearchContext.ProposalSound.dustThreshold_le_of_listable`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {v : WalletView} {a : Attempt}

/-! ## The facts of a sound proposal that follow from its balance -/

/-- A sound proposal from a call that returns a balance. Let a selection of the eligible notes of
`a` hold `notes`, with the source value pools of `a`. If `m` is in `modes`, the candidate passes the
limit test in `m`, and the call of the balance function for `m` returns `b`, then
`sc.ProposalSound v a modes notes m b` holds. -/
theorem ProposalSound.of_balanceCall {modes : List ChangeMode} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance}
    (hsel : ∃ s : Selection
      (v.attemptEligible sc.params.floor a.sources a.locks a.outputs), s.notes = notes)
    (hsrc : (Candidate.ofNotes notes a.outputs).sources = a.sources) (hmem : m ∈ modes)
    (hlim : sc.PassesLimitTest a (Candidate.ofNotes notes a.outputs) m)
    (hb : sc.balanceCall a (Candidate.ofNotes notes a.outputs) m = .ok b) :
    sc.ProposalSound v a modes notes m b :=
  { selection := hsel
    sources := hsrc
    listed := hmem
    limitTest := hlim
    admissible :=
      (Candidate.balanceCall_isOk_iff (sc.ruleContext_hasModeFee a.kind) _ m).mp ⟨b, hb⟩
    balance := hb
    conservation := conservation_of_balanceCall hb
    ruleV2 := ruleV2_of_balanceCall hb }

/-- A sound proposal has a note in each source value pool of its attempt: if
`sc.ProposalSound v a modes notes m b` holds and `x` is a source value pool of `a`, then `notes x`
is not empty. -/
theorem ProposalSound.notes_ne_nil {modes : List ChangeMode} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} (hs : sc.ProposalSound v a modes notes m b) {x : Pool}
    (hx : a.sources x = true) : notes x ≠ [] := by
  have hpos : 0 < (Candidate.ofNotes notes a.outputs).counts (.notes x) := by
    rw [← Candidate.sources_eq_true_iff, hs.sources]
    exact hx
  rw [Candidate.ofNotes_counts] at hpos
  exact List.ne_nil_of_length_pos hpos

/-- Rule V1 for a call that returns a balance. If the call of the balance function for the candidate
`c` in the change mode `m`, in the rule context of the attempt `a`, returns `b`, then rule V1 for
the mode fee and the surplus of `c` in `m`, in that rule context, returns the change values and the
fee of `b`. -/
theorem ruleV1Result?_of_balanceCall {c : Candidate} {m : ChangeMode} {b : TransactionBalance}
    (hb : sc.balanceCall a c m = .ok b) :
    (sc.attemptContext a).ruleV1Result? c m =
      some { changeValues := b.changeValues.map Zatoshis.val, feePaid := b.feePaid.val } := by
  obtain ⟨inputs, hcand, hagree, hbal⟩ :=
    Candidate.exists_balanceInMode_of_balanceCall_eq_ok (sc.ruleContext_hasModeFee a.kind) hb
  have hv1 := balanceInMode_ok_applyRuleV1 hagree rfl hbal
  rw [hcand] at hv1
  exact hv1

/-- Rule V1 for a sound proposal. If `sc.ProposalSound v a modes notes m b` holds, then rule V1 for
the mode fee and the surplus of the candidate `Candidate.ofNotes notes a.outputs` in `m`, in the
rule context of `a`, returns the change values and the fee of `b`. -/
theorem ProposalSound.ruleV1 {modes : List ChangeMode} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} (hs : sc.ProposalSound v a modes notes m b) :
    (sc.attemptContext a).ruleV1Result? (Candidate.ofNotes notes a.outputs) m =
      some { changeValues := b.changeValues.map Zatoshis.val, feePaid := b.feePaid.val } :=
  ruleV1Result?_of_balanceCall hs.balance

/-- Without a change memo, no change output of a proposal is worth 0. If
`sc.ProposalSound v a modes notes m b` holds and the caller gave no change memo, then each change
value of `b` is positive.

The theorem is about every proposal of a request for a payment: the result of the search, the
unswept proposal, and the proposal with free inputs or with the notes of a sweep are sound proposals
in this sense, for their own attempt and their own list of change modes. The model has another
theorem for the proposal of an all-funds request
(`AllFundsRequest.changeValues_pos_of_deliver?_eq_some`). -/
theorem ProposalSound.changeValues_pos {modes : List ChangeMode} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} (hs : sc.ProposalSound v a modes notes m b)
    (hmemo : sc.settings.hasMemo = false) : ∀ val ∈ b.changeValues.map Zatoshis.val, 0 < val :=
  fun val hval => (ChangeMode.applyRuleV1_allowsChangeValue hs.ruleV1 val hval).resolve_right
    (Bool.eq_false_iff.mp hmemo)

/-- The least values of a sound proposal. If `sc.ProposalSound v a modes notes m b` holds and `m`
has the split `s`, then each change value of `b` is at least the least value of `s` at the same
position. -/
theorem ProposalSound.leastValues {modes : List ChangeMode} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} (hs : sc.ProposalSound v a modes notes m b) :
    ∀ x s, m = .shielded x (.split s) →
      ListNat.PointwiseLe s.leastValues (b.changeValues.map Zatoshis.val) := by
  intro x s hm
  have hv1 := hs.ruleV1
  rw [hm] at hv1
  exact ruleV1_split_pointwiseLe hv1

/-- The condition for listing a split. Let `sc.ProposalSound v a modes notes m b` hold, let every
change mode `.shielded x outputs` of `modes` satisfy the condition for listing its change outputs
under the dust output policy of `sc` (`ChangeOutputs.Listable`), let the dust action not be
`allowDustChange`, and let `m` be a split. Then each change value of `b` is at least the policy dust
threshold. -/
theorem ProposalSound.dustThreshold_le_of_listable {modes : List ChangeMode}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (hs : sc.ProposalSound v a modes notes m b)
    (hlist : ∀ x outputs, ChangeMode.shielded x outputs ∈ modes →
      ChangeOutputs.Listable sc.settings.dustPolicy outputs)
    (haction : sc.settings.dustPolicy.action ≠ .allowDustChange) (hsplit : m.IsSplit) :
    ∀ val ∈ b.changeValues.map Zatoshis.val, sc.settings.dustPolicy.dustThreshold ≤ val := by
  have hv1 := hs.ruleV1
  have hmem := hs.listed
  obtain ⟨x, s, hm⟩ := hsplit.exists_eq
  subst hm
  exact ruleV1_dustThreshold_le_of_listable (hlist x (.split s) hmem) haction hv1

/-! ## The fee -/

/-- The facts of the fee of a balance. The argument `sc` is the fixed context, `a` is the attempt,
`c` is the candidate, `m` is the change mode, and `b` is the balance. Write `F` for the mode fee
`sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m c.counts`: the fee under the fee rule for
the layout. Write `r` for the surplus of `c` in `m` in the rule context of `a`. The structure holds
three facts: `F` is at most the fee of `b`; the fee of `b` exceeds `F` by at most
`sc.settings.maxSurplusToFee`; and the fee of `b` exceeds `F` exactly in one of two cases. In the
first, `m` has one shielded change output, the caller gave a change memo, the dust action is
`addDustToFee`, `0 < r`, `r` is less than the policy dust threshold, and
`r ≤ sc.settings.maxSurplusToFee`. In the second, `m` has no change output and `0 < r`. -/
structure FeeFacts (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode)
    (b : TransactionBalance) : Prop where
  /-- The mode fee is at most the fee of the balance. -/
  modeFee_le : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m c.counts ≤ b.feePaid.val
  /-- The fee of the balance exceeds the mode fee by at most `maxSurplusToFee`. -/
  excess_le : b.feePaid.val - sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m c.counts ≤
    sc.settings.maxSurplusToFee
  /-- The fee of the balance exceeds the mode fee exactly in one of two cases: under the conditions
  of rule V1 for one shielded change output, a change memo and the dust action `addDustToFee`, or
  with no change output and a positive surplus. -/
  modeFee_lt_iff : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m c.counts <
      b.feePaid.val ↔
    ((m.IsOneShieldedOutput ∧ sc.settings.hasMemo = true ∧
        sc.settings.dustPolicy.action = .addDustToFee ∧
        0 < (sc.attemptContext a).surplus c m ∧
        (sc.attemptContext a).surplus c m < sc.settings.dustPolicy.dustThreshold ∧
        (sc.attemptContext a).surplus c m ≤ sc.settings.maxSurplusToFee) ∨
      (¬ m.HasChangeOutput ∧ 0 < (sc.attemptContext a).surplus c m))

/-- The fee of a call that returns a balance. If the call of the balance function for the candidate
`c` in the change mode `m`, in the rule context of the attempt `a`, returns `b`, then the facts of
the fee `sc.FeeFacts a c m b` hold. -/
theorem feeFacts_of_balanceCall {c : Candidate} {m : ChangeMode} {b : TransactionBalance}
    (hb : sc.balanceCall a c m = .ok b) : sc.FeeFacts a c m b := by
  have hv1 := ruleV1Result?_of_balanceCall hb
  rw [RuleContext.ruleV1Result?_eq] at hv1
  rw [(sc.ruleContext_hasModeFee a.kind).modeFee_eq] at hv1
  have hsum : (b.changeValues.map Zatoshis.val).sum + b.feePaid.val =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m c.counts +
        (sc.attemptContext a).surplus c m :=
    ChangeMode.applyRuleV1_sum_add_feePaid hv1
  have hle : (b.changeValues.map Zatoshis.val).sum ≤ (sc.attemptContext a).surplus c m :=
    ChangeMode.applyRuleV1_sum_changeValues_le hv1
  exact
    { modeFee_le := by omega
      excess_le := ChangeMode.applyRuleV1_feePaid_sub_fee_le hv1
      modeFee_lt_iff := ChangeMode.applyRuleV1_fee_lt_feePaid_iff hv1 }

/-- The fee of a sound proposal. If `sc.ProposalSound v a modes notes m b` holds, then the facts of
the fee `sc.FeeFacts a (Candidate.ofNotes notes a.outputs) m b` hold. -/
theorem ProposalSound.fee {modes : List ChangeMode} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} (hs : sc.ProposalSound v a modes notes m b) :
    sc.FeeFacts a (Candidate.ofNotes notes a.outputs) m b :=
  feeFacts_of_balanceCall hs.balance

end SearchContext

end InputSelection
