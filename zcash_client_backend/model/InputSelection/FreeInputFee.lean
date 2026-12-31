import InputSelection.FreeInputSound

/-!
# The fee of a proposal with free inputs

This module defines the fee saved by a proposal (`Proposal.feeSaved`): the fee of the unswept
proposal less the fee of the proposal. The total value `D` of the free inputs (`Proposal.freeValue`)
is in the module `FurtherSound`. Write `F` for the mode fee of the change mode `m` of the unswept
proposal for the spend counts of the candidate of the result, and `r` for the surplus of the unswept
proposal: the surplus of that candidate in `m`. The notes are those of the result, and `m` is the
change mode of the unswept proposal, which can differ from the change mode of the result.

Write `F'` for the mode fee of `m` for the spend counts of the candidate of the proposal. For a
proposal with free inputs, `F'` is at most `F` (`SearchContext.KeepsModeAndFee.modeFee_le`). The fee
test is for equality, so `F'` is `F` (`SearchContext.KeepsModeAndFee.modeFee_eq`), and the term
`F - F'` in the statements below is 0.

The module holds these theorems:

* for a proposal whose notes are the notes of the result followed by first notes of given lists, and
  whose transparent inputs start with those of the result, with `F' ≤ F` and a balance in `m`: its
  surplus is `r + D + (F - F')` (`SearchContext.surplus_of_furtherInputs`); rule V1 for it and for
  the unswept proposal (`SearchContext.ruleV1_pair_of_furtherInputs`); the fee of the unswept
  proposal is at least `F` and at most `F + r`
  (`SearchContext.ProposalSound.modeFee_le_feePaid_le`); and the fee of the proposal is `F'` or
  `F + (r + D)` (`SearchContext.feePaid_eq_or_of_furtherInputs`), and `F'` when it is at most the
  fee of the unswept proposal and the further inputs are worth more than 0
  (`SearchContext.feePaid_eq_modeFee_of_furtherInputs`);
* for a sound proposal with free inputs: the input totals and the surplus
  (`SearchContext.FreeInputsSound.sumClasses_totals`, `SearchContext.FreeInputsSound.surplus_eq`);
  it is the unswept proposal when it spends the inputs of the result and no other input
  (`SearchContext.FreeInputsSound.eq_unswept_of_sameInputs`), and when the unswept proposal has no
  change output (`SearchContext.FreeInputsSound.eq_unswept_of_not_hasChangeOutput`); its transaction
  pays at least `F'` (`SearchContext.FreeInputsSound.modeFee_le_feePaid`), and exactly `F'` when the
  proposal has a free input (`SearchContext.FreeInputsSound.feePaid_eq_modeFee_of_not_sameInputs`);
  it pays less than the unswept proposal exactly when the proposal has a free input and the unswept
  proposal pays more than `F'` (`SearchContext.FreeInputsSound.feePaid_lt_iff`); when the unswept
  proposal pays more than `F` and the proposal has a free input, the surplus of the proposal is at
  least the policy dust threshold or above the cap
  (`SearchContext.FreeInputsSound.threshold_le_or_cap_lt_of_lt_feePaid`); the fee saved is `F - F'`
  when the unswept proposal pays `F`, in particular for a split
  (`SearchContext.FreeInputsSound.feeSaved_eq_of_feePaid_eq`,
  `SearchContext.FreeInputsSound.feeSaved_eq_of_split`);
* in the procedure, the bound on the fee of a step can be the fee of the unswept proposal or the fee
  of the proposal that the wallet has kept: the search is the same with either bound
  (`SearchContext.keptSearch_feeBound_eq`). This theorem is for the fee test for equality.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- The fee saved by a proposal. The argument `b` is the balance of the unswept proposal, and `P` is
the proposal. The result is the fee of `b` less the fee of the balance of `P`. For a sound proposal
with free inputs, the fee of `P` is at most the fee of `b` (`SearchContext.FreeInputsKept`), so the
difference is exact. -/
def Proposal.feeSaved (b : TransactionBalance) (P : Proposal) : Nat :=
  b.feePaid.val - P.balance.feePaid.val

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {splits? : Option (AttemptKind → SourceSummary → List ChangeMode)} {a : Attempt}
  {modes : List ChangeMode} {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
  {extra : Pool → List Note} {P : Proposal}

/-! ## The fee of a proposal with further inputs -/

/-- The fee of the unswept proposal is at least `F` and at most `F` plus the surplus `r` of the
unswept proposal. -/
theorem ProposalSound.modeFee_le_feePaid_le (hu : sc.ProposalSound v a modes notes m b) :
    sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (Candidate.ofNotes notes a.outputs).counts ≤
        b.feePaid.val ∧
      b.feePaid.val ≤
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
            (Candidate.ofNotes notes a.outputs).counts +
          (sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m := by
  have hv1 := hu.ruleV1
  rw [RuleContext.ruleV1Result?_eq] at hv1
  rw [(sc.ruleContext_hasModeFee a.kind).modeFee_eq] at hv1
  have h : (b.changeValues.map Zatoshis.val).sum + b.feePaid.val =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts +
        (sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m :=
    ChangeMode.applyRuleV1_sum_add_feePaid hv1
  have hle : (b.changeValues.map Zatoshis.val).sum ≤
      (sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m :=
    ChangeMode.applyRuleV1_sum_changeValues_le hv1
  omega

/-- The surplus of a proposal with further inputs. Let the unswept proposal be sound, let the notes
of `P` be the notes of the result followed by first notes of given lists, let the transparent
outputs that every candidate of `a` spends be the first ones of `P`, and let the mode fee `F'` of
`m` for the spend counts of the candidate of `P` be at most `F`. Then the surplus of the candidate
of `P` in `m`, in the rule context of the attempt of `P`, is the surplus `r` of the unswept
proposal, plus the total value of the further inputs, plus `F - F'`: the amount by which the mode
fee falls. -/
theorem surplus_of_furtherInputs (hu : sc.ProposalSound v a modes notes m b)
    (hext : P.ExtendsNotes notes extra) (houtputs : a.outputs <+: P.attempt.outputs)
    (hmode : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts ≤
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts) :
    (sc.attemptContext P.attempt).surplus P.candidate m =
      (sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m +
          P.freeValue a notes +
        (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
            (Candidate.ofNotes notes a.outputs).counts -
          sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts) := by
  have hv0 : sc.payouts.total +
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts ≤
      sumClasses (Candidate.ofNotes notes a.outputs).totals := by
    have h := hu.admissible.v0
    rw [ruleV0_iff, (sc.ruleContext_hasModeFee a.kind).modeFee_eq] at h
    exact h
  have h₁ : (sc.attemptContext P.attempt).surplus P.candidate m =
      sumClasses P.candidate.totals - (sc.payouts.total +
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext P.attempt) m
          P.candidate.counts) := by
    unfold RuleContext.surplus
    rw [(sc.ruleContext_hasModeFee P.attempt.kind).modeFee_eq]
    rfl
  have h₀ : (sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m =
      sumClasses (Candidate.ofNotes notes a.outputs).totals - (sc.payouts.total +
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts) := by
    unfold RuleContext.surplus
    rw [(sc.ruleContext_hasModeFee a.kind).modeFee_eq]
    rfl
  have htot := hext.sumClasses_totals houtputs
  have hfee : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext P.attempt) m
      P.candidate.counts =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts :=
    congrFun (congrFun (sc.modeFeeUnder_ruleContext P.attempt.kind a.kind) m) P.candidate.counts
  rw [h₁, h₀, hfee]
  omega

/-- Rule V1 for a proposal with further inputs and for the unswept proposal. Under the hypotheses of
`SearchContext.surplus_of_furtherInputs`, let the call of the balance function for the candidate of
`P` in `m`, in the rule context of the attempt of `P`, return the balance of `P`. Then rule V1 for
`F`, the surplus `r` and the auxiliary fee of the unswept proposal returns the change values and the
fee of `b`. Rule V1 for the mode fee `F'` and the auxiliary fee of `P`, and `r` plus the total value
of the further inputs plus `F - F'`, returns those of the balance of `P`. -/
theorem ruleV1_pair_of_furtherInputs (hu : sc.ProposalSound v a modes notes m b)
    (hext : P.ExtendsNotes notes extra) (houtputs : a.outputs <+: P.attempt.outputs)
    (hmode : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts ≤
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts)
    (hbal : sc.balanceCall P.attempt P.candidate m = .ok P.balance) :
    m.applyRuleV1 sc.settings
        ((sc.attemptContext a).auxiliaryFee? m (Candidate.ofNotes notes a.outputs).counts)
        (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts)
        ((sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m) =
      some { changeValues := b.changeValues.map Zatoshis.val, feePaid := b.feePaid.val } ∧
    m.applyRuleV1 sc.settings
        ((sc.attemptContext P.attempt).auxiliaryFee? m P.candidate.counts)
        (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts)
        ((sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m +
            P.freeValue a notes +
          (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
              (Candidate.ofNotes notes a.outputs).counts -
            sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts)) =
      some
        { changeValues := P.balance.changeValues.map Zatoshis.val
          feePaid := P.balance.feePaid.val } := by
  have hF₀ := (sc.ruleContext_hasModeFee a.kind).modeFee_eq m
    (Candidate.ofNotes notes a.outputs).counts
  have hF : (sc.attemptContext P.attempt).modeFee m P.candidate.counts =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts := by
    rw [(sc.ruleContext_hasModeFee P.attempt.kind).modeFee_eq,
      sc.modeFeeUnder_ruleContext P.attempt.kind a.kind]
  have hv1₀ := hu.ruleV1
  rw [RuleContext.ruleV1Result?_eq] at hv1₀
  rw [hF₀] at hv1₀
  have hv1 := ruleV1Result?_of_balanceCall hbal
  rw [RuleContext.ruleV1Result?_eq] at hv1
  rw [hF, surplus_of_furtherInputs hu hext houtputs hmode] at hv1
  exact ⟨hv1₀, hv1⟩

/-- The fee of a proposal with further inputs is its mode fee `F'`, or `F` plus the surplus `r` of
the unswept proposal plus the total value of the further inputs, under the hypotheses of
`SearchContext.ruleV1_pair_of_furtherInputs`. A transaction that pays more than its mode fee pays
the mode fee plus its surplus (`ChangeMode.applyRuleV1_feePaid_eq_of_fee_lt`). -/
theorem feePaid_eq_or_of_furtherInputs (hu : sc.ProposalSound v a modes notes m b)
    (hext : P.ExtendsNotes notes extra) (houtputs : a.outputs <+: P.attempt.outputs)
    (hmode : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts ≤
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts)
    (hbal : sc.balanceCall P.attempt P.candidate m = .ok P.balance) :
    P.balance.feePaid.val =
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts ∨
      P.balance.feePaid.val =
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
            (Candidate.ofNotes notes a.outputs).counts +
          ((sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m +
            P.freeValue a notes) := by
  obtain ⟨_, hv1⟩ := ruleV1_pair_of_furtherInputs hu hext houtputs hmode hbal
  have hle : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts ≤
      P.balance.feePaid.val := by
    have hsum := ChangeMode.applyRuleV1_sum_add_feePaid hv1
    have hchange := ChangeMode.applyRuleV1_sum_changeValues_le hv1
    change _ + P.balance.feePaid.val = _ at hsum
    omega
  cases Nat.lt_or_ge (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      P.candidate.counts) P.balance.feePaid.val with
  | inl hlt =>
    have h := ChangeMode.applyRuleV1_feePaid_eq_of_fee_lt hv1 hlt
    change P.balance.feePaid.val = _ at h
    exact Or.inr (by omega)
  | inr hge => exact Or.inl (Nat.le_antisymm hge hle)

/-- A proposal with further inputs and a fee at most that of the unswept proposal pays its mode fee
`F'`. Under the hypotheses of `SearchContext.feePaid_eq_or_of_furtherInputs`, let every note of the
given lists be worth more than 0, let the fee of `P` be at most the fee of `b`, and let `P` spend an
input beside those of the result (`Proposal.SameInputs`). Then the transaction of `P` pays `F'`: a
fee of `F + (r + D)` is at most the fee of `b`, which is at most `F + r`, only for `D = 0`, and then
the inputs are those of the result. -/
theorem feePaid_eq_modeFee_of_furtherInputs (hu : sc.ProposalSound v a modes notes m b)
    (hext : P.ExtendsNotes notes extra) (houtputs : a.outputs <+: P.attempt.outputs)
    (hmode : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts ≤
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts)
    (hbal : sc.balanceCall P.attempt P.candidate m = .ok P.balance)
    (hpos : ∀ x, ∀ note ∈ extra x, 0 < note.value) (hmost : P.balance.feePaid.val ≤ b.feePaid.val)
    (hne : ¬ P.SameInputs a notes) :
    P.balance.feePaid.val =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts := by
  rcases feePaid_eq_or_of_furtherInputs hu hext houtputs hmode hbal with h | h
  · exact h
  · obtain ⟨_, hle⟩ := hu.modeFee_le_feePaid_le
    exact absurd (hext.sameInputs_of_freeValue_eq_zero houtputs hpos (by omega)) hne

namespace FreeInputsSound

/-! ## The input totals and the surplus -/

/-- The input totals of the proposal sum to the input totals of the result plus the total value of
the free inputs. -/
theorem sumClasses_totals (hs : sc.FreeInputsSound v lists splits? a notes m b P) :
    sumClasses P.candidate.totals =
      sumClasses (Candidate.ofNotes notes a.outputs).totals + P.freeValue a notes :=
  hs.further.extendsNotes.sumClasses_totals hs.further.tested.outputs_prefix

/-- The surplus of the proposal. The surplus of the candidate of the proposal in `m`, in the rule
context of its attempt, is the surplus of the unswept proposal, plus the total value of the free
inputs, plus the mode fee of the unswept proposal less the mode fee of the proposal. -/
theorem surplus_eq (hs : sc.FreeInputsSound v lists splits? a notes m b P) :
    (sc.attemptContext P.attempt).surplus P.candidate m =
      (sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m +
          P.freeValue a notes +
        (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
            (Candidate.ofNotes notes a.outputs).counts -
          sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts) :=
  surplus_of_furtherInputs hs.further.unswept hs.further.extendsNotes
    hs.further.tested.outputs_prefix hs.kept.modeFee_le

/-! ## The fee of a sound proposal with free inputs -/

/-- The balance call of the proposal in the change mode of the unswept proposal. -/
theorem balanceCall_eq_ok (hs : sc.FreeInputsSound v lists splits? a notes m b P) :
    sc.balanceCall P.attempt P.candidate m = .ok P.balance := by
  rw [← hs.kept.changeMode_eq]
  exact hs.further.balance

/-- With no free input, the proposal is the unswept proposal. If the proposal spends the inputs of
the result and no other input (`Proposal.SameInputs`), then it has the attempt `a`, the notes
`notes`, the change mode `m` and the balance `b`: the call of the balance function for the same
candidate in the same change mode and the same rule context returns the same balance. -/
theorem eq_unswept_of_sameInputs (hs : sc.FreeInputsSound v lists splits? a notes m b P)
    (hsame : P.SameInputs a notes) :
    P = { attempt := a, notes := notes, changeMode := m, balance := b } := by
  obtain ⟨hnotes, houtputs⟩ := hsame
  have hatt : P.attempt = a := by
    rw [hs.further.tested.attempt_eq, Proposal.candidate, hnotes, houtputs,
      hs.further.unswept.sources]
    exact a.withSources_self
  have hbal : P.balance = b := by
    have h₁ := hs.further.balance
    rw [Proposal.candidate, houtputs, hatt, hnotes, hs.kept.changeMode_eq,
      hs.further.unswept.balance] at h₁
    exact (BalanceCall.ok.inj h₁).symm
  cases P
  rw [Proposal.mk.injEq]
  exact ⟨hatt, hnotes, hs.kept.changeMode_eq, hbal⟩

/-- The transaction of the proposal pays at least its mode fee. -/
theorem modeFee_le_feePaid (hs : sc.FreeInputsSound v lists splits? a notes m b P) :
    sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts ≤
      P.balance.feePaid.val := by
  have hle := hs.kept.modeFee_le
  rcases feePaid_eq_or_of_furtherInputs hs.further.unswept hs.further.extendsNotes
    hs.further.tested.outputs_prefix hle hs.balanceCall_eq_ok with h | h <;> omega

/-- The transaction of a proposal with a free input pays exactly the mode fee. If the inputs of the
proposal are not those of the result (`Proposal.SameInputs`), then the transaction of the proposal
pays the mode fee of the proposal. A transaction that pays more than its mode fee pays the mode fee
plus its surplus; with free inputs, that is more than the fee of the unswept proposal, which is at
most `F` plus the surplus of the unswept proposal. -/
theorem feePaid_eq_modeFee_of_not_sameInputs (hs : sc.FreeInputsSound v lists splits? a notes m b P)
    (hne : ¬ P.SameInputs a notes) :
    P.balance.feePaid.val =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts :=
  feePaid_eq_modeFee_of_furtherInputs hs.further.unswept hs.further.extendsNotes
    hs.further.tested.outputs_prefix hs.kept.modeFee_le hs.balanceCall_eq_ok
    (fun _ _ hmem => value_pos_of_mem_freeNoteLists hmem)
    hs.kept.paysAtMost hne

/-- No free input without a change output. If `m` has no change output, then the proposal is the
unswept proposal: it has the attempt `a`, the notes `notes`, the change mode `m` and the balance
`b`. -/
theorem eq_unswept_of_not_hasChangeOutput (hs : sc.FreeInputsSound v lists splits? a notes m b P)
    (hchange : ¬ m.HasChangeOutput) :
    P = { attempt := a, notes := notes, changeMode := m, balance := b } := by
  refine hs.eq_unswept_of_sameInputs (Decidable.byContradiction fun hne => hne ?_)
  have hP := hs.feePaid_eq_modeFee_of_not_sameInputs hne
  obtain ⟨_, hv1⟩ := ruleV1_pair_of_furtherInputs hs.further.unswept hs.further.extendsNotes
    hs.further.tested.outputs_prefix hs.kept.modeFee_le hs.balanceCall_eq_ok
  refine hs.further.extendsNotes.sameInputs_of_freeValue_eq_zero
    hs.further.tested.outputs_prefix hs.further.positive ?_
  apply Decidable.byContradiction
  intro hfree
  have hlt := (ChangeMode.applyRuleV1_fee_lt_feePaid_iff hv1).mpr (Or.inr ⟨hchange,
    Nat.add_pos_left (Nat.add_pos_right _ (Nat.pos_of_ne_zero hfree)) _⟩)
  exact Nat.ne_of_gt hlt hP

/-- The fee falls exactly when the unswept proposal pays more than the mode fee of a proposal with a
free input. The transaction of the proposal pays less than the transaction of the unswept proposal
exactly when the proposal has a free input and the unswept proposal pays more than the mode fee `F'`
of the proposal. When `F' = F`, the unswept proposal pays more than `F` exactly under the conditions
of `ChangeMode.applyRuleV1_fee_lt_feePaid_iff`. A proposal without a change output has no free input
(`SearchContext.FreeInputsSound.eq_unswept_of_not_hasChangeOutput`), so the unswept proposal then
has one shielded change output, the caller gave a change memo, the dust action is `addDustToFee`,
and the surplus of the unswept proposal is above 0, below the policy dust threshold and at most the
cap. -/
theorem feePaid_lt_iff (hs : sc.FreeInputsSound v lists splits? a notes m b P) :
    P.balance.feePaid.val < b.feePaid.val ↔
      ¬ P.SameInputs a notes ∧
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts <
          b.feePaid.val := by
  constructor
  · intro hlt
    have hne : ¬ P.SameInputs a notes := fun hn => by
      rw [hs.eq_unswept_of_sameInputs hn] at hlt
      exact Nat.lt_irrefl _ hlt
    exact ⟨hne, Nat.lt_of_le_of_lt hs.modeFee_le_feePaid hlt⟩
  · intro ⟨hne, hlt⟩
    exact hs.feePaid_eq_modeFee_of_not_sameInputs hne ▸ hlt

/-- The surplus of a proposal with a free input, when the unswept proposal pays more than its mode
fee `F`. The surplus of the unswept proposal, plus the total value of the free inputs, plus the mode
fee of the unswept proposal less that of the proposal, is at least the policy dust threshold or
above the cap, so under rule V1 the surplus does not go to the fee. -/
theorem threshold_le_or_cap_lt_of_lt_feePaid (hs : sc.FreeInputsSound v lists splits? a notes m b P)
    (hne : ¬ P.SameInputs a notes)
    (hF : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (Candidate.ofNotes notes a.outputs).counts < b.feePaid.val) :
    let surplus := (sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs) m +
        P.freeValue a notes +
      (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts -
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts)
    sc.settings.dustPolicy.dustThreshold ≤ surplus ∨ sc.settings.maxSurplusToFee < surplus := by
  intro surplus
  have hP := hs.feePaid_eq_modeFee_of_not_sameInputs hne
  obtain ⟨hv1₀, hv1⟩ := ruleV1_pair_of_furtherInputs hs.further.unswept hs.further.extendsNotes
    hs.further.tested.outputs_prefix hs.kept.modeFee_le hs.balanceCall_eq_ok
  apply Decidable.byContradiction
  intro hnot
  refine Nat.ne_of_gt ((ChangeMode.applyRuleV1_fee_lt_feePaid_iff hv1).mpr ?_) hP
  rcases (ChangeMode.applyRuleV1_fee_lt_feePaid_iff hv1₀).mp hF with
    ⟨hone, hadd, hpos, _, _⟩ | ⟨hchange, hpos⟩
  · exact Or.inl ⟨hone, hadd, by omega, by omega, by omega⟩
  · exact Or.inr ⟨hchange, by omega⟩

/-- The fee saved when the unswept proposal pays its mode fee `F` is `F` less the mode fee of the
proposal. -/
theorem feeSaved_eq_of_feePaid_eq (hs : sc.FreeInputsSound v lists splits? a notes m b P)
    (hb : b.feePaid.val =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts) :
    P.feeSaved b =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts -
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts := by
  have hP : P.balance.feePaid.val =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts := by
    by_cases hsame : P.SameInputs a notes
    · rw [hs.eq_unswept_of_sameInputs hsame]
      exact hb
    · exact hs.feePaid_eq_modeFee_of_not_sameInputs hsame
  rw [Proposal.feeSaved, hP, hb]

/-- With a split, the fee saved is the mode fee of the unswept proposal less that of the proposal.
If `m` is a split, each of the two transactions pays its mode fee. -/
theorem feeSaved_eq_of_split (hs : sc.FreeInputsSound v lists splits? a notes m b P)
    {x : Pool} {s : Split} (hm : m = .shielded x (.split s)) :
    P.feeSaved b =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts -
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts := by
  apply hs.feeSaved_eq_of_feePaid_eq
  obtain ⟨hge, _⟩ := hs.further.unswept.modeFee_le_feePaid_le
  have hv1₀ := hs.further.unswept.ruleV1
  rw [RuleContext.ruleV1Result?_eq] at hv1₀
  rw [(sc.ruleContext_hasModeFee a.kind).modeFee_eq] at hv1₀
  have hnot :
      ¬ sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts <
        b.feePaid.val := fun hlt => by
    rcases (ChangeMode.applyRuleV1_fee_lt_feePaid_iff hv1₀).mp hlt with ⟨hone, _⟩ | ⟨hchange, _⟩
    · rw [hm] at hone
      nomatch hone
    · rw [hm] at hchange
      exact hchange trivial
  omega

end FreeInputsSound

/-! ## The bound on the fee in the procedure -/

/-- The bound on the fee in a step. Let the unswept proposal be sound, let the proposal `Q` have the
facts of a proposal in the procedure (`SearchContext.FreeInputsFold`), let every transparent output
of the inputs `s` have the class of `s`, and let the first inputs of `s` extend the inputs of the
result (`SearchContext.TrialsExtend`). Then the search of the step with the fee of the unswept
proposal as the bound is the search of the step with the fee that `Q` pays as the bound. Before the
wallet keeps a candidate, the two fees are equal. After it keeps one, `Q` pays `F`. The fee test is
for equality (`AdmitsFee.eq`), so a new candidate that passes it has the mode fee `F`, and pays `F`
or more than the fee of the unswept proposal. -/
theorem keptSearch_feeBound_eq {Q : Proposal} {s : ClassInputs}
    {classes classes' : List TransparentClass} (hu : sc.ProposalSound v a modes notes m b)
    (hk : sc.FreeInputsFold lists (sc.freeInputBalance? splits? a m b.feePaid) a notes m b
      classes Q) (hs : s.OfClass)
    (htrial : sc.TrialsExtend lists a notes m classes' Q s) :
    sc.keptSearch (sc.freeInputBalance? splits? a m b.feePaid) a m
        (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts) Q s =
      sc.keptSearch (sc.freeInputBalance? splits? a m Q.balance.feePaid) a m
        (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes a.outputs).counts) Q s := by
  rcases hk.unswept_or_testedProposal with hQ | ⟨hQne, hQt⟩
  · rw [hQ]
  have hpos : ∀ x, ∀ note ∈ sc.freeNoteLists lists a m x, 0 < note.value :=
    fun _ _ hmem => value_pos_of_mem_freeNoteLists hmem
  obtain ⟨hFb, hbr⟩ := hu.modeFee_le_feePaid_le
  have hQF : Q.balance.feePaid.val =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes a.outputs).counts := by
    have hQbal := hQt.balanceCall_eq
    rw [hk.changeMode_eq] at hQbal
    rw [← hk.modeFee_eq]
    exact feePaid_eq_modeFee_of_furtherInputs hu hk.extendsNotes hQt.outputs_prefix
      hk.modeFee_le hQbal hpos hk.kept.paysAtMost hQne
  unfold keptSearch
  apply DownwardSearch.firstSome_congr
  intro i hi1 hik
  have hin : i ≤ s.length := Nat.le_trans hik (freeCount_le ..)
  refine ite_congr rfl (fun hfee => ?_) fun _ => rfl
  have hadmits := admitsFee_trial hs hin hfee
  unfold freeInputBalance?
  cases hfb : sc.furtherBalance? splits? a m ((s.take i).addNotes Q.notes)
      ((s.take i).addOutputs Q.attempt.outputs) with
  | none => rfl
  | some b' =>
    have htests := (furtherBalance?_eq_some_iff ..).mp hfb
    let T := Proposal.withNotes a ((s.take i).addNotes Q.notes) m b'
      ((s.take i).addOutputs Q.attempt.outputs)
    obtain ⟨hText, hToutputs, hTne⟩ := htrial i hi1 hin T rfl rfl
    have hTF := feePaid_eq_or_of_furtherInputs hu hText hToutputs.outputs_prefix hadmits.le
      htests.balance
    have hTD : 0 < T.freeValue a notes := Nat.pos_of_ne_zero fun h0 =>
      hTne (hText.sameInputs_of_freeValue_eq_zero hToutputs.outputs_prefix hpos h0)
    have hiff : b'.PaysAtMost b.feePaid.val ↔ b'.PaysAtMost Q.balance.feePaid.val := by
      change b'.feePaid.val = sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes ((s.take i).addNotes Q.notes)
          ((s.take i).addOutputs Q.attempt.outputs)).counts ∨ b'.feePaid.val = _ at hTF
      rw [hadmits.eq] at hTF
      show b'.feePaid.val ≤ b.feePaid.val ↔ b'.feePaid.val ≤ Q.balance.feePaid.val
      omega
    rw [Option.filter_some, Option.filter_some, decide_eq_decide.mpr hiff]

end SearchContext

end InputSelection
