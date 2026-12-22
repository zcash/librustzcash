import InputSelection.FreeInputSound

/-!
# The input totals, the surplus and the fee of a proposal with free inputs

This module holds the input totals and the surplus of a sound proposal with free inputs, and the fee
that its transaction pays when the unswept proposal pays more than its mode fee. The total value of
the free inputs (`Proposal.freeValue`) is in the module `FurtherSound`.

The module holds these theorems:

* the input totals of a sound proposal with free inputs sum to those of the result plus the total
  value of the free inputs, and its surplus is the surplus of the result plus that value
  (`SearchContext.FreeInputsSound.sumPools_totals`, `SearchContext.FreeInputsSound.surplus_eq`);
* when the unswept proposal pays more than its mode fee, the proposal with free inputs is the
  unswept proposal (`SearchContext.FreeInputsSound.eq_unswept_of_modeFee_lt`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

namespace FreeInputsSound

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {splits? : Option (AttemptKind → PoolSet → List ChangeMode)} {a : Attempt}
  {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance} {P : Proposal}

/-! ## The input totals and the surplus -/

/-- The input totals of the proposal sum to the input totals of the result plus the total value of
the free inputs. -/
theorem sumPools_totals (hs : sc.FreeInputsSound v lists splits? a notes m b P) :
    sumPools (Candidate.ofNotes P.notes).totals =
      sumPools (Candidate.ofNotes notes).totals + P.freeValue notes := by
  rw [Proposal.freeValue, ← sumPools_add]
  congr 1
  funext x
  obtain ⟨j, hx⟩ := hs.further.extendsNotes x
  rw [Candidate.ofNotes_totals, Candidate.ofNotes_totals, hx, List.drop_left,
    Note.valueSum_append]

/-- The surplus of the proposal. The surplus of the candidate of the proposal in `m`, in the rule
context of its attempt, is the surplus of the candidate of the result in `m`, in the rule context of
`a`, plus the total value of the free inputs. -/
theorem surplus_eq (hs : sc.FreeInputsSound v lists splits? a notes m b P) :
    (sc.attemptContext P.attempt).surplus (Candidate.ofNotes P.notes) m =
      (sc.attemptContext a).surplus (Candidate.ofNotes notes) m + P.freeValue notes := by
  have hv0 : sc.payouts.total +
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m (Candidate.ofNotes notes).counts ≤
      sumPools (Candidate.ofNotes notes).totals := by
    have h := hs.further.unswept.admissible.v0
    rw [ruleV0_iff, (sc.ruleContext_hasModeFee a.kind).modeFee_eq] at h
    exact h
  have h₁ : (sc.attemptContext P.attempt).surplus (Candidate.ofNotes P.notes) m =
      sumPools (Candidate.ofNotes P.notes).totals - (sc.payouts.total +
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext P.attempt) m
          (Candidate.ofNotes P.notes).counts) := by
    unfold RuleContext.surplus
    rw [(sc.ruleContext_hasModeFee P.attempt.kind).modeFee_eq]
    rfl
  have h₀ : (sc.attemptContext a).surplus (Candidate.ofNotes notes) m =
      sumPools (Candidate.ofNotes notes).totals - (sc.payouts.total +
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (Candidate.ofNotes notes).counts) := by
    unfold RuleContext.surplus
    rw [(sc.ruleContext_hasModeFee a.kind).modeFee_eq]
    rfl
  have htot := hs.sumPools_totals
  rw [h₁, h₀, sc.modeFeeUnder_ruleContext P.attempt.kind a.kind, hs.kept.modeFee_eq]
  omega

/-! ## No free input when the unswept proposal pays more than its mode fee -/

/-- No free input when the unswept proposal pays more than its mode fee. Let the transaction of the
unswept proposal pay more than the mode fee of `m` for the spend counts of the candidate of the
result, in the rule context of `a`. By rule V1, that holds exactly when `m` has one change output,
the dust action is `addDustToFee`, and the surplus of the result is above 0, below the policy dust
threshold and at most the cap (`ChangeMode.applyRuleV1_fee_lt_feePaid_iff`). The transaction then
pays the mode fee plus the surplus. Then the proposal is the unswept proposal: the attempt `a`, the
notes `notes`, the change mode `m` and the balance `b`. With a free input, the surplus is greater by
the value of the free input, so the transaction with it pays more than the fee of the unswept
proposal, or pays only the mode fee. -/
theorem eq_unswept_of_modeFee_lt (hs : sc.FreeInputsSound v lists splits? a notes m b P)
    (hlt : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (Candidate.ofNotes notes).counts < b.feePaid.val) :
    P = { attempt := a, notes := notes, changeMode := m, balance := b } := by
  have hF₀ := (sc.ruleContext_hasModeFee a.kind).modeFee_eq m (Candidate.ofNotes notes).counts
  have hF : (sc.attemptContext P.attempt).modeFee m (Candidate.ofNotes P.notes).counts =
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes).counts := by
    rw [(sc.ruleContext_hasModeFee P.attempt.kind).modeFee_eq,
      sc.modeFeeUnder_ruleContext P.attempt.kind a.kind, hs.kept.modeFee_eq]
  have hv1₀ := hs.further.unswept.ruleV1
  rw [hF₀] at hv1₀
  have hv1 := hs.further.ruleV1
  rw [hs.kept.changeMode_eq, hF, hs.surplus_eq] at hv1
  have hfee : P.balance.feePaid.val = b.feePaid.val := congrArg Zatoshis.val hs.kept.paysFee
  have hfee₀ := ChangeMode.applyRuleV1_feePaid_eq_of_fee_lt hv1₀ hlt
  have hfee₁ := ChangeMode.applyRuleV1_feePaid_eq_of_fee_lt hv1 (by
    show _ < P.balance.feePaid.val
    rw [hfee]
    exact hlt)
  have hzero : P.freeValue notes = 0 := by
    have h₀ : b.feePaid.val = sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes).counts +
          (sc.attemptContext a).surplus (Candidate.ofNotes notes) m := hfee₀
    have h₁ : P.balance.feePaid.val = sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
        (Candidate.ofNotes notes).counts +
          ((sc.attemptContext a).surplus (Candidate.ofNotes notes) m + P.freeValue notes) := hfee₁
    omega
  have hnotes : P.notes = notes := by
    funext x
    obtain ⟨j, hx⟩ := hs.further.extendsNotes x
    have hle := le_sumPools (fun y => Note.valueSum ((P.notes y).drop (notes y).length)) x
    have hsum : Note.valueSum ((sc.freeInputLists lists a m x).take j) = 0 := by
      have hdrop : (P.notes x).drop (notes x).length = (sc.freeInputLists lists a m x).take j := by
        rw [hx, List.drop_left]
      rw [← hdrop]
      have hz : P.freeValue notes = 0 := hzero
      unfold Proposal.freeValue at hz
      omega
    have hnil : (sc.freeInputLists lists a m x).take j = [] := by
      cases hl : (sc.freeInputLists lists a m x).take j with
      | nil => rfl
      | cons note rest =>
        have hpos := value_pos_of_mem_freeInputLists
          (List.mem_of_mem_take (hl ▸ List.mem_cons_self : note ∈ _))
        rw [hl, Note.valueSum, List.map_cons, List.sum_cons] at hsum
        omega
    rw [hx, hnil, List.append_nil]
  have hatt : P.attempt = a := by
    rw [hs.further.tested.attempt_eq, hnotes, hs.further.unswept.sources]
    exact a.withSources_self
  have hbal : P.balance = b := by
    have h₁ := hs.further.balance
    rw [hatt, hnotes, hs.kept.changeMode_eq, hs.further.unswept.balance] at h₁
    exact (BalanceCall.ok.inj h₁).symm
  cases P
  rw [Proposal.mk.injEq]
  exact ⟨hatt, hnotes, hs.kept.changeMode_eq, hbal⟩

end FreeInputsSound

end SearchContext

end InputSelection
