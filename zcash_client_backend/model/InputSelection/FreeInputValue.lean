import InputSelection.FreeInputSound

/-!
# The change and the net value of a value pool with free inputs

This module defines the total value of the free inputs of a proposal (`Proposal.freeValue`), and
holds the change of a sound proposal with free inputs. The net value of a value pool in a
transaction is the value of the outputs in the value pool,
payments and change, less the value of the spends in the value pool. In the model, the net value is
an integer. This module holds the change of the net value with free inputs, for a fixed change mode
and a fixed fee that the transaction pays.

The module holds these theorems:

* the input totals of a sound proposal with free inputs sum to those of the result plus the total
  value of the free inputs, and its surplus is the surplus of the result plus that value
  (`SearchContext.FreeInputsSound.sumPools_totals`, `SearchContext.FreeInputsSound.surplus_eq`);
* the change values of a sound proposal with free inputs sum to those of the unswept proposal plus
  the total value of the free inputs (`SearchContext.FreeInputsSound.change_sum`); with one change
  output, the value of that output grows by the total value of the free inputs
  (`SearchContext.FreeInputsSound.change_one`); with a split, the amount that the division of the
  settings divides grows by that value (`SearchContext.FreeInputsSound.change_split`);
* with one more note in a value pool `p` and the same fee, the net value of `p` stays the same when
  the change goes to `p`, and falls by the value of the note otherwise
  (`Candidate.netValue_addsNote_of_changePool_eq`, `Candidate.netValue_addsNote_of_changePool_ne`);
  and the net value of every other value pool grows by the value of the note when the change goes
  there, and stays the same otherwise (`Candidate.netValue_addsNote_of_ne`);
* when the unswept proposal pays more than its mode fee, the proposal with free inputs is the
  unswept proposal (`SearchContext.FreeInputsSound.eq_unswept_of_modeFee_lt`);
* for a sound proposal with free inputs, the net value of each value pool is the net value of the
  unswept proposal, less the value of the free inputs in that value pool, plus the value of all free
  inputs when the change goes to that value pool (`SearchContext.FreeInputsSound.netValue`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- The total value of the free inputs of a proposal. The argument `notes` holds the notes of the
result in each value pool, and `P` is the proposal. The result is the sum, over the value pools `x`,
of the total value of the notes of `P.notes x` after its first `(notes x).length` notes. -/
def Proposal.freeValue (notes : Pool → List Note) (P : Proposal) : Nat :=
  sumPools fun x => Note.valueSum ((P.notes x).drop (notes x).length)

namespace Candidate

variable {po : Payouts} {c c' : Candidate} {p : Pool} {d fee change change' : Nat}

/-- The net value of the value pool of a free input, when the change goes to that value pool. Under
the hypotheses of `Candidate.change_eq_of_addsNote`, let the change of the change destination `dest`
go to `p`. Then the value of the outputs in `p` less the input total of `p` is the same for `c'` and
the change `change'` as for `c` and the change `change`. -/
theorem netValue_addsNote_of_changePool_eq (hadd : c.AddsNote c' p d)
    (hbal : sumPools c.totals = po.total + fee + change)
    (hbal' : sumPools c'.totals = po.total + fee + change') {dest : ChangeDestination}
    (hdest : changePool dest = some p) :
    (po.outputValueIn dest change' p : Int) - c'.totals p =
      (po.outputValueIn dest change p : Int) - c.totals p := by
  have hch := change_eq_of_addsNote hadd hbal hbal'
  have hout := po.outputValueIn_add_change dest change d p
  rw [ite_eq_left hdest] at hout
  rw [hch, hout, hadd.total_self]
  omega

/-- The net value of the value pool of a free input that does not receive the change. Under the
hypotheses of `Candidate.change_eq_of_addsNote`, let the change of the change destination `dest` not
go to `p`. Then the value of the outputs in `p` less the input total of `p` for `c'` and the
change `change'` is the value for `c` and the change `change`, less `d`. -/
theorem netValue_addsNote_of_changePool_ne (hadd : c.AddsNote c' p d)
    (hbal : sumPools c.totals = po.total + fee + change)
    (hbal' : sumPools c'.totals = po.total + fee + change') {dest : ChangeDestination}
    (hdest : changePool dest ≠ some p) :
    (po.outputValueIn dest change' p : Int) - c'.totals p =
      (po.outputValueIn dest change p : Int) - c.totals p - d := by
  have hch := change_eq_of_addsNote hadd hbal hbal'
  have hout := po.outputValueIn_add_change dest change d p
  rw [ite_eq_right hdest] at hout
  rw [hch, hout, hadd.total_self]
  omega

/-- The net value of another value pool. Under the hypotheses of `Candidate.change_eq_of_addsNote`,
for every value pool `y` other than `p`, the value of the outputs in `y` less the input total of `y`
for `c'` and the change `change'` is the value for `c` and the change `change`, plus `d` when the
change of the change destination `dest` goes to `y`. -/
theorem netValue_addsNote_of_ne (hadd : c.AddsNote c' p d)
    (hbal : sumPools c.totals = po.total + fee + change)
    (hbal' : sumPools c'.totals = po.total + fee + change') (dest : ChangeDestination) {y : Pool}
    (hy : y ≠ p) :
    (po.outputValueIn dest change' y : Int) - c'.totals y =
      (po.outputValueIn dest change y : Int) - c.totals y +
        (if changePool dest = some y then (d : Int) else 0) := by
  have hch := change_eq_of_addsNote hadd hbal hbal'
  have hout := po.outputValueIn_add_change dest change d y
  rw [hch, hout, hadd.total_of_ne y hy]
  split <;> omega

end Candidate

namespace SearchContext

namespace FreeInputsSound

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {splits? : Option (AttemptKind → PoolSet → List ChangeMode)} {a : Attempt}
  {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance} {P : Proposal}

/-! ## The change -/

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

/-- The change of the proposal. The change values of the balance of the proposal sum to the change
values of the balance of the unswept proposal plus the total value of the free inputs. -/
theorem change_sum (hs : sc.FreeInputsSound v lists splits? a notes m b P) :
    (P.balance.changeValues.map Zatoshis.val).sum =
      (b.changeValues.map Zatoshis.val).sum + P.freeValue notes := by
  have hcons := hs.further.conservation
  have hcons₀ := hs.further.unswept.conservation
  have htot := hs.sumPools_totals
  have hfee := congrArg Zatoshis.val hs.kept.paysFee
  omega

/-- The change with one change output. If `m` has one change output, then the balance of the
unswept proposal has one change value `c`, and the balance of the proposal has the one change value
`c` plus the total value of the free inputs. -/
theorem change_one (hs : sc.FreeInputsSound v lists splits? a notes m b P) (hone : m.IsOneOutput) :
    ∃ c, b.changeValues.map Zatoshis.val = [c] ∧
      P.balance.changeValues.map Zatoshis.val = [c + P.freeValue notes] := by
  have hcount : changeCount m.destination = 1 := by
    cases m with
    | shielded x outputs =>
      have ho : outputs = .one := hone
      rw [ChangeMode.destination_shielded, ChangeOutputs.changeCount_toShieldedChange, ho]
      rfl
  have hlen₀ := ChangeMode.applyRuleV1_length_changeValues hs.further.unswept.ruleV1
  have hv1 := hs.further.ruleV1
  rw [hs.kept.changeMode_eq] at hv1
  have hlen := ChangeMode.applyRuleV1_length_changeValues hv1
  rw [hcount] at hlen₀ hlen
  obtain ⟨c, hc⟩ := List.length_eq_one_iff.mp hlen₀
  obtain ⟨c', hc'⟩ := List.length_eq_one_iff.mp hlen
  have hc : b.changeValues.map Zatoshis.val = [c] := hc
  have hc' : P.balance.changeValues.map Zatoshis.val = [c'] := hc'
  have hsum := hs.change_sum
  rw [hc, hc', List.sum_singleton, List.sum_singleton] at hsum
  refine ⟨c, hc, ?_⟩
  rw [hc', hsum]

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

/-- The change with a split. If `m` is the split `s` in the value pool `x`, then for some extra
amount `e`, the change values of the unswept proposal are
`sc.settings.splitDivision.divide s.leastValues e`, and the change values of the proposal are
`sc.settings.splitDivision.divide s.leastValues (e + P.freeValue notes)`. The surplus beyond the
least values with the free inputs is the surplus beyond them without the free inputs, plus the total
value of the free inputs. -/
theorem change_split (hs : sc.FreeInputsSound v lists splits? a notes m b P) {x : Pool}
    {s : Split} (hm : m = .shielded x (.split s)) :
    ∃ e, b.changeValues.map Zatoshis.val = sc.settings.splitDivision.divide s.leastValues e ∧
      P.balance.changeValues.map Zatoshis.val =
        sc.settings.splitDivision.divide s.leastValues (e + P.freeValue notes) := by
  have hv1₀ := hs.further.unswept.ruleV1
  have hv1 := hs.further.ruleV1
  rw [hs.kept.changeMode_eq, hs.surplus_eq] at hv1
  rw [hm] at hv1₀ hv1
  obtain ⟨hle₀, hval₀⟩ := ruleV1_split_changeValues hv1₀
  obtain ⟨_, hval⟩ := ruleV1_split_changeValues hv1
  have hval₀ : b.changeValues.map Zatoshis.val =
      sc.settings.splitDivision.divide s.leastValues
        ((sc.attemptContext a).surplus (Candidate.ofNotes notes) (.shielded x (.split s)) -
          s.leastValues.sum) := hval₀
  have hval : P.balance.changeValues.map Zatoshis.val =
      sc.settings.splitDivision.divide s.leastValues
        ((sc.attemptContext a).surplus (Candidate.ofNotes notes) (.shielded x (.split s)) +
          P.freeValue notes - s.leastValues.sum) := hval
  refine ⟨_, hval₀, ?_⟩
  rw [hval]
  congr 1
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

/-! ## The net value -/

/-- The net value of a value pool of a sound proposal with free inputs. For every value pool `x`,
the value of the outputs in `x` less the input total of `x` for the proposal is the same value for
the unswept proposal, less the total value of the free inputs in `x`, plus the total value of all
free inputs when the change of `m` goes to `x`. -/
theorem netValue (hs : sc.FreeInputsSound v lists splits? a notes m b P) (x : Pool) :
    (sc.payouts.outputValueIn m.destination (P.balance.changeValues.map Zatoshis.val).sum x :
        Int) - (Candidate.ofNotes P.notes).totals x =
      (sc.payouts.outputValueIn m.destination (b.changeValues.map Zatoshis.val).sum x : Int) -
          (Candidate.ofNotes notes).totals x -
        (Note.valueSum ((P.notes x).drop (notes x).length) : Int) +
        (if changePool m.destination = some x then (P.freeValue notes : Int) else 0) := by
  obtain ⟨j, hx⟩ := hs.further.extendsNotes x
  have hout := sc.payouts.outputValueIn_add_change m.destination
    (b.changeValues.map Zatoshis.val).sum (P.freeValue notes) x
  rw [hs.change_sum, hout, Candidate.ofNotes_totals, Candidate.ofNotes_totals, hx, List.drop_left,
    Note.valueSum_append]
  split <;> omega

end FreeInputsSound

end SearchContext

end InputSelection
