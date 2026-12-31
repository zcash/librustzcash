import InputSelection.FreeInputFee

/-!
# The change and the net value of a value pool with free inputs

This module holds the change of a sound proposal with free inputs, and the change of the net value
of each value pool. The total value of the free inputs is in the module `FurtherSound`, and the fee
saved is in the module `FreeInputFee`. The net value of a value pool in a transaction is the value
of the outputs in the value pool, payments and change, less the value of the spends in the value
pool. In the model, the net value is an integer.

The module holds these theorems:

* the change values of a sound proposal with free inputs sum to those of the unswept proposal plus
  the total value of the free inputs and the fee saved (`SearchContext.FreeInputsSound.change_sum`);
  with one shielded change output, the value of that output grows by the same amount
  (`SearchContext.FreeInputsSound.change_one`); with a split, the amount that the division of the
  settings divides grows by the total value of the free inputs and the amount by which the mode fee
  falls (`SearchContext.FreeInputsSound.change_split`);
* with one more note in a value pool `p` and the same fee paid before and after, the net value of
  `p` stays the same when the change goes to `p`, and falls by the value of the note otherwise
  (`Candidate.netValue_addsNote_of_changePool_eq`, `Candidate.netValue_addsNote_of_changePool_ne`);
  and the net value of every other value pool grows by the value of the note when the change goes
  there, and stays the same otherwise (`Candidate.netValue_addsNote_of_ne`);
* for a sound proposal with free inputs, write `D` for the total value of the free inputs, `D_x` for
  the value of the free notes in a value pool `x`, and `S` for the fee saved. Then the net value of
  a value pool `x` other than that of the change is lower by `D_x`, and the net value of the value
  pool of the change is higher by `D - D_x + S` (`SearchContext.FreeInputsSound.netValue`). A
  transparent free input is in no value pool: its value counts in `D`, and in `D_x` for no `x`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace Candidate

variable {po : Payouts} {c c' : Candidate} {p : Pool} {d fee change change' : Nat}

/-- The net value of the value pool of a free input, when the change goes to that value pool. Under
the hypotheses of `Candidate.change_eq_of_addsInput`, among them the same fee paid `fee` before and
after the note, let the change of the change destination `dest` go to `p`. Then the value of the
outputs in `p` less the input total of `p` is the same for `c'` and the change `change'` as for `c`
and the change `change`. -/
theorem netValue_addsNote_of_changePool_eq (hadd : c.AddsInput c' (.notes p) d)
    (hbal : sumClasses c.totals = po.total + fee + change)
    (hbal' : sumClasses c'.totals = po.total + fee + change') {dest : ChangeDestination}
    (hdest : changePool dest = some p) :
    (po.outputValueIn dest change' p : Int) - c'.totals (.notes p) =
      (po.outputValueIn dest change p : Int) - c.totals (.notes p) := by
  have hch := change_eq_of_addsInput hadd hbal hbal'
  have hout := po.outputValueIn_add_change dest change d p
  rw [ite_eq_left hdest] at hout
  rw [hch, hout, hadd.total_self]
  omega

/-- The net value of the value pool of a free input, when the change does not go to that value pool.
Under the hypotheses of `Candidate.change_eq_of_addsInput`, among them the same fee paid `fee`
before and after the note, let the change of the change destination `dest` not go to `p`. Then the
value of the outputs in `p` less the input total of `p` for `c'` and the change `change'` is the
value for `c` and the change `change`, less `d`. -/
theorem netValue_addsNote_of_changePool_ne (hadd : c.AddsInput c' (.notes p) d)
    (hbal : sumClasses c.totals = po.total + fee + change)
    (hbal' : sumClasses c'.totals = po.total + fee + change') {dest : ChangeDestination}
    (hdest : changePool dest ≠ some p) :
    (po.outputValueIn dest change' p : Int) - c'.totals (.notes p) =
      (po.outputValueIn dest change p : Int) - c.totals (.notes p) - d := by
  have hch := change_eq_of_addsInput hadd hbal hbal'
  have hout := po.outputValueIn_add_change dest change d p
  rw [ite_eq_right hdest] at hout
  rw [hch, hout, hadd.total_self]
  omega

/-- The net value of another value pool. Under the hypotheses of `Candidate.change_eq_of_addsInput`,
among them the same fee paid `fee` before and after the note, for every value pool `y` other than
`p`, the value of the outputs in `y` less the input total of `y` for `c'` and the change `change'`
is the value for `c` and the change `change`, plus `d` when the change of the change destination
`dest` goes to `y`. -/
theorem netValue_addsNote_of_ne (hadd : c.AddsInput c' (.notes p) d)
    (hbal : sumClasses c.totals = po.total + fee + change)
    (hbal' : sumClasses c'.totals = po.total + fee + change') (dest : ChangeDestination) {y : Pool}
    (hy : y ≠ p) :
    (po.outputValueIn dest change' y : Int) - c'.totals (.notes y) =
      (po.outputValueIn dest change y : Int) - c.totals (.notes y) +
        (if changePool dest = some y then (d : Int) else 0) := by
  have hch := change_eq_of_addsInput hadd hbal hbal'
  have hout := po.outputValueIn_add_change dest change d y
  rw [hch, hout, hadd.total_of_ne (.notes y) (InputClass.notes_ne_notes hy)]
  split <;> omega

end Candidate

namespace SearchContext

namespace FreeInputsSound

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {splits? : Option (AttemptKind → SourceSummary → List ChangeMode)} {a : Attempt}
  {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance} {P : Proposal}

/-! ## The change -/

/-- The change of the proposal. The change values of the balance of the proposal sum to the change
values of the balance of the unswept proposal plus the total value of the free inputs and the fee
saved. -/
theorem change_sum (hs : sc.FreeInputsSound v lists splits? a notes m b P) :
    (P.balance.changeValues.map Zatoshis.val).sum =
      (b.changeValues.map Zatoshis.val).sum + P.freeValue a notes + P.feeSaved b := by
  have hsum := hs.further.change_add_feePaid
  have hmost : P.balance.feePaid.val ≤ b.feePaid.val := hs.kept.paysAtMost
  unfold Proposal.feeSaved
  omega

/-- The change with one shielded change output. If `m` has one shielded change output, then the
balance of the unswept proposal has one change value `c`, and the balance of the proposal has the
one change value `c` plus the total value of the free inputs and the fee saved. -/
theorem change_one (hs : sc.FreeInputsSound v lists splits? a notes m b P)
    (hone : m.IsOneShieldedOutput) :
    ∃ c, b.changeValues.map Zatoshis.val = [c] ∧
      P.balance.changeValues.map Zatoshis.val = [c + P.freeValue a notes + P.feeSaved b] := by
  have hcount : m.outputCount = 1 := by
    obtain ⟨x, hm⟩ := hone.exists_eq
    rw [hm]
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

/-- The change with a split. If `m` is the split `s` in the value pool `x`, then for some extra
amount `e`, the change values of the unswept proposal are
`sc.settings.splitDivision.divide s.leastValues e`, and the change values of the proposal are those
of the division of `e`, plus the total value of the free inputs, plus the mode fee of the unswept
proposal less that of the proposal. The surplus beyond the least values with the free inputs is the
surplus beyond them without the free inputs, plus these two amounts. -/
theorem change_split (hs : sc.FreeInputsSound v lists splits? a notes m b P) {x : Pool}
    {s : Split} (hm : m = .shielded x (.split s)) :
    ∃ e, b.changeValues.map Zatoshis.val = sc.settings.splitDivision.divide s.leastValues e ∧
      P.balance.changeValues.map Zatoshis.val =
        sc.settings.splitDivision.divide s.leastValues (e + P.freeValue a notes +
          (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
              (Candidate.ofNotes notes a.outputs).counts -
            sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts)) := by
  have hv1₀ := hs.further.unswept.ruleV1
  have hv1 := hs.further.ruleV1
  rw [RuleContext.ruleV1Result?_eq] at hv1
  rw [hs.kept.changeMode_eq, hs.surplus_eq] at hv1
  generalize hsaved : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (Candidate.ofNotes notes a.outputs).counts -
    sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m P.candidate.counts = saved at hv1 ⊢
  rw [hm] at hv1₀ hv1
  obtain ⟨hle₀, hval₀⟩ := ruleV1_split_changeValues hv1₀
  obtain ⟨_, hval⟩ := ruleV1_split_changeValues hv1
  have hval₀ : b.changeValues.map Zatoshis.val =
      sc.settings.splitDivision.divide s.leastValues
        ((sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs)
          (.shielded x (.split s)) -
          s.leastValues.sum) := hval₀
  have hval : P.balance.changeValues.map Zatoshis.val =
      sc.settings.splitDivision.divide s.leastValues
        ((sc.attemptContext a).surplus (Candidate.ofNotes notes a.outputs)
          (.shielded x (.split s)) +
          P.freeValue a notes + saved - s.leastValues.sum) := hval
  refine ⟨_, hval₀, ?_⟩
  rw [hval]
  congr 1
  omega

/-! ## The net value -/

/-- The net value of a value pool of a sound proposal with free inputs. For every value pool `x`,
the value of the outputs in `x` less the input total of `x` for the proposal is the same value for
the unswept proposal, less the total value `D_x` of the free notes in `x`, plus the total value `D`
of all free inputs, notes and transparent outputs, and the fee saved `S` when the change of `m` goes
to `x`. So the net value of a value pool other than that of the change is lower by `D_x`, and the
net value of the value pool of the change is higher by `D - D_x + S`. The net value of the value
pool of the change stays the same only when all free inputs are in that value pool and `S` is 0. -/
theorem netValue (hs : sc.FreeInputsSound v lists splits? a notes m b P) (x : Pool) :
    (sc.payouts.outputValueIn m.destination (P.balance.changeValues.map Zatoshis.val).sum x :
        Int) - P.candidate.totals (.notes x) =
      (sc.payouts.outputValueIn m.destination (b.changeValues.map Zatoshis.val).sum x : Int) -
          (Candidate.ofNotes notes a.outputs).totals (.notes x) -
        (Note.valueSum (P.furtherNotes notes x) : Int) +
        (if changePool m.destination = some x then
          ((P.freeValue a notes + P.feeSaved b : Nat) : Int) else 0) := by
  obtain ⟨j, hx⟩ := hs.further.extendsNotes x
  have hout := sc.payouts.outputValueIn_add_change m.destination
    (b.changeValues.map Zatoshis.val).sum (P.freeValue a notes + P.feeSaved b) x
  rw [hs.change_sum, Nat.add_assoc, hout, Proposal.candidate, Candidate.ofNotes_totals,
    Candidate.ofNotes_totals, Proposal.furtherNotes_eq_of_append hx, hx, Note.valueSum_append]
  split <;> omega

end FreeInputsSound

end SearchContext

end InputSelection
