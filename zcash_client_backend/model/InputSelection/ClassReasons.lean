import InputSelection.ClassOutcome

/-!
# The reasons for which a request by class has no proposal

This module holds the theorems on the outcomes of the function for a request by class
(`ClassRequest.outcome`), under the assumptions of `ClassRequest.Assumptions`. The types of the
reasons (`ClassReason`, `ChangeRefusal`) are in the module `ClassSelections`, with the stages. For
each stage of the function, a proposition states that the wallet goes on after it:

* no reason applies before the selections (`ClassRequest.PassesBeforeSelection`);
* the first selection has no candidate that passes, and no error of the fee rule
  (`ClassRequest.FirstSelectionFails`);
* the notes of the exact classes from the lists by value, and the use of their excess, are present
  (`ClassRequest.SecondInputs`).

The relation `ClassRequest.ClassStates` has the statement of each reason, with the propositions of
the stages before it. It has eight constructors for the seven reasons: the sixth has two. The
reasons are in the order of the function:

1. some input of a class with `everything` does not qualify;
2. the eligible notes of an exact class are worth less than its amount;
3. there is no exact class, and no class with "all" has an eligible input;
4. an exact amount needs more notes than the cap of its class;
5. the wallet refuses the excess of the second selection;
6. the fixed inputs of the second selection break a limit alone; or there are no fixed inputs, and
   no choice of the second selection is within the limits;
7. with the kept choice of the second selection, the output of the request has less than its least
   value.

The relation has no constructor for the bound of a request on the spend counts, which a request by
class does not have, and none for a failure without a reason.

The module holds two theorems on the first three reasons. No reason applies before the selections
exactly when `ClassRequest.PassesBeforeSelection` holds
(`ClassRequest.reasonBeforeSelection?_eq_none_iff`), and a reason before the selections has its
statement (`ClassRequest.classStates_of_reasonBeforeSelection?`). Module `ClassOutcomes` has the
theorems on the outcomes of the function.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace ClassRequest

/-! ## The stages before a reason -/

/-- No reason applies before the selections. The argument `q` is the request, `reports` is the
reports of storage, and `lists` is the lists. -/
structure PassesBeforeSelection (q : ClassRequest) (reports : EverythingReports)
    (lists : SearchLists) : Prop where
  /-- Every input of the classes with `everything` qualifies. -/
  qualifies : q.everythingPart.EveryInputQualifies reports
  /-- The eligible notes of each exact class are worth at least its amount. -/
  amount_le : ∀ x, q.exactAmount x ≤ (lists.eligibleTotal? q.locks x).getD 0
  /-- There is an exact class, or a class with "all" with an eligible input. -/
  exists_input : (∃ x, 0 < q.exactAmount x) ∨ ∃ k, 0 < q.allPart.eligibleCounts lists k

/-- The first selection has no candidate that passes. The argument `q` is the request, and `lists`
is the lists. Let `notes` be the notes of the exact classes from the lists by age, when every exact
class gives notes, and let `use` be the use of their excess, when the wallet does not refuse it. Let
the candidate with these notes and every eligible input of the classes with "all" be within the
limits. Then its mode fee is at most `MAX_MONEY`, and the output of the request has less than its
least value. The proposition also holds when one of these three conditions fails. -/
def FirstSelectionFails (q : ClassRequest) (lists : SearchLists) : Prop :=
  ∀ notes use, q.exactNotes? (lists.eligibleByAge q.locks) = some notes →
    q.exactUse? notes = some use →
      let s := q.firstSelection lists notes use.mode
      let c := s.candidateOf (q.allPart.eligibleCounts lists)
      s.withinLimits c.counts = true →
        s.modeFee c.counts ≤ MAX_MONEY ∧ s.residualOf c < q.leastValue

/-- The notes and the use of the second selection. The argument `q` is the request, `lists` is the
lists, `notes` is the notes, and `use` is the use. The notes are those of the exact classes from the
lists by value, and `use` is the use of their excess. -/
structure SecondInputs (q : ClassRequest) (lists : SearchLists) (notes : Pool → List Note)
    (use : ExcessUse) : Prop where
  /-- Every exact class gives notes. -/
  notes_eq : q.exactNotes? (lists.eligibleByValue q.params q.locks) = some notes
  /-- The wallet does not refuse the excess. -/
  use_eq : q.exactUse? notes = some use

/-! ## What each reason states -/

/-- What a reason states for a request by class. The argument `q` is the request, `reports` is the
reports of storage, `lists` is the lists, and the last argument is the reason. The proposition is
the statement of the reason, with the conditions under which the function reaches it. -/
inductive ClassStates (q : ClassRequest) (reports : EverythingReports) (lists : SearchLists) :
    ClassReason → Prop where
  /-- Some reported input of a class with `everything` is worth more than the floor of its class.
  The reason has the classes with such an input and the numbers that storage reports for them. -/
  | inputsDoNotQualify (hinputs : ¬ q.everythingPart.EveryInputQualifies reports) :
      ClassStates q reports lists (.allFunds
        (.inputsDoNotQualify (q.everythingPart.unqualifiedInputs reports)
          (q.everythingPart.ephemeralOutputs reports) (q.everythingPart.excludedOutputs reports)))
  /-- Every input of the classes with `everything` qualifies, and `x` is the first value pool in the
  pool order whose eligible notes are worth less than its exact amount. -/
  | exactAmountMissing (hinputs : q.everythingPart.EveryInputQualifies reports) {x : Pool}
      (hmissing : (lists.eligibleTotal? q.locks x).getD 0 < q.exactAmount x)
      (hbefore : ∀ y, y.index < x.index →
        q.exactAmount y ≤ (lists.eligibleTotal? q.locks y).getD 0) :
      ClassStates q reports lists (.exactAmountMissing x ((lists.eligibleTotal? q.locks x).getD 0)
        (q.exactAmount x))
  /-- Every input of the classes with `everything` qualifies, there is no exact class, and no class
  with "all" has an eligible input. -/
  | noEligibleInput (hinputs : q.everythingPart.EveryInputQualifies reports)
      (hamount : ∀ x, q.exactAmount x = 0)
      (hzero : ∀ k, q.allPart.eligibleCounts lists k = 0) :
      ClassStates q reports lists (.allFunds .noEligibleInput)
  /-- No earlier reason applies, the first selection fails, and `x` is the first value pool in the
  pool order whose list by value is worth less than its exact amount. The layout of one note more
  than the cap of `x` (`ClassRequest.overCapLayout`) breaks `limit` first. -/
  | exactAmountOverCap (hpasses : q.PassesBeforeSelection reports lists)
      (hfirst : q.FirstSelectionFails lists) {x : Pool} {limit : Limit}
      (hworth : Note.valueSum (lists.eligibleByValue q.params q.locks x) < q.exactAmount x)
      (hbefore : ∀ y, y.index < x.index →
        q.exactAmount y ≤ Note.valueSum (lists.eligibleByValue q.params q.locks y))
      (hbreak : q.context.limits.firstBreak? q.context.layout (q.overCapLayout x) = some limit) :
      ClassStates q reports lists (.exactAmountOverCap x limit)
  /-- No earlier reason applies, the first selection fails, every exact class gives notes from its
  list by value, and the wallet refuses the excess of these notes. -/
  | changeRefused (hpasses : q.PassesBeforeSelection reports lists)
      (hfirst : q.FirstSelectionFails lists) {notes : Pool → List Note}
      (hnotes : q.exactNotes? (lists.eligibleByValue q.params q.locks) = some notes)
      (hrefused : q.exactUse? notes = none) :
      ClassStates q reports lists (.changeRefused (q.excess notes) q.changeRefusal)
  /-- No earlier reason applies, the first selection fails, and the second selection has fixed
  inputs whose layout breaks `limit` first. -/
  | fixedInputsOverLimit (hpasses : q.PassesBeforeSelection reports lists)
      (hfirst : q.FirstSelectionFails lists) {notes : Pool → List Note} {use : ExcessUse}
      (hsecond : q.SecondInputs lists notes use) {limit : Limit}
      (hfixed : (q.secondSelection lists notes use.mode).HasFixed)
      (hbreak : q.context.limits.firstBreak? q.context.layout
        ((q.secondSelection lists notes use.mode).layoutOf
          (q.secondSelection lists notes use.mode).fixed.counts) = some limit) :
      ClassStates q reports lists (.allFunds (.limitExceeded limit))
  /-- No earlier reason applies, the first selection fails, and the second selection has no fixed
  input and takes no choice. The input class `k` is the first class with `maxSpendable` that has an
  eligible input, also when its cap is 0. The layout of one input of `k` breaks `limit` first. -/
  | oneInputOverLimit (hpasses : q.PassesBeforeSelection reports lists)
      (hfirst : q.FirstSelectionFails lists) {notes : Pool → List Note} {use : ExcessUse}
      (hsecond : q.SecondInputs lists notes use) {limit : Limit} {k : InputClass}
      (hfixed : ¬ (q.secondSelection lists notes use.mode).HasFixed)
      (hnone : (q.secondSelection lists notes use.mode).takenChoices = [])
      (hk : q.maxSpendablePart.firstOneInputClass? lists = some k)
      (hbreak : q.context.limits.firstBreak? q.context.layout
        (q.maxSpendablePart.layoutOf (SpendCounts.single k 1)) = some limit) :
      ClassStates q reports lists (.allFunds (.limitExceeded limit))
  /-- No earlier reason applies, the first selection fails, the fixed inputs of the second selection
  are within the limits alone when there are any, and the second selection keeps the choice `c`.
  With it, the output of the request has less than its least value, and `missing` is the difference
  of the two integers. -/
  | valueMissing (hpasses : q.PassesBeforeSelection reports lists)
      (hfirst : q.FirstSelectionFails lists) {notes : Pool → List Note} {use : ExcessUse}
      (hsecond : q.SecondInputs lists notes use) {c : PricedChoice} {missing : Nat}
      (hfixed : (q.secondSelection lists notes use.mode).HasFixed →
        (q.secondSelection lists notes use.mode).withinLimits
          (q.secondSelection lists notes use.mode).fixed.counts = true)
      (hkept : (q.secondSelection lists notes use.mode).select = .ok (some c))
      (hmissing : (missing : Int) = q.leastValue - c.residual) (hpos : 0 < missing) :
      ClassStates q reports lists (.allFunds (.valueMissing missing))

variable {q : ClassRequest} {lists : SearchLists} {reports : EverythingReports}

/-! ## The stage before the selections -/

/-- No reason applies before the selections exactly when `ClassRequest.PassesBeforeSelection`
holds. -/
theorem reasonBeforeSelection?_eq_none_iff :
    q.reasonBeforeSelection? reports lists = none ↔ q.PassesBeforeSelection reports lists := by
  unfold reasonBeforeSelection?
  constructor
  · intro h
    split at h
    next => nomatch h
    next hinputs =>
      split at h
      next => nomatch h
      next hfirst =>
        have hamount : ∀ x, q.exactAmount x ≤ (lists.eligibleTotal? q.locks x).getD 0 := fun x =>
          Nat.le_of_not_lt (of_decide_eq_false ((Pool.first?_eq_none_iff _).mp hfirst x))
        split at h
        next => nomatch h
        next hnot =>
          refine ⟨Decidable.not_not.mp hinputs, hamount, Decidable.byContradiction fun hno => ?_⟩
          exact hnot ⟨fun x => Nat.eq_zero_of_not_pos fun hx => hno (Or.inl ⟨x, hx⟩),
            fun k => Nat.eq_zero_of_not_pos fun hk => hno (Or.inr ⟨k, hk⟩)⟩
  · intro h
    rw [ite_eq_right (Decidable.not_not.mpr h.qualifies),
      (Pool.first?_eq_none_iff _).mpr fun x => decide_eq_false (Nat.not_lt_of_le (h.amount_le x))]
    refine ite_eq_right fun hnone => ?_
    rcases h.exists_input with ⟨x, hx⟩ | ⟨k, hk⟩
    · exact Nat.ne_of_gt hx (hnone.1 x)
    · exact Nat.ne_of_gt hk (hnone.2 k)

/-- A reason before the selections has its statement. -/
theorem classStates_of_reasonBeforeSelection? {reason : ClassReason}
    (h : q.reasonBeforeSelection? reports lists = some reason) :
    q.ClassStates reports lists reason := by
  unfold reasonBeforeSelection? at h
  split at h
  next hinputs =>
    cases h
    exact .inputsDoNotQualify hinputs
  next hinputs =>
    have hinputs := Decidable.not_not.mp hinputs
    split at h
    next x hfirst =>
      cases h
      obtain ⟨hx, hbefore⟩ := (Pool.first?_eq_some_iff _ x).mp hfirst
      exact .exactAmountMissing hinputs (of_decide_eq_true hx) fun y hy =>
        Nat.le_of_not_lt (of_decide_eq_false (hbefore y hy))
    next =>
      obtain ⟨hnone, hreason⟩ := Option.ite_none_right_eq_some.mp h
      cases hreason
      exact .noEligibleInput hinputs hnone.1 hnone.2

end ClassRequest

end InputSelection
