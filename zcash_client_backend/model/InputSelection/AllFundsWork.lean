import InputSelection.AllFundsFinal
import InputSelection.ChoiceWork

/-!
# The work limit of an all-funds request

The selection of an all-funds request can go through many choices of counts when the inputs do not
all fit one transaction. The wallet has a work limit, a number that is a setting of the wallet and
no part of the request. When the work of the selection is more than the limit, the wallet makes no
selection, and returns an error of the request.

The module defines:

* the work of the selection (`AllFundsRequest.selectionWork`): `CountChoices.work` for the named
  input classes with a non-empty list, the lengths of their lists, and the test of the limits of the
  request;
* the error for a work limit (`AllFundsRequest.workError?`), with the number of the sets of sources
  when that number alone is more than the limit;
* the outcome with the work limit (`AllFundsRequest.withWorkLimit`), for the outcome of a function
  without the limit. The outcome that a wallet returns for a request for the inputs that one
  transaction can spend is `q.withWorkLimit lists limit (q.maxSpendableFinal lists modes?)`, and
  that for its first proposal is `q.withWorkLimit lists limit (q.maxSpendable lists)`. A request for
  everything makes no selection, and has no work limit.

The module holds these theorems on the outcome:

* when the lists pass the test of the range and the work is at most the limit, the outcome with the
  limit is the outcome without it, also when that is an error
  (`AllFundsRequest.withWorkLimit_of_le`);
* when the lists pass that test and the work is more than the limit, the outcome is the error
  `RequestError.selectionTooLarge` (`AllFundsRequest.withWorkLimit_of_lt`,
  `AllFundsRequest.withWorkLimit_of_lt_length`);
* the outcome with the limit is a value without an error of the request exactly when the lists pass
  the test, the work is at most the limit, and the outcome without the limit is that value
  (`AllFundsRequest.withWorkLimit_eq_ok_iff`). So a property of an outcome that is `.ok` is a
  property of the outcome with the limit, when that is `.ok`. That a proposal exists is no such
  property: a request can have a proposal without the limit, and the error with it;
* the limit has the same effect before and after the last two steps of a request
  (`AllFundsRequest.mapResultOk_withWorkLimit`);
* the outcomes of a request with the limit (`AllFundsRequest.withWorkLimit_maxSpendable_cases`).

It holds these theorems on the work, of which the first three are for a size estimate that does not
fall as a layout grows:

* no choice within the limits has more inputs of a class than the useful length of the class
  (`AllFundsRequest.ChoiceWithinLimits.le_usefulLength`);
* the wallet takes at most as many choices as the work
  (`AllFundsRequest.length_takenChoices_le_selectionWork`). A wallet that computes the mode fee once
  for each taken choice computes at most as many mode fees in the selection;
* when all inputs of the lists together are within the limits, the work is the number of the sets of
  sources, for lists of any length (`AllFundsRequest.selectionWork_eq_length_of_withinLimits`);
* the work is 0 exactly when no named class has a non-empty list
  (`AllFundsRequest.selectionWork_eq_zero_iff`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output. -/

namespace InputSelection

namespace AllFundsRequest

/-! ## The definitions -/

/-- The work of the selection of an all-funds request. The argument `q` is the request, and `lists`
is the lists. The result is `CountChoices.work` for the named input classes with a non-empty list,
the lengths of their lists, and the test of the limits of the request: the number of the sets of
sources, plus the work of each set whose inputs do not all fit. The wallet computes it without a
mode fee. -/
def selectionWork (q : AllFundsRequest) (lists : SearchLists) : Nat :=
  CountChoices.work q.withinLimits (q.lengths lists) (q.populated lists)

/-- The error for a work limit. The argument `q` is the request, `lists` is the lists, and `limit`
is the work limit of the wallet. When the number of the sets of sources is more than `limit`, the
result is the error `selectionTooLarge` with that number: the wallet then makes no test of a set.
Otherwise, when the work of the selection is more than `limit`, it is that error with the work.
Otherwise it is `none`. -/
def workError? (q : AllFundsRequest) (lists : SearchLists) (limit : Nat) : Option RequestError :=
  let sets := (CountChoices.sourceSets (q.populated lists)).length
  if limit < sets then some (.selectionTooLarge sets limit)
  else if limit < q.selectionWork lists then
    some (.selectionTooLarge (q.selectionWork lists) limit)
  else none

/-- The outcome of an all-funds request with a work limit. The argument `q` is the request, `lists`
is the lists, `limit` is the work limit of the wallet, and `outcome` is the outcome of a function
without the limit: that of `AllFundsRequest.maxSpendable` or of `AllFundsRequest.maxSpendableFinal`
for `q` and `lists`. The result is the error `inputsOutOfRange` when the lists fail the test of the
range of the request (`AllFundsRequest.passesRange`). Otherwise it is the error
`q.workError? lists limit` when there is one, and `outcome` when there is none. A wallet makes the
two tests first, and makes the selection only when both pass. -/
def withWorkLimit {α : Type} (q : AllFundsRequest) (lists : SearchLists) (limit : Nat)
    (outcome : Except RequestError α) : Except RequestError α :=
  if q.passesRange lists = true then
    match q.workError? lists limit with
    | some e => .error e
    | none => outcome
  else .error .inputsOutOfRange

variable {q : AllFundsRequest} {lists : SearchLists} {limit : Nat} {v : WalletView} {α : Type}

/-! ## The work -/

/-- The number of the sets of sources is at most the work of the selection. -/
theorem length_sourceSets_le_selectionWork (q : AllFundsRequest) (lists : SearchLists) :
    (CountChoices.sourceSets (q.populated lists)).length ≤ q.selectionWork lists :=
  Nat.le_add_right _ _

/-- No choice within the limits has more inputs of a class than the useful length of the class. Let
the size estimate satisfy `LayoutContext.EstimateMonotone`, let `counts` be a choice within the
limits, and let it have an input of the input class `k`. Then the count of `k` is at most the useful
length of `k` in the set of the sources of `counts`. -/
theorem ChoiceWithinLimits.le_usefulLength (hmono : q.context.layout.EstimateMonotone)
    {counts : SpendCounts} (h : q.ChoiceWithinLimits lists counts) {k : InputClass}
    (hk : 0 < counts k) :
    counts k ≤ CountChoices.usefulLength q.withinLimits (q.lengths lists)
      (CountChoices.sources q.classes counts) k :=
  CountChoices.le_usefulLength (fun _ _ => withinLimits_of_le hmono) h.withinLimits
    (fun _ hj => (CountChoices.mem_sources_iff.mp hj).2)
    (CountChoices.mem_sources_iff.mpr ⟨h.mem_classes k hk, hk⟩) (h.le_lengths k)

/-- The wallet takes at most as many choices of counts as the work of the selection. The size
estimate satisfies `LayoutContext.EstimateMonotone`. -/
theorem length_takenChoices_le_selectionWork (hmono : q.context.layout.EstimateMonotone)
    (lists : SearchLists) : (q.takenChoices lists).length ≤ q.selectionWork lists :=
  CountChoices.length_taken_le_work (fun _ _ => withinLimits_of_le hmono) _
    (q.nodup_populated lists)

/-- The work when all inputs of the lists fit one transaction. Let the size estimate satisfy
`LayoutContext.EstimateMonotone`. Let the choice with every input of the lists of all named classes
be within the limits. Then the work is the number of the sets of sources, for lists of any length.
-/
theorem selectionWork_eq_length_of_withinLimits (hmono : q.context.layout.EstimateMonotone)
    (h : q.withinLimits (CountChoices.fullChoice (q.lengths lists) (q.populated lists)) = true) :
    q.selectionWork lists = (CountChoices.sourceSets (q.populated lists)).length := by
  refine CountChoices.work_eq_length fun S hS => withinLimits_of_le hmono (fun k => ?_) h
  have hsub := (CountChoices.mem_sourceSets_iff.mp hS).1
  by_cases hk : k ∈ S
  · rw [CountChoices.fullChoice_of_mem hk, CountChoices.fullChoice_of_mem (hsub.subset hk)]
    exact Nat.le_refl _
  · rw [CountChoices.fullChoice_of_not_mem hk]
    exact Nat.zero_le _

/-- The work is 0 exactly when no named input class has a non-empty list. A request without an
eligible input is such a request, and so is one whose eligible inputs are all of classes with the
cap 0. -/
theorem selectionWork_eq_zero_iff : q.selectionWork lists = 0 ↔ q.populated lists = [] :=
  CountChoices.work_eq_zero_iff

/-! ## The error -/

/-- There is no error for a work limit exactly when the work of the selection is at most the limit.
-/
theorem workError?_eq_none_iff :
    q.workError? lists limit = none ↔ q.selectionWork lists ≤ limit := by
  have hsets := q.length_sourceSets_le_selectionWork lists
  unfold workError?
  dsimp only
  split
  next => exact ⟨fun h => (nomatch h), fun _ => by omega⟩
  next => split <;> simp only [reduceCtorEq, true_iff, false_iff] <;> omega

/-- The error for a work limit is `selectionTooLarge` with the limit and a number that is more than
the limit and at most the work of the selection. -/
theorem of_workError?_eq_some {e : RequestError} (h : q.workError? lists limit = some e) :
    ∃ work, e = .selectionTooLarge work limit ∧ limit < work ∧ work ≤ q.selectionWork lists := by
  unfold workError? at h
  dsimp only at h
  split at h
  next hlt =>
    exact ⟨_, (Option.some.inj h).symm, hlt, q.length_sourceSets_le_selectionWork lists⟩
  next =>
    split at h
    next hlt => exact ⟨_, (Option.some.inj h).symm, hlt, Nat.le_refl _⟩
    next => nomatch h

/-! ## The outcome with the limit -/

/-- The outcome when the work is at most the limit. Let the lists pass the test of the range of the
request, and let the work of the selection be at most `limit`. Then the outcome with the limit is
`outcome`, also when `outcome` is an error. -/
theorem withWorkLimit_of_le (hrange : q.passesRange lists = true)
    (h : q.selectionWork lists ≤ limit) (outcome : Except RequestError α) :
    q.withWorkLimit lists limit outcome = outcome := by
  rw [withWorkLimit, ite_eq_left hrange, workError?_eq_none_iff.mpr h]

/-- The outcome when the work is more than the limit. Let the lists pass the test of the range of
the request. Let the number of the sets of sources be at most `limit`, and let the work of the
selection be more than `limit`. Then the outcome with the limit is the error with the work and the
limit, for every `outcome`. -/
theorem withWorkLimit_of_lt (hrange : q.passesRange lists = true)
    (hsets : (CountChoices.sourceSets (q.populated lists)).length ≤ limit)
    (h : limit < q.selectionWork lists) (outcome : Except RequestError α) :
    q.withWorkLimit lists limit outcome =
      .error (.selectionTooLarge (q.selectionWork lists) limit) := by
  rw [withWorkLimit, ite_eq_left hrange, workError?, ite_eq_right (Nat.not_lt_of_le hsets),
    ite_eq_left h]

/-- The outcome when the number of the sets of sources is more than the limit. Let the lists pass
the test of the range of the request. Then the outcome with the limit is the error with the number
of the sets and the limit, for every `outcome`. -/
theorem withWorkLimit_of_lt_length (hrange : q.passesRange lists = true)
    (h : limit < (CountChoices.sourceSets (q.populated lists)).length)
    (outcome : Except RequestError α) :
    q.withWorkLimit lists limit outcome =
      .error (.selectionTooLarge (CountChoices.sourceSets (q.populated lists)).length limit) := by
  rw [withWorkLimit, ite_eq_left hrange, workError?, ite_eq_left h]

/-- The outcome with the limit is the value `x`, and no error of the request, exactly when three
conditions hold: the lists pass the test of the range of the request; the work of the selection is
at most the limit; and the outcome without the limit is `x`. -/
theorem withWorkLimit_eq_ok_iff {outcome : Except RequestError α} {x : α} :
    q.withWorkLimit lists limit outcome = .ok x ↔
      q.passesRange lists = true ∧ q.selectionWork lists ≤ limit ∧ outcome = .ok x := by
  unfold withWorkLimit
  by_cases hrange : q.passesRange lists = true
  · rw [ite_eq_left hrange, ← workError?_eq_none_iff]
    cases q.workError? lists limit with
    | none => exact ⟨fun h => ⟨hrange, rfl, h⟩, fun h => h.2.2⟩
    | some e => exact ⟨fun h => (nomatch h), fun h => (nomatch h.2.1)⟩
  · rw [ite_eq_right hrange]
    exact ⟨fun h => (nomatch h), fun h => absurd h.1 hrange⟩

/-- A function on the proposal and the limit. The outcome with the limit, with the function `f`
applied to its proposal, is the outcome with `f` applied to its proposal, with the limit. For the
final proposal of a request as `f` (`AllFundsRequest.finalProposal`), the outcome with the limit for
the whole request is that for the first proposal, with the final proposal in its place. -/
theorem mapResultOk_withWorkLimit (q : AllFundsRequest) (lists : SearchLists) (limit : Nat)
    (f : Proposal → Proposal) (outcome : Except RequestError (ProposalOutcome AllFundsReason)) :
    ProposalOutcome.mapResultOk f (q.withWorkLimit lists limit outcome) =
      q.withWorkLimit lists limit (ProposalOutcome.mapResultOk f outcome) := by
  unfold withWorkLimit
  split
  next => split <;> rfl
  next => rfl

/-- The outcomes of a request with a work limit.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), among them the preconditions of
the request and the test of the range.

Conclusion: with the limit, the outcome of the function for the inputs that one transaction can
spend is one of four. It is the proposal with the greatest residual (`AllFundsRequest.IsGreatest`).
It is a failure with one reason. It is the error of the fee rule, and the mode fee of some taken
choice exceeds `MAX_MONEY`. Or it is the error `selectionTooLarge` with the limit and a number that
is more than the limit and at most the work of the selection. -/
theorem withWorkLimit_maxSpendable_cases (ha : q.Assumptions lists v) (limit : Nat) :
    (∃ P r, q.withWorkLimit lists limit (q.maxSpendable lists) = .ok (.result P) ∧
        q.IsGreatest lists v P r) ∨
      (∃ reason, q.withWorkLimit lists limit (q.maxSpendable lists) =
        .ok (.failure (some reason))) ∨
      (q.withWorkLimit lists limit (q.maxSpendable lists) = .ok (.error .feeUnavailable) ∧
        ∃ counts ∈ q.takenChoices lists, MAX_MONEY < q.modeFee counts) ∨
      ∃ work, q.withWorkLimit lists limit (q.maxSpendable lists) =
          .error (.selectionTooLarge work limit) ∧
        limit < work ∧ work ≤ q.selectionWork lists := by
  cases herror : q.workError? lists limit with
  | none =>
    rw [withWorkLimit_of_le ha.passesRange (workError?_eq_none_iff.mp herror)]
    exact (maxSpendable_cases ha).imp_right fun h => h.imp_right Or.inl
  | some e =>
    obtain ⟨work, rfl, hlt, hle⟩ := of_workError?_eq_some herror
    exact Or.inr (Or.inr (Or.inr ⟨work, by
      rw [withWorkLimit, ite_eq_left ha.passesRange, herror], hlt, hle⟩))

end AllFundsRequest

end InputSelection
