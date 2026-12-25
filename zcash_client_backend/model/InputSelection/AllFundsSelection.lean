import InputSelection.AllFundsLists

/-!
# The selection of an all-funds request

This module defines the selection by which the wallet looks for the greatest residual
(`AllFundsRequest.select`). It is the selection of counts of the request
(`AllFundsRequest.selection`), which has no fixed input. The functions and the theorems of this
module are those of the module `CountSelection` for it: the taken choices
(`AllFundsRequest.takenChoices`), the price of a choice (`AllFundsRequest.price`) and the selection.
The module `CountSelection` says how the wallet takes, prices and keeps the choices. Without a fixed
input, the wallet does not take the choice without an input.

The module holds these theorems:

* a selection without an error keeps no choice exactly when the wallet takes none, and a kept choice
  is the first taken choice with the greatest residual of all taken choices
  (`AllFundsRequest.select_eq_none_iff`, `AllFundsRequest.select_eq_some`);
* after a selection without an error, the kept choice has the greatest residual of all choices of
  counts within the limits, of which each has at least one input
  (`AllFundsRequest.select_greatest`).

No theorem of this module depends on the preconditions of the request. No definition or theorem of
this module names a particular value pool, a particular input class or a kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-! ## The function -/

/-- The choices of counts that the wallet takes, in order. The argument `q` is the request, and
`lists` is the lists. The result is `CountSelection.takenChoices` for `q.selection lists`. It has no
fixed input, so the result is `CountChoices.taken` for the named input classes with a non-empty
list, the lengths of their lists, and the test of the limits of the request. -/
def takenChoices (q : AllFundsRequest) (lists : SearchLists) : List SpendCounts :=
  (q.selection lists).takenChoices

/-- The price of a choice. The argument `q` is the request, `lists` is the lists, and `counts` is
the choice. The result is `.error .feeUnavailable` when the mode fee exceeds `MAX_MONEY`. Otherwise
it is `.error .inputTotalOutOfRange` when the input totals of the candidate sum to more than
`MAX_MONEY`. Otherwise it is the choice with its residual. -/
def price (q : AllFundsRequest) (lists : SearchLists) (counts : SpendCounts) :
    Except SearchError PricedChoice :=
  (q.selection lists).price counts

/-- The selection of the greatest residual. The argument `q` is the request, and `lists` is the
lists. The result is the error of the first taken choice whose price is an error. Without such a
choice, it is the first taken choice with the greatest residual, and `none` when the wallet takes no
choice. -/
def select (q : AllFundsRequest) (lists : SearchLists) :
    Except SearchError (Option PricedChoice) :=
  (q.selection lists).select

variable {q : AllFundsRequest} {lists : SearchLists}

/-! ## The price -/

/-- The price of `counts` is the priced choice `c` exactly when `c` is the choice `counts` with its
residual, the mode fee is at most `MAX_MONEY`, and the input totals of the candidate sum to at most
`MAX_MONEY`. -/
theorem price_eq_ok_iff (counts : SpendCounts) (c : PricedChoice) :
    q.price lists counts = .ok c ↔ c.counts = counts ∧ q.modeFee c.counts ≤ MAX_MONEY ∧
      sumClasses (q.candidateOf lists c.counts).totals ≤ MAX_MONEY ∧
      c.residual = q.residualOf (q.candidateOf lists c.counts) :=
  CountSelection.price_eq_ok_iff counts c

/-- The errors of a price: the mode fee exceeds `MAX_MONEY`, or the input totals of the candidate
sum to more than `MAX_MONEY`. -/
theorem price_eq_error {counts : SpendCounts} {e : SearchError}
    (h : q.price lists counts = .error e) :
    (e = .feeUnavailable ∧ MAX_MONEY < q.modeFee counts) ∨
      (e = .inputTotalOutOfRange ∧ MAX_MONEY < sumClasses (q.candidateOf lists counts).totals) :=
  CountSelection.price_eq_error h

/-! ## The taken choices -/

/-- A taken choice is within the limits of the request, has at least one input, has inputs of named
input classes alone, and has at most as many inputs of each class as its list. -/
theorem of_mem_takenChoices {counts : SpendCounts} (h : counts ∈ q.takenChoices lists) :
    q.withinLimits counts = true ∧ (∃ k, 0 < counts k) ∧ (∀ k, 0 < counts k → k ∈ q.classes) ∧
      ∀ k, counts k ≤ q.lengths lists k :=
  CountSelection.of_mem_takenChoices q.nodup_classes h

/-! ## The selection -/

/-- A selection without an error keeps no choice exactly when the wallet takes none. -/
theorem select_eq_none_iff : q.select lists = .ok none ↔ q.takenChoices lists = [] :=
  CountSelection.select_eq_none_iff

/-- The kept choice of a selection without an error. The taken choices are
`pre ++ c.counts :: post`. The choice has its residual, a mode fee of at most `MAX_MONEY` and input
totals that sum to at most `MAX_MONEY`. The residual of every taken choice is at most that of `c`,
and the residual of every choice of `pre` is less: `c` is the first of the taken choices with the
greatest residual. -/
theorem select_eq_some {c : PricedChoice} (h : q.select lists = .ok (some c)) :
    ∃ pre post, q.takenChoices lists = pre ++ c.counts :: post ∧
      c.residual = q.residualOf (q.candidateOf lists c.counts) ∧
      q.modeFee c.counts ≤ MAX_MONEY ∧
      sumClasses (q.candidateOf lists c.counts).totals ≤ MAX_MONEY ∧
      (∀ counts ∈ q.takenChoices lists,
        q.residualOf (q.candidateOf lists counts) ≤ c.residual) ∧
      ∀ counts ∈ pre, q.residualOf (q.candidateOf lists counts) < c.residual :=
  CountSelection.select_eq_some h

/-- The kept choice has the greatest residual of all choices within the limits. Let the selection
end without an error. Let `counts` have at least one input, inputs of named input classes alone, and
at most as many inputs of each class as its list, and let it be within the limits of the request.
Then the wallet keeps a choice, and the residual of the candidate of `counts` is at most the
residual of the kept choice. -/
theorem select_greatest {kept : Option PricedChoice} (h : q.select lists = .ok kept)
    {counts : SpendCounts} (hsome : ∃ k, 0 < counts k)
    (hclasses : ∀ k, 0 < counts k → k ∈ q.classes) (hlen : ∀ k, counts k ≤ q.lengths lists k)
    (hwithin : q.withinLimits counts = true) :
    ∃ c, kept = some c ∧ q.residualOf (q.candidateOf lists counts) ≤ c.residual :=
  CountSelection.select_greatest q.nodup_classes (q.classFloor_lt_of_mem_values lists) h hsome
    hclasses hlen hwithin

end AllFundsRequest

end InputSelection
