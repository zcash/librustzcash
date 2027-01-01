import InputSelection.RequestCheckOrder
import InputSelection.SearchRecord

/-!
# The function for a request

This module defines the function that the wallet runs for a request (`SearchContext.runRequest`),
up to the end of the search over the attempts. The wallet checks the request in a fixed order
(`SearchContext.checkError?`):

1. the request pays something (`SearchContext.PaysSomething`);
2. no value pool in the first or the second stage of closure holds a payment
   (`SearchContext.NoClosedPoolPayment`);
3. every value pool that holds a payment is usable (`SearchContext.PaymentPoolsUsable`);
4. every value pool whose bundle the padding of the caller requires is usable
   (`SearchContext.RequiredBundlesUsable`);
5. each transparent output that the request fixes is worth at least its relay dust threshold
   (`SearchContext.PayoutsAboveRelayDust`);
6. a request with a transparent output among its payouts, or with the policy
   `requireTransparentChange`, does not name coinbase outputs as its only sources
   (`SearchContext.NotOnlyCoinbase`);
7. a request that names an ephemeral receiver names no other transparent receiver
   (`SearchContext.EphemeralAlone`);
8. the change strategy lists a change mode for some potential attempt
   (`SearchContext.HasPotentialChangeMode`).

The error of the request (`RequestError`) is the error of the first check that fails. When every
check passes, the wallet applies the test of the range (`SearchContext.passesRange`), and its
failure is the error `.inputsOutOfRange`. When the test passes, the wallet runs the search over the
attempts (`SearchContext.search`), and the value is the outcome of the search with its records.

The module holds the value of the function in each case
(`SearchContext.runRequest_of_checkError?_eq_some`,
`SearchContext.runRequest_of_passesRange_eq_false`, `SearchContext.runRequest_of_passesRange`), the
condition for a value of the search
(`SearchContext.runRequest_eq_ok_iff`), and the condition for each error of a request
(`SearchContext.runRequest_eq_error_iff`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-- The function for a request. The argument `sc` is the fixed context, and `lists` is the lists of
the search. The result is:

* `.error err` when the first failed check of the request has the error `err`
  (`sc.checkError? = some err`);
* otherwise, `.error .inputsOutOfRange` when the lists fail the test of the range;
* otherwise, `.ok (sc.search lists)`: the search over the attempts. -/
def runRequest (sc : SearchContext) (lists : SearchLists) : Except RequestError SearchRun :=
  match sc.checkError? with
  | some err => .error err
  | none => if sc.passesRange lists then .ok (sc.search lists) else .error .inputsOutOfRange

variable {sc : SearchContext} {lists : SearchLists}

/-! ## The value in each case -/

/-- A check of the request fails, and `err` is the error of the first that fails: the result is
`.error err`. -/
theorem runRequest_of_checkError?_eq_some {err : RequestError} (h : sc.checkError? = some err)
    (lists : SearchLists) : sc.runRequest lists = .error err := by
  rw [runRequest, h]

/-- The checks pass, and the lists fail the test of the range: the result is
`.error .inputsOutOfRange`. -/
theorem runRequest_of_passesRange_eq_false (hc : sc.PassesChecks)
    (h : sc.passesRange lists = false) :
    sc.runRequest lists = .error .inputsOutOfRange := by
  rw [runRequest, checkError?_of_passesChecks hc]
  exact ite_eq_right (Bool.eq_false_iff.mp h)

/-- The checks pass, and the lists pass the test of the range: the result is the search over the
attempts, `.ok (sc.search lists)`. -/
theorem runRequest_of_passesRange (hc : sc.PassesChecks)
    (h : sc.passesRange lists = true) : sc.runRequest lists = .ok (sc.search lists) := by
  rw [runRequest, checkError?_of_passesChecks hc]
  exact ite_eq_left h

/-! ## The value of the search, and the errors of a request -/

/-- The function for a request returns the value `r` of a search exactly when the checks pass, the
lists pass the test of the range, and `r` is the search over the attempts. -/
theorem runRequest_eq_ok_iff (sc : SearchContext) (lists : SearchLists) (r : SearchRun) :
    sc.runRequest lists = .ok r ↔
      sc.PassesChecks ∧ sc.passesRange lists = true ∧ sc.search lists = r := by
  cases hce : sc.checkError? with
  | some err =>
    rw [runRequest_of_checkError?_eq_some hce]
    refine ⟨fun h => (nomatch h), fun ⟨hc, _, _⟩ => ?_⟩
    rw [checkError?_of_passesChecks hc] at hce
    nomatch hce
  | none =>
    have hc := (sc.checkError?_eq_none_iff).mp hce
    cases hr : sc.passesRange lists with
    | false =>
      rw [runRequest_of_passesRange_eq_false hc hr]
      exact ⟨fun h => (nomatch h), fun ⟨_, hf, _⟩ => (nomatch hf)⟩
    | true =>
      rw [runRequest_of_passesRange hc hr]
      exact ⟨fun h => ⟨hc, rfl, Except.ok.inj h⟩, fun ⟨_, _, hs⟩ => by rw [hs]⟩

/-- The errors of a request. The function for a request returns the error `err` exactly when `err`
is the error of the first failed check of the request (`sc.checkError? = some err`,
`SearchContext.checkError?_eq_some_iff`), or the checks pass, the lists fail the test of the range,
and `err` is `.inputsOutOfRange`. -/
theorem runRequest_eq_error_iff (sc : SearchContext) (lists : SearchLists) (err : RequestError) :
    sc.runRequest lists = .error err ↔
      sc.checkError? = some err ∨
        (err = .inputsOutOfRange ∧ sc.PassesChecks ∧ sc.passesRange lists = false) := by
  cases hce : sc.checkError? with
  | some err' =>
    rw [runRequest_of_checkError?_eq_some hce, Except.error.injEq, Option.some.injEq]
    refine ⟨fun h => Or.inl h, fun h => ?_⟩
    rcases h with h | ⟨_, hc, _⟩
    · exact h
    · rw [checkError?_of_passesChecks hc] at hce
      nomatch hce
  | none =>
    have hc := (sc.checkError?_eq_none_iff).mp hce
    cases hr : sc.passesRange lists with
    | false =>
      rw [runRequest_of_passesRange_eq_false hc hr, Except.error.injEq]
      refine ⟨fun h => Or.inr ⟨h.symm, hc, rfl⟩, fun h => ?_⟩
      rcases h with h | ⟨he, _, _⟩
      · nomatch h
      · exact he.symm
    | true =>
      rw [runRequest_of_passesRange hc hr]
      refine ⟨fun h => (nomatch h), fun h => ?_⟩
      rcases h with h | ⟨_, _, hf⟩
      · nomatch h
      · nomatch hf

end SearchContext

end InputSelection
