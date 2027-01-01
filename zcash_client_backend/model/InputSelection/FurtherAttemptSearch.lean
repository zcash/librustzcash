import InputSelection.FurtherAttemptFacts
import InputSelection.SearchOrder
import InputSelection.RequestComplete

/-!
# The search of a request with further attempts

This module holds the theorems about the place of the further attempts in the search of a request.

* The ordinary attempts of a group come before its further attempts. When the search over the groups
  before a group and the ordinary attempts of that group has a result or ends with an error, that
  run is the search of the request (`SearchContext.search_eq_searchFrom_ordinaryAttempts`).
* Completeness for the notes of one value pool in the first stage of closure alone: when some
  selection of them, in a group of the policy, is sufficient and within the limits in a change mode
  that is not a split, with the change in that value pool, the function for a request returns a
  result or an error that ends the search (`SearchContext.runRequest_ne_noResult_of_further`). When
  the selection has the preferred lock class alone, so does the attempt of each result
  (`SearchContext.both_eq_false_of_further`).

No definition or theorem of this module names a particular value pool. -/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {L : AttemptLocks} {x : Pool}

/-! ## The ordinary attempts first -/

/-- The ordinary attempts of a group before its further attempts. Let `pre ++ L :: post` be the
groups of the policy. Let the search over the ordinary and the further attempts of each group of
`pre`, and then the ordinary attempts of `L`, have a result or end with an error. Then the search of
the request is this search, with the same outcome and the same records. For the first group, `pre`
is empty, and the statement is about the ordinary attempts of that group alone. -/
theorem search_eq_searchFrom_ordinaryAttempts {pre post : List AttemptLocks}
    (hgroups : sc.policy.attemptLocks = pre ++ L :: post)
    (h : (sc.searchFrom lists
      ((pre.flatMap fun L' => sc.ordinaryAttempts lists L' ++ sc.furtherAttempts lists L') ++
        sc.ordinaryAttempts lists L)).outcome ≠ .noResult) :
    sc.search lists = sc.searchFrom lists
      ((pre.flatMap fun L' => sc.ordinaryAttempts lists L' ++ sc.furtherAttempts lists L') ++
        sc.ordinaryAttempts lists L) := by
  rw [search, attempts, hgroups, List.flatMap_append, List.flatMap_cons, List.append_assoc,
    ← List.append_assoc]
  exact searchFrom_append_of_ne h _

/-! ## Completeness for the notes of one value pool alone -/

/-- The attempt with the notes of `x` alone is in the list of the search when a selection of them is
sufficient. Let the fixed context have the guarantees, let the lists agree with the view, and let
`L` be the lock classes of a group of the policy. Let the value pool `x` be in the first stage of
closure, with queries, and let the change of `m` go to `x`. Let the selection `s` of the eligible
notes of `x` in `L` be sufficient in `m`, which can be a split: the change strategy then lists the
change mode without the split. -/
theorem further_mem_attempts_of_sufficient (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params)
    (hL : L ∈ sc.policy.attemptLocks) (hx : sc.closures x = .firstStage) (hq : sc.queried x = true)
    {m : ChangeMode} (hdest : changePool m.destination = some x)
    {s : Selection (v.attemptEligible sc.params.floor (PoolSet.single x) L)}
    (hsuff : Sufficient (sc.attemptContext (.further L x)) s.candidate m) :
    Attempt.further L x ∈ sc.attempts lists := by
  have hnote := notes_ne_nil_of_ruleV3 hg hx hdest hsuff.admissible.v3
  have hsources := Selection.sources_candidate_eq_of_ne_nil (s := s) fun y hy =>
    (PoolSet.single_eq_true_iff x y).mp hy ▸ hnote
  have hlisted := (sc.ruleV3_attemptContext_iff (a := .further L x)
    (Attempt.sourceSummary_ofNotes hsources) m).mp hsuff.admissible.v3
  have hcount := (hg.rules .general).noClosedPoolPayment x (.inl hx)
  refine further_mem_attempts hL hx (List.eq_nil_of_length_eq_zero hcount) ?_
    ⟨m.withoutSplit, hlisted, m.changePool_withoutSplit.trans hdest⟩
  rw [eligiblePools_eq_viewPools hagree hL]
  refine (sc.viewPools_eq_true_iff v L x).mpr ⟨hq, ?_⟩
  obtain ⟨n, hn⟩ := List.exists_mem_of_ne_nil _ hnote
  have hmem := s.mem_eligible x n hn
  rw [WalletView.attemptEligible_notes,
    WalletView.attemptNotes_of_source (PoolSet.single_self x)] at hmem
  exact List.length_pos_of_mem hmem

/-- Completeness of the function for a request, for the notes of one value pool alone.

Hypotheses: the fixed context has the guarantees; the checks of the request pass; the lists agree
with the view and pass the test of the range; the size estimate satisfies
`LayoutContext.ValidEstimate`; `L` is the lock classes of a group of the policy; the value pool `x`
is in the first stage of closure, with queries; the change of `m`, which is not a split, goes to
`x`; and the selection `s` of the eligible notes of `x` in `L` is sufficient in `m`, and has a
layout in `m` within the limits. Such a selection has a note
(`SearchContext.notes_ne_nil_of_ruleV3`).

Conclusion: the function for a request returns the value of a search whose outcome is not
`.noResult`. The result need not spend the notes of `x` alone: an earlier attempt can have a result.
-/
theorem runRequest_ne_noResult_of_further (hg : sc.Guarantees) (hc : sc.PassesChecks)
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (hvalid : sc.layout.ValidEstimate) (hL : L ∈ sc.policy.attemptLocks)
    (hx : sc.closures x = .firstStage) (hq : sc.queried x = true) {m : ChangeMode}
    (hdest : changePool m.destination = some x) (hns : ¬ m.IsSplit)
    {s : Selection (v.attemptEligible sc.params.floor (PoolSet.single x) L)}
    (hsuff : Sufficient (sc.attemptContext (.further L x)) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext (.further L x)) m s.candidate.counts)) :
    ∃ r, sc.runRequest lists = .ok r ∧ r.outcome ≠ .noResult :=
  runRequest_ne_noResult hg hc hagree hpass hvalid
    (further_mem_attempts_of_sufficient hg hagree hL hx hq hdest hsuff)
    (fun y hy => (PoolSet.single_eq_true_iff x y).mp hy ▸
      notes_ne_nil_of_ruleV3 hg hx hdest hsuff.admissible.v3) hns
    (fun h => absurd ((PoolSet.card_single x).symm ▸ h) (by decide)) hsuff hwithin

/-- The preferred lock class alone. Let the hypotheses of
`SearchContext.runRequest_ne_noResult_of_further` hold, but for the checks, with `L.both = false`:
the sufficient selection has notes of the preferred lock class alone. If the search of the request
returns a result for an attempt `a`, then `a` has the preferred lock class alone. So its candidate
has no input of the other lock class. -/
theorem both_eq_false_of_further (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (hvalid : sc.layout.ValidEstimate)
    (hL : L ∈ sc.policy.attemptLocks) (hboth : L.both = false) (hx : sc.closures x = .firstStage)
    (hq : sc.queried x = true) {m : ChangeMode} (hdest : changePool m.destination = some x)
    (hns : ¬ m.IsSplit) {s : Selection (v.attemptEligible sc.params.floor (PoolSet.single x) L)}
    (hsuff : Sufficient (sc.attemptContext (.further L x)) s.candidate m)
    (hwithin : sc.limits.WithinLimits sc.layout
      (sc.layout.layout (sc.attemptContext (.further L x)) m s.candidate.counts))
    {a : Attempt} {notes : Pool → List Note} {m' : ChangeMode} {b : TransactionBalance}
    (h : (sc.search lists).outcome = .result a notes m' b) : a.locks.both = false := by
  refine Bool.eq_false_iff.mpr fun ha => ?_
  have hmem := further_mem_attempts_of_sufficient hg hagree hL hx hq hdest hsuff
  have hnone : sc.attemptOutcome lists (.further L x) = .noResult :=
    search_result_preferredLocks h ha hmem hboth
  rcases attemptSearch_result_or_error hg hagree hpass hmem hvalid
    (fun y hy => (PoolSet.single_eq_true_iff x y).mp hy ▸
      notes_ne_nil_of_ruleV3 hg hx hdest hsuff.admissible.v3) hns
    (fun h => absurd ((PoolSet.card_single x).symm ▸ h) (by decide)) hsuff hwithin .empty
    with ⟨_, _, _, hres⟩ | ⟨_, herr⟩
  · exact AttemptOutcome.noConfusion (hnone.symm.trans hres)
  · exact AttemptOutcome.noConfusion (hnone.symm.trans herr)

end SearchContext

end InputSelection
