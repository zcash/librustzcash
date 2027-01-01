import InputSelection.UnsweptProposal
import InputSelection.ProposalFacts

/-!
# Soundness of the unswept proposal

This module holds the theorems that the unswept proposal of a result is a sound proposal
(`SearchContext.ProposalSound` of the module `RunResults`) for the list of change modes over which
the wallet chooses its change mode. The facts of a sound proposal that follow from the structure
alone are in the module `ProposalFacts`.

* For lists that agree with the view, the unswept proposal of a result is sound, for the list with
  splits when storage gives the answer and for the list of the attempt otherwise
  (`SearchContext.runRequest_unsweptProposal_sound`).
* For lists that agree with the view, the facts of the fee hold for the unswept proposal of a result
  (`SearchContext.runRequest_unsweptProposal_fee`). Under the guarantees and for such lists, the
  facts of the closure states (`SearchContext.ClosureRuleFacts` of the module `RequestSound`) hold
  for it (`SearchContext.runRequest_unsweptProposal_closureRules`), and its layout has no bundle in
  a value pool that is not usable
  (`SearchContext.runRequest_unsweptProposal_noBundle_of_notUsable`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt}

/-! ## The unswept proposal of a result is sound -/

/-- Soundness of the unswept proposal.

Hypotheses: the lists agree with the view; the function for a request returns the value `r` of a
search; the outcome of `r` is `.result a notes m b`; and the unswept proposal for `modes?` is
`.passes m' b'`.

Conclusion: the checks of the request pass; the lists pass the test of the range; `a` is an attempt
of the list; the proposal is sound (`SearchContext.ProposalSound`) for the list
`modes?.getD (sc.listedModes a.kind a.sourceSummary)`: the list with splits when storage gives the
answer, and the list of the attempt otherwise; and `notes` holds a note in each source value pool of
`a`. The theorem has no hypothesis on the list with splits. -/
theorem runRequest_unsweptProposal_sound {r : SearchRun} {notes : Pool → List Note}
    {m m' : ChangeMode} {b b' : TransactionBalance} {modes? : Option (List ChangeMode)}
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b)
    (hp : sc.unsweptProposal a notes m b modes? = .passes m' b') :
    sc.PassesChecks ∧ sc.passesRange lists = true ∧ a ∈ sc.attempts lists ∧
      sc.ProposalSound v a (modes?.getD (sc.listedModes a.kind a.sourceSummary)) notes m' b' ∧
      ∀ y, a.sources y = true → notes y ≠ [] := by
  obtain ⟨hc, hpass, ha, hsound, hnote⟩ := runRequest_result_sound hagree h hr
  refine ⟨hc, hpass, ha, ?_, hnote⟩
  cases modes? with
  | none =>
    obtain ⟨hm, hb⟩ := EvaluationOutcome.passes.inj hp
    rw [← hm, ← hb]
    exact hsound
  | some modes =>
    obtain ⟨pre, post, hl, _, hlim, hb, _⟩ := chooseChangeMode_passes_facts hp
    have hmem : m' ∈ modes := by
      rw [hl]
      exact List.mem_append_right pre List.mem_cons_self
    exact ProposalSound.of_balanceCall hsound.selection hsound.sources hmem hlim hb

/-- The closure rules for the unswept proposal. Under the hypotheses of
`SearchContext.runRequest_unsweptProposal_sound`, and with the guarantees of the fixed context, the
facts of the closure states `sc.ClosureRuleFacts a (Candidate.ofNotes notes a.outputs) m' b'` hold.
-/
theorem runRequest_unsweptProposal_closureRules {r : SearchRun} {notes : Pool → List Note}
    {m m' : ChangeMode} {b b' : TransactionBalance} {modes? : Option (List ChangeMode)}
    (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b)
    (hp : sc.unsweptProposal a notes m b modes? = .passes m' b') :
    sc.ClosureRuleFacts a (Candidate.ofNotes notes a.outputs) m' b' := by
  obtain ⟨_, _, ha, hs, _⟩ := runRequest_unsweptProposal_sound hagree h hr hp
  exact hs.closureRules hg ha

/-- No bundle in a value pool that is not usable, for the unswept proposal. Under the hypotheses of
`SearchContext.runRequest_unsweptProposal_sound`, and with the guarantees of the fixed context, for
every value pool `x` that is not usable, the bundle of `x` in the layout
`sc.layout.layout (sc.attemptContext a) m' (Candidate.ofNotes notes a.outputs).counts` is
`BundleLayout.empty`. -/
theorem runRequest_unsweptProposal_noBundle_of_notUsable {r : SearchRun}
    {notes : Pool → List Note} {m m' : ChangeMode} {b b' : TransactionBalance}
    {modes? : Option (List ChangeMode)} (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b)
    (hp : sc.unsweptProposal a notes m b modes? = .passes m' b') :
    ∀ x, sc.usable x = false →
      (sc.layout.layout (sc.attemptContext a) m'
        (Candidate.ofNotes notes a.outputs).counts).shielded x =
        BundleLayout.empty := by
  obtain ⟨hc, _, ha, hs, _⟩ := runRequest_unsweptProposal_sound hagree h hr hp
  exact hs.noBundle_of_notUsable hg hc.requiredBundlesUsable ha

/-- The fee of the unswept proposal. Under the hypotheses of
`SearchContext.runRequest_unsweptProposal_sound`, the facts of the fee
`sc.FeeFacts a (Candidate.ofNotes notes a.outputs) m' b'` hold. -/
theorem runRequest_unsweptProposal_fee {r : SearchRun} {notes : Pool → List Note}
    {m m' : ChangeMode} {b b' : TransactionBalance} {modes? : Option (List ChangeMode)}
    (hagree : lists.AgreesWith v sc.params) (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b)
    (hp : sc.unsweptProposal a notes m b modes? = .passes m' b') :
    sc.FeeFacts a (Candidate.ofNotes notes a.outputs) m' b' := by
  obtain ⟨_, _, _, hs, _⟩ := runRequest_unsweptProposal_sound hagree h hr hp
  exact hs.fee

end SearchContext

end InputSelection
