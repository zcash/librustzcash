import InputSelection.ChangeStrategyFacts
import InputSelection.TransparentProposal

/-!
# The transparent outputs of a transaction

This module holds theorems about the transparent outputs of a transaction.

* The transparent outputs of a proposal (`SearchContext.proposalTransparentOutputs`) are those that
  the request fixes and the transparent change output. They are the transparent outputs of the
  layout of the proposal (`SearchContext.map_size_proposalTransparentOutputs`), and each is worth at
  least its relay dust threshold (`SearchContext.proposeRequest_transparentOutputs`). For a ZIP 320
  payment, the transaction is the first of the two.
* A transaction that spends a coinbase output has no transparent output, when the class of the
  coinbase output is a source class of the request, and rule V3 holds for the list of a change
  strategy (`SearchContext.outputSizes_eq_nil_of_coinbase`). The theorem is about a candidate of any
  input classes. So a proposal of a request that spends a coinbase output has no transparent output
  (`SearchContext.proposeRequest_outputSizes_of_coinbase`), also when the coinbase output is a free
  input. A transparent change output of a proposal that spends a post-quantum output is itself a
  post-quantum output (`SearchContext.proposeRequest_isPostQuantum_change`). With a change strategy
  whose policy is `shieldChange`, no proposal has transparent change
  (`SearchContext.proposeRequest_transparentOutputSizes_of_shieldChange`). With the policy
  `requireTransparentChange`, no proposal spends a coinbase output
  (`SearchContext.proposeRequest_coinbase_eq_false_of_requireTransparentChange`), and no proposal
  has shielded change (`SearchContext.proposeRequest_changePool_of_requireTransparentChange`). With
  that policy and without a change memo, the list of every attempt has the transparent change output
  that the account has (`SearchContext.transparent_mem_listedModes_of_requireTransparentChange`).
  With the policy `transparentChangeAllowed`, a proposal has transparent change only when the change
  strategy has no shielded change for it
  (`SearchContext.proposeRequest_shieldedChange_of_transparentChangeAllowed`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode)}
  {sweep? : Option SweepPlan}

/-! ## The transparent outputs of a proposal -/

/-- The transparent outputs of the transaction of a proposal, each with its value and its size. The
argument `sc` is the fixed context, and `P` is the proposal. The result is the outputs that the
request fixes (`sc.payouts.transparentOutputs`), and then the transparent change output of `P`, with
the size in its change mode and the value in its balance. With shielded change and without a change
output, the result has the outputs that the request fixes alone. -/
def proposalTransparentOutputs (sc : SearchContext) (P : Proposal) : List TransparentOutput :=
  sc.payouts.transparentOutputs ++
    (P.changeMode.transparentOutputSizes.zip P.balance.changeValues).map fun p =>
      { value := p.2.val, size := p.1 }

/-- The transparent outputs of a proposal are the transparent outputs of its layout. Let the lists
agree with the view `v`, and let the function for the proposal of a request return the result `P`.
Then the sizes of `sc.proposalTransparentOutputs P` are the sizes of the transparent outputs of the
layout of `P`, in the same order. -/
theorem map_size_proposalTransparentOutputs (hagree : lists.AgreesWith v sc.params) {P : Proposal}
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    (sc.proposalTransparentOutputs P).map TransparentOutput.size =
      (sc.layout.layout (sc.attemptContext P.attempt) P.changeMode
        P.candidate.counts).transparent.outputSizes := by
  rw [LayoutContext.layout_transparent_outputSizes, proposalTransparentOutputs, List.map_append,
    List.map_map]
  refine congrArg (sc.payouts.transparentOutputSizes ++ ·) ?_
  rcases P.changeMode.transparentOutputSizes_cases with hm | ⟨o, ho, hm⟩
  · rw [hm]
    rfl
  · obtain ⟨⟨value, hvalues, _⟩, _⟩ := proposeRequest_transparentChange hagree h ho
    rw [hm, hvalues]
    rfl

/-- No proposal has a transparent output below its relay dust threshold.

Hypotheses: the lists agree with the view `v`, and the function for the proposal of a request
returns the result `P`.

Conclusion: every transparent output of the transaction of `P`, a payout or transparent change, is
worth at least the relay dust threshold of its size. The theorem holds for every dust action, with
and without a sweep. For a ZIP 320 payment, the transaction is the first of the two. -/
theorem proposeRequest_transparentOutputs (hagree : lists.AgreesWith v sc.params) {P : Proposal}
    (h : sc.proposeRequest lists splitsOf sweep? = .ok (.result P)) :
    ∀ o ∈ sc.proposalTransparentOutputs P, relayDustThreshold o.size ≤ o.value := by
  intro o ho
  rcases List.mem_append.mp ho with ho | ho
  · obtain ⟨_, hreport, _⟩ := (proposeRequest_eq_result_iff ..).mp h
    obtain ⟨_, hrun, _⟩ := (runRequestReport_eq_result_iff ..).mp hreport
    exact ((runRequest_eq_ok_iff ..).mp hrun).1.payoutsAboveRelayDust o ho
  · obtain ⟨p, hp, rfl⟩ := List.mem_map.mp ho
    rcases P.changeMode.transparentOutputSizes_cases with hm | ⟨t, ht, hm⟩
    · rw [hm] at hp
      nomatch hp
    · obtain ⟨⟨value, hvalues, hle⟩, _⟩ := proposeRequest_transparentChange hagree h ht
      rw [hm, hvalues] at hp
      rw [List.mem_singleton.mp hp]
      exact hle

/-! ## A transaction that spends a coinbase output -/

/-- A transaction that spends a coinbase output has no transparent output.

Hypotheses: the transparent input class `t` has coinbase outputs and is a source class of the
request of `sc.withStrategy s` (`SearchContext.isSourceClass`); the candidate `c` has an input of
`t`; and rule V3 holds for `c` in the change mode `m`, for the lists of the change strategy `s` and
an attempt of the kind `k`.

Conclusion: the layout of the transaction, for every layout context `lctx`, has no transparent
output, neither a payout nor transparent change. The change mode `m` can be a split.

The candidate `c` can have inputs of any input classes. -/
theorem outputSizes_eq_nil_of_coinbase {s : ChangeStrategy} {k : AttemptKind} {c : Candidate}
    {m : ChangeMode} {t : TransparentClass}
    (hcoinbase : t.coinbase = true) (hsource : (sc.withStrategy s).isSourceClass t = true)
    (ht : 0 < c.counts (.transparent t))
    (hv3 : RuleV3 ((sc.withStrategy s).ruleContext k) c m) (lctx : LayoutContext) :
    (lctx.layout ((sc.withStrategy s).ruleContext k) m c.counts).transparent.outputSizes = [] := by
  have hpay : sc.payouts.transparentOutputs = [] :=
    ((((sc.withStrategy s).isSourceClass_eq_true_iff t).mp hsource).2 hcoinbase).1
  have hsummary : c.sourceSummary.coinbase = true := decide_eq_true ⟨.transparent t, ht, hcoinbase⟩
  have hm := ChangeStrategy.transparentOutputSizes_of_mem_modes (s := s) (.inr (.inl hsummary)) hv3
  rw [ChangeMode.transparentOutputSizes_withoutSplit] at hm
  rw [LayoutContext.layout_transparent_outputSizes, hm, List.append_nil]
  show sc.payouts.transparentOutputs.map TransparentOutput.size = []
  rw [hpay]
  rfl

/-- A proposal that spends a coinbase output has no transparent output.

Hypotheses: the lists agree with the view `v`; the function for the proposal of a request returns
the result `P` for the change modes of the change strategy `s`; and `o` is an output of `P` in a
class of coinbase outputs.

Conclusion: the layout of the transaction of `P` has no transparent output, neither a transparent
payment, nor the ephemeral output, nor transparent change.

The coinbase status of `o` is the one that the wallet has for the output. The output `o` can be an
output of the attempt of the result or a free input. The theorem holds for every set of outputs that
contains `o`, for every function `splitsOf`, and with and without a sweep. -/
theorem proposeRequest_outputSizes_of_coinbase {s : ChangeStrategy} {P : Proposal}
    (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (h : (sc.withStrategy s).proposeRequest lists splitsOf sweep? = .ok (.result P))
    {o : SpendableOutput} (ho : o ∈ P.attempt.outputs) (hcoinbase : o.cls.coinbase = true) :
    (sc.layout.layout ((sc.withStrategy s).attemptContext P.attempt) P.changeMode
      P.candidate.counts).transparent.outputSizes = [] := by
  obtain ⟨_, _, _, ha, _, houtputs⟩ := proposeRequest_tested hagree h
  exact outputSizes_eq_nil_of_coinbase (sc := sc) hcoinbase
    (isSourceClass_of_extendsOutputs ha houtputs o ho)
    ((SpendableOutput.countIn_pos_iff _ _).mpr ⟨o, ho, rfl⟩)
    (proposeRequest_ruleV3 hagree h) sc.layout

/-- With the policy `shieldChange`, no proposal has transparent change.

Hypotheses: the lists agree with the view `v`; the function for the proposal of a request returns
the result `P` for the change modes of the change strategy `s`; and the policy of `s` is
`shieldChange`.

Conclusion: the change mode of `P` has no transparent change output. So the transparent outputs of
the transaction are those that the request fixes. The theorem holds for every `splitsOf`, and with
and without a sweep. -/
theorem proposeRequest_transparentOutputSizes_of_shieldChange {s : ChangeStrategy} {P : Proposal}
    (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (h : (sc.withStrategy s).proposeRequest lists splitsOf sweep? = .ok (.result P))
    (hp : s.policy = .shieldChange) : P.changeMode.transparentOutputSizes = [] := by
  have hm := ChangeStrategy.transparentOutputSizes_of_mem_modes (s := s) (.inr (.inr hp))
    (proposeRequest_ruleV3 hagree h)
  rwa [ChangeMode.transparentOutputSizes_withoutSplit] at hm

/-- With the policy `requireTransparentChange`, no proposal has shielded change.

Hypotheses: the lists agree with the view `v`; the function for the proposal of a request returns
the result `P` for the change modes of the change strategy `s`; and the policy of `s` is
`requireTransparentChange`.

Conclusion: the change of `P` goes to no value pool. So `P` has a transparent change output or no
change output. The theorem holds for every `splitsOf`, and with and without a sweep. -/
theorem proposeRequest_changePool_of_requireTransparentChange {s : ChangeStrategy} {P : Proposal}
    (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (h : (sc.withStrategy s).proposeRequest lists splitsOf sweep? = .ok (.result P))
    (hp : s.policy = .requireTransparentChange) : changePool P.changeMode.destination = none := by
  cases hc : changePool P.changeMode.destination with
  | none => rfl
  | some x =>
    obtain ⟨_, hm, hx⟩ := ruleV3_listed (proposeRequest_ruleV3 hagree h) hc
    rw [ChangeStrategy.changePool_eq_none_of_mem_modes hp hm] at hx
    nomatch hx

/-- With the policy `requireTransparentChange`, no proposal spends a coinbase output.

Hypotheses: the lists agree with the view `v`; the function for the proposal of a request returns
the result `P` for the change modes of the change strategy `s`; and the policy of `s` is
`requireTransparentChange`.

Conclusion: no transparent output that `P` spends has a class with coinbase outputs, neither an
output of the attempt of the result nor a free input. The coinbase status is the one that the wallet
has for the output. The theorem holds for every `splitsOf`, and with and without a sweep. -/
theorem proposeRequest_coinbase_eq_false_of_requireTransparentChange {s : ChangeStrategy}
    {P : Proposal} (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (h : (sc.withStrategy s).proposeRequest lists splitsOf sweep? = .ok (.result P))
    (hp : s.policy = .requireTransparentChange) :
    ∀ o ∈ P.attempt.outputs, o.cls.coinbase = false := fun o ho =>
  Bool.eq_false_iff.mpr fun hc =>
    Bool.eq_false_iff.mp (isSourceClass_eq_false_of_requireTransparentChange sc hp hc)
      ((proposeRequest_transparentInputs hagree h).2.2 o ho)

/-- With the policy `requireTransparentChange` and without a change memo, the list of every attempt
has the transparent change output that the account has for it.

Hypotheses: the policy of the change strategy `s` is `requireTransparentChange`; the caller gave no
change memo; `a` is an attempt of the list for `sc.withStrategy s`; and the account has the
transparent change output `o` for the source summary of `a` (`ChangeStrategy.transparentChange?`).

Conclusion: the change strategy lists the change mode with `o` for `a`. -/
theorem transparent_mem_listedModes_of_requireTransparentChange {s : ChangeStrategy} {a : Attempt}
    (hp : s.policy = .requireTransparentChange) (hmemo : sc.settings.hasMemo = false)
    (ha : a ∈ (sc.withStrategy s).attempts lists) {o : TransparentChange}
    (ho : s.transparentChange? a.sourceSummary = some o) :
    .transparent o ∈ (sc.withStrategy s).listedModes a.kind a.sourceSummary := by
  have hcoinbase : a.sourceSummary.coinbase = false := List.any_eq_false.mpr fun o ho hc =>
    Bool.eq_false_iff.mp (isSourceClass_eq_false_of_requireTransparentChange sc hp hc)
      (isSourceClass_of_mem_attempts ha o ho)
  refine mem_baseListOf_iff.mpr (.inr ⟨.transparent o, ?_, rfl⟩)
  rw [ChangeStrategy.changeOutputs_of_requireTransparentChange hp]
  exact ChangeStrategy.mem_transparentChange_iff.mpr ⟨hcoinbase, hmemo, o, ho, rfl⟩

/-- With the policy `transparentChangeAllowed`, a proposal has transparent change only when the
change strategy has no shielded change for it.

Hypotheses: the lists agree with the view `v`; the function for the proposal of a request returns
the result `P` for the change modes of the change strategy `s`; the policy of `s` is
`transparentChangeAllowed`; and the change mode of `P` is the transparent change output `t`.

Conclusion: the shielded change of `s` is empty, for the kind of the attempt of `P` and the source
summary of the candidate of `P`. Another attempt of the same request can have shielded change. The
theorem holds for every `splitsOf`, and with and without a sweep. -/
theorem proposeRequest_shieldedChange_of_transparentChangeAllowed {s : ChangeStrategy}
    {P : Proposal} (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (h : (sc.withStrategy s).proposeRequest lists splitsOf sweep? = .ok (.result P))
    (hp : s.policy = .transparentChangeAllowed) {t : TransparentChange}
    (ht : P.changeMode = .transparent t) :
    s.shieldedChange sc.closures sc.canReceiveChange P.attempt.kind P.candidate.sourceSummary =
      [] := by
  have hv3 := proposeRequest_ruleV3 hagree h
  rw [ht] at hv3
  exact ChangeStrategy.shieldedChange_eq_nil_of_mem_modes hp hv3

/-- Transparent change beside a post-quantum input is a post-quantum output.

Hypotheses: the lists agree with the view `v`; the function for the proposal of a request returns
the result `P` for the change modes of the change strategy `s`; `P` spends an output `o` in a class
of post-quantum outputs; and the change mode of `P` is the transparent change output `t`.

Conclusion: `t` is a post-quantum output. The output `o` can be an output of the attempt of the
result or a free input. The theorem holds for every `splitsOf`, and with and without a sweep. -/
theorem proposeRequest_isPostQuantum_change {s : ChangeStrategy} {P : Proposal}
    (hagree : lists.AgreesWith v (sc.withStrategy s).params)
    (h : (sc.withStrategy s).proposeRequest lists splitsOf sweep? = .ok (.result P))
    {o : SpendableOutput} (ho : o ∈ P.attempt.outputs)
    (hpq : (InputClass.transparent o.cls).isPostQuantum = true) {t : TransparentChange}
    (ht : P.changeMode = .transparent t) : t.IsPostQuantum := by
  have hv3 := proposeRequest_ruleV3 hagree h
  rw [ht] at hv3
  exact ChangeStrategy.isPostQuantum_of_mem_modes (s := s) (decide_eq_true
    ⟨.transparent o.cls, (SpendableOutput.countIn_pos_iff _ _).mpr ⟨o, ho, rfl⟩, hpq⟩) hv3

end SearchContext

end InputSelection
