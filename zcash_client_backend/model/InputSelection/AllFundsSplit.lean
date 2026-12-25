import InputSelection.AllFundsDelivery
import InputSelection.ListWithSplits

/-!
# The split of the change of an all-funds request

The first proposal of an all-funds request is the proposal that the function for the request
returns: `AllFundsRequest.maxSpendable` or `AllFundsRequest.everything`. The wallet can then split
the change of the transaction. This module defines the choice of the split
(`AllFundsRequest.unswept`). The wallet reads one list of change modes for the request, with the
splits that the change strategy lists. It goes through the list in order, up to the change mode of
the request (`AllFundsRequest.modesBefore`). It skips a change mode that is no split in the value
pool of the change, and a split with which the candidate has no balance at its residual
(`AllFundsRequest.deliver?`). It takes the first split that it does not skip. The result is the
unswept proposal: the first proposal, or the same inputs with the change mode and the balance of the
split. Without a list, the unswept proposal is the first proposal. The wallet makes no sweep for an
all-funds request. As for a payment, the unswept proposal is the one before the wallet adds further
inputs.

A request with a split is the request with another residual output
(`AllFundsRequest.splitRequest?`). Its layout, its mode fee and its least residual are those with
the split, and the wallet tests that layout against the same limits.

The module holds these theorems:

* the unswept proposal is the first proposal, and the wallet skips every change mode of the list
  before that of the request; or it is the proposal with the first of these change modes that the
  wallet does not skip (`AllFundsRequest.unswept_cases`). For a request without a change output,
  such as a send-max, it is the first proposal (`AllFundsRequest.unswept_eq_self`);
* a request with a split has the contexts of the request with the residual output at a value
  (`AllFundsRequest.contextWith_of_splitRequest?`), so it meets the preconditions when the request
  does (`AllFundsRequest.meetsPreconditions_of_splitRequest?`);
* the facts of the unswept proposal (`AllFundsRequest.IsUnswept`,
  `AllFundsRequest.unswept_isUnswept`): the inputs of the first proposal; the change mode of the
  request or a split of it; an admissible candidate; and the equation of the two residuals and the
  two mode fees. Its inputs are those of the first proposal, so it has the candidate of that
  proposal (`AllFundsRequest.IsUnswept.candidate_eq`). When the request has no split, the residual
  is at most that of the first proposal (`AllFundsRequest.IsUnswept.residual_le`);
* the values of the change outputs of a split (`AllFundsRequest.changeValues_of_split`);
* in a list with splits, the change mode of the request is the last, and every change mode before it
  is a split of the change mode of the request (`AllFundsRequest.modesBefore_of_listWithSplits`).

No theorem on the unswept proposal has a hypothesis on the list. No definition or theorem of this
module names a particular value pool, a particular input class or a kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-! ## The function -/

/-- The request with the split of a change mode. The argument `q` is the request, and `m` is the
change mode. When `m` is a split in the value pool of the change of `q`, the result is `q` with that
split as its change outputs (`ResidualOutput.withSplit?`). Otherwise it is `none`. -/
def splitRequest? (q : AllFundsRequest) (m : ChangeMode) : Option AllFundsRequest :=
  (q.residualOutput.withSplit? m).map fun out => { q with residualOutput := out }

/-- The change modes of a list before the change mode of the request. The argument `q` is the
request, and `modes` is the list. The result is all of `modes` when the change mode of `q` is not in
it. -/
def modesBefore (q : AllFundsRequest) (modes : List ChangeMode) : List ChangeMode :=
  modes.takeWhile fun m => decide (m ≠ q.mode)

/-- The proposal with the split of a change mode. The argument `q` is the request, `P` is the first
proposal, and `m` is the change mode. The result is `none` when the wallet skips `m`: `m` is no
split in the value pool of the change (`AllFundsRequest.splitRequest?`), or the candidate of `P` has
no balance in the request with the split (`AllFundsRequest.deliver?`). Otherwise the result is the
request with the split, and the proposal of the inputs of `P` with the change mode of that request
and the balance. -/
def splitProposal? (q : AllFundsRequest) (P : Proposal) (m : ChangeMode) :
    Option (AllFundsRequest × Proposal) :=
  (q.splitRequest? m).bind fun u =>
    (u.deliver? P.candidate).map fun b => (u, { P with changeMode := u.mode, balance := b })

/-- The unswept proposal of an all-funds request, with its request. The argument `q` is the request,
`modes?` is the list of change modes with splits that the change strategy lists for the candidate of
`P`, or `none` when storage gives no answer to the wallet, and `P` is the first proposal: the one
that `AllFundsRequest.maxSpendable` or `AllFundsRequest.everything` returns. The result is
`q.splitProposal? P m` for the first change mode `m` of `q.modesBefore modes` for which it is
present. When there is none, and when `modes?` is `none`, the result is `(q, P)`.

The model takes the list as given. The change strategy can compute it from an upper bound on the
change, which is the residual of the first proposal. The wallet reads the list once for a
request. -/
def unswept (q : AllFundsRequest) (modes? : Option (List ChangeMode)) (P : Proposal) :
    AllFundsRequest × Proposal :=
  ((q.modesBefore (modes?.getD [])).findSome? (q.splitProposal? P)).getD (q, P)

variable {q u : AllFundsRequest} {m : ChangeMode} {modes : List ChangeMode}
  {modes? : Option (List ChangeMode)} {P U : Proposal}
  {c : Candidate} {b : TransactionBalance} {r r' : Nat}

/-! ## The choice of the split -/

/-- The choice of the split. One of two statements holds for the change modes of the list before the
change mode of the request. The unswept proposal is the first proposal, and the wallet skips every
one of these change modes. Or these change modes are `pre ++ m :: post`, the wallet skips every
change mode of `pre`, and the unswept proposal is the proposal with the split of `m`. -/
theorem unswept_cases (q : AllFundsRequest) (modes? : Option (List ChangeMode)) (P : Proposal) :
    (q.unswept modes? P = (q, P) ∧
        ∀ m ∈ q.modesBefore (modes?.getD []), q.splitProposal? P m = none) ∨
      ∃ pre m post, q.modesBefore (modes?.getD []) = pre ++ m :: post ∧
        (∀ m' ∈ pre, q.splitProposal? P m' = none) ∧
        q.splitProposal? P m = some (q.unswept modes? P) := by
  unfold unswept
  cases h : (q.modesBefore (modes?.getD [])).findSome? (q.splitProposal? P) with
  | none => exact Or.inl ⟨rfl, List.findSome?_eq_none_iff.mp h⟩
  | some r =>
    obtain ⟨pre, m, post, hl, hm, hpre⟩ := List.findSome?_eq_some_iff.mp h
    exact Or.inr ⟨pre, m, post, hl, hpre, hm⟩

/-- When a split gives a proposal. The function `AllFundsRequest.splitProposal?` returns the request
`u` and the proposal `U` exactly when `u` is the request with the split of `m`, the candidate of `P`
has a balance `b` in `u` at its residual, and `U` is `P` with the change mode of `u` and the balance
`b`. -/
theorem splitProposal?_eq_some_iff :
    q.splitProposal? P m = some (u, U) ↔ q.splitRequest? m = some u ∧
      ∃ b, u.deliver? P.candidate = some b ∧
        U = { P with changeMode := u.mode, balance := b } := by
  unfold splitProposal?
  rw [Option.bind_eq_some_iff]
  constructor
  · intro ⟨u', hu, h⟩
    obtain ⟨b, hb, heq⟩ := Option.map_eq_some_iff.mp h
    cases heq
    exact ⟨hu, b, hb, rfl⟩
  · intro ⟨hu, b, hb, hU⟩
    exact ⟨u, hu, by rw [hb, hU]; rfl⟩

/-- For a request without a change output, the unswept proposal is the first proposal. The
hypothesis holds for a send-max and for a coinbase shielding. -/
theorem unswept_eq_self (h : ¬ q.mode.HasChangeOutput) (modes? : Option (List ChangeMode))
    (P : Proposal) : q.unswept modes? P = (q, P) := by
  rcases q.unswept_cases modes? P with ⟨heq, _⟩ | ⟨_, m, _, _, _, hm⟩
  · exact heq
  · obtain ⟨hu, _⟩ := splitProposal?_eq_some_iff.mp hm
    unfold splitRequest? at hu
    rw [ResidualOutput.withSplit?_eq_none h m] at hu
    nomatch hu

/-! ## A request with a split -/

/-- The request with the split of `m` is `q` with another residual output, whose change mode is `m`.
The change mode `m` is a split, and is the change mode of `q` apart from the splits. -/
theorem of_splitRequest?_eq_some (h : q.splitRequest? m = some u) :
    u = { q with residualOutput := u.residualOutput } ∧ m.IsSplit ∧ u.mode = m ∧
      m.withoutSplit = q.mode.withoutSplit := by
  obtain ⟨out, hout, rfl⟩ := Option.map_eq_some_iff.mp h
  obtain ⟨hsplit, hmode, hwithout, _⟩ := ResidualOutput.of_withSplit?_eq_some hout
  exact ⟨rfl, hsplit, hmode, hwithout⟩

/-- A request with a split has the fixed contexts of the request without it, with the residual
output at any value `r`. -/
theorem contextWith_of_splitRequest? (h : q.splitRequest? m = some u) (r : Nat) :
    u.contextWith r = q.contextWith r := by
  obtain ⟨out, hout, rfl⟩ := Option.map_eq_some_iff.mp h
  obtain ⟨_, hmode, hwithout, hpayouts⟩ := ResidualOutput.of_withSplit?_eq_some hout
  unfold contextWith
  dsimp only
  rw [hpayouts, hmode, hwithout]

/-- A request with a split meets the preconditions when the request without it does. -/
theorem meetsPreconditions_of_splitRequest? (h : q.splitRequest? m = some u)
    (hpre : q.MeetsPreconditions) : u.MeetsPreconditions := by
  unfold MeetsPreconditions rules
  rw [contextWith_of_splitRequest? h]
  exact hpre

/-- The mode fee with a split is at least the mode fee without it. The request `u` has the split of
`m`, and the request `q` has no split. -/
theorem modeFee_le_of_splitRequest? (h : q.splitRequest? m = some u) (hone : ¬ q.mode.IsSplit)
    (counts : SpendCounts) : q.modeFee counts ≤ u.modeFee counts := by
  obtain ⟨hu, _, hmode, hwithout⟩ := of_splitRequest?_eq_some h
  have hle := LayoutContext.modeFeeUnder_withoutSplit_le u.context.layout u.context.feeRule
    (u.rules 0) u.mode counts
  rw [hmode, hwithout, ChangeMode.withoutSplit_eq_self hone] at hle
  unfold modeFee residualContext ResidualContext.modeFee
  rw [hmode]
  refine Nat.le_trans (Nat.le_of_eq ?_) hle
  unfold rules
  rw [contextWith_of_splitRequest? h, hu]

/-- The residual plus the mode fee of a candidate is the same with a split and without it. -/
theorem residualOf_add_modeFee_of_splitRequest? (h : q.splitRequest? m = some u)
    (c : Candidate) :
    u.residualOf c + u.modeFee c.counts = q.residualOf c + q.modeFee c.counts := by
  have hpay : u.context.payouts.total = q.context.payouts.total := by
    rw [(of_splitRequest?_eq_some h).1]
  rw [residualOf_eq_sub, residualOf_eq_sub, hpay]
  omega

/-! ## The facts of the unswept proposal -/

/-- The facts of the unswept proposal. The argument `q` is the request, `u` is the request of the
unswept proposal, `P` is the first proposal, `U` is the unswept proposal, `r` is the residual of
`P`, and `r'` is the residual of `U`. The structure does not say where the change mode of `u` comes
from. When the wallet takes a split, it is the first change mode of the list that the wallet does
not skip. Otherwise the wallet skips every change mode of the list before that of the request, and
the list need not have the change mode of `u` (`AllFundsRequest.unswept_cases`). -/
structure IsUnswept (q u : AllFundsRequest) (P U : Proposal) (r r' : Nat) : Prop
    extends u.ProposalDelivers U r' where
  /-- The request of the unswept proposal is the request, or the request with a split. -/
  request : u = q ∨ ∃ m, q.splitRequest? m = some u
  /-- The attempt is that of the first proposal. -/
  attempt_eq : U.attempt = P.attempt
  /-- The notes are those of the first proposal. -/
  notes_eq : U.notes = P.notes
  /-- The residual plus the mode fee is that of the first proposal. -/
  residual_add : r' + u.modeFee P.candidate.counts = r + q.modeFee P.candidate.counts

/-- The unswept proposal has its facts.

Hypotheses: the proposal `P` delivers the residual `r` in the request
(`AllFundsRequest.ProposalDelivers`), as every proposal that answers the request does
(`AllFundsRequest.IsAnswer`); and the unswept proposal is `U`, with the request `u`.

Conclusion: the facts of the unswept proposal hold for some residual `r'`. -/
theorem unswept_isUnswept (hP : q.ProposalDelivers P r) (h : q.unswept modes? P = (u, U)) :
    ∃ r', q.IsUnswept u P U r r' := by
  rcases q.unswept_cases modes? P with ⟨heq, _⟩ | ⟨_, m, _, _, _, hm⟩
  · cases heq.symm.trans h
    exact ⟨r,
      { toProposalDelivers := hP
        request := Or.inl rfl
        attempt_eq := rfl
        notes_eq := rfl
        residual_add := rfl }⟩
  · rw [h] at hm
    obtain ⟨hu, b, hb, rfl⟩ := splitProposal?_eq_some_iff.mp hm
    obtain ⟨r', hadm, hcall⟩ := deliver?_eq_some_iff.mp hb
    refine ⟨r',
      { request := Or.inr ⟨m, hu⟩
        attempt_eq := rfl
        notes_eq := rfl
        changeMode_eq := rfl
        balance_eq := hcall
        admissible := hadm
        residual_add := ?_ }⟩
    have hsum := residualOf_add_modeFee_of_splitRequest? hu P.candidate
    rw [hadm.residualOf_eq.1, hP.admissible.residualOf_eq.1] at hsum
    omega

/-- The unswept proposal has the candidate of the first proposal. -/
theorem IsUnswept.candidate_eq (h : q.IsUnswept u P U r r') : U.candidate = P.candidate := by
  unfold Proposal.candidate
  rw [h.notes_eq, h.attempt_eq]

/-- The residual of the unswept proposal is at most that of the first proposal, for a request
without a split. The difference is the increase of the mode fee, which can be 0. -/
theorem IsUnswept.residual_le (h : q.IsUnswept u P U r r') (hone : ¬ q.mode.IsSplit) :
    r' ≤ r := by
  have hsum := h.residual_add
  rcases h.request with rfl | ⟨m, hu⟩
  · omega
  · have hfee := modeFee_le_of_splitRequest? hu hone P.candidate.counts
    omega

/-- The values of the change outputs of a split.

Hypotheses: the change mode of the request `u` is the split `s` in the value pool `x`; `r` is the
residual of the candidate `c`; and the balance call for `c` with the residual output at `r` returns
the balance `b`.

Conclusion: the residual `r` is at least the sum of the least values of `s`; the change values of
`b` are the least values with the rest of `r` divided by the division of the settings; and each
change value is at least the least value at the same position. For an admissible candidate, the
change values sum to `r` (`AllFundsRequest.AdmissibleAt.of_balanceCall_eq_ok`). The theorem says
nothing about the policy dust threshold: a least value of a split can be less than it. -/
theorem changeValues_of_split {x : Pool} {s : Split} (hmode : u.mode = .shielded x (.split s))
    (hr : u.residualOf c = r)
    (hb : c.balanceCall u.context.layout u.context.feeRule (u.rules r) u.mode = .ok b) :
    s.leastValues.sum ≤ r ∧
      b.changeValues.map Zatoshis.val =
        u.context.settings.splitDivision.divide s.leastValues (r - s.leastValues.sum) ∧
      ListNat.PointwiseLe s.leastValues (b.changeValues.map Zatoshis.val) := by
  have hv1 := applyRuleV1_of_balanceCall_eq_ok hr hb
  have hmode' : u.residualOutput.changeMode = .shielded x (.split s) := hmode
  rw [ResidualOutput.changeValue_of_hasChangeOutput (by rw [hmode']; trivial), hmode'] at hv1
  obtain ⟨hle, hvalues⟩ := ruleV1_split_changeValues hv1
  exact ⟨hle, hvalues, ruleV1_split_pointwiseLe hv1⟩

/-! ## A list with splits -/

/-- The part of a list with splits before the change mode of the request.

Hypothesis: `modes` is a list with splits for the list that has the change mode of the request alone
(`ListWithSplits`). So the change mode of the request is not a split.

Conclusion: `modes` is `q.modesBefore modes` followed by the change mode of the request, and for
each change mode `m` of `q.modesBefore modes` there is a request with the split of `m`. So the
wallet skips `m` only when the candidate has no balance in that request. -/
theorem modesBefore_of_listWithSplits (h : ListWithSplits [q.mode] modes) :
    modes = q.modesBefore modes ++ [q.mode] ∧
      ∀ m ∈ q.modesBefore modes, ∃ u, q.splitRequest? m = some u ∧ u.mode = m := by
  obtain ⟨pre, post, hl, hpre, hq, hpost⟩ := List.filter_eq_cons_iff.mp h.baseModes
  have hone : ¬ q.mode.IsSplit := of_decide_eq_true hq
  have hsplit : ∀ m ∈ pre, m.IsSplit := fun m hm =>
    Decidable.byContradiction fun hns => hpre m hm (decide_eq_true hns)
  have hnil : post = [] := by
    have hdesc := SplitsDescend.of_append (hl ▸ h.splitsDescend)
    cases post with
    | nil => rfl
    | cons m _ =>
      have hall := List.filter_eq_nil_iff.mp hpost
      have hm : m.IsSplit := Decidable.byContradiction fun hns =>
        hall m List.mem_cons_self (decide_eq_true hns)
      exact absurd (decide_eq_true m.not_isSplit_withoutSplit)
        (hall _ (List.mem_cons_of_mem m (hdesc.2.withoutSplit_mem hm)))
  have hpass : ∀ m ∈ pre, decide (m ≠ q.mode) = true := fun m hm =>
    decide_eq_true fun heq => hone (heq ▸ hsplit m hm)
  have hbefore : q.modesBefore modes = pre := by
    unfold modesBefore
    rw [hl, List.takeWhile_append_of_pos hpass,
      List.takeWhile_cons_of_neg (by rw [decide_eq_true_iff]; exact fun hne => hne rfl),
      List.append_nil]
  rw [hbefore]
  refine ⟨by rw [hl, hnil], fun m hm => ?_⟩
  have hbase := h.withoutSplit_mem_base (hl ▸ List.mem_append_left _ hm)
  obtain ⟨out, hout, hmode⟩ := ResidualOutput.exists_withSplit?_eq_some
    (out := q.residualOutput) (hsplit m hm)
    ((List.mem_singleton.mp hbase).trans (ChangeMode.withoutSplit_eq_self hone).symm)
  exact ⟨{ q with residualOutput := out }, by rw [splitRequest?, hout]; rfl, hmode⟩

end AllFundsRequest

end InputSelection
