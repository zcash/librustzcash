import InputSelection.ReportEntries
import InputSelection.ListPerm

/-!
# The reason "insufficient funds"

This module holds the theorems about a report with the reason "insufficient funds", and the
theorem that the report is exact.

* Rule V0 holds with more notes: with notes worth at least the floor added in value pools that
  already hold a note, rule V0 still holds (`ruleV0_ofNotes_update_append`,
  `ruleV0_ofNotes_append`). So, for a selection of eligible notes with a note in each source value
  pool of the attempt, if rule V0 holds for the selection, rule V0 holds for the candidate of all
  eligible notes (`Selection.ruleV0_allNotes`).
* Exactness: an entry whose result is the error `ModeError.valueTooLow` excludes every selection of
  eligible notes of its attempt, with a note in each source value pool, that passes rule V0 in its
  change mode or in a split in the same value pool (`SearchContext.not_ruleV0_of_valueTooLow`).
* The report: when the function for a request with its report returns "insufficient funds", either
  the wallet made no all-notes call, the report holds the sum 0 and the required amount of the case
  without a pair, and under the guarantees the report has no attempt; or every entry has the error
  `ModeError.valueTooLow`, and the report holds the sum of the input totals and the required amount
  of the first entry with the least excess of the required amount over the sum. In both cases no
  selection of eligible notes of an attempt of the report, with a note in each source value pool,
  passes rule V0 in a listed change mode that is not a split (`SearchContext.FundsReportFacts`,
  `SearchContext.runRequestReport_insufficientFunds_facts`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Rule V0 holds with more notes -/

/-- Rule V0 with more notes in one value pool. Let `ctx` have the mode fee under `rule`. Let `notes`
hold a list of notes for each value pool, let `x` be a value pool, and let `l` and `extra` be lists
of notes. Let `outputs` be a list of transparent outputs, which both candidates hold. Let every note
of `extra` be worth at least `rule.floor`, and let `l` hold a note when `extra` holds one. If rule
V0 holds in `m` for the candidate of `notes` with `l` in `x`, then rule V0 holds in `m` for the
candidate of `notes` with `l ++ extra` in `x`. -/
theorem ruleV0_ofNotes_update_append {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {m : ChangeMode} (hfee : ctx.HasModeFee lctx rule) {notes : Pool → List Note} {x : Pool}
    {outputs : List SpendableOutput} :
    ∀ {l extra : List Note}, (extra ≠ [] → l ≠ []) → (∀ n ∈ extra, rule.floor ≤ n.value) →
      RuleV0 ctx (Candidate.ofNotes (Fun.update notes x l) outputs) m →
      RuleV0 ctx (Candidate.ofNotes (Fun.update notes x (l ++ extra)) outputs) m
  | l, [], _, _, hv0 => by
    rw [List.append_nil]
    exact hv0
  | l, n :: rest, hne, hval, hv0 => by
    have hl : l ≠ [] := hne (List.cons_ne_nil n rest)
    have hpos : 0 < (Candidate.ofNotes (Fun.update notes x l) outputs).counts (.notes x) := by
      rw [Candidate.ofNotes_counts, Fun.update_self]
      exact List.length_pos_iff.mpr hl
    have hv0' := ruleV0_of_addInput hfee
      (Candidate.addsNote_ofNotes_update_append notes outputs x l n) (fun _ => hpos)
        (hval n List.mem_cons_self) hv0
    have hrest := ruleV0_ofNotes_update_append hfee (l := l ++ [n]) (extra := rest)
      (fun _ => List.append_ne_nil_of_left_ne_nil hl [n])
      (fun n' hn' => hval n' (List.mem_cons_of_mem n hn')) hv0'
    rw [List.append_assoc, List.singleton_append] at hrest
    exact hrest

/-- Rule V0 with more notes in several value pools. Let `ctx` have the mode fee under `rule`. Let
`notes` and `extra` hold a list of notes for each value pool. Let `outputs` be a list of transparent
outputs, which both candidates hold. Let every note of `extra y` be worth at least `rule.floor`, and
let `notes y` hold a note when `extra y` holds one, for each value pool `y`. If rule V0 holds in `m`
for the candidate of `notes`, then rule V0 holds in `m` for the candidate of `notes y ++ extra y` in
each value pool `y`. -/
theorem ruleV0_ofNotes_append {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {m : ChangeMode} (hfee : ctx.HasModeFee lctx rule) {notes extra : Pool → List Note}
    {outputs : List SpendableOutput} (hne : ∀ y, extra y ≠ [] → notes y ≠ [])
    (hval : ∀ y, ∀ n ∈ extra y, rule.floor ≤ n.value)
    (hv0 : RuleV0 ctx (Candidate.ofNotes notes outputs) m) :
    RuleV0 ctx (Candidate.ofNotes (fun y => notes y ++ extra y) outputs) m := by
  have hstep : ∀ ps : List Pool, ps.Nodup →
      RuleV0 ctx
        (Candidate.ofNotes (fun y => notes y ++ if y ∈ ps then extra y else []) outputs) m := by
    intro ps
    induction ps with
    | nil =>
      intro _
      have hfun : (fun y => notes y ++ if y ∈ ([] : List Pool) then extra y else []) = notes := by
        funext y
        rw [ite_eq_right List.not_mem_nil, List.append_nil]
      rw [hfun]
      exact hv0
    | cons z ps ih =>
      intro hnodup
      obtain ⟨hz, hps⟩ := List.nodup_cons.mp hnodup
      let G : Pool → List Note := fun y => notes y ++ if y ∈ ps then extra y else []
      have hGz : G z = notes z := by
        show (notes z ++ if z ∈ ps then extra z else []) = notes z
        rw [ite_eq_right hz, List.append_nil]
      have hupd : Fun.update G z (G z) = G := by
        funext y
        by_cases hy : y = z
        · rw [hy, Fun.update_self]
        · rw [Fun.update_of_ne hy]
      have hnext : (fun y => notes y ++ if y ∈ z :: ps then extra y else []) =
          Fun.update G z (G z ++ extra z) := by
        funext y
        by_cases hy : y = z
        · rw [hy, Fun.update_self, hGz, ite_eq_left List.mem_cons_self]
        · rw [Fun.update_of_ne hy]
          show (notes y ++ if y ∈ z :: ps then extra y else []) =
            (notes y ++ if y ∈ ps then extra y else [])
          have hmem : y ∈ z :: ps ↔ y ∈ ps := by
            rw [List.mem_cons]
            exact ⟨fun h => h.resolve_left hy, Or.inr⟩
          by_cases hyps : y ∈ ps
          · rw [ite_eq_left (hmem.mpr hyps), ite_eq_left hyps]
          · rw [ite_eq_right (fun h => hyps (hmem.mp h)), ite_eq_right hyps]
      have hv0G : RuleV0 ctx (Candidate.ofNotes (Fun.update G z (G z)) outputs) m := by
        rw [hupd]
        exact ih hps
      rw [hnext]
      exact ruleV0_ofNotes_update_append hfee (fun hex => by rw [hGz]; exact hne z hex) (hval z)
        hv0G
  have hall := hstep Pool.all Pool.all_nodup
  have hfun : (fun y => notes y ++ if y ∈ Pool.all then extra y else []) =
      fun y => notes y ++ extra y := by
    funext y
    rw [ite_eq_left (Pool.mem_all y)]
  rw [hfun] at hall
  exact hall

/-- Rule V0 for all eligible notes. Let `ctx` have the mode fee under `rule`, and let `E` be the
eligible notes of an attempt over the floor `rule.floor`. Let the selection `s` of `E` hold a note
in each source value pool of the attempt. If rule V0 holds for the candidate of `s` in `m`, then
rule V0 holds for the candidate of all eligible notes in `m`. -/
theorem Selection.ruleV0_allNotes {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {m : ChangeMode} (hfee : ctx.HasModeFee lctx rule) {E : EligibleNotes rule.floor}
    {s : Selection E} (hsome : ∀ x, E.attemptSources x = true → s.notes x ≠ [])
    (hv0 : RuleV0 ctx s.candidate m) : RuleV0 ctx E.allNotes.candidate m := by
  let rest : Pool → List Note := fun y => (E.notes y).filter fun n => decide (n ∉ s.notes y)
  have hperm : ∀ y, (s.notes y ++ rest y).Perm (E.notes y) := fun y =>
    ListPerm.append_filter_not_mem_perm (s.distinctPositions y).nodup
      (E.distinctPositions y).nodup (s.mem_eligible y)
  have hmemRest : ∀ y, ∀ n ∈ rest y, n ∈ E.notes y := fun y n hn =>
    (List.mem_filter.mp hn).1
  have hne : ∀ y, rest y ≠ [] → s.notes y ≠ [] := by
    intro y hrest
    apply hsome y
    cases hy : E.attemptSources y with
    | true => rfl
    | false =>
      obtain ⟨n, hn⟩ := List.exists_mem_of_ne_nil (rest y) hrest
      have hnE := hmemRest y n hn
      rw [E.notes_of_not_source y hy] at hnE
      exact absurd hnE List.not_mem_nil
  have hval : ∀ y, ∀ n ∈ rest y, rule.floor ≤ n.value := fun y n hn =>
    Nat.le_of_lt (E.floor_lt_value y n (hmemRest y n hn))
  have hv0' := ruleV0_ofNotes_append hfee hne hval hv0
  have hcand : Candidate.ofNotes (fun y => s.notes y ++ rest y) E.outputs = E.allNotes.candidate :=
    Candidate.ofNotes_eq_of_perm hperm _
  rw [hcand] at hv0'
  exact hv0'

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {entries : List AllNotesEntry} {e : AllNotesEntry}

/-! ## Exactness -/

/-- An entry whose value is too low excludes rule V0. Let the lists agree with the view and pass the
test of the range, let the all-notes calls return the entries `entries`, and let the result of an
entry `e` of `entries` be the error `.valueTooLow r`. Let `s` be a selection of the eligible notes
of the attempt of `e` in the view, with a note in each source value pool of the attempt. Then rule
V0 fails for the candidate of `s`, in the rule context of the attempt of `e`, in every change mode
`m'` with `m'.withoutSplit = e.changeMode`: the change mode of `e`, and every split in the same
value pool. -/
theorem not_ruleV0_of_valueTooLow (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) {r : Option Zatoshis} (hr : e.result = .error (.valueTooLow r))
    {s : Selection
      (v.attemptEligible sc.params.floor e.attempt.sources e.attempt.locks e.attempt.outputs)}
    (hsome : ∀ y, e.attempt.sources y = true → s.notes y ≠ []) {m' : ChangeMode}
    (hmode : m'.withoutSplit = e.changeMode) :
    ¬ RuleV0 (sc.attemptContext e.attempt) s.candidate m' := by
  have hfee := sc.ruleContext_hasModeFee e.attempt.kind
  intro hv0
  have hv0m := ruleV0_withoutSplit hfee hv0
  rw [hmode] at hv0m
  have hv0A := Selection.ruleV0_allNotes hfee hsome hv0m
  have hfails := balanceCall_eq_fails_of_mem_allNotesCalls h he hr
  rw [candidate_eq_of_mem_allNotesCalls hagree hpass h he] at hfails
  obtain ⟨_, _, _, hnot, _⟩ := Candidate.balanceCall_eq_fails_valueTooLow hfee hfails
  exact hnot hv0A

/-! ## The report -/

/-- The facts of a report "insufficient funds" with the sum `available` and the required amount
`required`. The arguments are the fixed context `sc`, the lists of the search `lists`, the view `v`,
the two values of the report, and the entries `entries` of the all-notes calls. -/
structure FundsReportFacts (sc : SearchContext) (lists : SearchLists) (v : WalletView)
    (available : Zatoshis) (required : Option Zatoshis) (entries : List AllNotesEntry) :
    Prop where
  /-- The all-notes calls return the entries `entries`. -/
  calls : sc.allNotesCalls lists = .ok entries
  /-- The choice of the reason from `entries` is the reason of the report. -/
  choice : sc.chooseReason lists entries = some (.insufficientFunds available required)
  /-- Without an entry, the sum is 0, the required amount is `sc.noPairRequired? lists`, and under
  the guarantees the report has no attempt. -/
  noEntry : entries = [] → available.val = 0 ∧ required = sc.noPairRequired? lists ∧
    (sc.Guarantees → sc.reportAttempts lists = [])
  /-- With entries, the result of every entry is the error `.valueTooLow r` for some `r`. -/
  tooLow : entries ≠ [] → ∀ e ∈ entries, ∃ r, e.result = .error (.valueTooLow r)
  /-- With entries, the list is `pre ++ e :: post`, the result of `e` is the error
  `.valueTooLow required`, and the value of `available` is the sum of the input totals of the
  candidate of `e`. The entry `e` comes first in the order of the reason:

  * when `required` is `some z`, the excess `z.val - available.val` is at most the excess of every
    entry with a present required amount;
  * when `required` is absent, the required amount of every entry is absent;
  * no entry of `pre` has the same excess and the same presence of the required amount. -/
  read : entries ≠ [] → ∃ pre e post, entries = pre ++ e :: post ∧
    e.result = .error (.valueTooLow required) ∧ available.val = sumClasses e.candidate.totals ∧
    (∀ e' ∈ entries, ∀ a' r', e'.shortfall? = some (a', some r') →
      ∀ z, required = some z → z.val - available.val ≤ r'.val - a'.val) ∧
    (required = none → ∀ e' ∈ entries, ∀ a' r', e'.shortfall? = some (a', r') → r' = none) ∧
    ∀ e' ∈ pre, ∀ a' r', e'.shortfall? = some (a', r') →
      r'.map (fun z => z.val - a'.val) ≠ required.map (fun z => z.val - available.val)
  /-- Exactness: for every attempt `a` of the report and every change mode `m` whose
  `m.withoutSplit` the change strategy lists for `a`, no selection of the eligible notes of `a` in
  the view, with a note in each source value pool of `a`, passes rule V0 in `m`, in the rule context
  of `a`. So no selection passes rule V0 in a listed change mode that is not a split, or in a split
  in the same value pool. -/
  exact : ∀ a ∈ sc.reportAttempts lists, ∀ m : ChangeMode,
    m.withoutSplit ∈ sc.listedModes a.kind a.sourceSummary →
    ∀ s : Selection (v.attemptEligible sc.params.floor a.sources a.locks a.outputs),
      (∀ y, a.sources y = true → s.notes y ≠ []) →
        ¬ RuleV0 (sc.attemptContext a) s.candidate m

/-- The reason "insufficient funds".

Hypotheses: the lists agree with the view, and the function for a request with its report returns
a failure with the reason "insufficient funds", with the sum `available` and the required amount
`required`.

Conclusion: the all-notes calls return entries `entries` with the facts of
`SearchContext.FundsReportFacts`: the choice of the reason; the case without an entry; with entries,
the error `valueTooLow` of every entry and the entry that the wallet reads; and the exactness of the
reason. -/
theorem runRequestReport_insufficientFunds_facts (hagree : lists.AgreesWith v sc.params)
    {available : Zatoshis} {required : Option Zatoshis}
    (h : sc.runRequestReport lists =
      .ok (.failure (some (.insufficientFunds available required)))) :
    ∃ entries, sc.FundsReportFacts lists v available required entries := by
  obtain ⟨_, entries, _, _, _, hpass, hcalls, hchoice⟩ :=
    exists_entries_of_runRequestReport_eq_failure (fun _ _ h' => FailureReason.noConfusion h')
      (fun _ _ h' => FailureReason.noConfusion h') h
  obtain ⟨hpairs, _⟩ := (sc.allNotesCalls_eq_ok_iff lists entries).mp hcalls
  have htooLow : entries ≠ [] → ∀ e ∈ entries, ∃ r, e.result = .error (.valueTooLow r) := by
    intro hne e he
    obtain ⟨hall, _⟩ := (sc.chooseReason_eq_insufficientFunds_iff lists hne available required).mp
      hchoice
    exact AllNotesEntry.exists_result_eq_valueTooLow (hall e he)
  refine ⟨entries,
    { calls := hcalls
      choice := hchoice
      noEntry := fun hnil => ?_
      tooLow := htooLow
      read := fun hne => ?_
      exact := ?_ }⟩
  · have hchoice' := hchoice
    rw [hnil, chooseReason_nil, Option.some.injEq, FailureReason.insufficientFunds.injEq]
      at hchoice'
    obtain ⟨hav, hreq⟩ := hchoice'
    refine ⟨by rw [← hav], hreq.symm, fun hg => ?_⟩
    have hp : sc.allNotesPairs lists = [] := by
      rw [← hpairs, hnil]
      rfl
    exact (sc.allNotesPairs_eq_nil_iff_of_guarantees hg lists).mp hp
  · obtain ⟨pre, e, post, hl, hs, hexcess, habsent, hpre⟩ :=
      chooseReason_insufficientFunds_facts hne hchoice
    obtain ⟨hr, hav⟩ := (e.shortfall?_eq_some_iff available required).mp hs
    exact ⟨pre, e, post, hl, hr, hav, hexcess, habsent, hpre⟩
  · intro a ha m hm s hsome
    have hp : (a, m.withoutSplit) ∈ sc.allNotesPairs lists :=
      (sc.mem_allNotesPairs_iff lists (a, m.withoutSplit)).mpr
        ⟨ha, hm, m.not_isSplit_withoutSplit⟩
    obtain ⟨e, he, hep⟩ := exists_entry_of_mem_allNotesPairs hcalls hp
    have hea : e.attempt = a := congrArg Prod.fst hep
    have hem : e.changeMode = m.withoutSplit := congrArg Prod.snd hep
    obtain ⟨r, hr⟩ := htooLow (List.ne_nil_of_mem he) e he
    subst hea
    exact not_ruleV0_of_valueTooLow hagree hpass hcalls he hr hsome hem.symm

end SearchContext

end InputSelection
