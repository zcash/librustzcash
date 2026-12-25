import InputSelection.FurtherInputs
import InputSelection.ListWithSplits

/-!
# The tests of a candidate with further inputs

After the search has a result, the wallet chooses the change mode of the unswept proposal. It can
then add further notes to the candidate of the result: free inputs (module `FreeInputStep`), or the
notes of a sweep. This module defines the tests that the wallet applies to a candidate with further
inputs. The proposal of such a candidate is in the module `FurtherInputs`. Each function for the
tests has the transparent outputs of the candidate as an argument. The default is the transparent
outputs that every candidate of the attempt of the result spends, for a candidate with further notes
alone.

* the lists of change modes for every kind and source summary (`SearchContext.modesFor`), with the
  hypothesis that each is a list with splits (`SearchContext.SplitsFor`);
* the tests of a candidate with further inputs (`SearchContext.PassesFurtherTests`): the list of
  change modes for the attempt of the proposal has the change mode
  (`SearchContext.ListsForSources`), the limit test, and the call of the balance function, which
  returns a balance. Before the call, the wallet also tests the range (`Candidate.InRange`). The
  function `SearchContext.furtherBalance?` returns the balance of a candidate that passes the tests
  (`BalanceCall.balance?`). A candidate that fails a test is no error: the wallet goes on;
* a proposal that passes the tests (`SearchContext.TestedProposal`), whose attempt has the
  transparent outputs that every candidate of the attempt of the result spends
  (`SearchContext.TestedProposal.outputs_eq`) and whose call returns its balance
  (`SearchContext.TestedProposal.balanceCall_eq`).

The module holds these theorems:

* the list of the unswept proposal is `SearchContext.modesFor` for the attempt of the result
  (`SearchContext.getD_map_eq_modesFor`), and under the guarantees every list of
  `SearchContext.modesFor` is a list with splits (`SearchContext.listWithSplits_modesFor`);
* a candidate that passes the tests passes the test of the range
  (`SearchContext.PassesFurtherTests.inRange`), and passes the tests with a balance exactly when
  `SearchContext.furtherBalance?` returns that balance
  (`SearchContext.furtherBalance?_eq_some_iff`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The test of the range of a candidate -/

/-- The test of the range of a candidate. The argument `c` is the candidate. The proposition holds
when each input total of `c` is at most `MAX_MONEY`, and the sum of the input totals is at most
`MAX_MONEY`. For natural numbers, the second condition implies the first
(`le_maxMoney_of_sumClasses_le`). For the amount type of the wallet, the second condition does not
imply the first, so the model keeps both. -/
def Candidate.InRange (c : Candidate) : Prop :=
  (∀ k, c.totals k ≤ MAX_MONEY) ∧ sumClasses c.totals ≤ MAX_MONEY

/-- `Candidate.InRange` is decidable. -/
instance (c : Candidate) : Decidable c.InRange :=
  inferInstanceAs (Decidable ((∀ k, c.totals k ≤ MAX_MONEY) ∧ sumClasses c.totals ≤ MAX_MONEY))

/-! ## The balance of a call -/

/-- The balance of a call of the balance function. The argument `r` is the result of the call.
The result is `some b` when `r` is `.ok b`, and `none` for a failed test and for an error that ends
a search. -/
def BalanceCall.balance? : BalanceCall → Option TransactionBalance
  | .ok b => some b
  | _ => none

/-- `r.balance?` is `some b` exactly when `r` is `.ok b`. -/
theorem BalanceCall.balance?_eq_some_iff (r : BalanceCall) (b : TransactionBalance) :
    r.balance? = some b ↔ r = .ok b := by
  cases r with
  | ok b' => exact ⟨fun h => by rw [Option.some.inj h], fun h => by rw [BalanceCall.ok.inj h]; rfl⟩
  | fails err => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
  | ends e => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩

/-! ## The lists of change modes for every kind and source summary -/

namespace SearchContext

/-- The change modes that the change strategy lists for a kind of attempt and a source summary,
after the wallet asks storage for the data from which the change strategy lists change modes with
two or more change outputs. The argument `sc` is the fixed context. The argument `splits?` holds,
for each kind and source summary, the list that the change strategy lists when it is asked for
change modes with two or more change outputs, when storage gives an answer to the wallet, and is
`none` otherwise. The argument `k` is the kind, and `src` is the source summary. The result is
`f k src` for `splits? = some f`, and `sc.listedModes k src` for `none`. -/
def modesFor (sc : SearchContext) (splits? : Option (AttemptKind → SourceSummary → List ChangeMode))
    (k : AttemptKind) (src : SourceSummary) : List ChangeMode :=
  match splits? with
  | none => sc.listedModes k src
  | some f => f k src

/-- Without an answer from storage, the list is `sc.listedModes k src`. -/
theorem modesFor_none (sc : SearchContext) (k : AttemptKind) (src : SourceSummary) :
    sc.modesFor none k src = sc.listedModes k src :=
  rfl

/-- With the lists with splits `f`, the list is `f k src`. -/
theorem modesFor_some (sc : SearchContext) (f : AttemptKind → SourceSummary → List ChangeMode)
    (k : AttemptKind) (src : SourceSummary) : sc.modesFor (some f) k src = f k src :=
  rfl

/-- Lists with splits for every kind and source summary. The argument `sc` is the fixed
context, and `splits?` is the optional lists. The proposition is that, for `splits? = some f`, every
kind `k` and every source summary `src`, `f k src` is a list with splits for
`sc.listedModes k src`. -/
def SplitsFor (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) :
    Prop :=
  ∀ f, splits? = some f → ∀ k src, ListWithSplits (sc.listedModes k src) (f k src)

variable {sc : SearchContext} {splits? : Option (AttemptKind → SourceSummary → List ChangeMode)}

/-- For lists with splits `splits?`, every list of `splits?.map fun f => f k src` is a list with
splits for `sc.listedModes k src`, for every kind `k` and source summary `src`. -/
theorem listWithSplits_of_mem_map (hs : sc.SplitsFor splits?) (k : AttemptKind)
    (src : SourceSummary) :
    ∀ modes ∈ splits?.map (fun f => f k src), ListWithSplits (sc.listedModes k src) modes := by
  intro modes hmem
  obtain ⟨f, hf, hfm⟩ := Option.map_eq_some_iff.mp (Option.mem_def.mp hmem)
  rw [← hfm]
  exact hs f hf k src

/-- The list of the unswept proposal. The list
`(splits?.map fun f => f k src).getD (sc.listedModes k src)`, which the unswept proposal of an
attempt of the kind `k` with the source summary `src` reads, is `sc.modesFor splits? k src`. -/
theorem getD_map_eq_modesFor (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (k : AttemptKind)
    (src : SourceSummary) :
    (splits?.map fun f => f k src).getD (sc.listedModes k src) = sc.modesFor splits? k src := by
  cases splits? with
  | none => rw [modesFor_none, Option.map_none, Option.getD_none]
  | some f => rw [modesFor_some, Option.map_some, Option.getD_some]

/-- Under the guarantees, `sc.modesFor splits? k src` is a list with splits for
`sc.listedModes k src`, when `splits?` holds lists with splits. -/
theorem listWithSplits_modesFor (hg : sc.Guarantees) (hs : sc.SplitsFor splits?)
    (k : AttemptKind) (src : SourceSummary) :
    ListWithSplits (sc.listedModes k src) (sc.modesFor splits? k src) := by
  cases h : splits? with
  | none =>
    rw [modesFor_none]
    exact listWithSplits_self (hg.baseLists k src).noSplit
  | some f =>
    rw [modesFor_some]
    exact hs f h k src

/-! ## The tests of a candidate with further inputs -/

/-- The change strategy lists the change mode for the attempt of a proposal with further inputs.
The argument `sc` is the fixed context, `splits?` is the optional lists with splits, `a` is the
attempt of the result, `U` is the set of the source value pools of the proposal, `m` is the change
mode, and `outputs` is the transparent outputs that the proposal spends, by default those that every
candidate of `a` spends. Write `a'` for `a.withSources U outputs`. The proposition is that `m` is in
`sc.modesFor splits? a'.kind a'.sourceSummary`: the list for the kind and the source summary of the
attempt of the proposal. For `U = a.sources` and `outputs = a.outputs`, that list is the list of the
unswept proposal. -/
def ListsForSources (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt) (U : PoolSet)
    (m : ChangeMode) (outputs : List SpendableOutput := a.outputs) : Prop :=
  m ∈ sc.modesFor splits? (a.withSources U outputs).kind (a.withSources U outputs).sourceSummary

/-- `ListsForSources` is decidable. -/
instance (sc : SearchContext) (splits? : Option (AttemptKind → SourceSummary → List ChangeMode))
    (a : Attempt) (U : PoolSet) (m : ChangeMode) (outputs : List SpendableOutput) :
    Decidable (sc.ListsForSources splits? a U m outputs) :=
  inferInstanceAs (Decidable (m ∈ sc.modesFor splits? (a.withSources U outputs).kind
    (a.withSources U outputs).sourceSummary))

/-- The tests that a candidate with further inputs passes when the wallet keeps it. The argument
`sc` is the fixed context, `splits?` is the optional lists with splits, `a` is the attempt of the
result, `m` is the change mode, `notes` holds the notes of the candidate in each value pool, `b` is
a balance, and `outputs` is the transparent outputs of the candidate, by default those that every
candidate of `a` spends. Write `c` for `Candidate.ofNotes notes outputs`, and `a'` for
`a.withSources c.sources outputs`. The structure holds three facts: the change strategy lists `m`
for the kind and the source summary of `a'`; `c` passes the limit test in `m`; and the call of the
balance function for `c` in `m`, in the rule context of `a'`, returns `b`. -/
structure PassesFurtherTests (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (m : ChangeMode) (notes : Pool → List Note) (b : TransactionBalance)
    (outputs : List SpendableOutput := a.outputs) : Prop where
  /-- The change strategy lists the change mode for the attempt of the proposal. -/
  listsChangeMode : sc.ListsForSources splits? a (Candidate.ofNotes notes outputs).sources m outputs
  /-- The candidate passes the limit test in the change mode. -/
  limitTest :
    sc.PassesLimitTest (a.withSources (Candidate.ofNotes notes outputs).sources outputs)
      (Candidate.ofNotes notes outputs) m
  /-- The call of the balance function returns the balance. -/
  balance : sc.balanceCall (a.withSources (Candidate.ofNotes notes outputs).sources outputs)
    (Candidate.ofNotes notes outputs) m = .ok b

/-- A candidate that passes the tests passes the test of the range: a call that returns a balance
has an admissible candidate, whose input totals sum to at most `MAX_MONEY`. -/
theorem PassesFurtherTests.inRange {a : Attempt} {m : ChangeMode} {notes : Pool → List Note}
    {b : TransactionBalance} {outputs : List SpendableOutput}
    (h : sc.PassesFurtherTests splits? a m notes b outputs) :
    (Candidate.ofNotes notes outputs).InRange := by
  have hadm := (Candidate.balanceCall_isOk_iff
    (sc.ruleContext_hasModeFee
      (a.withSources (Candidate.ofNotes notes outputs).sources outputs).kind) _ m).mp
      ⟨b, h.balance⟩
  exact ⟨le_maxMoney_of_sumClasses_le hadm.inRange, hadm.inRange⟩

/-- The balance of a candidate with further inputs, when the candidate passes the tests. The
argument `sc` is the fixed context, `splits?` is the optional lists with splits, `a` is the attempt
of the result, `m` is the change mode, `notes` holds the notes of the candidate in each value pool,
and `outputs` is the transparent outputs of the candidate, by default those that every candidate of
`a` spends. Write `c` for `Candidate.ofNotes notes outputs`, and `a'` for
`a.withSources c.sources outputs`. The wallet tests the range of `c`, the list of the change
strategy for `a'`, and the limit test for `c` in `m`. When `c` fails one of the three, the result is
`none`. When `c` passes all three, the wallet calls the balance function for `c` in `m`, in the rule
context of `a'`, and the result is the balance of the call (`BalanceCall.balance?`): `none` for a
failed test and for an error that ends a search. -/
def furtherBalance? (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (m : ChangeMode) (notes : Pool → List Note)
    (outputs : List SpendableOutput := a.outputs) : Option TransactionBalance :=
  if (Candidate.ofNotes notes outputs).InRange ∧
      sc.ListsForSources splits? a (Candidate.ofNotes notes outputs).sources m outputs ∧
      sc.PassesLimitTest (a.withSources (Candidate.ofNotes notes outputs).sources outputs)
        (Candidate.ofNotes notes outputs) m then
    (sc.balanceCall (a.withSources (Candidate.ofNotes notes outputs).sources outputs)
      (Candidate.ofNotes notes outputs) m).balance?
  else none

/-- `sc.furtherBalance? splits? a m notes outputs` is `some b` exactly when the candidate of `notes`
and `outputs` passes the tests with the balance `b`. -/
theorem furtherBalance?_eq_some_iff (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (m : ChangeMode) (notes : Pool → List Note) (b : TransactionBalance)
    (outputs : List SpendableOutput) :
    sc.furtherBalance? splits? a m notes outputs = some b ↔
      sc.PassesFurtherTests splits? a m notes b outputs := by
  unfold furtherBalance?
  constructor
  · intro h
    by_cases hpre : (Candidate.ofNotes notes outputs).InRange ∧
        sc.ListsForSources splits? a (Candidate.ofNotes notes outputs).sources m outputs ∧
        sc.PassesLimitTest (a.withSources (Candidate.ofNotes notes outputs).sources outputs)
          (Candidate.ofNotes notes outputs) m
    · rw [ite_eq_left hpre, BalanceCall.balance?_eq_some_iff] at h
      obtain ⟨_, hl, hlim⟩ := hpre
      exact ⟨hl, hlim, h⟩
    · rw [ite_eq_right hpre] at h
      nomatch h
  · intro h
    rw [ite_eq_left ⟨h.inRange, h.listsChangeMode, h.limitTest⟩, BalanceCall.balance?_eq_some_iff]
    exact h.balance

/-- A proposal that passes the tests of a candidate with further inputs. The argument `sc` is the
fixed context, `splits?` is the optional lists with splits, `a` is the attempt of the result, and
`P` is the proposal. The structure holds two facts: the attempt of `P` is
`a.withSources (Candidate.ofNotes P.notes a.outputs).sources`; and the candidate of `P` passes the
tests in the change mode of `P`, with the balance of `P`. So `P` spends the transparent outputs that
every candidate of `a` spends (`SearchContext.TestedProposal.outputs_eq`). -/
structure TestedProposal (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode))
      (a : Attempt) (P : Proposal) :
    Prop where
  /-- The attempt of the proposal. -/
  attempt_eq : P.attempt = a.withSources (Candidate.ofNotes P.notes a.outputs).sources
  /-- The candidate passes the tests with the balance of the proposal. -/
  tests : sc.PassesFurtherTests splits? a P.changeMode P.notes P.balance

/-- The attempt of a proposal has the transparent outputs that every candidate of the attempt of the
result spends. If `sc.TestedProposal splits? a P` holds, then `P.attempt.outputs = a.outputs`. -/
theorem TestedProposal.outputs_eq {a : Attempt} {P : Proposal} (h : sc.TestedProposal splits? a P) :
    P.attempt.outputs = a.outputs := by
  rw [h.attempt_eq]
  rfl

/-- The transparent outputs that every candidate of the attempt of the result spends are the first
ones of a proposal that passes the tests. If `sc.TestedProposal splits? a P` holds, then
`a.outputs <+: P.attempt.outputs`. -/
theorem TestedProposal.outputs_prefix {a : Attempt} {P : Proposal}
    (h : sc.TestedProposal splits? a P) : a.outputs <+: P.attempt.outputs := by
  rw [h.outputs_eq]
  exact List.prefix_rfl

/-- The call of the balance function for the candidate of a proposal, in the attempt of the
proposal, returns the balance of the proposal. If `sc.TestedProposal splits? a P` holds, then the
call for `P.candidate` in the change mode `P.changeMode` returns `P.balance`. -/
theorem TestedProposal.balanceCall_eq {a : Attempt} {P : Proposal}
    (h : sc.TestedProposal splits? a P) :
    sc.balanceCall P.attempt P.candidate P.changeMode = .ok P.balance := by
  rw [Proposal.candidate, h.outputs_eq, h.attempt_eq]
  exact h.tests.balance

end SearchContext

end InputSelection
