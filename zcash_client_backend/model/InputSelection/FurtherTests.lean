import InputSelection.DustNotes
import InputSelection.ListWithSplits
import InputSelection.Proposal

/-!
# Proposals and the tests of a candidate with further notes

After the search has a result, the wallet chooses the change mode of the unswept proposal. It can
then add further notes to the candidate of the result: free inputs (module `FreeInputStep`), or the
notes of a sweep. This module defines what both use: the proposal of a candidate with further notes,
and the tests that the wallet applies to a candidate with further notes.

* the proposal of the notes of a candidate with further notes (`Proposal.withNotes`; the structure
  `Proposal` is in the module `Proposal`), whose attempt is the attempt of a proposal with further
  notes (`Attempt.withSources`): the source value pools of the candidate, the lock classes of the
  result, and the kind `general` when the source value pools grow;
* the notes of each value pool with further notes in one value pool (`Note.appendIn`), and a
  proposal whose notes are the notes of the result followed, in each value pool, by the first notes
  of a given list (`Proposal.ExtendsNotes`);
* the further notes of a proposal in one value pool (`Proposal.furtherNotes`);
* the lists of change modes for every kind and source summary (`SearchContext.modesFor`), with the
  hypothesis that each is a list with splits (`SearchContext.SplitsFor`);
* the tests of a candidate with further notes (`SearchContext.PassesFurtherTests`): the list of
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

* the further notes of a proposal in a value pool are `e` when its notes there are the notes of the
  result followed by `e` (`Proposal.furtherNotes_eq_of_append`);
* the attempt with the source value pools of the result is the attempt of the result
  (`Attempt.withSources_self`);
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

/-! ## The attempt of a proposal with further notes -/

namespace Attempt

/-- The attempt of a proposal with further notes. The argument `a` is the attempt of the result, and
`U` is the set of the source value pools of the proposal. The result has the source value pools `U`,
and the lock classes and the transparent outputs that every candidate of `a` spends. Its kind is the
kind of `a` when `U = a.sources`, and `general` otherwise. -/
def withSources (a : Attempt) (U : PoolSet) : Attempt :=
  { sources := U, locks := a.locks, kind := if U = a.sources then a.kind else .general
    outputs := a.outputs }

/-- The attempt with the source value pools of `a` is `a`. -/
theorem withSources_self (a : Attempt) : a.withSources a.sources = a := by
  apply Attempt.ext
  · rfl
  · rfl
  · exact ite_eq_left rfl
  · rfl

/-- The attempt with a set of source value pools other than that of `a` has the kind `general`. -/
theorem kind_withSources_of_ne {a : Attempt} {U : PoolSet} (h : U ≠ a.sources) :
    (a.withSources U).kind = .general :=
  ite_eq_right h

/-- The attempt with the source value pools `U` has the source value pools `U`. -/
theorem sources_withSources (a : Attempt) (U : PoolSet) : (a.withSources U).sources = U :=
  rfl

end Attempt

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

/-! ## Notes added in one value pool -/

/-- The notes of each value pool with further notes in one value pool. The argument `notes` holds
the notes of each value pool, `x` is the value pool, and `extra` is the further notes. The result is
`notes x ++ extra` in `x`, and `notes y` in every other value pool `y`. -/
def Note.appendIn (notes : Pool → List Note) (x : Pool) (extra : List Note) : Pool → List Note :=
  Pool.update notes x (notes x ++ extra)

/-- In the value pool `x`, the notes are `notes x ++ extra`. -/
theorem Note.appendIn_self (notes : Pool → List Note) (x : Pool) (extra : List Note) :
    Note.appendIn notes x extra x = notes x ++ extra :=
  Pool.update_self _ _ _

/-- In every value pool `y` other than `x`, the notes are `notes y`. -/
theorem Note.appendIn_of_ne {y x : Pool} (hy : y ≠ x) (notes : Pool → List Note)
    (extra : List Note) : Note.appendIn notes x extra y = notes y :=
  Pool.update_of_ne hy _ _

/-- With no further note, the notes are `notes`. -/
theorem Note.appendIn_nil (notes : Pool → List Note) (x : Pool) :
    Note.appendIn notes x [] = notes := by
  rw [Note.appendIn, List.append_nil, Pool.update_eq_self]

/-- The note counts of `notes` with further notes `extra` in `x` are those of `notes`, with
`extra.length` more notes in `x`. -/
theorem NoteCounts.ofNotes_appendIn (notes : Pool → List Note) (x : Pool) (extra : List Note) :
    NoteCounts.ofNotes (Note.appendIn notes x extra) =
      Pool.update (NoteCounts.ofNotes notes) x (NoteCounts.ofNotes notes x + extra.length) := by
  funext y
  show (Note.appendIn notes x extra y).length = _
  by_cases hy : y = x
  · rw [hy, Pool.update_self, Note.appendIn_self, List.length_append]
    rfl
  · rw [Pool.update_of_ne hy, Note.appendIn_of_ne hy]
    rfl

/-- Further notes in a value pool that already has a note. If `notes x` is not empty, the candidate
with the further notes `extra` in `x` has the source value pools of the candidate of `notes`. Both
candidates hold the transparent outputs `outputs`. -/
theorem Candidate.sources_ofNotes_appendIn {notes : Pool → List Note} {x : Pool}
    (hx : notes x ≠ []) (extra : List Note) (outputs : List SpendableOutput) :
    (Candidate.ofNotes (Note.appendIn notes x extra) outputs).sources =
      (Candidate.ofNotes notes outputs).sources := by
  funext y
  rw [Bool.eq_iff_iff, Candidate.sources_eq_true_iff, Candidate.sources_eq_true_iff]
  change 0 < NoteCounts.ofNotes (Note.appendIn notes x extra) y ↔ 0 < NoteCounts.ofNotes notes y
  rw [NoteCounts.ofNotes_appendIn]
  have hpos : 0 < (notes x).length := List.length_pos_iff.mpr hx
  by_cases hy : y = x
  · rw [hy, Pool.update_self]
    show 0 < (notes x).length + extra.length ↔ 0 < (notes x).length
    omega
  · rw [Pool.update_of_ne hy]

/-- The attempt with further notes in a source value pool of the result. Let the candidate of
`notes` have the source value pools of `a`, and let `notes x` not be empty. Then the attempt of a
proposal with the further notes `extra` in `x` is `a`. -/
theorem Attempt.withSources_ofNotes_appendIn {a : Attempt} {notes : Pool → List Note} {x : Pool}
    (hsrc : (Candidate.ofNotes notes a.outputs).sources = a.sources) (hx : notes x ≠ [])
    (extra : List Note) :
    a.withSources (Candidate.ofNotes (Note.appendIn notes x extra) a.outputs).sources = a := by
  rw [Candidate.sources_ofNotes_appendIn hx extra _, hsrc]
  exact a.withSources_self

/-! ## Proposals -/

/-- The proposal of a candidate with further notes. The argument `a` is the attempt of the result,
`notes` holds the notes of the candidate in each value pool, `m` is the change mode, and `b` is the
balance. The result has the attempt `a.withSources (Candidate.ofNotes notes a.outputs).sources`, the
notes `notes`, the change mode `m` and the balance `b`. -/
def Proposal.withNotes (a : Attempt) (notes : Pool → List Note) (m : ChangeMode)
    (b : TransactionBalance) : Proposal :=
  { attempt := a.withSources (Candidate.ofNotes notes a.outputs).sources
    notes := notes
    changeMode := m
    balance := b }

/-- The further notes of a proposal in one value pool. The argument `notes` holds the notes of the
result in each value pool, `P` is the proposal, and `x` is the value pool. The result is the notes
of `P.notes x` after its first `(notes x).length` notes. -/
def Proposal.furtherNotes (notes : Pool → List Note) (P : Proposal) (x : Pool) : List Note :=
  (P.notes x).drop (notes x).length

/-- When the notes of a proposal in a value pool are the notes of the result followed by `e`, the
further notes of the proposal there are `e`: if `P.notes x = notes x ++ e`, then
`P.furtherNotes notes x = e`. -/
theorem Proposal.furtherNotes_eq_of_append {notes : Pool → List Note} {P : Proposal} {x : Pool}
    {e : List Note} (h : P.notes x = notes x ++ e) : P.furtherNotes notes x = e := by
  rw [Proposal.furtherNotes, h, List.drop_left]

/-- A proposal extends the notes of the result by first notes of given lists. The argument `notes`
holds the notes of the result in each value pool, `extra` holds a list of notes for each value pool,
and `P` is the proposal. The proposition is that, for each value pool `x`, the notes of `P` in `x`
are `notes x` followed by the first `j` notes of `extra x`, for some `j`. -/
def Proposal.ExtendsNotes (notes extra : Pool → List Note) (P : Proposal) : Prop :=
  ∀ x, ∃ j, P.notes x = notes x ++ (extra x).take j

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

/-! ## The tests of a candidate with further notes -/

/-- The change strategy lists the change mode for the attempt of a proposal with further notes.
The argument `sc` is the fixed context, `splits?` is the optional lists with splits, `a` is the
attempt of the result, `U` is the set of the source value pools of the proposal, and `m` is the
change mode. Write `a'` for `a.withSources U`. The proposition is that `m` is in
`sc.modesFor splits? a'.kind a'.sourceSummary`: the list for the kind and the source summary of the
attempt of the proposal. For `U = a.sources` that list is the list of the unswept proposal. -/
def ListsForSources (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt) (U : PoolSet)
    (m : ChangeMode) : Prop :=
  m ∈ sc.modesFor splits? (a.withSources U).kind (a.withSources U).sourceSummary

/-- `ListsForSources` is decidable. -/
instance (sc : SearchContext) (splits? : Option (AttemptKind → SourceSummary → List ChangeMode))
    (a : Attempt) (U : PoolSet) (m : ChangeMode) : Decidable (sc.ListsForSources splits? a U m) :=
  inferInstanceAs (Decidable (m ∈ sc.modesFor splits? (a.withSources U).kind
    (a.withSources U).sourceSummary))

/-- The tests that a candidate with further notes passes when the wallet keeps it. The argument `sc`
is the fixed context, `splits?` is the optional lists with splits, `a` is the attempt of the result,
`m` is the change mode, `notes` holds the notes of the candidate in each value pool, and `b` is a
balance. Write `c` for `Candidate.ofNotes notes a.outputs`, and `a'` for `a.withSources c.sources`.
The structure holds three facts: the change strategy lists `m` for the kind and the source summary
of `a'`; `c` passes the limit test in `m`; and the call of the balance function for `c` in `m`, in
the rule context of `a'`, returns `b`. -/
structure PassesFurtherTests (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode))
      (a : Attempt) (m : ChangeMode)
    (notes : Pool → List Note) (b : TransactionBalance) : Prop where
  /-- The change strategy lists the change mode for the attempt of the proposal. -/
  listsChangeMode : sc.ListsForSources splits? a (Candidate.ofNotes notes a.outputs).sources m
  /-- The candidate passes the limit test in the change mode. -/
  limitTest :
    sc.PassesLimitTest (a.withSources (Candidate.ofNotes notes a.outputs).sources)
      (Candidate.ofNotes notes a.outputs) m
  /-- The call of the balance function returns the balance. -/
  balance : sc.balanceCall (a.withSources (Candidate.ofNotes notes a.outputs).sources)
    (Candidate.ofNotes notes a.outputs) m = .ok b

/-- A candidate that passes the tests passes the test of the range: a call that returns a balance
has an admissible candidate, whose input totals sum to at most `MAX_MONEY`. -/
theorem PassesFurtherTests.inRange {a : Attempt} {m : ChangeMode} {notes : Pool → List Note}
    {b : TransactionBalance} (h : sc.PassesFurtherTests splits? a m notes b) :
    (Candidate.ofNotes notes a.outputs).InRange := by
  have hadm := (Candidate.balanceCall_isOk_iff
    (sc.ruleContext_hasModeFee
      (a.withSources (Candidate.ofNotes notes a.outputs).sources).kind) _ m).mp
      ⟨b, h.balance⟩
  exact ⟨le_maxMoney_of_sumClasses_le hadm.inRange, hadm.inRange⟩

/-- The balance of a candidate with further notes, when the candidate passes the tests. The argument
`sc` is the fixed context, `splits?` is the optional lists with splits, `a` is the attempt of the
result, `m` is the change mode, and `notes` holds the notes of the candidate in each value pool.
Write `c` for `Candidate.ofNotes notes a.outputs`, and `a'` for `a.withSources c.sources`. The
wallet tests the range of `c`, the list of the change strategy for `a'`, and the limit test for `c`
in `m`. When `c` fails one of the three, the result is `none`. When `c` passes all three, the wallet
calls the balance function for `c` in `m`, in the rule context of `a'`, and the result is the
balance of the call (`BalanceCall.balance?`): `none` for a failed test and for an error that ends a
search. -/
def furtherBalance? (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (m : ChangeMode) (notes : Pool → List Note) : Option TransactionBalance :=
  if (Candidate.ofNotes notes a.outputs).InRange ∧
      sc.ListsForSources splits? a (Candidate.ofNotes notes a.outputs).sources m ∧
      sc.PassesLimitTest (a.withSources (Candidate.ofNotes notes a.outputs).sources)
        (Candidate.ofNotes notes a.outputs) m then
    (sc.balanceCall (a.withSources (Candidate.ofNotes notes a.outputs).sources)
      (Candidate.ofNotes notes a.outputs)
      m).balance?
  else none

/-- `sc.furtherBalance? splits? a m notes` is `some b` exactly when the candidate of `notes` passes
the tests with the balance `b`. -/
theorem furtherBalance?_eq_some_iff (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (m : ChangeMode) (notes : Pool → List Note) (b : TransactionBalance) :
    sc.furtherBalance? splits? a m notes = some b ↔ sc.PassesFurtherTests splits? a m notes b := by
  unfold furtherBalance?
  constructor
  · intro h
    by_cases hpre : (Candidate.ofNotes notes a.outputs).InRange ∧
        sc.ListsForSources splits? a (Candidate.ofNotes notes a.outputs).sources m ∧
        sc.PassesLimitTest (a.withSources (Candidate.ofNotes notes a.outputs).sources)
          (Candidate.ofNotes notes a.outputs) m
    · rw [ite_eq_left hpre, BalanceCall.balance?_eq_some_iff] at h
      obtain ⟨_, hl, hlim⟩ := hpre
      exact ⟨hl, hlim, h⟩
    · rw [ite_eq_right hpre] at h
      nomatch h
  · intro h
    rw [ite_eq_left ⟨h.inRange, h.listsChangeMode, h.limitTest⟩, BalanceCall.balance?_eq_some_iff]
    exact h.balance

/-- A proposal that passes the tests of a candidate with further notes. The argument `sc` is the
fixed context, `splits?` is the optional lists with splits, `a` is the attempt of the result, and
`P` is the proposal. The structure holds two facts: the attempt of `P` is
`a.withSources (Candidate.ofNotes P.notes a.outputs).sources`; and the candidate of `P` passes the
tests in the change mode of `P`, with the balance of `P`. -/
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

/-- The call of the balance function for the candidate of a proposal, in the attempt of the
proposal, returns the balance of the proposal. If `sc.TestedProposal splits? a P` holds, then the
call for the candidate of the notes `P.notes` and the outputs `P.attempt.outputs` in the change mode
`P.changeMode` returns `P.balance`. -/
theorem TestedProposal.balanceCall_eq {a : Attempt} {P : Proposal}
    (h : sc.TestedProposal splits? a P) :
    sc.balanceCall P.attempt (Candidate.ofNotes P.notes P.attempt.outputs) P.changeMode =
      .ok P.balance := by
  rw [h.outputs_eq, h.attempt_eq]
  exact h.tests.balance

end SearchContext

end InputSelection
