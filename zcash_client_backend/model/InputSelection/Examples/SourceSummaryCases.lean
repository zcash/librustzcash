import InputSelection.LowerBound
import InputSelection.Notes
import InputSelection.Examples.Fixtures
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for source summaries

The input classes that hold coinbase outputs and post-quantum outputs; the source summary of a
candidate of notes, of the candidate of a list of notes for each value pool, and of candidates with
one Ironwood note and one transparent input; candidates with the same source classes; and a context
of the rules whose change strategy lists other change modes for a source class with coinbase
outputs, with two candidates that have the same source value pools and differ in rule V3. The module
also has source summaries whose facts about the transparent source classes do not agree, which no
candidate has, and candidates with and without the notes of Ironwood as their only source class.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.SourceSummaryCases

open InputSelection
open InputSelection.Examples.Fixtures (nu8Context oneNote twoNotes saplingOne)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhCoinbase pqSingle p2pkhMode countsAt oneInput)

/-! ## Input classes with coinbase outputs and with post-quantum outputs -/

/-- The class of P2PKH coinbase outputs holds coinbase outputs and no post-quantum outputs. The
class of post-quantum outputs holds post-quantum outputs and no coinbase outputs. The class of other
P2PKH outputs and the notes of a value pool hold neither. -/
example :
    (InputClass.transparent p2pkhCoinbase).isCoinbase = true ∧
      (InputClass.transparent p2pkhCoinbase).isPostQuantum = false ∧
      (InputClass.transparent pqSingle).isCoinbase = false ∧
      (InputClass.transparent pqSingle).isPostQuantum = true ∧
      (InputClass.transparent p2pkh).isCoinbase = false ∧
      (InputClass.transparent p2pkh).isPostQuantum = false ∧
      ∀ x, (InputClass.notes x).isCoinbase = false ∧
        (InputClass.notes x).isPostQuantum = false := by
  decide

/-- The class of P2PKH coinbase outputs has no value pool, by
`InputClass.pool?_eq_none_of_any_transparent?`. -/
example : (InputClass.transparent p2pkhCoinbase).pool? = none :=
  InputClass.pool?_eq_none_of_any_transparent? (p := TransparentClass.coinbase) (by decide)

/-! ## The source summary of a candidate -/

/-- The candidate with one Ironwood note worth 60,000 and one input worth 10,000 of the transparent
input class `t`. -/
def noteAndInput (t : TransparentClass) : Candidate :=
  { counts := fun k => (oneNote .ironwood 60_000).counts k + countsAt t 1 k
    totals := fun k => (oneNote .ironwood 60_000).totals k + countsAt t 10_000 k }

/-- The source summary of a candidate with one Ironwood note is that of the notes of Ironwood, by
`Candidate.NotesOnly.sourceSummary_eq`. -/
example :
    (oneNote .ironwood 60_000).sourceSummary = .ofPools (oneNote .ironwood 60_000).sources ∧
      (oneNote .ironwood 60_000).sources = PoolSet.single .ironwood :=
  ⟨Candidate.NotesOnly.sourceSummary_eq (by decide), by decide⟩

/-- The source summary of a candidate of a list of notes for each value pool, without a transparent
output, is that of the notes of its source value pools, by `Candidate.notesOnly_ofNotes` and
`Candidate.NotesOnly.sourceSummary_eq`. -/
example (notes : Pool → List Note) :
    (Candidate.ofNotes notes).sourceSummary = .ofPools (Candidate.ofNotes notes).sources :=
  (Candidate.notesOnly_ofNotes notes).sourceSummary_eq

/-- With an Ironwood note and one transparent input, the only source value pool is Ironwood, and a
transparent input class is a source class. A source class holds coinbase outputs with a P2PKH
coinbase input, and a source class holds post-quantum outputs with a post-quantum input. With a
P2PKH input that is no coinbase output, neither holds. -/
example :
    (∀ t, (noteAndInput t).sourceSummary.pools = PoolSet.single .ironwood) ∧
      (∀ t, (noteAndInput t).sourceSummary.transparent = true) ∧
      (noteAndInput p2pkhCoinbase).sourceSummary.coinbase = true ∧
      (noteAndInput p2pkhCoinbase).sourceSummary.postQuantum = false ∧
      (noteAndInput pqSingle).sourceSummary.coinbase = false ∧
      (noteAndInput pqSingle).sourceSummary.postQuantum = true ∧
      (noteAndInput p2pkh).sourceSummary.coinbase = false ∧
      (noteAndInput p2pkh).sourceSummary.postQuantum = false :=
  ⟨fun t => (Candidate.pools_sourceSummary _).trans
    (funext fun x => by cases x <;> rfl),
    fun t => decide_eq_true ⟨.transparent t, by
      show 0 < 0 + countsAt t 1 (.transparent t)
      rw [countsAt, SpendCounts.single_self]
      decide, rfl⟩, by decide⟩

/-- The source summary of a candidate with one Ironwood note alone has no transparent source class,
by `Candidate.transparent_sourceSummary_eq_false_iff`. -/
example : (oneNote .ironwood 60_000).sourceSummary.transparent = false :=
  (Candidate.transparent_sourceSummary_eq_false_iff _).mpr (by decide)

/-- Three source summaries without a transparent source class, and with a source class with coinbase
outputs, with post-quantum outputs, or with both. Their facts do not agree
(`SourceSummary.FactsAgree`), and no candidate has one of them, by
`Candidate.factsAgree_sourceSummary`. -/
example (U : PoolSet) (c : Candidate) :
    ∀ src ∈ [SourceSummary.mk U false true false, ⟨U, false, false, true⟩, ⟨U, false, true, true⟩],
      ¬ src.FactsAgree ∧ c.sourceSummary ≠ src := by
  have hnot : ∀ src ∈
      [SourceSummary.mk U false true false, ⟨U, false, false, true⟩, ⟨U, false, true, true⟩],
      ¬ src.FactsAgree := by
    simp [SourceSummary.FactsAgree]
  exact fun src hsrc =>
    ⟨hnot src hsrc, fun h => hnot src hsrc (h ▸ c.factsAgree_sourceSummary)⟩

/-- With one Ironwood note alone, the notes of Ironwood are the only source class. They are not the
only one beside a transparent input of any class, and beside a Sapling note. -/
example :
    (oneNote .ironwood 60_000).sourceSummary.OnlySource .ironwood ∧
      (∀ t ∈ TransparentClass.all, ¬ (noteAndInput t).sourceSummary.OnlySource .ironwood) ∧
      ¬ (twoNotes .sapling 10 .ironwood 60_000).sourceSummary.OnlySource .ironwood := by
  decide

/-- When the notes of the value pool `x` are the only source class of a candidate, the candidate has
no input of another input class, by `Candidate.onlySource_iff`. -/
example (c : Candidate) (x : Pool) (h : c.sourceSummary.OnlySource x) (t : TransparentClass) :
    c.counts (.transparent t) = 0 :=
  ((c.onlySource_iff x).mp h).2 _ fun heq => InputClass.notes_ne_transparent x t heq.symm

/-- Two Ironwood notes and one Ironwood note have the same source summary, by
`Candidate.sourceSummary_eq_of_counts_eq_addOne`: the second note is in a source class. -/
example (totals : InputTotals) :
    Candidate.sourceSummary
        { counts := (oneNote .ironwood 60_000).counts.addOne (.notes .ironwood)
          totals := totals } =
      (oneNote .ironwood 60_000).sourceSummary :=
  Candidate.sourceSummary_eq_of_counts_eq_addOne (k := .notes .ironwood) (by decide) rfl

/-- An Ironwood note worth 60,000 and one worth 10 have the same source summary, by
`Candidate.sourceSummary_eq_of_counts_eq`. The value of an input does not enter the source
summary. -/
example : (oneNote .ironwood 60_000).sourceSummary = (oneNote .ironwood 10).sourceSummary :=
  Candidate.sourceSummary_eq_of_counts_eq rfl

/-- One P2PKH input and seven P2PKH inputs have the same source classes, so the two candidates have
the same source summary, by `Candidate.sourceSummary_eq_of_sameSources`. -/
example (totals totals' : InputTotals) :
    Candidate.sourceSummary { counts := countsAt p2pkh 1, totals := totals } =
      Candidate.sourceSummary { counts := countsAt p2pkh 7, totals := totals' } :=
  Candidate.sourceSummary_eq_of_sameSources
    (show SameSources (countsAt p2pkh 1) (countsAt p2pkh 7) by decide)

/-- The inputs from outside a value pool. Two spend counts with the same source classes both have an
input from outside a value pool `x`, or both have none. -/
example {counts counts' : SpendCounts} (h : SameSources counts counts') (x : Pool) :
    0 < sumClassesExcept counts (.notes x) ↔ 0 < sumClassesExcept counts' (.notes x) := by
  have hzero : ∀ k, counts k = 0 ↔ counts' k = 0 := fun k => by
    have := h k
    omega
  rw [Nat.pos_iff_ne_zero, Nat.pos_iff_ne_zero, ne_eq, ne_eq, sumClassesExcept_eq_zero_iff,
    sumClassesExcept_eq_zero_iff]
  exact not_congr (forall_congr' fun k => imp_congr_right fun _ => hzero k)

/-! ## Rule V3 and the source summary -/

/-- The context `nu8Context` with a change strategy that lists one change output in Sapling when a
source class holds coinbase outputs, and one P2PKH change output otherwise. -/
def coinbaseContext : RuleContext :=
  { nu8Context with changeModes := fun src => if src.coinbase then [saplingOne] else [p2pkhMode] }

/-- Rule V3 is not a function of the source value pools. A P2PKH input and a P2PKH coinbase input
give two candidates without a source value pool. Rule V3 holds for the P2PKH change output with the
first candidate, and does not hold with the second. -/
example :
    (oneInput p2pkh 60_000).sources = (oneInput p2pkhCoinbase 60_000).sources ∧
      RuleV3 coinbaseContext (oneInput p2pkh 60_000) p2pkhMode ∧
      ¬ RuleV3 coinbaseContext (oneInput p2pkhCoinbase 60_000) p2pkhMode := by
  decide

/-- Rule V3 is a function of the source summary, by `ruleV3_iff_of_sourceSummary_eq`: rule V3 holds
with one P2PKH coinbase input exactly when it holds with three, for every change mode. -/
example (m : ChangeMode) (totals : InputTotals) :
    RuleV3 coinbaseContext (oneInput p2pkhCoinbase 60_000) m ↔
      RuleV3 coinbaseContext { counts := countsAt p2pkhCoinbase 3, totals := totals } m :=
  ruleV3_iff_of_sourceSummary_eq (Candidate.sourceSummary_eq_of_sameSources
    (show SameSources (countsAt p2pkhCoinbase 1) (countsAt p2pkhCoinbase 3) by decide)) _ m

end InputSelection.Examples.SourceSummaryCases
