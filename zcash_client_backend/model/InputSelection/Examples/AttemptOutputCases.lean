import InputSelection.ProposalTests
import InputSelection.RequestComplete
import InputSelection.AttemptOutputs
import InputSelection.Examples.RoundFixtures

/-!
# Examples for an attempt with transparent outputs that every candidate spends

The payment of 40,000 in Ironwood of the fixed context `sizedSearch`, one Ironwood note worth
30,000, and an attempt whose candidates spend one P2PKH output worth 60,000 (`withOutput`): the
source summary of the attempt, the spend counts at the caps, the mode fee, the search within the
attempt, with the output and without it, and the search within the attempt with the output alone.
The module also holds the theorems about the attempts of a request without a transparent source,
whose candidates spend no transparent output, and about the transparent outputs that the transaction
of a proposal spends.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.AttemptOutputCases

open InputSelection
open InputSelection.Examples.Fixtures (saplingOne ironwoodOne note zat ironwoodAttempt)
open InputSelection.Examples.OneSourceFixtures (ironwoodLists ironwoodOnly)
open InputSelection.Examples.RoundFixtures (sizedSearch)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhCoinbase pqSingle output)

/-- The attempt `ironwoodAttempt` whose candidates spend one P2PKH output worth 60,000. -/
def withOutput : Attempt := { ironwoodAttempt with outputs := [output p2pkh 60_000 0] }

/-- One Ironwood note worth 30,000. -/
def oneNoteLists : SearchLists := ironwoodLists [note 30_000 0] [note 30_000 0]

/-! ## The source summary and the spend counts -/

/-- An attempt whose candidates spend a P2PKH coinbase output and a post-quantum output has all
three facts about the transparent source classes in its source summary. The attempt `withOutput`,
whose candidates spend one P2PKH output that is no coinbase output, has only the fact that a
transparent input class is a source class. -/
example :
    ({ withOutput with outputs := [output p2pkhCoinbase 9_000 0, output pqSingle 9_000 1] } :
        Attempt).sourceSummary =
        { pools := PoolSet.single .ironwood, transparent := true, coinbase := true
          postQuantum := true } ∧
      withOutput.sourceSummary =
        { pools := PoolSet.single .ironwood, transparent := true, coinbase := false
          postQuantum := false } :=
  ⟨rfl, rfl⟩

/-- The facts of the source summary of every attempt agree, by `Attempt.factsAgree_sourceSummary`:
an attempt with a source class with coinbase outputs has a transparent source class. -/
example (a : Attempt) (h : a.sourceSummary.coinbase = true) : a.sourceSummary.transparent = true :=
  a.factsAgree_sourceSummary (.inl h)

/-- Without a transparent output, the source summary of an attempt is that of the notes of its
source value pools, by `Attempt.sourceSummary_of_outputs_eq_nil`. -/
example : ironwoodAttempt.sourceSummary = .ofPools (PoolSet.single .ironwood) :=
  Attempt.sourceSummary_of_outputs_eq_nil rfl

/-- The candidate of the Ironwood note and the output has the source summary of the attempt, by
`Attempt.sourceSummary_ofNotes`. -/
example :
    (Candidate.ofNotes (ironwoodOnly [note 30_000 0]) withOutput.outputs).sourceSummary =
      withOutput.sourceSummary :=
  Attempt.sourceSummary_ofNotes (by decide)

/-- The outputs of `withOutput` have a positive number in the class of P2PKH outputs, by
`SpendableOutput.countIn_pos_iff`. -/
example : 0 < SpendableOutput.countIn withOutput.outputs p2pkh :=
  (SpendableOutput.countIn_pos_iff _ _).mpr ⟨output p2pkh 60_000 0, List.mem_cons_self, rfl⟩

/-- The candidate of the Ironwood note and the outputs of an attempt has a spend in an input class
with coinbase outputs exactly when it has one in a transparent input class with the coinbase status
`true`, by `InputClass.exists_any_transparent?_iff`. -/
example (a : Attempt) :
    (∃ k, 0 < (Candidate.ofNotes (ironwoodOnly [note 30_000 0]) a.outputs).counts k ∧
        k.isCoinbase = true) ↔
      ∃ t, 0 < SpendableOutput.countIn a.outputs t ∧ t.coinbase = true :=
  InputClass.exists_any_transparent?_iff (P := fun k =>
    0 < (Candidate.ofNotes (ironwoodOnly [note 30_000 0]) a.outputs).counts k)

/-- The spend counts at the caps have the cap 101 in the notes of Ironwood, 0 in the notes of
Sapling, and the one output in the class of P2PKH outputs. -/
example :
    sizedSearch.capCounts withOutput (.notes .ironwood) = 101 ∧
      sizedSearch.capCounts withOutput (.notes .sapling) = 0 ∧
      sizedSearch.capCounts withOutput (.transparent p2pkh) = 1 := by
  decide

/-- The spend counts of one Ironwood note and the outputs of `withOutput` are at most every spend
counts that have at least one spend in the notes of Ironwood and at least one in the class of P2PKH
outputs, by `InputClass.ofParts_le`. -/
example (counts : SpendCounts) (hnotes : 1 ≤ counts (.notes .ironwood))
    (houtputs : ∀ t, SpendableOutput.countIn withOutput.outputs t ≤ counts (.transparent t)) :
    ∀ k, InputClass.ofParts (Fun.update (fun _ => 0) .ironwood 1)
      (SpendableOutput.countIn withOutput.outputs) k ≤ counts k :=
  InputClass.ofParts_le (fun x => by
    cases x with
    | ironwood => exact hnotes
    | _ => exact Nat.zero_le _) houtputs

/-! ## The mode fee and the search within the attempt -/

/-- With the change in Sapling, the mode fee of the Ironwood note alone is 20,000. With the output,
it is 30,000. The input that spends the output has 151 bytes, so it counts as two logical actions,
with the marginal fee 5,000 each. -/
example :
    sizedSearch.layout.modeFeeUnder sizedSearch.feeRule (sizedSearch.attemptContext withOutput)
        saplingOne (Candidate.ofNotes (ironwoodOnly [note 30_000 0])).counts = 20_000 ∧
      sizedSearch.layout.modeFeeUnder sizedSearch.feeRule (sizedSearch.attemptContext withOutput)
        saplingOne (Candidate.ofNotes (ironwoodOnly [note 30_000 0]) withOutput.outputs).counts =
          30_000 := by
  decide

/-- The search within `withOutput` has a result: the note of 30,000 and the output of 60,000 pay
40,000 and the fee 30,000, and 20,000 is change in Sapling. The search within the same attempt
without the output has no result. -/
example :
    (sizedSearch.attemptSearch oneNoteLists withOutput .empty).outcome =
        .result (ironwoodOnly [note 30_000 0]) saplingOne
          { changeValues := [zat 20_000], feePaid := zat 30_000 } ∧
      (sizedSearch.attemptSearch oneNoteLists ironwoodAttempt .empty).outcome = .noResult := by
  decide

/-! ## The outputs alone -/

/-- The attempt `withOutput` without a source value pool. -/
def outputAlone : Attempt := { withOutput with sources := fun _ => false }

/-- The only candidate of `outputAlone` has no note. An attempt without a source value pool and
without a transparent output has no candidate, no step and no result. -/
example :
    outputAlone.candidatesWithoutNotes = [fun _ => []] ∧
      ({ outputAlone with outputs := [] } : Attempt).candidatesWithoutNotes = [] ∧
      sizedSearch.attemptSteps oneNoteLists { outputAlone with outputs := [] } = [] ∧
      (sizedSearch.attemptSearch oneNoteLists { outputAlone with outputs := [] } .empty).outcome =
        .noResult :=
  ⟨rfl, rfl, rfl, rfl⟩

/-- The search within `outputAlone` evaluates the output alone. The output of 60,000 pays 40,000 and
the fee 20,000. The request has a change memo, and the change output in Ironwood is worth 0. The
change in Sapling fails before it: the fee is then 30,000. -/
example :
    ((sizedSearch.withMemo true).attemptSearch oneNoteLists outputAlone .empty).outcome =
      .result (fun _ => []) ironwoodOne
        { changeValues := [zat 0], feePaid := zat 20_000 } := by
  decide

/-- The candidate without a note is a selection of the eligible notes of `outputAlone` in every
view, and it has no source value pool, by `SearchContext.selection_of_mem_candidatesWithoutNotes`
and `Attempt.mem_candidatesWithoutNotes_iff`. -/
example (v : WalletView) :
    (∃ s : Selection (v.attemptEligible 5_000 outputAlone.sources outputAlone.locks
        outputAlone.outputs), s.notes = fun _ => []) ∧
      (Candidate.ofNotes (fun _ => []) outputAlone.outputs).sources = fun _ => false :=
  SearchContext.selection_of_mem_candidatesWithoutNotes v 5_000 rfl
    ((outputAlone.mem_candidatesWithoutNotes_iff _).mpr ⟨List.cons_ne_nil _ _, rfl⟩)

/-! ## The attempts and the proposals of a request -/

/-- For a request without a transparent source, the candidates of every attempt spend no transparent
output, by `SearchContext.outputs_eq_nil_of_no_sources`. So `withOutput` is no attempt of a request
of `sizedSearch`. -/
example (lists : SearchLists) : withOutput ∉ sizedSearch.attempts lists := fun h =>
  List.cons_ne_nil _ _ (SearchContext.outputs_eq_nil_of_no_sources (fun _ => rfl) h)

/-- The output of `withOutput` is the first transparent input of a proposal from a result of
`withOutput`, by `SearchContext.TestedProposal.outputs_prefix`, and the call of the balance function
for the candidate of the proposal returns the balance of the proposal, by
`SearchContext.TestedProposal.balanceCall_eq`. -/
example {splits? : Option (AttemptKind → SourceSummary → List ChangeMode)} {P : Proposal}
    (h : sizedSearch.TestedProposal splits? withOutput P) :
    [output p2pkh 60_000 0] <+: P.attempt.outputs ∧
      sizedSearch.balanceCall P.attempt P.candidate P.changeMode = .ok P.balance :=
  ⟨h.outputs_prefix, h.balanceCall_eq⟩

end InputSelection.Examples.AttemptOutputCases
