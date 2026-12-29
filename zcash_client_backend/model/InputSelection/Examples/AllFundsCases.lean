import InputSelection.AllFundsSelection
import InputSelection.Examples.AllFundsFixtures

/-!
# Examples for the selection of an all-funds request

The named input classes and their lists; the taken choices and the kept choice when all inputs fit
one transaction, and when they do not; two value pools of which the smaller set of sources wins; two
choices with the same residual; a coinbase shielding of the outputs of two classes with the count 1;
a send-max to a transparent recipient with coinbase outputs alone; the errors of the selection; and
a greater residual with more inputs of one source. The root module `InputSelection` and the model
modules import no example module. `lake build` checks every example module. -/

namespace InputSelection.Examples.AllFundsCases

open InputSelection
open InputSelection.Examples.Fixtures (countsOf notesOf note defaultLimits allPools)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.AllFundsFixtures

/-- The counts of `a` P2PKH outputs and `b` outputs of the other legacy class. -/
def legacyCounts (a b : Nat) : SpendCounts :=
  transparentCounts fun t => if t = p2pkh then a else if t = otherLegacy then b else 0

/-! ## The named input classes and their lists -/

/-- The named input classes: the value pools in the pool order, and then the transparent classes, by
kind first, and of one kind the class with the smaller input first. A class with coinbase outputs is
not named beside a transparent residual output. -/
example :
    let sc := allFunds allPools [pqSingle, otherLegacy, p2pkh, p2pkhCoinbase] fromNU8Rule
    (AllFundsRequest.sendMaxToTransparent sc 34).classes =
      [.notes .sapling, .notes .orchard, .notes .ironwood, .transparent p2pkh,
        .transparent otherLegacy, .transparent pqSingle] := by
  decide

/-- The lists hold eligible inputs alone, most valuable first. The floor of the P2PKH class is
1,000. With the byte budget 604, the cap of the class is 4, and the list has every output but that
of 900. With the byte budget 310, the cap is 2. A value pool is named also when its cap is 0. -/
example :
    let q := fun budget => { sendMaxOutputs budget with
      context := { (sendMaxOutputs budget).context with feeRule := fromNU8Rule } }
    let lists := fun budget => (viewOf [output p2pkh 5_000 0, output p2pkh 900 1,
      output p2pkh 7_000 2, output p2pkh 6_000 3]).searchLists (q budget).params
    (q 604).params.outputCap p2pkh = 4 ∧
      (q 604).values (lists 604) (.transparent p2pkh) = [7_000, 6_000, 5_000] ∧
      (q 310).values (lists 310) (.transparent p2pkh) = [7_000, 6_000] ∧
      (q 310).lengths (lists 310) (.transparent p2pkh) = 2 ∧
      (q 310).populated (lists 310) = [.transparent p2pkh] ∧
      ({ sendMaxNotes with context := { sendMaxNotes.context with
          limits := { defaultLimits with bundleLimit := fun _ => 0 } } }).namedPool .ironwood =
        true := by
  decide

/- `decide` does not reduce the function that sorts the notes of a view. `#guard` compares the
written-out lists of the five notes with the lists of the view, for each value pool and each of the
two requests. -/
#guard Pool.all.all fun x =>
  let lists := fiveNotesView.searchLists sendMaxNotes.params
  lists.mostValuable x sendMaxNotes.locks = fiveNotes.mostValuable x sendMaxNotes.locks ∧
    lists.oldestFirst x sendMaxNotes.locks = fiveNotes.oldestFirst x sendMaxNotes.locks
#guard Pool.all.all fun x =>
  let lists := fiveNotesView.searchLists sendMaxThree.params
  lists.mostValuable x sendMaxThree.locks = threeOfFiveNotes.mostValuable x sendMaxThree.locks ∧
    lists.oldestFirst x sendMaxThree.locks = threeOfFiveNotes.oldestFirst x sendMaxThree.locks

/-! ## The selection -/

/-- All inputs fit one transaction. The wallet takes one choice, with all five notes of 33,000 in
all. The mode fee is 5,000. -/
example :
    sendMaxNotes.takenChoices fiveNotes = [countsOf 0 0 5] ∧
      sendMaxNotes.select fiveNotes =
        .ok (some { counts := countsOf 0 0 5, residual := 28_000 }) := by
  decide

/-- The notes do not fit one transaction. With at most three actions in the Ironwood bundle, the cap
of Ironwood is 3, and the list has the three most valuable notes, of 24,000 in all. The wallet takes
the choice with all notes of the list. The mode fee is 3,000. -/
example :
    sendMaxThree.withinLimits (countsOf 0 0 5) = false ∧ sendMaxThree.params.cap .ironwood = 3 ∧
      sendMaxThree.takenChoices threeOfFiveNotes = [countsOf 0 0 3] ∧
      sendMaxThree.select threeOfFiveNotes =
        .ok (some { counts := countsOf 0 0 3, residual := 21_000 }) := by
  decide

/-- Two value pools of which the smaller set of sources wins. The wallet takes the full choice of
each set. The Orchard note of 1,001 adds a bundle with two logical actions, which costs 2,000. So
the residual is 28,000 for the Ironwood note of 30,000 alone, and 27,001 with the Orchard note. -/
example :
    sendMaxNotes.takenChoices orchardAndIronwood =
        [countsOf 0 1 1, countsOf 0 1 0, countsOf 0 0 1] ∧
      sendMaxNotes.residualOf (sendMaxNotes.candidateOf orchardAndIronwood (countsOf 0 1 1)) =
        27_001 ∧
      sendMaxNotes.select orchardAndIronwood =
        .ok (some { counts := countsOf 0 0 1, residual := 28_000 }) := by
  decide

/-- Two choices with the same residual. Each class has two outputs of 5,000, with inputs of 151 and
179 bytes, and the byte budget is 509. The four outputs do not fit. The choices of two outputs of
one class and one of the other fit, and both have the residual 14,000. The wallet keeps the first,
with two outputs of the first class. -/
example :
    let q := sendMaxOutputs 509
    let lists := (viewOf [output p2pkh 5_000 0, output p2pkh 5_000 1, output otherLegacy 5_000 2,
      output otherLegacy 5_000 3]).searchLists q.params
    q.takenChoices lists =
        [legacyCounts 2 1, legacyCounts 1 2, legacyCounts 2 0, legacyCounts 0 2] ∧
      q.residualOf (q.candidateOf lists (legacyCounts 1 2)) = 14_000 ∧
      q.select lists = .ok (some { counts := legacyCounts 2 1, residual := 14_000 }) := by
  decide

/-- A coinbase shielding of the outputs of two classes with the count 1. Each class has one output
of 50,000. One input in all satisfies the bound, and two do not. So the wallet takes no choice from
the set of both classes, and keeps the output of the first class. With the count 2 it keeps both.
With the count 0 it takes no choice. -/
example :
    let lists := fun limit => (viewOf [output p2pkhCoinbase 50_000 0,
      output otherCoinbase 50_000 1]).searchLists (shieldCoinbase limit).params
    (shieldCoinbase 1).takenChoices (lists 1) =
        [countsAt p2pkhCoinbase 1, countsAt otherCoinbase 1] ∧
      (shieldCoinbase 1).select (lists 1) =
        .ok (some { counts := countsAt p2pkhCoinbase 1, residual := 49_000 }) ∧
      (shieldCoinbase 2).select (lists 2) =
        .ok (some
          { counts := (countsAt p2pkhCoinbase 1).addOne (.transparent otherCoinbase)
            residual := 99_000 }) ∧
      (shieldCoinbase 0).select (lists 0) = .ok none := by
  decide

/-- A send-max to a P2PKH recipient under a spend policy that permits coinbase outputs alone. The
request meets the preconditions, and has no named input class. So the selection has no choice, for a
view with a coinbase output and for an empty view. The wallet returns an error of its own for such a
request before the selection. -/
example :
    let q := AllFundsRequest.sendMaxToTransparent
      (allFunds (fun _ => false) [p2pkhCoinbase] (.fixed 1_000)) p2pkhOutputSize
    q.MeetsPreconditions ∧ q.classes = [] ∧
      q.select ((viewOf [output p2pkhCoinbase 50_000 0]).searchLists q.params) = .ok none ∧
      q.select ((viewOf []).searchLists q.params) = .ok none := by
  decide

/-! ## The errors of the selection -/

/-- An error of the fee rule ends the selection, although a smaller set of sources would pay. The
marginal fee is 630,000,000,000,000. The Ironwood note of 1,300,000,000,000,000 and the Orchard note
of 640,000,000,000,000 are worth less than `MAX_MONEY` together. The wallet takes the choice with
both notes first. Its four logical actions cost more than `MAX_MONEY`. Without the Orchard note, the
residual is 40,000,000,000,000. No standard rule has this marginal fee. -/
example :
    let q := { sendMaxNotes with context :=
      { sendMaxNotes.context with feeRule := .zip317 630_000_000_000_000 2 .standardFromNU8 } }
    let ironwood := [note 1_300_000_000_000_000 0]
    q.select (notesByValue (notesOf [] [note 640_000_000_000_000 0] ironwood)) =
        .error .feeUnavailable ∧
      q.select (notesByValue (notesOf [] [] ironwood)) =
        .ok (some { counts := countsOf 0 0 1, residual := 40_000_000_000_000 }) := by
  decide

/-- Input totals above `MAX_MONEY` end the selection too. The example calls the selection directly,
without the test of the range that the wallet makes for a request before. No wallet has such
notes. -/
example :
    sendMaxNotes.select (notesByValue (notesOf [] [] [note MAX_MONEY 0, note MAX_MONEY 1])) =
      .error .inputTotalOutOfRange := by
  decide

/-- The error of a price names its cause, by `AllFundsRequest.price_eq_error`: with a mode fee of at
most `MAX_MONEY`, the error is that of the input totals. -/
example (q : AllFundsRequest) (lists : SearchLists) (counts : SpendCounts) (e : SearchError)
    (hfee : q.modeFee counts ≤ MAX_MONEY) (h : q.price lists counts = .error e) :
    e = .inputTotalOutOfRange :=
  (AllFundsRequest.price_eq_error h).elim (fun h' => absurd h'.2 (Nat.not_lt_of_le hfee))
    fun h' => h'.1

/-! ## The theorems on the kept choice -/

/-- The kept choice of the example with two value pools has the greatest residual of all choices
within the limits, by `AllFundsRequest.select_greatest`. -/
example (counts : SpendCounts) (hsome : ∃ k, 0 < counts k)
    (hclasses : ∀ k, 0 < counts k → k ∈ sendMaxNotes.classes)
    (hlen : ∀ k, counts k ≤ sendMaxNotes.lengths orchardAndIronwood k)
    (hwithin : sendMaxNotes.withinLimits counts = true) :
    sendMaxNotes.residualOf (sendMaxNotes.candidateOf orchardAndIronwood counts) ≤ 28_000 := by
  have h : sendMaxNotes.select orchardAndIronwood =
      .ok (some { counts := countsOf 0 0 1, residual := 28_000 }) := by decide
  obtain ⟨_, hc, hle⟩ := AllFundsRequest.select_greatest h hsome hclasses hlen hwithin
  cases hc
  exact hle

/-- With more inputs of one source, the residual is greater, by
`AllFundsRequest.residualOf_candidateOf_lt`. The Ironwood notes are worth 9,000, 8,000, 7,000, 5,000
and 4,000. The residual is 7,000 with one note, 15,000 with two and 21,000 with three. -/
example :
    let residual := fun n =>
      sendMaxNotes.residualOf (sendMaxNotes.candidateOf fiveNotes (countsOf 0 0 n))
    (residual 1 = 7_000 ∧ residual 2 = 15_000 ∧ residual 3 = 21_000) ∧ residual 1 < residual 3 :=
  ⟨by decide, sendMaxNotes.residualOf_candidateOf_lt fiveNotes (by decide) (by decide) (by decide)
    (k := .notes .ironwood) (by decide)⟩

/-- The wallet keeps no choice exactly when it takes none, by
`AllFundsRequest.select_eq_none_iff`. With the byte budget 150 no P2PKH input fits, and the wallet
takes no choice. -/
example :
    let q := sendMaxOutputs 150
    let lists := (viewOf [output p2pkh 5_000 0]).searchLists q.params
    (q.select lists = .ok none ↔ q.takenChoices lists = []) ∧ q.takenChoices lists = [] :=
  ⟨AllFundsRequest.select_eq_none_iff, by decide⟩

end InputSelection.Examples.AllFundsCases
