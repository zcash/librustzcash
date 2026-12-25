import InputSelection.AllFundsLists
import InputSelection.Examples.AllFundsFixtures

/-!
# Examples for a selection of counts with fixed inputs

A selection in which the wallet keeps the choice without a further input; one in which it keeps a
choice with a further input; a choice with a further input that ties with the choice without one;
two choices with the same residual of which the first has fewer inputs; a selection in which the
limits leave room for one input beside the fixed ones; fixed inputs that break a limit alone; a
selection without a list and with no fixed input; an error of the fee rule for the fixed inputs
alone; and the theorems on the kept choice, instantiated. The root module `InputSelection` and the
model modules import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.CountSelectionCases

open InputSelection
open InputSelection.Examples.Fixtures
  (countsOf notesOf note oneNote defaultLimits)
open InputSelection.Examples.TransparentFixtures (p2pkh oneInput fromNU8Rule)
open InputSelection.Examples.AllFundsFixtures

/-- The selection of the request `q` for the lists of the notes `notes`, written out by value, with
the fixed inputs `fixed`. -/
def withFixed (q : AllFundsRequest) (fixed : Candidate) (notes : Pool → List Note) :
    CountSelection :=
  { q.selection (notesByValue notes) with fixed := fixed }

/-- A fixed Ironwood note of 30,000. The residual output is in Ironwood. -/
def fixedThirty : Candidate := oneNote .ironwood 30_000

/-- `n` fixed Ironwood notes of `total` in all. -/
def fixedNotes (n total : Nat) : Candidate :=
  { counts := countsOf 0 0 n, totals := countsOf 0 0 total }

/-! ## The kept choice -/

/-- The wallet keeps the choice without a further input. With the fixed note alone the mode fee is
2,000, and the residual is 28,000. The Orchard note of 1,001 adds a bundle with two logical actions,
which costs 2,000. The wallet takes the choice without a further input last. -/
example :
    let s := withFixed sendMaxNotes fixedThirty (notesOf [] [note 1_001 0] [])
    s.HasFixed ∧ s.takenChoices = [countsOf 0 1 0, countsOf 0 0 0] ∧
      s.residualOf (s.candidateOf (countsOf 0 1 0)) = 27_001 ∧
      s.select = .ok (some { counts := countsOf 0 0 0, residual := 28_000 }) := by
  decide

/-- The wallet keeps a choice with a further input. An Orchard note of 9,000 is worth more than its
bundle costs. The candidate of the kept choice has the fixed note too. -/
example :
    let s := withFixed sendMaxNotes fixedThirty (notesOf [] [note 9_000 0] [])
    s.takenChoices = [countsOf 0 1 0, countsOf 0 0 0] ∧
      s.select = .ok (some { counts := countsOf 0 1 0, residual := 35_000 }) ∧
      (s.candidateOf (countsOf 0 1 0)).counts = countsOf 0 1 1 ∧
      (s.candidateOf (countsOf 0 1 0)).totals = countsOf 0 9_000 30_000 := by
  decide

/-- Two choices with the same residual. An Orchard note of 2,000 pays exactly for its bundle, and
the residual is 28,000 with it and without it. The wallet takes the choice with the note first, and
keeps it. So the transaction spends a further note for the same residual, with a mode fee of 4,000
in the place of 2,000. -/
example :
    let s := withFixed sendMaxNotes fixedThirty (notesOf [] [note 2_000 0] [])
    s.residualOf (s.candidateOf (countsOf 0 0 0)) = 28_000 ∧
      s.modeFee (s.candidateOf (countsOf 0 0 0)).counts = 2_000 ∧
      s.modeFee (s.candidateOf (countsOf 0 1 0)).counts = 4_000 ∧
      s.select = .ok (some { counts := countsOf 0 1 0, residual := 28_000 }) := by
  decide

/-- Two choices with a further input and the same residual, of which the first has fewer inputs. The
fixed input is a P2PKH output of 10,000, the residual output is transparent with 42 bytes, and the
sum of the ZIP 218 numbers of the bundles is at most 2. The Orchard note of 30,000 alone and the two
Ironwood notes of 15,000 each have two actions, by the padding, and the choices with notes of both
value pools break the limit. Both choices have a mode fee of 4,000 and the residual 36,000. The
wallet takes the choice with the Orchard note first, and keeps it. -/
example :
    let q := AllFundsRequest.sendMaxToTransparent
      { allFunds (fun x => decide (x ≠ .sapling)) [] fromNU8Rule with
        limits := { defaultLimits with globalLimit := 2 } } 42
    let s := withFixed q (oneInput p2pkh 10_000)
      (notesOf [] [note 30_000 0] [note 15_000 0, note 15_000 1])
    s.takenChoices = [countsOf 0 1 0, countsOf 0 0 2, countsOf 0 0 0] ∧
      s.takenChoices.map (fun counts => s.residualOf (s.candidateOf counts)) =
        [36_000, 36_000, 8_000] ∧
      s.modeFee (s.candidateOf (countsOf 0 1 0)).counts = 4_000 ∧
      s.select = .ok (some { counts := countsOf 0 1 0, residual := 36_000 }) := by
  decide

/-- The limits count the fixed inputs, also in the class of a list. With at most three actions in
the Ironwood bundle and two fixed Ironwood notes, there is room for one of three further notes. The
wallet keeps the most valuable one. -/
example :
    let s := withFixed sendMaxThree (fixedNotes 2 20_000)
      (notesOf [] [] [note 9_000 0, note 8_000 1, note 7_000 2])
    s.choiceWithinLimits (countsOf 0 0 1) = true ∧
      s.choiceWithinLimits (countsOf 0 0 2) = false ∧
      s.takenChoices = [countsOf 0 0 1, countsOf 0 0 0] ∧
      s.select = .ok (some { counts := countsOf 0 0 1, residual := 26_000 }) := by
  decide

/-! ## Without a kept choice -/

/-- The fixed inputs break a limit alone: four fixed Ironwood notes with at most three actions in
the Ironwood bundle. The wallet takes no choice, and computes no fee. So the selection has no error
also with the marginal fee `MAX_MONEY`, with which the price of that choice is an error. -/
example :
    let notes := notesOf [] [note 9_000 0] []
    let s := withFixed sendMaxThree (fixedNotes 4 40_000) notes
    let s' := { s with feeRule := .zip317 MAX_MONEY 2 .standardFromNU8 }
    s.HasFixed ∧ s.choiceWithinLimits (countsOf 0 0 0) = false ∧ s.takenChoices = [] ∧
      s.select = .ok none ∧ s'.price (countsOf 0 0 0) = .error .feeUnavailable ∧
      s'.select = .ok none := by
  decide

/-- Without an input in a list, the choice without a further input is the only one that the wallet
can take. It takes that choice when some input is fixed and the fixed inputs are within the limits.
Without a fixed input the wallet takes no choice, although the transaction without an input is
within the limits. -/
example :
    let noNotes := notesOf [] [] []
    (withFixed sendMaxNotes fixedThirty noNotes).takenChoices = [countsOf 0 0 0] ∧
      (withFixed sendMaxNotes fixedThirty noNotes).select =
        .ok (some { counts := countsOf 0 0 0, residual := 28_000 }) ∧
      (withFixed sendMaxNotes .empty noNotes).choiceWithinLimits (countsOf 0 0 0) = true ∧
      (withFixed sendMaxNotes .empty noNotes).select = .ok none := by
  decide

/-- The mode fee of the fixed inputs alone exceeds `MAX_MONEY`. The selection ends with the error of
the fee rule, and the choice of its price is a taken choice, by
`CountSelection.exists_of_select_eq_error`. -/
example :
    let s := { withFixed sendMaxNotes fixedThirty (notesOf [] [] []) with
      feeRule := .zip317 MAX_MONEY 2 .standardFromNU8 }
    s.select = .error .feeUnavailable ∧
      ∃ counts ∈ s.takenChoices, s.price counts = .error .feeUnavailable := by
  intro s
  have h : s.select = .error .feeUnavailable := by decide
  exact ⟨h, CountSelection.exists_of_select_eq_error h⟩

/-! ## The theorem on the kept choice -/

/-- The kept choice of the first example has the greatest residual of all choices within the limits
with the fixed note, by `CountSelection.select_greatest`. The choice `counts` can have no further
input, because the fixed note is an input of its candidate. -/
example (counts : SpendCounts) :
    let s := withFixed sendMaxNotes fixedThirty (notesOf [] [note 1_001 0] [])
    (∀ k, 0 < counts k → k ∈ s.classes) → (∀ k, counts k ≤ s.lengths k) →
      s.choiceWithinLimits counts = true → s.residualOf (s.candidateOf counts) ≤ 28_000 := by
  intro s hclasses hlen hwithin
  have h : s.select = .ok (some { counts := countsOf 0 0 0, residual := 28_000 }) := by decide
  obtain ⟨_, hc, hle⟩ := CountSelection.select_greatest sendMaxNotes.nodup_classes
    (sendMaxNotes.classFloor_lt_of_mem_values _) h
    ⟨.notes .ironwood, Nat.lt_of_lt_of_le (by decide : 0 < fixedThirty.counts (.notes .ironwood))
      (Nat.le_add_left ..)⟩ hclasses hlen hwithin
  cases hc
  exact hle

end InputSelection.Examples.CountSelectionCases
