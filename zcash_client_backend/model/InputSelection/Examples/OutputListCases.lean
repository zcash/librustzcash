import InputSelection.AgreeingLists
import InputSelection.Examples.AttemptListFixtures
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for the note lists of an attempt with transparent outputs

The view `view` of the module `AttemptListFixtures`, and an attempt with the source value pools
Sapling and Ironwood in which every candidate spends two transparent outputs worth 13,000 in all
(`twoOutputs`): the eligible notes of the attempt, its all-notes candidate from the lists, the
members of its families from the lists, and the least sufficient count of the family by value with
and without the outputs. At the end of the module, `#guard` runs the functions of the wallet on the
lists themselves.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OutputListCases

open InputSelection
open InputSelection.Examples.Fixtures
  (nu8Context nu8Layout fixedRule ironwoodOne noteCountsOf unlockedFirst)
open InputSelection.Examples.AttemptListFixtures (view saplingAndIronwood params)
open InputSelection.Examples.TransparentFixtures (p2pkh pqSingle output)

/-- A P2PKH output worth 10,000 and a post-quantum output worth 3,000. -/
def twoOutputs : List SpendableOutput := [output p2pkh 10_000 0, output pqSingle 3_000 1]

/-- The eligible notes of the attempt with the source value pools Sapling and Ironwood, both lock
classes, and the outputs `twoOutputs`. -/
abbrev withOutputs : EligibleNotes (params 4).floor :=
  view.attemptEligible (params 4).floor saplingAndIronwood unlockedFirst twoOutputs

/-- The eligible notes of the attempt are worth 43,000. With the two outputs, they are worth
56,000. The notes of the attempt are the same without the outputs. -/
example :
    (view.attemptEligible (params 4).floor saplingAndIronwood unlockedFirst).totalValue = 43_000 ∧
      withOutputs.totalValue = 56_000 ∧
      ∀ x, withOutputs.notes x =
        (view.attemptEligible (params 4).floor saplingAndIronwood unlockedFirst).notes x :=
  ⟨by decide, by decide, fun _ => rfl⟩

/-- From the lists of the view, `SearchLists.allNotesCandidate?` returns the all-notes candidate of
the attempt, by `WalletView.allNotesCandidate?_searchLists_of_totalValue_le`. It has one spend in
the class of P2PKH outputs, worth 10,000, and one in the class of post-quantum outputs. -/
example :
    (view.searchLists (params 4)).allNotesCandidate? saplingAndIronwood unlockedFirst twoOutputs =
        some withOutputs.allNotes.candidate ∧
      withOutputs.allNotes.candidate.counts (.transparent p2pkh) = 1 ∧
      withOutputs.allNotes.candidate.totals (.transparent p2pkh) = 10_000 ∧
      withOutputs.allNotes.candidate.counts (.transparent pqSingle) = 1 :=
  ⟨WalletView.allNotesCandidate?_searchLists_of_totalValue_le (by decide), by decide, by decide,
    by decide⟩

/-- For every count, the member of the family from the list by value and the member of the family
from the list by age spend the two outputs. -/
example (a : Nat) :
    ((view.searchLists (params 4)).valueMember (params 4) saplingAndIronwood unlockedFirst
        twoOutputs (noteCountsOf 1 0 0) .ironwood a).totals (.transparent p2pkh) = 10_000 ∧
      ((view.searchLists (params 4)).ageMember (params 4) saplingAndIronwood unlockedFirst
        twoOutputs (noteCountsOf 1 0 0) .ironwood a).counts (.transparent pqSingle) = 1 :=
  ⟨rfl, rfl⟩

/-- For every count `a` up to the cap 4 of Ironwood, the member by value from the lists is the
candidate of the member of the family of all eligible notes by value, by
`WalletView.valueMember_searchLists`. -/
example (a : Nat) (ha : a ≤ 4) :
    (view.searchLists (params 4)).valueMember (params 4) saplingAndIronwood unlockedFirst twoOutputs
        (noteCountsOf 1 0 0) .ironwood a =
      (((view.attemptByValue (params 4).floor saplingAndIronwood unlockedFirst twoOutputs).family
        (noteCountsOf 1 0 0) .ironwood).member a).candidate :=
  WalletView.valueMember_searchLists rfl (by decide) ha view unlockedFirst

/-- The context `nu8Context` with a transparent payment of 25,000 and no payment in a value pool,
the dust action `allowDustChange`, and the mode fee under `fixedRule`. The argument `hasMemo` is
`true` when the caller gave a change memo. -/
def paymentContext (hasMemo : Bool) : RuleContext :=
  ({ nu8Context.withMemo hasMemo with
      payouts :=
        { payments := fun _ => [],
          transparentPayments := [{ value := 25_000, size := p2pkhOutputSize }],
          ephemeralOutput := none, zip233Amount := 0 } }
    |>.withDustAction .allowDustChange).withModeFee nu8Layout fixedRule

/- The Sapling note 9,000 and the first Ironwood notes 7,000, 6,000, 5,000 and 5,000 by value, for a
payment of 25,000 and the fee 10,000. With the outputs worth 13,000, the member with two Ironwood
notes holds 35,000, with the surplus 0, and the member with three holds 40,000. With a change memo,
the surplus 0 is sufficient, and the least sufficient count is 2. Without one, the change threshold
is 1, and the least sufficient count is 3. Without the outputs, the member with all four Ironwood
notes holds 32,000, and no count is sufficient. `List.mergeSort` does not reduce under `decide`, so
`#guard` runs the functions. -/
#guard (view.searchLists (params 4)).valueLeastCount (params 4) saplingAndIronwood unlockedFirst
  twoOutputs (noteCountsOf 1 0 0) .ironwood nu8Layout fixedRule (paymentContext true)
    ironwoodOne == some 2
#guard (view.searchLists (params 4)).valueLeastCount (params 4) saplingAndIronwood unlockedFirst
  twoOutputs (noteCountsOf 1 0 0) .ironwood nu8Layout fixedRule (paymentContext false)
    ironwoodOne == some 3
#guard (view.searchLists (params 4)).valueLeastCount (params 4) saplingAndIronwood unlockedFirst []
  (noteCountsOf 1 0 0) .ironwood nu8Layout fixedRule (paymentContext true) ironwoodOne ==
    none

end InputSelection.Examples.OutputListCases
