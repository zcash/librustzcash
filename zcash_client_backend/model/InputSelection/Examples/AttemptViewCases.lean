import InputSelection.AttemptFacts
import InputSelection.Examples.Fixtures
import InputSelection.Examples.AttemptFixtures

/-!
# Examples for attempts without a change mode, for rule V3 and for the list of a view

The examples use the fixed contexts of the module `AttemptFixtures`. The module holds the attempt in
the value pool of the payments when the account cannot receive change there, with the change modes
of a general attempt; attempts that the wallet leaves out because the change strategy lists no
change mode, while the other attempts of the group remain; a value pool with the cap 0; rule V3 for
a change strategy that lists only a split; and the list of a view, by the completeness of the list
and by `#guard`, with the bound on the total value of an attempt of the list.

The note lists of most examples are written out (`listsOf`), and `decide` evaluates the attempts on
these lists. The lists of a view hold the results of queries, which `List.mergeSort` computes, and
`List.mergeSort` does not reduce under `decide`. For them, the module uses the theorems of the
model and `#guard`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.AttemptViewCases

open InputSelection
open InputSelection.Examples.Fixtures
  (onlyPool ironwoodOne orchardOne ironwoodSplit orchardChangeContext note unlockedAlone
    unlockedFirst)
open InputSelection.Examples.AttemptFixtures
  (nu8Search untilNU6_3Search noIronwoodLimits listsOf oneCounts twoCounts paymentAttempt
    generalAttempt s o i so si nu8With)

/-! ## The attempt in the value pool of the payments, and attempts without a change mode -/

/-- One unlocked note in Sapling and one in Orchard. -/
def saplingAndOrchard : Pool → LockClass → Nat
  | .sapling, .unlocked => 1
  | .orchard, .unlocked => 1
  | _, _ => 0

/-- One unlocked note in Sapling. -/
def saplingOnly : Pool → LockClass → Nat
  | .sapling, .unlocked => 1
  | _, _ => 0

/-- Before NU6.3, with one payment in Sapling, the account cannot receive change in Sapling, and
can in Orchard, an open value pool. The attempt in Sapling, the value pool of the payment, has the
change modes of the attempt of the kind `general` with Sapling alone: one change output in
Orchard. The list has it first in each group. -/
example :
    untilNU6_3Search.canReceiveChange .sapling = false ∧
      untilNU6_3Search.changeModes .paymentPool (PoolSet.single .sapling) =
        untilNU6_3Search.changeModes .general (PoolSet.single .sapling) ∧
      (untilNU6_3Search.changeModes .paymentPool (PoolSet.single .sapling)).map
        (fun m => changePool m.destination) = [some .orchard] ∧
      untilNU6_3Search.attempts (listsOf saplingAndOrchard) =
        [paymentAttempt .sapling unlockedAlone, generalAttempt s unlockedAlone,
          generalAttempt so unlockedAlone, paymentAttempt .sapling unlockedFirst,
          generalAttempt s unlockedFirst, generalAttempt so unlockedFirst] := by
  decide

/-- The change modes of a change strategy that lists nothing for the attempt in the value pool of
the payments, when the account cannot receive change in that value pool, and one change output in
Orchard for every attempt of the kind `general`. Under the closure states from NU5 until NU6.3,
with the account able to receive change only in Orchard, this change strategy breaks the guarantee
`SearchContext.Guarantees.paymentPoolFallback`. -/
def noFallbackModes : AttemptKind → PoolSet → List ChangeMode
  | .paymentPool, U => (U.members.filter (onlyPool .orchard)).map fun x => .shielded x .one
  | .general, _ => [orchardOne]

/-- With the change strategy `noFallbackModes`, the conditions of the attempt in Sapling, the
value pool of the payment, hold apart from its change modes: every payout is a payment in Sapling,
and Sapling has queries and an eligible note. The change strategy lists no change mode for it, so
the wallet leaves it out, and makes the other attempts of each group. With eligible notes in
Sapling alone, the only attempts of each group have the kind `general` and Sapling as their only
source value pool. Under the guarantees, this case does not arise. -/
example :
    let sc : SearchContext :=
      { untilNU6_3Search with listedModes := fun k src => noFallbackModes k src.pools }
    sc.payouts.InOnePool .sapling ∧
      sc.eligiblePools (listsOf saplingAndOrchard) unlockedAlone .sapling = true ∧
      sc.changeModes .paymentPool (PoolSet.single .sapling) = [] ∧
      sc.changeModes .paymentPool (PoolSet.single .sapling) ≠
        sc.changeModes .general (PoolSet.single .sapling) ∧
      sc.attempts (listsOf saplingAndOrchard) =
        [generalAttempt s unlockedAlone, generalAttempt so unlockedAlone,
          generalAttempt s unlockedFirst, generalAttempt so unlockedFirst] ∧
      sc.attempts (listsOf saplingOnly) =
        [generalAttempt s unlockedAlone, generalAttempt s unlockedFirst] := by
  decide

/-- The source value pools of an attempt are an initial part of the value pools of its group, in
the pool order. With eligible notes in Sapling and in Orchard, no attempt has Orchard alone as its
source value pools, although Orchard has an eligible note and a change mode. -/
example :
    generalAttempt o unlockedAlone ∉ (nu8With .exclude).attempts (listsOf saplingAndOrchard) ∧
      (nu8With .exclude).changeModes .general o ≠ [] := by
  decide

/-- One unlocked note in each value pool. -/
def allUnlocked : Pool → LockClass → Nat
  | _, .unlocked => 1
  | _, .admittedLocked => 0

/-- One unlocked note in Orchard and one in Ironwood. -/
def orchardAndIronwood : Pool → LockClass → Nat
  | .sapling, _ => 0
  | _, .unlocked => 1
  | _, .admittedLocked => 0

/-- Under the closure states from NU8, with the account able to receive change only in Orchard, the
change strategy lists one change output in Orchard when the notes of Orchard are the only source
class, and no change mode otherwise, for both kinds of attempt (`orchardChangeContext.changeModes`).
With notes in Orchard and Ironwood, the wallet leaves out the attempt in Ironwood, the value pool of
the payment, and the attempt with Orchard and Ironwood. The attempt with Orchard alone remains. With
notes in every value pool, Sapling comes first, so no attempt has Orchard alone, and the list of the
attempts is empty. -/
example :
    let sc := { nu8With .exclude with
      canReceiveChange := onlyPool .orchard
      listedModes := fun _ => orchardChangeContext.changeModes }
    sc.attempts (listsOf orchardAndIronwood) = [generalAttempt o unlockedAlone] ∧
      sc.attempts (listsOf allUnlocked) = [] := by
  decide

/-! ## A value pool with the cap 0 -/

/-- With the cap 0 in Ironwood, Ironwood has no queries. Its notes enter no attempt, and the list
has no attempt of the kind `paymentPool`, although every payout is a payment in Ironwood. -/
example :
    { nu8With .exclude with limits := noIronwoodLimits }.attempts (listsOf oneCounts) = [] ∧
      { nu8With .exclude with limits := noIronwoodLimits }.attempts (listsOf twoCounts) =
        [generalAttempt s unlockedAlone] := by
  decide

/-! ## Rule V3 for a list that has only a split -/

/-- A change strategy that lists only two change outputs in Ironwood (`ironwoodSplit`) breaks the
guarantee that no listed change mode is a split. For the attempt with the kind `general` and
Ironwood alone, and a candidate with one Ironwood note worth 5,000, above the floor 1,000, rule V3
fails for one change output in Ironwood, because the change strategy does not list it. Rule V3 fails
for the listed split too: rule V3 for a split holds only when the change strategy lists one change
output in its value pool. The spend counts and the input totals of the candidate agree. -/
example :
    let sc : SearchContext := { nu8Search with listedModes := fun _ _ => [ironwoodSplit] }
    let a := generalAttempt i unlockedAlone
    let c : Candidate :=
      { counts := fun k => if k = (.notes .ironwood) then 1 else 0
        totals := fun k => if k = (.notes .ironwood) then 5_000 else 0 }
    c.CountsAgree ∧ sc.feeRule.floor < c.totals (.notes .ironwood) ∧ c.sources = a.sources ∧
      ironwoodSplit.IsSplit ∧ ¬ ironwoodOne.IsSplit ∧
      ironwoodSplit ∈ sc.listedModes a.kind a.sourceSummary ∧
      ¬ RuleV3 (sc.attemptContext a) c ironwoodOne ∧
      ¬ RuleV3 (sc.attemptContext a) c ironwoodSplit := by
  decide

/-! ## The list of a view -/

/-- The spendable notes of Sapling: one unlocked note worth 5,000 and one worth 600, which is a
dust note over the floor 1,000. -/
def saplingNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 5_000 0, note 600 1]
      | .admittedLocked => []
    distinctPositions := by decide }

/-- The spendable notes of Ironwood: the unlocked notes worth 7,000 and 3,000, and one
admitted-locked note worth 9,000. -/
def ironwoodNotes : SpendableNotes :=
  { notes := fun
      | .unlocked => [note 7_000 0, note 3_000 1]
      | .admittedLocked => [note 9_000 2]
    distinctPositions := by decide }

/-- The view: `saplingNotes` in Sapling, no note in Orchard, and `ironwoodNotes` in Ironwood. -/
def view : WalletView where
  notes
    | .sapling => saplingNotes
    | .orchard => { notes := fun _ => [], distinctPositions := by decide }
    | .ironwood => ironwoodNotes

/-- The lists of the view agree with the view. -/
theorem view_agreesWith : (view.searchLists nu8Search.params).AgreesWith view nu8Search.params :=
  WalletView.searchLists_agreesWith _ _

/-- The attempt in Ironwood with both lock classes is in the list of the view, by the completeness
of the list: it satisfies the conditions for the value pools from the view. -/
theorem mem_view_attempts :
    paymentAttempt .ironwood unlockedFirst ∈
      nu8Search.attempts (view.searchLists nu8Search.params) :=
  (nu8Search.mem_attempts_iff_of_agreesWith view_agreesWith _).mpr
    (.paymentPool (r := { locks := unlockedFirst, outputs := [], withNotes := true })
      (by decide) rfl rfl (by decide) (by decide) (by decide))

/-- The lists of the view pass the test of the range: the eligible notes of the value pools with
queries are worth 24,000 in all, by `SearchContext.passesRange_iff_of_agreesWith`. -/
theorem view_passesRange :
    nu8Search.passesRange (view.searchLists nu8Search.params) = true :=
  (SearchContext.passesRange_iff_of_agreesWith view_agreesWith).mpr (by decide)

/-- The eligible notes of the attempt in Ironwood with both lock classes are worth at most
`MAX_MONEY` in all, by `SearchContext.totalValue_le_of_mem_attempts`. -/
example :
    (view.attemptEligible nu8Search.params.floor (PoolSet.single .ironwood)
      unlockedFirst).totalValue ≤ MAX_MONEY :=
  SearchContext.totalValue_le_of_mem_attempts view_agreesWith view_passesRange mem_view_attempts

/-- The value pools from the view for the unlocked class alone are Sapling and Ironwood. The
second Sapling note is a dust note and is not eligible. -/
example : nu8Search.viewPools view unlockedAlone = si := by
  decide

/- The results of the queries of the view use `List.mergeSort`, which does not reduce under
`decide`. `#guard` runs the function of the wallet on the lists of the view when the module is
built, and the build fails when the result differs from the expected value. -/
#guard nu8Search.attempts (view.searchLists nu8Search.params) ==
  [paymentAttempt .ironwood unlockedAlone, generalAttempt s unlockedAlone,
    generalAttempt si unlockedAlone, paymentAttempt .ironwood unlockedFirst,
    generalAttempt s unlockedFirst, generalAttempt si unlockedFirst]

end InputSelection.Examples.AttemptViewCases
