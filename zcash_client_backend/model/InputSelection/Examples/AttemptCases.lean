import InputSelection.AttemptFacts
import InputSelection.Examples.Fixtures

/-!
# Examples for the attempts of a search

A fixed context with the closure states from NU8 (`nu8Search`) and one with the closure states
from NU5 until NU6.3 (`untilNU6_3Search`). The module holds the guarantees of both; the caps and
the value pools with queries when one value pool is not usable, one is not permitted, and one has
the cap 0; the attempts under each of the three policies for locked notes, with eligible notes in
one, two and three value pools; payouts in one value pool, also a payment of the value zero and a
ZIP 233 amount, and payouts with a transparent payment, also one of the value zero, with an
ephemeral output of ZIP 320, or with no payment; two attempts with the same source value pools and
lock classes that differ in their kind; a value pool that is a source value pool in the second
group alone; an attempt of the first group with the kind `general` before the attempt of the
second group in the value pool of the payments; the attempt in the value pool of the payments when
the account cannot receive change there, with the change modes of a general attempt; attempts that
the wallet leaves out because the change strategy lists no change mode, while the other attempts
of the group remain; a value pool with the cap 0; rule V3 for a change strategy that lists only a
split; and the list of a view, by the completeness of the list and by `#guard`, with the bound on
the total value of an attempt of the list.

The note lists of most examples are written out (`listsOf`): their notes are not the result of a
query, and only their counts enter the attempts. `decide` evaluates the attempts on these lists.
The lists of a view hold the results of queries, which `List.mergeSort` computes, and
`List.mergeSort` does not reduce under `decide`. For them, the module uses the theorems of the
model and `#guard`.

The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.AttemptCases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU8 fromNU5UntilNU6_3 ironwoodPayment rejectSettings allPools onlyPool ironwoodOne
    orchardOne ironwoodSplit orchardChangeContext nu8Layout partialContext stylesUntilNU6_3
    defaultLimits note zat)

/-! ## Fixed contexts -/

/-- The change modes that a change strategy lists when it is asked for one change output, under the
closure states from NU8, when the account can receive change in every value pool. For the attempt
in the value pool of the payments, the change strategy lists one change output in its source value
pool. For every other attempt, it lists one change output in Ironwood, the only open value
pool. -/
def nu8Modes : AttemptKind → PoolSet → List ChangeMode
  | .paymentPool, U => U.members.map fun x => .shielded x .one
  | .general, _ => [ironwoodOne]

/-- The fixed context with the closure states from NU8, one payment of 40,000 in Ironwood, every
value pool usable and permitted, the account able to receive change in every value pool, the
policy `preferUnlocked`, the note selection `accumulate`, the layout context `nu8Layout`, the
standard ZIP 317 rule with the marginal fee 1,000, the default limits, and the change modes
`nu8Modes`. -/
def nu8Search : SearchContext :=
  { closures := fromNU8
    payouts := ironwoodPayment
    settings := rejectSettings
    usable := allPools
    canReceiveChange := allPools
    permitted := allPools
    policy := .preferUnlocked
    noteSelection := .accumulate
    layout := nu8Layout
    feeRule := .standard 1_000
    limits := defaultLimits
    changeModes := nu8Modes }

/-- The fixed context `nu8Search` has the guarantees. Lean checks the guarantees of the rule
context of each kind, and the three facts about the change modes, by `decide`. -/
theorem nu8Search_guarantees : nu8Search.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Payouts: one payment of 25,000 in Sapling. -/
def saplingPayment : Payouts :=
  { payments := fun
      | .sapling => [25_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- The change modes that a change strategy lists when it is asked for one change output, under the
closure states from NU5 until NU6.3, when the account can receive change only in Orchard. For
every attempt of the kind `general`, the change strategy lists one change output in Orchard, the
open value pool in which the account can receive change. For the attempt in the value pool `x` of
the payments, it lists one change output in `x` when `x` is Orchard; otherwise the account cannot
receive change in `x`, and the attempt has the change modes of an attempt of the kind `general`.
Both cases give one change output in Orchard. -/
def untilNU6_3Modes : AttemptKind → PoolSet → List ChangeMode := fun _ _ => [orchardOne]

/-- The fixed context with the closure states from NU5 until NU6.3, one payment of 25,000 in
Sapling, Sapling and Orchard usable, every value pool permitted, the account able to receive
change only in Orchard, the policy `preferUnlocked`, the note selection `accumulate`, the styles
of the bundles from NU5 until NU6.3 with the partial size estimate, the standard ZIP 317 rule with
the marginal fee 5,000, the default limits, and the change modes `untilNU6_3Modes`. -/
def untilNU6_3Search : SearchContext :=
  { closures := fromNU5UntilNU6_3
    payouts := saplingPayment
    settings := rejectSettings
    usable := PoolSet.ofBools true true false
    canReceiveChange := onlyPool .orchard
    permitted := allPools
    policy := .preferUnlocked
    noteSelection := .accumulate
    layout := partialContext stylesUntilNU6_3
    feeRule := .standard 5_000
    limits := defaultLimits
    changeModes := untilNU6_3Modes }

/-- The fixed context `untilNU6_3Search` has the guarantees, by `decide`. -/
theorem untilNU6_3Search_guarantees : untilNU6_3Search.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The default limits with the limit 0 on the Ironwood bundle. -/
def noIronwoodLimits : Limits :=
  { defaultLimits with
    bundleLimit := fun
      | .ironwood => 0
      | x => defaultLimits.bundleLimit x }

/-! ## The value pools with queries -/

/-- The caps under the closure states from NU8 and the default limits are 298 for Sapling and 101
for Orchard and for Ironwood, so every value pool has queries. Each value pool loses its queries
when it is not usable, when it is not permitted, or when its cap is 0. With all three changes, no
value pool has queries. -/
example :
    nu8Search.cap .sapling = 298 ∧ nu8Search.cap .orchard = 101 ∧
      nu8Search.cap .ironwood = 101 ∧ nu8Search.queried = allPools ∧
      { nu8Search with usable := PoolSet.ofBools false true true }.queried =
        PoolSet.ofBools false true true ∧
      { nu8Search with permitted := PoolSet.ofBools true false true }.queried =
        PoolSet.ofBools true false true ∧
      { nu8Search with limits := noIronwoodLimits }.cap .ironwood = 0 ∧
      { nu8Search with limits := noIronwoodLimits }.queried = PoolSet.ofBools true true false ∧
      { nu8Search with
          usable := PoolSet.ofBools false true true
          permitted := PoolSet.ofBools true false true
          limits := noIronwoodLimits }.queried = PoolSet.ofBools false false false := by
  decide

/-- Before NU6.3, Ironwood is not usable, so it has no queries. -/
example : untilNU6_3Search.queried = PoolSet.ofBools true true false := by
  decide

/-! ## Note lists and attempts -/

/-- A note list with `n` notes worth 5,000 at the positions 0 to `n - 1`, and an empty
remainder. -/
def listOf (n : Nat) : NoteList :=
  { notes := (List.range n).map fun i => note 5_000 i
    remainder := { count := 0, totalValue := some (zat 0) } }

/-- The note lists with `count x c` notes for the value pool `x` and the lock class `c`, in the
oldest-first list and in the most-valuable list. -/
def listsOf (count : Pool → LockClass → Nat) : SearchLists :=
  { oldestFirst := fun x c => listOf (count x c)
    mostValuable := fun x c => listOf (count x c) }

/-- Eligible notes in one value pool: two unlocked notes in Ironwood. -/
def oneCounts : Pool → LockClass → Nat
  | .ironwood, .unlocked => 2
  | _, _ => 0

/-- Eligible notes in two value pools: one unlocked note in Sapling and two in Ironwood. -/
def twoCounts : Pool → LockClass → Nat
  | .sapling, .unlocked => 1
  | .ironwood, .unlocked => 2
  | _, _ => 0

/-- Eligible notes in three value pools: one unlocked note in Sapling, one admitted-locked note in
Orchard, and two unlocked notes and one admitted-locked note in Ironwood. -/
def threeCounts : Pool → LockClass → Nat
  | .sapling, .unlocked => 1
  | .orchard, .admittedLocked => 1
  | .ironwood, .unlocked => 2
  | .ironwood, .admittedLocked => 1
  | _, _ => 0

/-- The unlocked class alone. -/
def unlockedAlone : AttemptLocks := { preferred := .unlocked, both := false }

/-- Both lock classes, the unlocked class first. -/
def unlockedFirst : AttemptLocks := { preferred := .unlocked, both := true }

/-- The admitted-locked class alone. -/
def lockedAlone : AttemptLocks := { preferred := .admittedLocked, both := false }

/-- Both lock classes, the admitted-locked class first. -/
def lockedFirst : AttemptLocks := { preferred := .admittedLocked, both := true }

/-- The attempt with the kind `paymentPool`, the only source value pool `x` and the lock classes
`L`. -/
def paymentAttempt (x : Pool) (L : AttemptLocks) : Attempt :=
  { sources := PoolSet.single x, locks := L, kind := .paymentPool }

/-- The attempt with the kind `general`, the source value pools `U` and the lock classes `L`. -/
def generalAttempt (U : PoolSet) (L : AttemptLocks) : Attempt :=
  { sources := U, locks := L, kind := .general }

/-- Sapling alone. -/
def s : PoolSet := PoolSet.ofBools true false false

/-- Orchard alone. -/
def o : PoolSet := PoolSet.ofBools false true false

/-- Ironwood alone. -/
def i : PoolSet := PoolSet.ofBools false false true

/-- Sapling and Orchard. -/
def so : PoolSet := PoolSet.ofBools true true false

/-- Sapling and Ironwood. -/
def si : PoolSet := PoolSet.ofBools true false true

/-- Orchard and Ironwood. -/
def oi : PoolSet := PoolSet.ofBools false true true

/-- Sapling, Orchard and Ironwood. -/
def soi : PoolSet := PoolSet.ofBools true true true

/-- The fixed context `nu8Search` with the policy `p`. -/
def nu8With (p : LockedInputPolicy) : SearchContext := { nu8Search with policy := p }

/-! ## The attempts under each policy -/

/-- Eligible notes in three value pools under `exclude`: one group, with the unlocked class
alone. Orchard has only an admitted-locked note, so it is a source value pool of no attempt. The
group has the attempt in Ironwood, the value pool of the payment, first, then Sapling, then Sapling
and Ironwood. -/
example :
    (nu8With .exclude).attempts (listsOf threeCounts) =
      [paymentAttempt .ironwood unlockedAlone, generalAttempt s unlockedAlone,
        generalAttempt si unlockedAlone] := by
  decide

/-- Eligible notes in three value pools under `preferUnlocked`: the first group as under
`exclude`, then the group with both lock classes, in which Orchard is a source value pool. -/
example :
    (nu8With .preferUnlocked).attempts (listsOf threeCounts) =
      [paymentAttempt .ironwood unlockedAlone, generalAttempt s unlockedAlone,
        generalAttempt si unlockedAlone,
        paymentAttempt .ironwood unlockedFirst, generalAttempt s unlockedFirst,
        generalAttempt so unlockedFirst, generalAttempt soi unlockedFirst] := by
  decide

/-- Eligible notes in three value pools under `preferLocked`: in the first group, with the
admitted-locked class alone, Orchard and Ironwood have eligible notes, and Sapling has none. -/
example :
    (nu8With .preferLocked).attempts (listsOf threeCounts) =
      [paymentAttempt .ironwood lockedAlone, generalAttempt o lockedAlone,
        generalAttempt oi lockedAlone,
        paymentAttempt .ironwood lockedFirst, generalAttempt s lockedFirst,
        generalAttempt so lockedFirst, generalAttempt soi lockedFirst] := by
  decide

/-- Eligible notes in two value pools under `exclude`, and in one value pool under
`preferUnlocked`. -/
example :
    (nu8With .exclude).attempts (listsOf twoCounts) =
        [paymentAttempt .ironwood unlockedAlone, generalAttempt s unlockedAlone,
          generalAttempt si unlockedAlone] ∧
      (nu8With .preferUnlocked).attempts (listsOf oneCounts) =
        [paymentAttempt .ironwood unlockedAlone, generalAttempt i unlockedAlone,
          paymentAttempt .ironwood unlockedFirst, generalAttempt i unlockedFirst] := by
  decide

/-! ## Two attempts that differ only in their kind -/

/-- With eligible notes in Ironwood alone, the list has the attempt in the value pool of the
payments and the attempt with the kind `general`, both with Ironwood as the only source value pool
and with the unlocked class alone: the change strategy lists a change mode for each. The two
attempts are different, and the list has no two equal attempts. -/
example :
    let l := (nu8With .exclude).attempts (listsOf oneCounts)
    l = [paymentAttempt .ironwood unlockedAlone, generalAttempt i unlockedAlone] ∧
      (paymentAttempt .ironwood unlockedAlone).sources = (generalAttempt i unlockedAlone).sources ∧
      (paymentAttempt .ironwood unlockedAlone).locks = (generalAttempt i unlockedAlone).locks ∧
      paymentAttempt .ironwood unlockedAlone ≠ generalAttempt i unlockedAlone ∧ l.Nodup := by
  decide

/-! ## Payouts in one value pool -/

/-- Payouts: one payment of 40,000 in Ironwood, and a transparent payment of 10,000. -/
def transparentToo : Payouts :=
  { ironwoodPayment with transparentPayments := [10_000] }

/-- Payouts: one payment of 40,000 in Ironwood, and a transparent payment of the value zero. -/
def zeroTransparent : Payouts :=
  { ironwoodPayment with transparentPayments := [0] }

/-- Payouts: one payment of 40,000 in Ironwood, and the ephemeral output of a ZIP 320 payment,
worth 50,000. -/
def ephemeralToo : Payouts :=
  { ironwoodPayment with ephemeralOutput := some 50_000 }

/-- Payouts: one payment of 40,000 in Ironwood, and the ZIP 233 amount 10,000. -/
def zip233Too : Payouts :=
  { ironwoodPayment with zip233Amount := 10_000 }

/-- Payouts: one payment of the value zero in Ironwood. -/
def zeroInIronwood : Payouts :=
  { ironwoodPayment with payments := fun | .ironwood => [0] | _ => [] }

/-- Payouts with no payment, and nothing outside the value pools. -/
def noPayouts : Payouts :=
  { payments := fun _ => [], transparentPayments := [], ephemeralOutput := none,
    zip233Amount := 0 }

/-- Every payout is a payment in Ironwood for `ironwoodPayment`, for a payment of the value zero
in Ironwood, and for a payment in Ironwood with a ZIP 233 amount, which is not a payout. It is a
payment in no value pool for payouts with a transparent payment, also one of the value zero, with
an ephemeral output of ZIP 320, and for payouts with no payment at all. -/
example :
    ironwoodPayment.onePool? = some .ironwood ∧ zeroInIronwood.onePool? = some .ironwood ∧
      zip233Too.onePool? = some .ironwood ∧ transparentToo.onePool? = none ∧
      zeroTransparent.onePool? = none ∧ ephemeralToo.onePool? = none ∧
      noPayouts.onePool? = none := by
  decide

/-- With a ZIP 233 amount, the list has the attempt in Ironwood, the value pool of the payment.
With a transparent payment, also one of the value zero, or with an ephemeral output of ZIP 320,
the list has no attempt of the kind `paymentPool`. -/
example :
    { nu8With .exclude with payouts := zip233Too }.attempts (listsOf twoCounts) =
        [paymentAttempt .ironwood unlockedAlone, generalAttempt s unlockedAlone,
          generalAttempt si unlockedAlone] ∧
      { nu8With .exclude with payouts := transparentToo }.attempts (listsOf twoCounts) =
        [generalAttempt s unlockedAlone, generalAttempt si unlockedAlone] ∧
      { nu8With .exclude with payouts := zeroTransparent }.attempts (listsOf twoCounts) =
        [generalAttempt s unlockedAlone, generalAttempt si unlockedAlone] ∧
      { nu8With .exclude with payouts := ephemeralToo }.attempts (listsOf twoCounts) =
        [generalAttempt s unlockedAlone, generalAttempt si unlockedAlone] := by
  decide

/-- With one payment of the value zero in Ironwood, the list has the attempt in Ironwood. -/
example :
    { nu8With .exclude with payouts := zeroInIronwood }.attempts (listsOf oneCounts) =
      [paymentAttempt .ironwood unlockedAlone, generalAttempt i unlockedAlone] := by
  decide

/-! ## The two groups can differ -/

/-- One admitted-locked note in Sapling and two unlocked notes in Ironwood. -/
def lockedSapling : Pool → LockClass → Nat
  | .sapling, .admittedLocked => 1
  | .ironwood, .unlocked => 2
  | _, _ => 0

/-- Under `preferUnlocked`, Sapling is a source value pool in the second group alone, because its
only eligible note is admitted-locked. -/
example :
    (nu8With .preferUnlocked).attempts (listsOf lockedSapling) =
      [paymentAttempt .ironwood unlockedAlone, generalAttempt i unlockedAlone,
        paymentAttempt .ironwood unlockedFirst, generalAttempt s unlockedFirst,
        generalAttempt si unlockedFirst] := by
  decide

/-- One unlocked note in Sapling and two admitted-locked notes in Ironwood. -/
def lockedIronwood : Pool → LockClass → Nat
  | .sapling, .unlocked => 1
  | .ironwood, .admittedLocked => 2
  | _, _ => 0

/-- Under `preferUnlocked`, the first group has no attempt in the value pool of the payments,
because Ironwood has no unlocked note. Its attempt with Sapling alone comes before the attempt of
the second group in Ironwood. -/
example :
    (nu8With .preferUnlocked).attempts (listsOf lockedIronwood) =
      [generalAttempt s unlockedAlone,
        paymentAttempt .ironwood unlockedFirst, generalAttempt s unlockedFirst,
        generalAttempt si unlockedFirst] := by
  decide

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
    let sc : SearchContext := { untilNU6_3Search with changeModes := noFallbackModes }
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

/-- Under the closure states from NU8, with the account able to receive change only in Orchard,
the change strategy lists one change output in Orchard when Orchard is a source value pool, and
no change mode otherwise, for both kinds of attempt (`orchardChangeContext.changeModes`). The
wallet leaves out the attempt in Ironwood, the value pool of the payment, and the attempt with
Sapling alone. The attempts with Sapling and Orchard, and with all three value pools, remain. -/
example :
    { nu8With .exclude with
        canReceiveChange := onlyPool .orchard
        changeModes := fun _ => orchardChangeContext.changeModes }.attempts
        (listsOf allUnlocked) =
      [generalAttempt so unlockedAlone, generalAttempt soi unlockedAlone] := by
  decide

/-! ## A value pool with the cap 0 -/

/-- With the cap 0 in Ironwood, Ironwood has no queries. Its notes enter no attempt, and the list
has no attempt of the kind `paymentPool`, although every payout is a payment in Ironwood. -/
example :
    { nu8With .exclude with limits := noIronwoodLimits }.attempts (listsOf oneCounts) = [] ∧
      { nu8With .exclude with limits := noIronwoodLimits }.attempts (listsOf twoCounts) =
        [generalAttempt s unlockedAlone] := by
  decide

/-! ## Rule V3 without the guarantee of one change output -/

/-- A change strategy that lists only two change outputs in Ironwood (`ironwoodSplit`) breaks the
guarantee that every listed change mode has one change output. For the attempt with the kind
`general` and Ironwood alone, and a candidate with one Ironwood note worth 5,000, above the floor
1,000, rule V3 holds for one change output in Ironwood, which the change strategy does not list.
The spend counts and the input totals of the candidate agree. So without the guarantee, rule V3
for a change mode with one change output is not membership in the list. -/
example :
    let sc : SearchContext := { nu8Search with changeModes := fun _ _ => [ironwoodSplit] }
    let a := generalAttempt i unlockedAlone
    let c : Candidate :=
      { counts := fun x => if x = .ironwood then 1 else 0
        totals := fun x => if x = .ironwood then 5_000 else 0 }
    c.CountsAgree ∧ sc.feeRule.floor < c.totals .ironwood ∧ c.sources = a.sources ∧
      ¬ ironwoodSplit.IsOneOutput ∧ ironwoodOne.IsOneOutput ∧
      RuleV3 (sc.attemptContext a) c ironwoodOne ∧
      ironwoodOne ∉ sc.changeModes a.kind a.sources := by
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
def view : WalletView
  | .sapling => saplingNotes
  | .orchard => { notes := fun _ => [], distinctPositions := by decide }
  | .ironwood => ironwoodNotes

/-- The lists of the view agree with the view. -/
theorem view_agreesWith : (view.searchLists nu8Search.params).AgreesWith view nu8Search.params :=
  fun _ _ _ _ => ⟨rfl, rfl⟩

/-- The attempt in Ironwood with both lock classes is in the list of the view, by the completeness
of the list: it satisfies the conditions for the value pools from the view. -/
theorem mem_view_attempts :
    paymentAttempt .ironwood unlockedFirst ∈
      nu8Search.attempts (view.searchLists nu8Search.params) :=
  (nu8Search.mem_attempts_iff_of_agreesWith view_agreesWith _).mpr
    (.paymentPool (by decide) (by decide) (by decide) (by decide))

/-- The lists of the view pass the test of the range: the eligible notes of the value pools with
queries are worth 24,000 in all, by `WalletView.passesRange_iff_of_agreeOn`. -/
theorem view_passesRange :
    (view.searchLists nu8Search.params).passesRange nu8Search.params = true :=
  (WalletView.passesRange_iff_of_agreeOn view_agreesWith).mpr (by decide)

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

end InputSelection.Examples.AttemptCases
