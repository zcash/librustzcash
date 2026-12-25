import InputSelection.AttemptFacts
import InputSelection.Examples.Fixtures
import InputSelection.Examples.AttemptFixtures

/-!
# Examples for the attempts of a search

The examples use the fixed contexts of the module `AttemptFixtures`. The module holds the caps and
the value pools with queries when one value pool is not usable, one is not permitted, and one has
the cap 0; the attempts under each of the three policies for locked notes, with eligible notes in
one, two and three value pools; payouts in one value pool, also a payment of the value zero and a
ZIP 233 amount, and payouts with a transparent payment, also one of the value zero, with an
ephemeral output of ZIP 320, or with no payment; two attempts with the same source value pools and
lock classes that differ in their kind; the source summary of an attempt; a value pool that is a
source value pool in the second group alone; and an attempt of the first group with the kind
`general` before the attempt of the second group in the value pool of the payments.

The note lists of the examples are written out (`listsOf`): their notes are not the result of a
query, and only their counts enter the attempts. `decide` evaluates the attempts on these lists.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.AttemptCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodPayment allPools note unlockedAlone unlockedFirst lockedAlone lockedFirst)
open InputSelection.Examples.AttemptFixtures
  (nu8Search untilNU6_3Search noIronwoodLimits listsOf oneCounts twoCounts threeCounts
    paymentAttempt generalAttempt s o i so si oi soi nu8With)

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

/-! ## The source summary of an attempt -/

/-- The candidate of a Sapling note and an Orchard note has the source summary of the attempt with
the source value pools Sapling and Orchard, by `Attempt.sourceSummary_ofNotes`. -/
example :
    (Candidate.ofNotes fun
        | .ironwood => []
        | _ => [note 50_000 0]).sourceSummary = (generalAttempt so unlockedAlone).sourceSummary :=
  Attempt.sourceSummary_ofNotes (a := generalAttempt so unlockedAlone) (by decide)

/-! ## Payouts in one value pool -/

/-- Payouts: one payment of 40,000 in Ironwood, and a transparent payment of 10,000. -/
def transparentToo : Payouts :=
  { ironwoodPayment with transparentPayments := [{ value := 10_000, size := p2pkhOutputSize }] }

/-- Payouts: one payment of 40,000 in Ironwood, and a transparent payment of the value zero. -/
def zeroTransparent : Payouts :=
  { ironwoodPayment with transparentPayments := [{ value := 0, size := p2pkhOutputSize }] }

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

end InputSelection.Examples.AttemptCases
