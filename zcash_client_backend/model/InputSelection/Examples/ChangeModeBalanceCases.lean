import InputSelection.BalanceErrors
import InputSelection.Examples.SettingsFixtures
import InputSelection.Examples.SplitFixtures
import InputSelection.Examples.NoChangeFixtures

/-!
# Examples for `balanceInMode` in further change modes

The examples state the value of `balanceInMode` for these change modes:

* a change mode without a change output, with a shielded successor, with a transparent successor and
  without a successor: a candidate that pays exactly, a surplus that the wallet adds to the fee, a
  surplus that the wallet does not admit, each error, and an auxiliary fee that is present or
  absent;
* a split in Orchard with the division `equalParts`, and a split in Sapling with `allToFirst`;
* a P2SH change output, which an input of the legacy size slot 1 spends;
* a post-quantum change output.

In the context `contextWith` the payouts are one payment of 40,000 in Ironwood. The mode fee is
10,000 without a change output, and 5,000 more for each change output. So a candidate without a
change output has as its surplus the sum of its input totals less 50,000, and the auxiliary fee of a
change mode with a successor is 15,000. In most examples the policy dust threshold is 1,000 for
every change output and the cap `maxSurplusToFee` is 20,000.

The lists of change modes of this module have one element each, and are for tests of the function.
The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ChangeModeBalanceCases

open InputSelection
open InputSelection.Examples.Fixtures
  (fromNU5UntilNU6_3 nu8Context zat oneNoteInputs countsOf orchardOne saplingOne)
open InputSelection.Examples.SettingsFixtures (settingsWith)
open InputSelection.Examples.SplitFixtures (splitOf)
open InputSelection.Examples.TransparentFixtures
  (p2pkh otherLegacy pqSingle p2shChange pqChange)
open InputSelection.Examples.NoChangeFixtures
  (noChangeThenP2pkh noChangeThenIronwood noChangeLast)

/-! ## Values used by several examples -/

/-- The context `nu8Context`, which has one payment of 40,000 in Ironwood, with the settings
`settings`, a change strategy that lists the change mode `m` alone, and the mode fee 10,000 plus
5,000 for each change output. -/
def contextWith (settings : ChangeSettings) (m : ChangeMode) : RuleContext :=
  { nu8Context with
    settings := settings
    changeModes := fun _ => [m]
    modeFee := fun m' _ => 10_000 + 5_000 * m'.outputCount }

/-- The settings with the dust action `action`, the policy dust threshold 1,000 for every change
output, and the cap 20,000. -/
def standard (action : DustAction) : ChangeSettings := settingsWith action 1_000 20_000

/-- The settings with the dust action `action`, the policy dust threshold `threshold` for a
transparent change output that an input of the class `t` spends, the policy dust threshold 0 for
every other change output, and the cap 20,000. -/
def classThreshold (action : DustAction) (t : TransparentClass) (threshold : Nat) :
    ChangeSettings :=
  { settingsWith action 0 20_000 with
    dustPolicy :=
      { action := action
        dustThreshold := 0
        transparentDustThreshold := fun u => if u = t then threshold else 0 } }

/-- The inputs of a candidate with one note worth `s` in Sapling and one note worth `i` in
Ironwood. -/
def saplingAndIronwood (s i : Zatoshis) : BalanceInputs :=
  { counts := countsOf 1 0 1
    totals := InputClass.ofPools (fun
      | .sapling => s
      | .orchard => zat 0
      | .ironwood => i) (zat 0) }

/-- The fee argument `some 10,000`: the fee of a change mode without a change output. -/
def fee : Option Zatoshis := some (zat 10_000)

/-- The auxiliary fee `some 15,000`: the fee of a change mode with one change output. -/
def aux : Option Zatoshis := some (zat 15_000)

/-- The change mode without a change output whose successor is one post-quantum change output. -/
def noChangeThenPostQuantum : ChangeMode := .noChangeOutput (some (.transparent pqChange))

/-- In `contextWith`, the fee argument `fee` agrees with the mode fee of `noChangeLast`, the change
mode without a change output and without a successor. The auxiliary fee of the context is `aux` for
each of the three change modes with a successor: `noChangeThenIronwood`, `noChangeThenP2pkh` and
`noChangeThenPostQuantum`. It is absent for `noChangeLast`. -/
example (settings : ChangeSettings) (counts : SpendCounts) :
    (contextWith settings noChangeLast).FeeAgrees noChangeLast counts fee ∧
      (contextWith settings noChangeThenIronwood).auxiliaryFee? noChangeThenIronwood counts =
        aux ∧
      (contextWith settings noChangeThenP2pkh).auxiliaryFee? noChangeThenP2pkh counts = aux ∧
      (contextWith settings noChangeThenPostQuantum).auxiliaryFee? noChangeThenPostQuantum counts =
        aux ∧
      (contextWith settings noChangeLast).auxiliaryFee? noChangeLast counts = none :=
  ⟨fun _ h => by cases h; rfl, rfl, rfl, rfl, rfl⟩

/-! ## No change output: a candidate that pays exactly -/

/-- A note of 50,000 pays the payment and the fee exactly. Without a successor and without an
auxiliary fee, the result is a balance under every dust action. The transaction pays the fee
10,000 and has no change output. -/
example (action : DustAction) :
    balanceInMode (contextWith (standard action) noChangeLast) noChangeLast
        (oneNoteInputs .ironwood (zat 50_000)) fee none =
      .ok { changeValues := [], feePaid := zat 10_000 } := by
  cases action <;> decide

/-- The result for a note of 50,000 is the same with a shielded successor and with a transparent
successor, when the auxiliary fee is present. -/
example :
    balanceInMode (contextWith (standard .reject) noChangeThenIronwood) noChangeThenIronwood
          (oneNoteInputs .ironwood (zat 50_000)) fee aux =
        .ok { changeValues := [], feePaid := zat 10_000 } ∧
      balanceInMode (contextWith (standard .reject) noChangeThenP2pkh) noChangeThenP2pkh
          (oneNoteInputs .ironwood (zat 50_000)) fee aux =
        .ok { changeValues := [], feePaid := zat 10_000 } := by
  decide

/-! ## No change output: a surplus that the wallet adds to the fee -/

/-- A note of 55,000 leaves the surplus 5,000. The fee plus the surplus is the auxiliary fee, so the
change output of the successor would hold exactly 0. Under every dust action and for a shielded and
a transparent successor, the wallet adds the surplus to the fee, and the transaction pays 15,000. -/
example (action : DustAction) :
    balanceInMode (contextWith (standard action) noChangeThenIronwood) noChangeThenIronwood
          (oneNoteInputs .ironwood (zat 55_000)) fee aux =
        .ok { changeValues := [], feePaid := zat 15_000 } ∧
      balanceInMode (contextWith (standard action) noChangeThenP2pkh) noChangeThenP2pkh
          (oneNoteInputs .ironwood (zat 55_000)) fee aux =
        .ok { changeValues := [], feePaid := zat 15_000 } := by
  cases action <;> decide

/-- A note of 54,999 leaves the surplus 4,999, which is one zatoshi too low for the fee of the
successor. The wallet does not admit the surplus under `reject` and under `allowDustChange`. Under
`addDustToFee` it adds the surplus to the fee, and the transaction pays 14,999. -/
example :
    balanceInMode (contextWith (standard .reject) noChangeThenIronwood) noChangeThenIronwood
          (oneNoteInputs .ironwood (zat 54_999)) fee aux =
        .error (.changeBelowThreshold (zat 4_999)) ∧
      balanceInMode (contextWith (standard .allowDustChange) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 54_999)) fee aux =
        .error (.changeBelowThreshold (zat 4_999)) ∧
      balanceInMode (contextWith (standard .addDustToFee) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 54_999)) fee aux =
        .ok { changeValues := [], feePaid := zat 14_999 } := by
  decide

/-- A shielded successor whose change output would hold a positive value. With a note of 55,999, the
change output would hold 999, less than the policy dust threshold 1,000. Under `addDustToFee` the
wallet adds the surplus 5,999 to the fee. Under `reject` and under `allowDustChange` it does not
admit the surplus. With a note of 56,000, the change output would hold 1,000, and the wallet does
not admit the surplus 6,000 under `addDustToFee` either. -/
example :
    balanceInMode (contextWith (standard .addDustToFee) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 55_999)) fee aux =
        .ok { changeValues := [], feePaid := zat 15_999 } ∧
      balanceInMode (contextWith (standard .reject) noChangeThenIronwood) noChangeThenIronwood
          (oneNoteInputs .ironwood (zat 55_999)) fee aux =
        .error (.changeBelowThreshold (zat 5_999)) ∧
      balanceInMode (contextWith (standard .allowDustChange) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 55_999)) fee aux =
        .error (.changeBelowThreshold (zat 5_999)) ∧
      balanceInMode (contextWith (standard .addDustToFee) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 56_000)) fee aux =
        .error (.changeBelowThreshold (zat 6_000)) := by
  decide

/-- A shielded successor with the dust cutoff 0 under `addDustToFee`. A note of 55,000 leaves the
surplus 5,000, which is the difference between the auxiliary fee and the fee. The fee plus the
surplus is not less than the auxiliary fee plus the dust cutoff. So the wallet adds the surplus to
the fee only because the fee plus the surplus is the auxiliary fee. -/
example :
    let settings := settingsWith .addDustToFee 0 20_000
    ¬ 10_000 + 5_000 < 15_000 + settings.dustPolicy.dustCutoff (.shielded .ironwood) ∧
      balanceInMode (contextWith settings noChangeThenIronwood) noChangeThenIronwood
          (oneNoteInputs .ironwood (zat 55_000)) fee aux =
        .ok { changeValues := [], feePaid := zat 15_000 } := by
  decide

/-- The dust cutoff of a P2PKH successor under `addDustToFee`. With the policy dust threshold 0 for
every change output, the cutoff is the relay dust threshold 54: the wallet adds the surplus 5,053 to
the fee, and does not admit 5,054. With the policy dust threshold 2,000 for the class of the change
output, the cutoff is 2,000: the wallet adds 6,999 to the fee, and does not admit 7,000. -/
example :
    balanceInMode (contextWith (settingsWith .addDustToFee 0 20_000) noChangeThenP2pkh)
          noChangeThenP2pkh (oneNoteInputs .ironwood (zat 55_053)) fee aux =
        .ok { changeValues := [], feePaid := zat 15_053 } ∧
      balanceInMode (contextWith (settingsWith .addDustToFee 0 20_000) noChangeThenP2pkh)
          noChangeThenP2pkh (oneNoteInputs .ironwood (zat 55_054)) fee aux =
        .error (.changeBelowThreshold (zat 5_054)) ∧
      balanceInMode (contextWith (classThreshold .addDustToFee p2pkh 2_000) noChangeThenP2pkh)
          noChangeThenP2pkh (oneNoteInputs .ironwood (zat 56_999)) fee aux =
        .ok { changeValues := [], feePaid := zat 16_999 } ∧
      balanceInMode (contextWith (classThreshold .addDustToFee p2pkh 2_000) noChangeThenP2pkh)
          noChangeThenP2pkh (oneNoteInputs .ironwood (zat 57_000)) fee aux =
        .error (.changeBelowThreshold (zat 7_000)) := by
  decide

/-- The dust cutoff of a post-quantum successor under `addDustToFee`. The policy dust threshold
2,000 for the class of the change output gives the cutoff 2,000, and the wallet adds the surplus
6,999 to the fee. The same threshold for the class of P2PKH outputs has no effect: the cutoff is the
relay dust threshold 57, and the wallet does not admit the surplus 5,057. -/
example :
    balanceInMode (contextWith (classThreshold .addDustToFee pqSingle 2_000)
          noChangeThenPostQuantum) noChangeThenPostQuantum
          (oneNoteInputs .ironwood (zat 56_999)) fee aux =
        .ok { changeValues := [], feePaid := zat 16_999 } ∧
      balanceInMode (contextWith (classThreshold .addDustToFee p2pkh 2_000)
          noChangeThenPostQuantum) noChangeThenPostQuantum
          (oneNoteInputs .ironwood (zat 55_057)) fee aux =
        .error (.changeBelowThreshold (zat 5_057)) := by
  decide

/-- The cap `maxSurplusToFee`. The surplus 5,000 would leave exactly 0 for the change output of the
successor. The wallet adds it to the fee with the cap 5,000, and does not admit it with the cap
4,999. Under `addDustToFee` with the policy dust threshold 50,000 and the cap 20,000, the wallet
adds the surplus 20,000 to the fee, and does not admit 20,001. -/
example :
    balanceInMode (contextWith (settingsWith .reject 1_000 5_000) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 55_000)) fee aux =
        .ok { changeValues := [], feePaid := zat 15_000 } ∧
      balanceInMode (contextWith (settingsWith .reject 1_000 4_999) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 55_000)) fee aux =
        .error (.changeBelowThreshold (zat 5_000)) ∧
      balanceInMode (contextWith (settingsWith .addDustToFee 50_000 20_000) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 70_000)) fee aux =
        .ok { changeValues := [], feePaid := zat 30_000 } ∧
      balanceInMode (contextWith (settingsWith .addDustToFee 50_000 20_000) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 70_001)) fee aux =
        .error (.changeBelowThreshold (zat 20_001)) := by
  decide

/-! ## No change output: an absent auxiliary fee and an absent successor -/

/-- A successor without an auxiliary fee, under `addDustToFee`. The wallet admits the surplus 0. It
admits neither 100 nor 5,000. With the auxiliary fee, it adds the surplus 100 to the fee. -/
example :
    balanceInMode (contextWith (standard .addDustToFee) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 50_000)) fee none =
        .ok { changeValues := [], feePaid := zat 10_000 } ∧
      balanceInMode (contextWith (standard .addDustToFee) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 50_100)) fee none =
        .error (.changeBelowThreshold (zat 100)) ∧
      balanceInMode (contextWith (standard .addDustToFee) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 55_000)) fee none =
        .error (.changeBelowThreshold (zat 5_000)) ∧
      balanceInMode (contextWith (standard .addDustToFee) noChangeThenIronwood)
          noChangeThenIronwood (oneNoteInputs .ironwood (zat 50_100)) fee aux =
        .ok { changeValues := [], feePaid := zat 10_100 } := by
  decide

/-- Without a successor, the wallet does not admit the surplus 5,000 under `addDustToFee`, whether
the auxiliary fee is absent or present. The auxiliary fee of the context is absent without a
successor. The function `balanceInMode` is defined for both arguments. -/
example :
    balanceInMode (contextWith (standard .addDustToFee) noChangeLast) noChangeLast
          (oneNoteInputs .ironwood (zat 55_000)) fee none =
        .error (.changeBelowThreshold (zat 5_000)) ∧
      balanceInMode (contextWith (standard .addDustToFee) noChangeLast) noChangeLast
          (oneNoteInputs .ironwood (zat 55_000)) fee aux =
        .error (.changeBelowThreshold (zat 5_000)) := by
  decide

/-! ## No change output: the other errors -/

/-- The wallet checks the successor when it tests membership under rule V3. The change strategy
lists the change mode without a change output whose successor is a P2PKH change output. Rule V3
fails for the change mode without a change output whose successor is a change output in Ironwood,
and for the one without a successor. -/
example :
    balanceInMode (contextWith (standard .reject) noChangeThenP2pkh) noChangeThenIronwood
          (oneNoteInputs .ironwood (zat 50_000)) fee aux =
        .error .changeModeNotPermitted ∧
      balanceInMode (contextWith (standard .reject) noChangeThenP2pkh) noChangeLast
          (oneNoteInputs .ironwood (zat 50_000)) fee none =
        .error .changeModeNotPermitted := by
  decide

/-- The wallet could not compute the fee. The auxiliary fee does not take its place. -/
example :
    balanceInMode (contextWith (standard .reject) noChangeThenIronwood) noChangeThenIronwood
        (oneNoteInputs .ironwood (zat 50_000)) none aux =
      .error .feeUnavailable := by
  decide

/-- The sum of the input totals exceeds `MAX_MONEY`: a note worth `MAX_MONEY` in Sapling and a note
worth `MAX_MONEY` in Ironwood. -/
example :
    balanceInMode (contextWith (standard .reject) noChangeThenIronwood) noChangeThenIronwood
        (saplingAndIronwood (zat MAX_MONEY) (zat MAX_MONEY)) fee aux =
      .error .inputTotalOutOfRange := by
  decide

/-- Rule V0 fails: a note of 49,999 is worth one zatoshi less than the payment plus the fee. The
amount `required` is 50,000. With the fee `MAX_MONEY`, the payment plus the fee exceeds `MAX_MONEY`,
and the error carries no amount. -/
example :
    balanceInMode (contextWith (standard .reject) noChangeThenIronwood) noChangeThenIronwood
          (oneNoteInputs .ironwood (zat 49_999)) fee aux =
        .error (.valueTooLow (some (zat 50_000))) ∧
      balanceInMode (contextWith (standard .reject) noChangeThenIronwood) noChangeThenIronwood
          (oneNoteInputs .ironwood (zat 49_999)) (some (zat MAX_MONEY)) aux =
        .error (.valueTooLow none) := by
  decide

/-- Rule V2 fails in Sapling, which is in the first stage of closure, by a payment of 20,000 there.
The candidate has 20,000 in Sapling and 50,000 in Ironwood, and pays the two payments and the fee
exactly. The note of Ironwood is an input from outside Sapling. With 20,001 in Sapling and 49,999 in
Ironwood, the payment in Sapling is worth less than the input total of Sapling, and the error is the
same. A request with these payouts does not pass the checks of a request
(`RuleContext.NoClosedPoolPayment`). -/
example :
    let ctx := { contextWith (standard .reject) noChangeThenIronwood with
      payouts := { nu8Context.payouts with
        payments := fun
          | .sapling => [20_000]
          | .orchard => []
          | .ironwood => [40_000] } }
    balanceInMode ctx noChangeThenIronwood (saplingAndIronwood (zat 20_000) (zat 50_000)) fee aux =
        .error (.closedPoolDeposit .sapling) ∧
      balanceInMode ctx noChangeThenIronwood (saplingAndIronwood (zat 20_001) (zat 49_999)) fee
          aux =
        .error (.closedPoolDeposit .sapling) := by
  decide

/-- Rule V2 fails in Ironwood, which is not active, by a spend there. The closure states are those
from NU5 until NU6.3, and the payment of 40,000 is in Sapling, which is open. The candidate has one
Ironwood note of 50,000 and pays the payment and the fee exactly. Rules V3, V0 and V1 hold, and
Ironwood is the only value pool in which rule V2 fails. -/
example :
    let ctx := { contextWith (standard .reject) noChangeLast with
      closures := fromNU5UntilNU6_3
      payouts := { nu8Context.payouts with
        payments := fun
          | .sapling => [40_000]
          | .orchard => []
          | .ironwood => [] } }
    let inputs := oneNoteInputs .ironwood (zat 50_000)
    let c := inputs.toCandidate
    RuleV3 ctx c noChangeLast ∧ RuleV0 ctx c noChangeLast ∧ ctx.RuleV1Holds c noChangeLast ∧
      (∀ x, ¬ RuleV2At ctx.closures c.counts c.totals ctx.payouts noChangeLast.destination
        (ctx.surplus c noChangeLast) x ↔ x = .ironwood) ∧
      balanceInMode ctx noChangeLast inputs fee none =
        .error (.closedPoolDeposit .ironwood) := by
  decide

/-! ## Splits in Orchard and in Sapling -/

/-- A split in Orchard with the least values 3,000 and 2,000, and the fee 20,000. The candidate has
one Orchard note, and Orchard is in the first stage of closure. With a note of 70,000, the surplus
is 10,000. The wallet divides the amount 5,000 beyond the least values in equal parts, and the
change outputs are worth 5,500 and 4,500. With a note of 64,999, the surplus 4,999 is less than the
sum of the least values, and the wallet does not admit it. -/
example :
    let ctx := contextWith (standard .reject) orchardOne
    let split := splitOf .orchard [3_000, 2_000]
    balanceInMode ctx split (oneNoteInputs .orchard (zat 70_000)) (some (zat 20_000)) none =
        .ok { changeValues := [zat 5_500, zat 4_500], feePaid := zat 20_000 } ∧
      balanceInMode ctx split (oneNoteInputs .orchard (zat 64_999)) (some (zat 20_000)) none =
        .error (.changeBelowThreshold (zat 4_999)) := by
  decide

/-- A split in Sapling with the least values 3,000 and 2,000, the fee 20,000, and the division
`allToFirst`. The candidate has one Sapling note of 70,000. The first change output receives the
whole amount 5,000 beyond the least values, and the change outputs are worth 8,000 and 2,000. -/
example :
    let ctx := contextWith { standard .reject with splitDivision := .allToFirst } saplingOne
    balanceInMode ctx (splitOf .sapling [3_000, 2_000]) (oneNoteInputs .sapling (zat 70_000))
        (some (zat 20_000)) none =
      .ok { changeValues := [zat 8_000, zat 2_000], feePaid := zat 20_000 } := by
  decide

/-! ## Transparent change outputs of other classes -/

/-- A P2SH change output, which an input of the legacy size slot 1 spends, under `reject` with the
fee 15,000. The policy dust threshold is 2,000 for the class of the change output and 0 for every
other class. With a note of 57,000, the change output is worth 2,000. With 56,999, the wallet does
not admit the surplus 1,999. -/
example :
    let m := ChangeMode.transparent p2shChange
    let ctx := contextWith (classThreshold .reject otherLegacy 2_000) m
    balanceInMode ctx m (oneNoteInputs .ironwood (zat 57_000)) (some (zat 15_000)) none =
        .ok { changeValues := [zat 2_000], feePaid := zat 15_000 } ∧
      balanceInMode ctx m (oneNoteInputs .ironwood (zat 56_999)) (some (zat 15_000)) none =
        .error (.changeBelowThreshold (zat 1_999)) := by
  decide

/-- A post-quantum change output of 42 bytes with the fee 15,000. The policy dust threshold is 2,000
for the class of the change output and 0 for every other class. Under `reject`, the wallet admits
the surplus 2,000 and does not admit 1,999. Under `allowDustChange`, it admits the surplus 57, the
relay dust threshold, and does not admit 56. -/
example :
    let m := ChangeMode.transparent pqChange
    let rejecting := contextWith (classThreshold .reject pqSingle 2_000) m
    let allowing := contextWith (classThreshold .allowDustChange pqSingle 2_000) m
    balanceInMode rejecting m (oneNoteInputs .ironwood (zat 57_000)) (some (zat 15_000)) none =
        .ok { changeValues := [zat 2_000], feePaid := zat 15_000 } ∧
      balanceInMode rejecting m (oneNoteInputs .ironwood (zat 56_999)) (some (zat 15_000)) none =
        .error (.changeBelowThreshold (zat 1_999)) ∧
      balanceInMode allowing m (oneNoteInputs .ironwood (zat 55_057)) (some (zat 15_000)) none =
        .ok { changeValues := [zat 57], feePaid := zat 15_000 } ∧
      balanceInMode allowing m (oneNoteInputs .ironwood (zat 55_056)) (some (zat 15_000)) none =
        .error (.changeBelowThreshold (zat 56)) := by
  decide

end InputSelection.Examples.ChangeModeBalanceCases
