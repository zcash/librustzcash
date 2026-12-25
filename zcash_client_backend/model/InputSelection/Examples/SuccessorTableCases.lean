import InputSelection.Examples.NoChangeFixtures
import InputSelection.Examples.FreeOutputFixtures

/-!
# Examples for a change mode without a change output and its successor

What the wallet does with a surplus in a list with a change mode without a change output and then
one shielded change output, for a request without a change memo. Write `r` for the surplus without a
change output, and `c` for the value that the change output of the successor would hold: `r` less
the amount by which the mode fee of the successor is higher. The examples are:

* the result of rule V1 for the first of the two change modes that admits its surplus, as a table of
  `r` and `c`, checked for each dust action over a range of surpluses and policy dust thresholds,
  for a difference of the mode fees below the cap `maxSurplusToFee` and for one above it;
* a payment for which the change output would hold exactly 0 and `r` is above the cap
  `maxSurplusToFee`, so that the wallet refuses an exact amount under every dust action; and the
  same payment with a limit that the change output breaks, which changes the report.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.SuccessorTableCases

open InputSelection
open InputSelection.Examples.Fixtures (note zat)
open InputSelection.Examples.NoChangeFixtures (noChangeThenIronwood)
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.FreeOutputFixtures (toShielded)

/-! ## The table -/

/-- The settings of rule V1 with the dust action `action`, the policy dust threshold `threshold`,
the cap `maxSurplusToFee` 5 and no change memo. -/
def smallSettings (action : DustAction) (threshold : Nat) : ChangeSettings :=
  { dustPolicy := { action := action, dustThreshold := threshold }
    maxSurplusToFee := 5
    splitDivision := .equalParts
    hasMemo := false }

/-- The result of rule V1 for the first of two change modes that admits its surplus, or `none`. The
first change mode has no change output and the mode fee 10. Its successor has one change output in
Ironwood and the mode fee `10 + difference`. The argument `surplus` is the surplus without a change
output. With the change output, the surplus is less by `difference`, and rule V0 needs `surplus` to
be at least `difference`. -/
def firstResult (settings : ChangeSettings) (difference surplus : Nat) : Option RuleV1Result :=
  (noChangeThenIronwood.applyRuleV1 settings (Zatoshis.ofNat? (10 + difference)) 10 surplus).or
    (if difference ≤ surplus then
      ruleV1 settings .one (10 + difference) (surplus - difference)
    else none)

/-- The table for a positive surplus `r` without a change output, with `c = r - difference`, the cap
5 and the policy dust threshold `threshold`. The wallet takes the first row whose condition holds:

* `c < 0`: no change output under `addDustToFee` if `r ≤ 5`, and nothing otherwise;
* `c = 0`: no change output if `r ≤ 5`, and nothing otherwise;
* `threshold ≤ c`: a change output of `c`;
* `c ≤ 5`: nothing under `reject`; a change output of `c` under `allowDustChange`; and under
  `addDustToFee` no change output if `r ≤ 5`, and nothing otherwise;
* `5 < c`: nothing under `reject`, and a change output of `c` under the other two dust actions.

Without a change output the transaction pays `10 + r`, and with one it pays `10 + difference`. -/
def tableResult (action : DustAction) (threshold difference r : Nat) : Option RuleV1Result :=
  let withoutChange := if r ≤ 5 then some { changeValues := [], feePaid := 10 + r } else none
  let withChange := some { changeValues := [r - difference], feePaid := 10 + difference }
  if r < difference then if action = .addDustToFee then withoutChange else none
  else if r = difference then withoutChange
  else if threshold ≤ r - difference then withChange
  else if r - difference ≤ 5 then
    match action with
    | .reject => none
    | .allowDustChange => withChange
    | .addDustToFee => withoutChange
  else if action = .reject then none else withChange

/-- The first of the two change modes that admits its surplus gives the result of the table, under
each dust action, for the policy dust thresholds from 0 to 9 and the surpluses from 1 to 15. The
mode fee of the successor is higher by 2 or by 7. With 7, which is above the cap 5, the surplus can
be above the cap when the change output would hold less than 0 or exactly 0, so every row of the
table has each of its cases. The table has no surplus of 0, no cap of 0 and no equal mode fees, and
a surplus is never less than 0 here. The theorems `ruleV1Holds_noChangeOutput_some_iff`,
`ruleV0_and_ruleV1Holds_toMode_iff` and `not_ruleV1Holds_noChangeOutput_and_successor_iff` hold for
all numbers, with rule V0 for a candidate without a change output. -/
example (action : DustAction) :
    ∀ difference ∈ [2, 7], ∀ threshold < 10, ∀ r < 15,
      firstResult (smallSettings action threshold) difference (r + 1) =
        tableResult action threshold difference (r + 1) := by
  cases action <;> decide +kernel

/-! ## The change output would hold 0, and the surplus is above the cap -/

/-- The fixed context of a transparent payment of 40,000 from notes, with the ZIP 317 rule with the
marginal fee 11,000 and 2 grace actions, the cap `maxSurplusToFee` 20,000, and the dust action
`action`. A change output in Ironwood adds an Ironwood bundle with two logical actions. For one
Orchard note, the mode fee is 33,000 without a change output and 55,000 with one. -/
def highFeePayment (action : DustAction) : SearchContext :=
  { (outputPayment (transparentPayoutOf 40_000) []).withDustAction action with
    feeRule := .zip317 11_000 2 .standardFromNU8 }

/-- An Orchard note of 95,000 pays the payment of 40,000 and the fee 55,000 with a change output in
Ironwood exactly. That change output would hold 0, so the wallet does not admit the candidate with
it. Without a change output, the surplus is 22,000, above the cap 20,000. So the wallet refuses the
note under every dust action, and the report is "change would be dust" with the surplus 0 and the
change threshold of the change output. -/
example :
    let v := viewWith .orchard [note 95_000 0] []
    proposalFor (highFeePayment .reject) toShielded v =
        .ok (.failure (some (.changeWouldBeDust (zat 0) (some (zat 1_000))))) ∧
      proposalFor (highFeePayment .allowDustChange) toShielded v =
        .ok (.failure (some (.changeWouldBeDust (zat 0) (some (zat 1))))) ∧
      proposalFor (highFeePayment .addDustToFee) toShielded v =
        .ok (.failure (some (.changeWouldBeDust (zat 0) (some (zat 1_000))))) := by
  decide +kernel

/-- The same payment with a limit of one logical action for the Ironwood bundle. The change output
needs two, so the wallet does not evaluate the candidate with it, and there is no record of that
change mode. The change mode without a change output refuses the surplus as before, and the report
is that the surplus 22,000 has no destination. -/
example (action : DustAction) :
    let sc := highFeePayment action
    let oneAction := { sc with limits := { sc.limits with
      bundleLimit := fun
        | .ironwood => 1
        | x => sc.limits.bundleLimit x } }
    proposalFor oneAction toShielded (viewWith .orchard [note 95_000 0] []) =
      .ok (.failure (some (.surplusHasNoDestination (zat 22_000)))) := by
  cases action <;> decide +kernel

end InputSelection.Examples.SuccessorTableCases
