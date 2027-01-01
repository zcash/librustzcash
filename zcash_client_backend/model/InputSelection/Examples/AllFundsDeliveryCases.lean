import InputSelection.AllFundsGreatest
import InputSelection.Examples.AllFundsFixtures

/-!
# Examples for the balance of a candidate at its residual

The function `AllFundsRequest.deliver?` for a shielding under each dust action; the bound of a
coinbase shielding; input totals out of the range and a mode fee out of the range, with no balance;
the theorems on the function, instantiated; and the change and the fee of a proposal that answers a
request. The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module.
-/

namespace InputSelection.Examples.AllFundsDeliveryCases

open InputSelection
open InputSelection.Examples.Fixtures (zat oneNote)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.AllFundsFixtures

/-- A shielding of one output of 2,500 with the fee 2,000 and the least value 100. The residual is
500. The least residual is 1,000 under `reject` and under `addDustToFee`, and there is no balance.
Under `allowDustChange` it is 100, and the change output has the whole residual. -/
example :
    (shieldP2pkh .reject).deliver? (oneInput p2pkh 2_500) = none ∧
      (shieldP2pkh .addDustToFee).deliver? (oneInput p2pkh 2_500) = none ∧
      (shieldP2pkh .allowDustChange).deliver? (oneInput p2pkh 2_500) =
        some { changeValues := [zat 500], feePaid := zat 2_000 } := by
  decide

/-- The bound of a coinbase shielding with the fee 1,000. One coinbase output of 50,000 satisfies
the bound with the count 1 of the caller, and not with the count 0. The residual output is a
payment, so the balance has no change value. -/
example :
    (shieldCoinbase 1).deliver? (oneInput p2pkhCoinbase 50_000) =
        some { changeValues := [], feePaid := zat 1_000 } ∧
      (shieldCoinbase 0).deliver? (oneInput p2pkhCoinbase 50_000) = none := by
  decide

/-- Input totals above `MAX_MONEY`, and a mode fee above `MAX_MONEY`. The function returns no
balance, and no error. The example calls the function directly. No wallet has a note of the first
candidate, and no standard rule has the marginal fee `MAX_MONEY` of the second request. -/
example :
    sendMaxNotes.deliver? (oneNote .ironwood (MAX_MONEY + 1)) = none ∧
      ({ sendMaxNotes with context := { sendMaxNotes.context with
          feeRule := .zip317 MAX_MONEY 2 .standardFromNU8 } } : AllFundsRequest).deliver?
        (oneNote .ironwood 30_000) = none := by
  decide

/-- A balance of the function is that of an admissible candidate: the residual output has the whole
residual, and the transaction pays exactly the mode fee. The change values sum to the residual for a
shielding, and to 0 for a residual output that is a payment, by
`AllFundsRequest.deliver?_eq_some_iff` and `AllFundsRequest.AdmissibleAt.of_balanceCall_eq_ok`. -/
example (q : AllFundsRequest) (c : Candidate) (b : TransactionBalance)
    (h : q.deliver? c = some b) :
    ∃ r, q.AdmissibleAt c r ∧
      (b.changeValues.map Zatoshis.val).sum = q.residualOutput.changeValue r ∧
      b.feePaid.val = q.modeFee c.counts := by
  obtain ⟨r, hadm, hb⟩ := AllFundsRequest.deliver?_eq_some_iff.mp h
  exact ⟨r, hadm, hadm.of_balanceCall_eq_ok hb⟩

/-- Without a change memo, no change output of a balance of the function is worth 0, by
`AllFundsRequest.changeValues_pos_of_deliver?_eq_some`, for a shielding under every dust action. -/
example (action : DustAction) (c : Candidate) (b : TransactionBalance)
    (h : (shieldP2pkh action).deliver? c = some b) :
    ∀ val ∈ b.changeValues.map Zatoshis.val, 0 < val :=
  AllFundsRequest.changeValues_pos_of_deliver?_eq_some rfl h

/-- For a shielding of one output of any value `v` of at most `MAX_MONEY` under `reject`, there is a
balance exactly when the residual is at least 1,000, by `AllFundsRequest.deliver?_isSome_iff`. -/
example (v : Nat) (hv : v ≤ MAX_MONEY) :
    ((shieldP2pkh .reject).deliver? (oneInput p2pkh v)).isSome = true ↔
      (1_000 : Int) ≤ (shieldP2pkh .reject).residualOf (oneInput p2pkh v) := by
  have husable : ((shieldP2pkh .reject).rules 0).SourcesUsable (oneInput p2pkh v) :=
    fun _ _ => rfl
  have hsum : sumClasses (oneInput p2pkh v).totals = v := by
    rw [sumClasses_eq_add_sumClassesExcept _ (.transparent p2pkh),
      sumClassesExcept_eq_zero (f := (oneInput p2pkh v).totals) fun _ hj =>
        SpendCounts.single_of_ne hj v]
    exact SpendCounts.single_self (.transparent p2pkh) v
  have hwithin : (shieldP2pkh .reject).withinLimits (countsAt p2pkh 1) = true := by decide
  rw [AllFundsRequest.deliver?_isSome_iff (by decide) husable, hsum]
  exact ⟨fun h => h.2.2, fun h => ⟨hv, hwithin, h⟩⟩

/-- A proposal that answers a shielding has the residual as the sum of its change values, and pays
exactly the mode fee, by `AllFundsRequest.ProposalDelivers.balance`. -/
example (action : DustAction) {lists : SearchLists} {v : WalletView} {P : Proposal} {r : Nat}
    (h : (shieldP2pkh action).IsAnswer lists v P r) :
    (P.balance.changeValues.map Zatoshis.val).sum = r ∧
      P.balance.feePaid.val = (shieldP2pkh action).modeFee P.candidate.counts :=
  h.toProposalDelivers.balance

end InputSelection.Examples.AllFundsDeliveryCases
