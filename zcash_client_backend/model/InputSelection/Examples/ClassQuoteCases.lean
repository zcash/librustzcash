import InputSelection.ClassQuote
import InputSelection.Examples.AllFundsFailureFixtures
import InputSelection.Examples.ClassRequestFixtures

/-!
# Examples for the quote of a request by class

The quote of a request with a proposal of the second stage; the quote with free inputs; the quote of
a request whose output would have less than its least value, also with an excess that the wallet
adds to the fee; a quote above `MAX_MONEY`, which is no amount; the failures and the errors that
stay the same; and the theorems on the quote, instantiated. The root module `InputSelection` and the
model modules import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.ClassQuoteCases

open InputSelection
open InputSelection.Examples.Fixtures (notesOf note zat)
open InputSelection.Examples.TransparentFixtures (p2pkh fromNU8Rule output)
open InputSelection.Examples.AllFundsFixtures (allFundsProposal)
open InputSelection.Examples.AllFundsFailureFixtures (noReports)
open InputSelection.Examples.SettingsFixtures (settingsWith)
open InputSelection.Examples.ClassRequestFixtures

/-! ## The quote of a proposal -/

/-- The first notes by age would pay 35,000, and the wallet makes the second selection. The quote is
the fee of 20,000 that the transaction of the second selection pays. -/
example :
    (worked .nothing).quote noReports (workedLists .nothing []) = .ok (.fee 20_000) := by
  decide

/-- Free inputs do not change the quote. The final proposal spends a legacy output of 20,000, has
the output of 500 at its address as a free input, and pays the fee of 4,000. The quote is 4,000. -/
example :
    let q := classRequest fromNU8Rule rejectFive .nothing (.exact 30_000) .nothing
      (.all .maxSpendable)
    let notes := notesOf [] [note 30_000 0] []
    let outputs := [output p2pkh 20_000 0, output p2pkh 500 1]
    let lists := classLists q notes notes outputs
    q.outcomeFinal noReports lists = .ok (.result (allFundsProposal notes outputs
        (.noChangeOutput (some (.shielded .ironwood))) [] (zat 4_000))) ∧
      q.quote noReports lists = .ok (.fee 4_000) := by
  decide

/-! ## The quote without a proposal -/

/-- The exact amount 1,500 does not cover the fee of 4,000. There is no proposal, and 2,557 are
missing. The quote is 4,000. With a note of 1,501 under `addDustToFee`, the excess 1 goes to the
fee, and the quote is 4,001. -/
example :
    let q := fun settings => classRequest fromNU8Rule settings .nothing (.exact 1_500) .nothing
    let toFee := settingsWith .addDustToFee 5_000 20_000
    let lists := fun settings value => classLists (q settings) (notesOf [] [note value 0] [])
      (notesOf [] [note value 0] [])
    (q rejectFive).outcome noReports (lists rejectFive 1_500) =
        .ok (.failure (some (.allFunds (.valueMissing 2_557)))) ∧
      (q rejectFive).quote noReports (lists rejectFive 1_500) = .ok (.fee 4_000) ∧
      (q toFee).outcome noReports (lists toFee 1_501) =
        .ok (.failure (some (.allFunds (.valueMissing 2_557)))) ∧
      (q toFee).quote noReports (lists toFee 1_501) = .ok (.fee 4_001) := by
  decide

/-- A quote that is no amount. The fixed fee is `MAX_MONEY`, and an Orchard note of 10,001 is worth
1 more than the exact amount 10,000. Under `addDustToFee`, with the threshold 5,000 and the cap
20,000, the excess 1 goes to the fee. The quote is `MAX_MONEY + 1`, and the conversion returns none.
The fee is an artificial value at the boundary of the range. -/
example :
    let q := classRequest (.fixed MAX_MONEY) (settingsWith .addDustToFee 5_000 20_000) .nothing
      (.exact 10_000) .nothing
    let notes := notesOf [] [note 10_001 0] []
    q.quote noReports (classLists q notes notes) = .ok (.fee (MAX_MONEY + 1)) ∧
      Zatoshis.ofNat? (MAX_MONEY + 1) = none := by
  decide

/-- The other outcomes stay the same: a refused excess, an error of the fee rule, and an error of
the request. -/
example :
    let q := exactThirty rejectFive
    q.quote noReports (exactThirtyLists [note 30_001 0]) =
        .ok (.failure (some (.changeRefused 1 (.belowThreshold 5_000)))) ∧
      highMarginalFee.quote noReports highMarginalFeeLists = .ok (.error .feeUnavailable) ∧
      { q with legacy := .exact 0 }.quote noReports (exactThirtyLists [note 30_001 0]) =
        .error .exactLegacyAmount := by
  decide

/-! ## The theorems -/

/-- The quote of a request with a final proposal is an amount, and the transaction pays it. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (reports : EverythingReports) (Q : Proposal)
    (h : q.outcomeFinal reports lists = .ok (.result Q)) : ∃ amount,
      q.quote reports lists = .ok (.fee amount) ∧
        Zatoshis.ofNat? amount = some Q.balance.feePaid :=
  ClassRequest.ofNat?_quote_eq_feePaid ha h

/-- For every failure other than a missing value, and for every error, the quote is that outcome. An
error of the request is an error of both functions or of neither. The statements need no
assumption. -/
example (q : ClassRequest) (lists : SearchLists) (reports : EverythingReports) :
    (∀ reason, q.outcome reports lists = .ok (.failure (some reason)) →
        (∀ missing, reason ≠ .allFunds (.valueMissing missing)) →
          q.quote reports lists = .ok (.failure (some reason))) ∧
      (∀ err, q.outcome reports lists = .ok (.error err) →
        q.quote reports lists = .ok (.error err)) ∧
      ∀ err, q.quote reports lists = .error err ↔ q.outcome reports lists = .error err :=
  ⟨fun _ => ClassRequest.quote_of_failure, fun _ => ClassRequest.quote_of_error,
    ClassRequest.quote_eq_requestError_iff⟩

/-- For a missing value, the quote is a fee, under the assumptions. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (reports : EverythingReports) (missing : Nat)
    (h : q.outcome reports lists = .ok (.failure (some (.allFunds (.valueMissing missing))))) :
    ∃ amount, q.quote reports lists = .ok (.fee amount) := by
  obtain ⟨_, _, _, hquote⟩ := ClassRequest.quote_of_valueMissing ha h
  exact ⟨_, hquote⟩

end InputSelection.Examples.ClassQuoteCases
