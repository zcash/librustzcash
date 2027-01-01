import InputSelection.AllFundsGreatest
import InputSelection.EverythingReports
import InputSelection.ProposalOutcome

/-!
# The reasons for which an all-funds request has no proposal

This module defines the type of the reasons for which an all-funds request has no proposal
(`AllFundsReason`), and the outcome for a priced choice (`AllFundsRequest.choiceOutcome`). The two
functions for an all-funds request use both: the function for the inputs that one transaction can
spend (module `AllFundsMaxSpendable`), and the function for a request for everything (module
`AllFundsEverything`). When the residual of the choice is less than the least residual of the
request, the reason is the value that is missing (`AllFundsRequest.valueReason?`).

The module holds the theorem that the outcome for a priced choice within the limits is a proposal or
the missing value, under the preconditions of the request
(`AllFundsRequest.choiceOutcome_cases`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-! ## The reasons -/

/-- The reason for which an all-funds request has no proposal. A payment has other reasons
(`FailureReason`): they are about the attempts of a search, and an all-funds request has none. -/
inductive AllFundsReason where
  /-- Inputs do not qualify: a request for everything cannot spend some input worth more than the
  floor of its class. The lists `unqualified`, `ephemeral` and `excluded` have the classes with such
  an input and the numbers that storage reports for them (`EverythingReports`): the inputs that
  qualify in no lock class of the policy, the outputs at ephemeral receivers for a request that
  names all receivers of the account, and the outputs of a class that the transaction excludes. The
  list `notUsable` has the value pools of the request (`SearchContext.requestPools`) that are not
  usable and that have a note worth more than the floor of its class, with their numbers. -/
  | inputsDoNotQualify (unqualified : List (InputClass × UnqualifiedInputs))
      (ephemeral : List (TransparentClass × UnqualifiedInputs))
      (excluded : List (TransparentClass × ExcludedOutputs))
      (notUsable : List (Pool × UnqualifiedInputs))
  /-- No named input class has an eligible input. The wallet calls no fee rule for a transaction
  without an input, so the reason has no required amount. The reason
  `FailureReason.insufficientFunds` of a payment has the required amount when it is at most
  `MAX_MONEY`. -/
  | noEligibleInput
  /-- The spend counts do not satisfy the bound of the request (`PathBound`). -/
  | outsidePathBound
  /-- The layout breaks the limit `limit`, the first in the order of the tests. The inputs of the
  layout need not cover the other payouts. The reason `FailureReason.limitExceeded` of a payment is
  about an entry that covers the payouts. -/
  | limitExceeded (limit : Limit)
  /-- The value `missing` is missing: the least residual of the request less the residual, as
  integers. The value can exceed `MAX_MONEY`. -/
  | valueMissing (missing : Nat)
  deriving DecidableEq, Repr

namespace AllFundsRequest

/-! ## The outcome for a priced choice -/

/-- The reason for a priced choice without a proposal. The argument `q` is the request, and `c` is
the priced choice. When the residual of `c` is less than the least residual of the request, the
result is `valueMissing` with the difference of the two integers. Otherwise it is `none`. -/
def valueReason? (q : AllFundsRequest) (c : PricedChoice) : Option AllFundsReason :=
  if c.residual < q.leastResidual then some (.valueMissing (q.leastResidual - c.residual).toNat)
  else none

/-- The outcome for a priced choice. The argument `q` is the request, `lists` is the lists, and `c`
is the priced choice. The result is the proposal of `c` when `AllFundsRequest.finish` returns one,
its error, and otherwise the failure with the reason `q.valueReason? c`. Under the preconditions of
the request, for a priced choice within the limits, a failure always has a reason
(`AllFundsRequest.choiceOutcome_cases`). -/
def choiceOutcome (q : AllFundsRequest) (lists : SearchLists) (c : PricedChoice) :
    ProposalOutcome AllFundsReason :=
  match q.finish lists c with
  | .error e => .error e
  | .ok (some P) => .result P
  | .ok none => .failure (q.valueReason? c)

variable {q : AllFundsRequest} {lists : SearchLists} {v : WalletView}

/-- The outcome for a priced choice within the limits.

Hypotheses: the request meets its preconditions; the price of `counts` is the priced choice `c`; and
`counts` is within the limits of the request and has inputs of named input classes alone.

Conclusion: when the residual of `c` is at least the least residual of the request, the outcome is a
proposal, which `AllFundsRequest.finish` returns. When the residual is less, `finish` returns
`none`, and the outcome is the failure with the missing value, which is positive. -/
theorem choiceOutcome_cases (hpre : q.MeetsPreconditions) {counts : SpendCounts} {c : PricedChoice}
    (hprice : q.price lists counts = .ok c) (hwithin : q.withinLimits counts = true)
    (hclasses : ∀ k, 0 < counts k → k ∈ q.classes) :
    (∃ P, (q.leastResidual : Int) ≤ c.residual ∧ q.finish lists c = .ok (some P) ∧
        q.choiceOutcome lists c = .result P) ∨
      ∃ missing : Nat, (missing : Int) = q.leastResidual - c.residual ∧ 0 < missing ∧
        q.finish lists c = .ok none ∧
        q.choiceOutcome lists c = .failure (some (.valueMissing missing)) := by
  by_cases hle : (q.leastResidual : Int) ≤ c.residual
  · obtain ⟨b, hfinish, _⟩ := exists_finish_eq_of_price hpre hprice hwithin hclasses hle
    exact Or.inl ⟨_, hle, hfinish, by rw [choiceOutcome, hfinish]⟩
  · have hfinish : q.finish lists c = .ok none := by rw [finish, ite_eq_right hle]
    refine Or.inr ⟨(q.leastResidual - c.residual).toNat, by omega, by omega, hfinish, ?_⟩
    rw [choiceOutcome, hfinish]
    show ProposalOutcome.failure (q.valueReason? c) = _
    rw [valueReason?, ite_eq_left (Int.not_le.mp hle)]

end AllFundsRequest

end InputSelection
