import InputSelection.ReportClosed
import InputSelection.Examples.Fixtures
import InputSelection.Examples.RequestFixtures
import InputSelection.Examples.TransparentFixtures
import InputSelection.Examples.NoChangeFixtures

/-!
# Examples for closed value pools that hold no payment

Under the guarantees of a context of the rules, a closed value pool holds no payment
(`RuleContext.NoClosedPoolPayment`). The examples are about what follows for rule V2:

* the payments in a closed value pool are worth 0, and every output there is a change output; a
  value pool that holds a payment is open;
* when every source value pool of the candidate is usable and rule V3 holds, rule V2 holds at every
  value pool to which the change does not go, and at every value pool when the change goes to an
  open value pool;
* for change in a value pool in the first stage of closure whose notes are the only source class,
  rule V2 holds when the payouts and the mode fee are worth more than 0, and fails when they are
  worth 0;
* when every source value pool of the candidate is usable, the error `closedPoolDeposit` of
  `balanceInMode` holds the value pool of the change;
* a request with a payment in an open value pool and change in a value pool in the first stage of
  closure whose notes are the only source class: with the fee 0, a payment of the value zero gives
  the report "closed value pool", and one zatoshi more in the payment gives a result;
* for that request and lists that agree with a view, a report "closed value pool" whose value pool
  is the value pool of the change of one of the entries of the all-notes calls, the minimum fee 0 of
  its fee rule, and a result for which the rule of the closure state of the value pool of the change
  holds;
* the attempt in the value pool of the payments, whose shielded change goes to that value pool when
  the account can receive change there and to another one when it cannot, and in which rule V2 holds
  for every candidate with the source value pool of the attempt, in every change mode for which rule
  V3 holds: with change in that value pool, without a change output, with change in another open
  value pool, and with transparent change.

The closure states and the lists of change modes of this module are for tests of the general
functions under the guarantees. An open Sapling value pool beside an Ironwood value pool in the
first stage of closure is no state of the consensus rules. In the wallet, the lists come from a
change strategy, and each starts with a change mode without a change output when the caller gave no
change memo.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.ClosedPoolCases

open InputSelection
open InputSelection.Examples.Fixtures
  (ironwoodOne orchardOne saplingOne ironwoodSplit zat note notesOf oneNote fromNU8 noPayouts
    ironwoodPayment nu8Context orchardChangeContext stylesFromNU6_3 partialContext_validEstimate
    requestSearch payIronwood)
open InputSelection.Examples.RequestFixtures
  (generalIronwood closedChangeSearch closedChangeSearch_guarantees oneIronwood)
open InputSelection.Examples.TransparentFixtures (p2pkhMode)
open InputSelection.Examples.NoChangeFixtures (noChangeThenP2pkh noChangeThenIronwood)

/-! ## The payments and the outputs in a closed value pool -/

/-- In `nu8Context`, Orchard is in the first stage of closure. The payments there are worth 0, by
`RuleContext.NoClosedPoolPayment.paymentValue_eq_zero`. For every change destination `dest`, the
outputs in Orchard are the shielded change outputs there, by
`RuleContext.NoClosedPoolPayment.outputCountIn_eq`. -/
example (dest : ChangeDestination) :
    nu8Context.payouts.paymentValue .orchard = 0 ∧
      nu8Context.payouts.outputCountIn dest .orchard = changeCountIn dest .orchard :=
  have h : nu8Context.NoClosedPoolPayment := by decide
  ⟨h.paymentValue_eq_zero (Or.inl rfl), h.outputCountIn_eq (Or.inl rfl) dest⟩

/-- A value pool that holds a payment in `nu8Context` is open, by
`RuleContext.Guarantees.closures_eq_notClosed`. -/
example (x : Pool) (hpay : 0 < nu8Context.payouts.paymentCount x) :
    nu8Context.closures x = .notClosed :=
  RuleContext.Guarantees.closures_eq_notClosed (by decide) hpay

/-! ## Rule V2 and the value pool of the change -/

/-- In `orchardChangeContext`, Sapling and Orchard are in the first stage of closure. With change in
Orchard, rule V2 holds at Sapling for every candidate `c` that passes rule V3 and every surplus `r`,
by `ruleV2At_of_changePool_ne`. -/
example (c : Candidate) (hv3 : RuleV3 orchardChangeContext c orchardOne) (r : Nat) :
    RuleV2At orchardChangeContext.closures c.counts c.totals orchardChangeContext.payouts
      orchardOne.destination r .sapling :=
  ruleV2At_of_changePool_ne (by decide) (fun _ _ => rfl) hv3 (by decide) r

/-- In `nu8Context`, Ironwood is open. With change in Ironwood, rule V2 holds for every candidate
`c` that passes rule V3 and every surplus `r`, by `ruleV2_of_changePool_ne_firstStage`. -/
example (c : Candidate) (hv3 : RuleV3 nu8Context c ironwoodOne) (r : Nat) :
    RuleV2 nu8Context.closures c.counts c.totals nu8Context.payouts ironwoodOne.destination r :=
  ruleV2_of_changePool_ne_firstStage (by decide) (fun _ _ => rfl) hv3 (by decide) r

/-- The context `orchardChangeContext` with no payouts and the mode fee 0 for every change mode and
all spend counts. -/
def freeOrchardContext : RuleContext :=
  { orchardChangeContext with payouts := noPayouts, modeFee := fun _ _ => 0 }

/-- Change in Orchard, in the first stage of closure, by `ruleV2Holds_iff_of_changePool_firstStage`.
The candidate has one note of 60,000 in Orchard and no other input. In `orchardChangeContext`, rule
V2 holds, because 0 is less than the payment of 40,000 plus the mode fee 10,000. In
`freeOrchardContext`, the payouts and the mode fee are worth 0 together, and rule V2 fails. -/
example :
    orchardChangeContext.RuleV2Holds (oneNote .orchard 60_000) orchardOne ∧
      ¬ freeOrchardContext.RuleV2Holds (oneNote .orchard 60_000) orchardOne :=
  ⟨(ruleV2Holds_iff_of_changePool_firstStage (x := .orchard) (by decide) (by decide) (by decide)
      (by decide) (by decide) rfl rfl).mpr (by decide),
    fun h => absurd ((ruleV2Holds_iff_of_changePool_firstStage (x := .orchard) (by decide)
      (by decide) (by decide) (by decide) (by decide) rfl rfl).mp h) (by decide)⟩

/-- The value pool of the error `closedPoolDeposit`. In `orchardChangeContext`, every value pool is
usable. For every change mode `m`, the inputs `inputs` and the fees `fee?` and `aux?`, the error
holds the value pool of the change of `m`, which is in the first stage of closure, by
`balanceInMode_closedPoolDeposit_changePool`. -/
example (m : ChangeMode) (inputs : BalanceInputs) (fee? aux? : Option Zatoshis) (x : Pool)
    (h : balanceInMode orchardChangeContext m inputs fee? aux? = .error (.closedPoolDeposit x)) :
    orchardChangeContext.closures x = .firstStage ∧ changePool m.destination = some x :=
  balanceInMode_closedPoolDeposit_changePool (by decide) (fun _ _ => rfl) h

/-! ## A request with its change in a value pool in the first stage of closure -/

/-- The payment is in Sapling, which is open, and the change goes to Ironwood, which is in the first
stage of closure. The Ironwood note of 20,000 is the only input, and the fee is 0. With a payment of
the value zero, the change is worth 20,000, the value of the Ironwood note, so rule V2 fails at
Ironwood, and the report is "closed value pool" with Ironwood. With a payment of 1, the change is
worth 19,999, and the request has a result. -/
example :
    (closedChangeSearch 0).runRequestReport (oneIronwood 20_000) =
        .ok (.failure (some (.closedValuePool .ironwood))) ∧
      (closedChangeSearch 1).runRequestReport (oneIronwood 20_000) =
        .ok (.result
          { attempt := generalIronwood
            notes := notesOf [] [] [note 20_000 0]
            changeMode := ironwoodOne
            balance := { changeValues := [zat 19_999], feePaid := zat 0 } }) := by
  decide

/-- The view: one unlocked Ironwood note of 20,000, and no note in Sapling and Orchard. -/
def ironwoodView : WalletView where
  notes
    | .ironwood =>
      { notes := fun
          | .unlocked => [note 20_000 0]
          | .admittedLocked => []
        distinctPositions := by decide }
    | _ => { notes := fun _ => [], distinctPositions := by decide }

/-- The written-out lists for the Ironwood note of 20,000 agree with the view, for every value of
the payment. -/
theorem ironwoodView_agreesWith (payment : Nat) :
    (oneIronwood 20_000).AgreesWith ironwoodView (closedChangeSearch payment).params := by
  show (oneIronwood 20_000).AgreesWith ironwoodView (closedChangeSearch 0).params
  refine ⟨fun x _ L hL => ?_, fun _ _ _ ht => absurd ht Bool.false_ne_true,
    fun _ ht => absurd ht Bool.false_ne_true, fun _ ht => absurd ht Bool.false_ne_true⟩
  rw [show L = { preferred := .unlocked, both := false } from List.mem_singleton.mp hL]
  cases x <;> constructor <;>
    show _ = NoteList.ofSorted (List.mergeSort _ _) _ <;>
    rw [List.mergeSort_of_pairwise (by decide)] <;> decide

/-- The report "closed value pool" with Ironwood for the payment of the value zero, by
`SearchContext.runRequestReport_closedValuePool_facts` with the guarantees of `closedChangeSearch`.
The all-notes calls return entries, and one of the entries has an attempt of the kind `general`, its
change in Ironwood, and the error `closedPoolDeposit` for Ironwood. The attempt of that entry has
the only source value pool Ironwood and no transparent output, and the payouts with the ZIP 233
amount plus the mode fee of its candidate are 0. -/
example :
    ∃ entries e,
      (closedChangeSearch 0).allNotesCalls (oneIronwood 20_000) = .ok entries ∧
      e ∈ entries ∧ e.result = .error (.closedPoolDeposit .ironwood) ∧
      e.attempt.kind = .general ∧ changePool e.changeMode.destination = some .ironwood ∧
      e.attempt.sources = PoolSet.single .ironwood ∧ e.attempt.outputs = [] ∧
      (closedChangeSearch 0).payouts.total +
          ((closedChangeSearch 0).attemptContext e.attempt).modeFee e.changeMode
            e.candidate.counts = 0 := by
  obtain ⟨entries, _, e, _, hf⟩ := SearchContext.runRequestReport_closedValuePool_facts
    (x := .ironwood) (ironwoodView_agreesWith 0) (partialContext_validEstimate stylesFromNU6_3)
    (by decide)
  have hg := closedChangeSearch_guarantees 0
  refine ⟨entries, e, hf.calls, ?_, hf.resultEq, hf.entry.kindEq hg, hf.entry.changePoolEq hg,
    hf.entry.sourcesEq hg, hf.entry.outputsEq hg, hf.entry.outflowEq hg⟩
  rw [hf.entriesEq]
  exact List.mem_append_cons_self

/-- The minimum fee of the fee rule. For the payment of the value zero, the report is "closed value
pool", so the minimum fee is 0, by `SearchContext.minimumFee_eq_zero_of_closedValuePool`. The
condition is not sufficient: for the payment of 1, the fee rule is the same, and the request has a
result with change in Ironwood. -/
example :
    (closedChangeSearch 0).feeRule.minimumFee = 0 ∧
      (closedChangeSearch 1).feeRule = (closedChangeSearch 0).feeRule ∧
      ((closedChangeSearch 1).runRequest (oneIronwood 20_000)).map SearchRun.outcome =
        .ok (.result generalIronwood (notesOf [] [] [note 20_000 0]) ironwoodOne
          { changeValues := [zat 19_999], feePaid := zat 0 }) :=
  ⟨SearchContext.minimumFee_eq_zero_of_closedValuePool (x := .ironwood)
    (closedChangeSearch_guarantees 0) (ironwoodView_agreesWith 0)
    (partialContext_validEstimate stylesFromNU6_3) (by decide), rfl, by decide⟩

/-- The result for the payment of 1. The function for a request returns a result with one change
output of 19,999 in Ironwood. By `SearchContext.runRequest_result_closureRules` for that result, the
rule of the first stage of closure holds for the note of 20,000 that the wallet spends in Ironwood,
no input from outside Ironwood, and that change output, and the request has no payment in Ironwood.
-/
example :
    ((closedChangeSearch 1).runRequest (oneIronwood 20_000)).map SearchRun.outcome =
        .ok (.result generalIronwood (notesOf [] [] [note 20_000 0]) ironwoodOne
          { changeValues := [zat 19_999], feePaid := zat 0 }) ∧
      Closure.firstStage.Rule
        { spendCount := 1, spendValue := 20_000, outsideCount := 0, outputCount := 1
          outputValue := 19_999 } ∧
      (closedChangeSearch 1).payouts.paymentCount .ironwood = 0 := by
  have ho : ((closedChangeSearch 1).runRequest (oneIronwood 20_000)).map SearchRun.outcome =
      .ok (.result generalIronwood (notesOf [] [] [note 20_000 0]) ironwoodOne
        { changeValues := [zat 19_999], feePaid := zat 0 }) := by
    decide
  refine ⟨ho, ?_⟩
  cases h : (closedChangeSearch 1).runRequest (oneIronwood 20_000) with
  | error err =>
    rw [h] at ho
    nomatch ho
  | ok r =>
    rw [h] at ho
    have hrules := SearchContext.runRequest_result_closureRules (closedChangeSearch_guarantees 1)
      (ironwoodView_agreesWith 1) h (Except.ok.inj ho)
    exact ⟨hrules.1 .ironwood, hrules.2.1 .ironwood rfl⟩

/-! ## The attempt in the value pool of the payments -/

/-- The fixed context `requestSearch` with the closure states from NU8 and the policy `exclude`. The
account can receive change in every value pool. For the attempt of the kind `paymentPool`, the
change strategy lists the change mode without a change output whose successor is one change output
in Ironwood, and then that successor. For every other attempt, the change strategy lists one change
output in Orchard when the notes of Orchard are the only source class, and one change output in
Ironwood otherwise. -/
def paymentPoolSearch : SearchContext :=
  { requestSearch with
    closures := fromNU8
    policy := .exclude
    listedModes := fun k src => match k with
      | .paymentPool => [noChangeThenIronwood, ironwoodOne]
      | .general => if src.OnlySource .orchard then [orchardOne] else [ironwoodOne] }

/-- The fixed context `paymentPoolSearch` has the guarantees, by `decide`. -/
theorem paymentPoolSearch_guarantees : paymentPoolSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The attempt `payIronwood` of `paymentPoolSearch` for one Ironwood note of 60,000. Its source
value pool Ironwood is open, by
`SearchContext.closures_eq_notClosed_of_mem_attempts_of_paymentPool`. For every candidate `c` with
that source value pool, every change mode `m` for which rule V3 holds and every surplus `r`, rule V2
holds, by `SearchContext.ruleV2_of_mem_attempts_of_paymentPool`. -/
example (c : Candidate) (hc : c.sources = PoolSet.single .ironwood) (m : ChangeMode)
    (hv3 : RuleV3 (paymentPoolSearch.attemptContext payIronwood) c m) (r : Nat) :
    paymentPoolSearch.closures .ironwood = .notClosed ∧
      RuleV2 fromNU8 c.counts c.totals ironwoodPayment m.destination r :=
  have ha : payIronwood ∈ paymentPoolSearch.attempts (oneIronwood 60_000) := by decide
  ⟨SearchContext.closures_eq_notClosed_of_mem_attempts_of_paymentPool paymentPoolSearch_guarantees
      ha rfl rfl,
    SearchContext.ruleV2_of_mem_attempts_of_paymentPool paymentPoolSearch_guarantees ha rfl hc hv3
      r⟩

/-- All shielded change of the list for the attempt `payIronwood` of `paymentPoolSearch` goes to
Ironwood, the source value pool of the attempt, by
`SearchContext.changePool_of_mem_attempts_of_paymentPool`. -/
example (m : ChangeMode)
    (hm : m ∈ paymentPoolSearch.listedModes .paymentPool payIronwood.sourceSummary) (y : Pool)
    (hy : changePool m.destination = some y) : payIronwood.sources = PoolSet.single y := by
  obtain ⟨x, hx, h⟩ := SearchContext.changePool_of_mem_attempts_of_paymentPool
    (lists := oneIronwood 60_000) paymentPoolSearch_guarantees (a := payIronwood) (by decide) rfl
    (fun _ _ => rfl)
  rw [h m hm y hy]
  exact hx

/-- Rule V3 holds in the attempt `payIronwood` of `paymentPoolSearch` for a note of 60,000 and three
change modes: without a change output, with one change output in Ironwood, and with a split in
Ironwood. -/
example :
    ∀ m ∈ [noChangeThenIronwood, ironwoodOne, ironwoodSplit],
      RuleV3 (paymentPoolSearch.attemptContext payIronwood)
        (Candidate.ofNotes (notesOf [] [] [note 60_000 0])) m := by
  decide

/-- The fixed context `requestSearch` for an account that cannot receive change in Ironwood, the
value pool of the payment, with the policy `exclude`. The argument `sapling` is the closure state of
Sapling. Orchard is in the first stage of closure, and Ironwood is open. The argument `modes` is the
list of change modes for every attempt. -/
def noIronwoodChangeSearch (sapling : Closure) (modes : List ChangeMode) : SearchContext :=
  { requestSearch with
    closures := fun
      | .sapling => sapling
      | .orchard => .firstStage
      | .ironwood => .notClosed
    canReceiveChange := PoolSet.ofBools true true false
    policy := .exclude
    listedModes := fun _ _ => modes }

/-- The fixed context `noIronwoodChangeSearch` with Sapling open and with change in Sapling. -/
def saplingChangeSearch : SearchContext := noIronwoodChangeSearch .notClosed [saplingOne]

/-- The fixed context `noIronwoodChangeSearch` with Sapling in the first stage of closure, the
change mode without a change output whose successor is one P2PKH change output, and that
successor. -/
def transparentOnlySearch : SearchContext :=
  noIronwoodChangeSearch .firstStage [noChangeThenP2pkh, p2pkhMode]

/-- The fixed context `saplingChangeSearch` has the guarantees, by `decide`. -/
theorem saplingChangeSearch_guarantees : saplingChangeSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The fixed context `transparentOnlySearch` has the guarantees, by `decide`. -/
theorem transparentOnlySearch_guarantees : transparentOnlySearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The account cannot receive change in Ironwood, the value pool of the payment. The list of
`saplingChangeSearch` for the attempt `payIronwood` is that of the attempt of the kind `general`
with the only source value pool Ironwood. Its shielded change goes to a value pool other than
Ironwood, in which the account can receive change, by
`SearchContext.changeModes_of_mem_attempts_of_paymentPool`. -/
example (m : ChangeMode)
    (hm : m ∈ saplingChangeSearch.listedModes .paymentPool payIronwood.sourceSummary) (y : Pool)
    (hy : changePool m.destination = some y) :
    m ∈ saplingChangeSearch.changeModes .general (.single .ironwood) ∧ y ≠ .ironwood ∧
      saplingChangeSearch.canReceiveChange y = true := by
  obtain ⟨hlist, h⟩ := SearchContext.changeModes_of_mem_attempts_of_paymentPool
    (lists := oneIronwood 60_000) saplingChangeSearch_guarantees (a := payIronwood) (by decide) rfl
    (by decide)
  obtain ⟨hrecv, hsource⟩ := h m hm y hy
  refine ⟨hlist ▸ hm, fun hne => ?_, hrecv⟩
  rw [hne] at hsource
  nomatch hsource

/-- The account cannot receive change in the value pool of the payment. In the attempt
`payIronwood`, rule V2 holds for every candidate `c` with the source value pool Ironwood and every
surplus `r`: with change in Sapling, another open value pool, and with transparent change or without
a change output. -/
example (c : Candidate) (hc : c.sources = PoolSet.single .ironwood) (m : ChangeMode) (r : Nat) :
    (RuleV3 (saplingChangeSearch.attemptContext payIronwood) c m →
      RuleV2 saplingChangeSearch.closures c.counts c.totals ironwoodPayment m.destination r) ∧
    (RuleV3 (transparentOnlySearch.attemptContext payIronwood) c m →
      RuleV2 transparentOnlySearch.closures c.counts c.totals ironwoodPayment m.destination r) :=
  ⟨fun hv3 => SearchContext.ruleV2_of_mem_attempts_of_paymentPool (lists := oneIronwood 60_000)
      saplingChangeSearch_guarantees (a := payIronwood) (by decide) rfl hc hv3 r,
    fun hv3 => SearchContext.ruleV2_of_mem_attempts_of_paymentPool (lists := oneIronwood 60_000)
      transparentOnlySearch_guarantees (a := payIronwood) (by decide) rfl hc hv3 r⟩

end InputSelection.Examples.ClosedPoolCases
