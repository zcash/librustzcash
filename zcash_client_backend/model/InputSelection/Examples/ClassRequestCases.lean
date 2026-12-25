import InputSelection.ClassRequest
import InputSelection.Examples.ClassRequestFixtures

/-!
# Examples for requests by class

The input classes of the parts of a request; an exact amount of 0; the least value of the output;
the value pool of the change; the checks and their order; the test of the range for a value pool
with the cap 0; and the theorems on the parts, instantiated. The root module `InputSelection` and
the model modules import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.ClassRequestCases

open InputSelection
open InputSelection.Examples.Fixtures (note listWith)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhCoinbase fromNU8Rule v7InputSize)
open InputSelection.Examples.OutputPaymentFixtures (viewWith)
open InputSelection.Examples.AllFundsFixtures
  (outputBytesLayout_validEstimate outputBytesLayout_coversTransparentInputs)
open InputSelection.Examples.ClassRequestFixtures

/-- A request for everything of Sapling, for 30,000 of Orchard, and for what one transaction can
spend of Ironwood and of the legacy outputs. -/
def mixed : ClassRequest :=
  classRequest fromNU8Rule rejectFive (.all .everything) (.exact 30_000) (.all .maxSpendable)
    (.all .maxSpendable)

/-! ## The parts -/

/-- The input classes of the parts. Orchard is named, and is in no part with "all". The legacy class
with coinbase outputs is in no part: the transaction has a transparent output. -/
example :
    mixed.namedPart.classes =
        [.notes .sapling, .notes .orchard, .notes .ironwood, .transparent p2pkh] ∧
      mixed.allPart.classes = [.notes .sapling, .notes .ironwood, .transparent p2pkh] ∧
      mixed.everythingPart.classes = [.notes .sapling] ∧
      mixed.maxSpendablePart.classes = [.notes .ironwood, .transparent p2pkh] ∧
      mixed.exactAmount .orchard = 30_000 ∧ mixed.exactAmount .sapling = 0 := by
  decide

/-- An exact amount of 0 names nothing. The request has no input class, also when the value pool is
not usable, and it passes its checks. -/
example :
    let q := classRequest fromNU8Rule rejectFive .nothing (.exact 0) .nothing
    let q' := { q with context := { q.context with
      usable := fun x => decide (x ≠ Pool.orchard) } }
    q.namedPart.classes = [] ∧ q.checkError? = none ∧ q'.checkError? = none := by
  decide

/-- A value pool of which a request takes all notes has no exact amount. -/
example (q : ClassRequest) (x : Pool) (h : (q.pools x).isAll = true) : q.exactAmount x = 0 :=
  ClassTake.exactAmount_of_isAll h

/-- The classes of the two modes have no class in common, and together they are the classes with
"all", for every request. -/
example (q : ClassRequest) (k : InputClass) (h : k ∈ q.maxSpendablePart.classes) :
    k ∈ q.allPart.classes ∧ k ∈ q.namedPart.classes ∧ k ∉ q.everythingPart.classes :=
  have hall := (ClassRequest.mem_allPart_iff k).mpr (Or.inl h)
  ⟨hall, ClassRequest.mem_namedPart_of_mem_allPart hall,
    ClassRequest.not_mem_everything_of_mem_maxSpendable k h⟩

/-- The numbers of eligible inputs under the two modes sum to those of the classes with "all". So a
request without an eligible input under either mode has none in a class with "all". -/
example (q : ClassRequest) (lists : SearchLists)
    (hmax : ∀ k, q.maxSpendablePart.eligibleCounts lists k = 0)
    (hevery : ∀ k, q.everythingPart.eligibleCounts lists k = 0) (k : InputClass) :
    q.allPart.eligibleCounts lists k = 0 := by
  rw [ClassRequest.eligibleCounts_allPart, hmax, hevery]

/-! ## The least value and the value pool of the change -/

/-- The least value of an output of 42 bytes is its relay dust threshold of 57, by
`ClassRequest.leastValue_eq`. -/
example : mixed.leastValue = 57 := by
  rw [ClassRequest.leastValue_eq]
  decide

/-- The transaction can have a change output in Ironwood when the request has an exact class, the
account can receive change there, and Ironwood is open. Without one of these, it can have none. -/
example :
    mixed.changePool? = some .ironwood ∧
      (classRequest fromNU8Rule rejectFive (.all .everything) .nothing .nothing).changePool? =
        none ∧
      (withoutChangeReceiver mixed).changePool? = none ∧
      (withChangeClosure mixed .firstStage).changePool? = none ∧
      (withChangeClosure mixed .secondStage).changePool? = none := by
  decide

/-! ## The checks -/

/-- The checks in their order. An exact amount of the legacy outputs is an error, also 0, and comes
before a missing receiver for the output. That comes before a named value pool that is not usable,
of which the error has the first in the pool order. -/
example :
    let q := classRequest fromNU8Rule rejectFive (.all .everything) (.exact 1) .nothing
    let legacy := { q with legacy := .exact 0, hasOutputReceiver := false }
    let receiver := { q with
      hasOutputReceiver := false, context := { q.context with usable := fun _ => false } }
    q.checkError? = none ∧ legacy.checkError? = some .exactLegacyAmount ∧
      receiver.checkError? = some .noOutputReceiver ∧
      { receiver with hasOutputReceiver := true }.checkError? =
        some (.namedPoolNotUsable .sapling) := by
  decide

/-- A value pool whose bundle the padding of the caller requires, and which is not usable, is an
error of its own. The request does not name the value pool. -/
example :
    let q := classRequest fromNU8Rule rejectFive (.all .everything) .nothing .nothing
    let q' := { q with context := { q.context with
      usable := fun x => decide (x ≠ Pool.ironwood)
      layout := { q.context.layout with
        padding := fun _ => { bundleRequired := true, minimum := 1 } } } }
    q'.checkError? = some (.request (.requiredBundleNotUsable .ironwood)) := by
  decide

/-! ## The view and the range -/

/-- The test of the range covers an exact class with the cap 0. The exact class of Orchard has a
note of `MAX_MONEY`, which is in the remainder of its list, and Ironwood has a note of 2,000. No
wallet has such notes. -/
example :
    let q := withLimits (classRequest fromNU8Rule rejectFive .nothing (.exact 1) (.all .everything))
      (bundleLimits 300 0 330)
    let notes := fun
      | .sapling => listWith []
      | .orchard => cappedList [] 1 MAX_MONEY
      | .ironwood => listWith [note 2_000 0]
    q.params.cap .orchard = 0 ∧ q.namedPart.passesRange (listsOf notes notes) = false ∧
      q.allPart.passesRange (listsOf notes notes) = true := by
  decide

/-- For the lists of a view, the assumptions of a request by class give those of the all-funds
requests over its parts. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v) :
    q.allPart.Assumptions lists v ∧ q.maxSpendablePart.Assumptions lists v ∧
      q.everythingPart.Assumptions lists v ∧
      ∀ x, q.names x = true → q.context.usable x = true :=
  ⟨ha.allPart, ha.maxSpendablePart, ha.everythingPart,
    (ClassRequest.checkError?_eq_none_iff.mp ha.passesChecks).2.2.1⟩

/-- The assumptions hold for the lists of a view and a request for 30,000 of Orchard. The view has
one Orchard note of 36,000. -/
example :
    let q := classRequest fromNU8Rule rejectFive .nothing (.exact 30_000) .nothing
    let v := viewWith .orchard [note 36_000 0] []
    q.Assumptions (v.searchLists q.params) v :=
  { passesChecks := by decide
    usableActive := by decide
    receiveChangeUsable := by decide
    agrees := WalletView.searchLists_agreesFor _ _ _
    passesRange := by decide +kernel
    validEstimate := outputBytesLayout_validEstimate
    coversTransparentInputs := outputBytesLayout_coversTransparentInputs
    classSize_pos := fun t _ => by
      show 0 < v7InputSize t.kind t.slot
      unfold v7InputSize
      split <;> split <;> decide }

end InputSelection.Examples.ClassRequestCases
