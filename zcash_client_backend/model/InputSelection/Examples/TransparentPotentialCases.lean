import InputSelection.FailureReport
import InputSelection.Examples.OutputSetFixtures

/-!
# Examples for the potential attempts with transparent source classes

A request whose only sources are transparent classes: its potential attempts, the check of the
change modes, which it passes, and the required amount of the reason "insufficient funds" without a
pair, which depends on the input sizes that the wallet knows. The same request with value pools
alone, and with value pools and a transparent class. The module also has the theorems about the
potential attempts, instantiated, and the fact about transparent source classes in their source
summaries.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.TransparentPotentialCases

open InputSelection
open InputSelection.Examples.Fixtures (zat requestSearch defaultLimits)
open InputSelection.Examples.TransparentFixtures
  (p2pkh p2pkhCoinbase otherLegacy pqSingle output classSources v7Layout fromNU8Rule)
open InputSelection.Examples.OutputSetFixtures

/-- The fixed context `outputSearch` with the classes `classes` as the only sources, and the byte
budget `budget`. The payment is 40,000 in Ironwood, and the fee is 10,000. -/
def aloneSearch (classes : List TransparentClass) (budget : Nat) : SearchContext :=
  { outputSearch classes budget with permitted := fun _ => false }

/-- For two legacy classes, the potential attempts are the three non-empty lists of the classes,
without a source value pool. The request passes every check. With a byte budget of 100, no input of
either class fits, and the request still passes: the check depends on no cap of a transparent input
class. -/
example :
    let search := aloneSearch [p2pkh, otherLegacy]
    (search 300).potentialAttempts.map PotentialAttempt.classes =
        [[otherLegacy], [p2pkh], [p2pkh, otherLegacy]] ∧
      (∀ p ∈ (search 300).potentialAttempts, ∀ x, p.sources x = false) ∧
      (search 300).checkError? = none ∧ (search 100).checkError? = none := by
  decide

/-- The source summaries of the potential attempts. With two transparent classes as the only
sources, each has a transparent source class. With the value pools as the only sources, none has
one. -/
example :
    (∀ p ∈ (aloneSearch [p2pkh, otherLegacy] 300).potentialAttempts,
        p.sourceSummary.transparent = true) ∧
      ∀ p ∈ requestSearch.potentialAttempts, p.sourceSummary.transparent = false := by
  decide

/-- The facts of the source summary of every potential attempt agree, by
`PotentialAttempt.factsAgree_sourceSummary`: a potential attempt with a post-quantum class has a
transparent source class. -/
example (p : PotentialAttempt) (h : p.sourceSummary.postQuantum = true) :
    p.sourceSummary.transparent = true :=
  p.factsAgree_sourceSummary (.inr h)

/-! ## The required amount without a pair -/

/-- The wallet does not know the input size of the class `otherLegacy` without an output, so with
empty lists the potential attempt with this class has no value, and the required amount is absent.
An output of 5 in the list of the class gives the size, and the value is the payment and the fee. -/
example :
    (aloneSearch [otherLegacy] 300).noPairRequired? (outputLists []) = none ∧
      (aloneSearch [otherLegacy] 300).noPairRequired? (outputLists [output otherLegacy 5 0]) =
        some (zat 50_000) := by
  decide

/-- A post-quantum class that the request permits has no value without an output in a list either.
Beside the P2PKH class, only the potential attempt with that class alone has a value. -/
example :
    (aloneSearch [pqSingle] 300).checkError? = none ∧
      (aloneSearch [pqSingle] 300).noPairRequired? (outputLists []) = none ∧
      (aloneSearch [p2pkh, pqSingle] 300).potentialAttempts.length = 3 ∧
      (aloneSearch [p2pkh, pqSingle] 300).potentialValues (outputLists []) = [50_000] := by
  decide

/-- The function for a request with its report for the class `otherLegacy` and empty lists: the
request has no attempt, and the report is "insufficient funds" with the sum 0 and no required
amount. -/
example :
    (aloneSearch [otherLegacy] 300).runRequestReport (outputLists []) =
      .ok (.failure (some (.insufficientFunds (zat 0) none))) := by
  decide

/-- The fixed context `requestSearch` with P2PKH outputs, coinbase outputs and others, as the only
sources, the input sizes of transaction version 7, the standard ZIP 317 rule from NU8 with the
marginal fee 1,000, and the byte budget 150. -/
def p2pkhAloneSearch : SearchContext :=
  { requestSearch with
    permitted := fun _ => false
    transparentSources := classSources [p2pkh, p2pkhCoinbase]
    layout := v7Layout
    feeRule := fromNU8Rule
    limits := { defaultLimits with transparentInputBudget := 150 } }

/-- P2PKH outputs as the only sources, with a byte budget below the 151 bytes of one input. The cap
of both classes is 0, so every list of the wallet is empty. The request passes every check and has
no attempt. The wallet knows the input size, so the required amount is present: the payment of
40,000 plus the mode fee 3,000 of a transaction with one P2PKH input. -/
example :
    p2pkhAloneSearch.params.outputCap p2pkh = 0 ∧
      p2pkhAloneSearch.params.outputCap p2pkhCoinbase = 0 ∧
      p2pkhAloneSearch.checkError? = none ∧
      p2pkhAloneSearch.attempts (outputLists []) = [] ∧
      p2pkhAloneSearch.runRequestReport (outputLists []) =
        .ok (.failure (some (.insufficientFunds (zat 0) (some (zat 43_000))))) := by
  decide

/-! ## The same request with other sources -/

/-- The same request with the three value pools as sources, without a transparent class and with
one. Without a source class, the potential attempts are the eight of `requestSearch`: one in the
value pool of the payments, and seven sets of value pools. With the P2PKH class as a source class,
there are eight more: that class with each of the eight sets of value pools, also the empty one. -/
example :
    (outputSearch [] 300).potentialAttempts = requestSearch.potentialAttempts ∧
      requestSearch.potentialAttempts.length = 8 ∧
      (outputSearch [p2pkh] 300).potentialAttempts.length = 16 := by
  decide

/-- Without a source class, no potential attempt has a transparent input class, by
`SearchContext.potentialAttempts_of_no_sources`. -/
example : ∀ p ∈ requestSearch.potentialAttempts, p.classes = [] := by
  rw [SearchContext.potentialAttempts_of_no_sources fun _ => rfl]
  intro p hp
  rcases List.mem_append.mp hp with hp | hp
  · obtain ⟨_, _, rfl⟩ := Option.map_eq_some_iff.mp (Option.mem_toList.mp hp)
    rfl
  · obtain ⟨_, _, rfl⟩ := List.mem_map.mp hp
    rfl

/-- Every attempt of the list has a potential attempt with its source summary, by
`SearchContext.toPotential_mem_potentialAttempts` and `SearchContext.sourceSummary_toPotential`. -/
example {sc : SearchContext} {lists : SearchLists} {a : Attempt} (ha : a ∈ sc.attempts lists) :
    ∃ p ∈ sc.potentialAttempts, p.kind = a.kind ∧ p.sourceSummary = a.sourceSummary :=
  ⟨sc.toPotential a, SearchContext.toPotential_mem_potentialAttempts ha, rfl,
    SearchContext.sourceSummary_toPotential (SearchContext.isSourceClass_of_mem_attempts ha)⟩

/-- The wallet knows the input size of the class `otherLegacy` from an output in its list, and that
of the P2PKH class without one. It does not know that of a post-quantum class whose list is empty
(`SearchContext.knowsSize`). -/
example :
    let sc := aloneSearch [p2pkh, otherLegacy, pqSingle] 300
    let lists := outputLists [output otherLegacy 5 0]
    sc.knowsSize lists otherLegacy = true ∧ sc.knowsSize lists pqSingle = false ∧
      sc.knowsSize lists p2pkh = true := by
  decide

/-- The potential attempt of an attempt with a P2PKH output has the P2PKH class exactly when it is a
source class, by `SearchContext.mem_classes_toPotential_iff`. -/
example (sc : SearchContext) (a : Attempt) (o : SpendableOutput) (ho : o ∈ a.outputs)
    (hp : o.cls = p2pkh) :
    p2pkh ∈ (sc.toPotential a).classes ↔ sc.isSourceClass p2pkh = true :=
  (sc.mem_classes_toPotential_iff a p2pkh).trans (and_iff_left ⟨o, ho, hp⟩)

/-- A list has as many sublists as `ListSublists.sublists` holds, and the list itself is one of
them, by `ListSublists.mem_sublists_iff`. -/
example (l : List TransparentClass) :
    (ListSublists.sublists [1, 2, 3]).length = 8 ∧ l ∈ ListSublists.sublists l :=
  ⟨rfl, ListSublists.mem_sublists_iff.mpr (List.Sublist.refl l)⟩

end InputSelection.Examples.TransparentPotentialCases
