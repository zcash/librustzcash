import InputSelection.Examples.Fixtures

/-!
# Splits that several example modules use

Change outputs and change modes with two or more change outputs (`splitOutputs`, `splitOf`), and a
full request whose unswept proposal has a split in Orchard (`closedSourcesSearch`,
`hundredOrchardLists`, `orchardAttempt`, `orchardSplitEleven`). The values come from the module
`Fixtures`, which this module imports. A change to one of these values changes the examples of every
module that uses it. The root module `InputSelection` and the model modules import no example
module. -/

namespace InputSelection.Examples.SplitFixtures

open InputSelection
open InputSelection.Examples.Fixtures
  (requestSearch rejectSettings fromNU8 orchardOne saplingOne unlockedLists notesOf note)

/-- The change outputs of a split with the least values `l`. The argument `h` is a proof that `l`
has at least two elements, that each element of `l` is at least every later element, and that each
element of `l` is positive. For a literal list, `decide` supplies it. -/
def splitOutputs (l : List Nat)
    (h : 2 ≤ l.length ∧ l.Pairwise (fun a b => b ≤ a) ∧ ∀ m ∈ l, 0 < m := by decide) :
    ChangeOutputs :=
  .split
    { leastValues := l, two_le_length := h.1, largestFirst := h.2.1, leastValues_pos := h.2.2 }

/-- Two or more change outputs in the value pool `x` with the least values `l`. The argument `h` is
a proof that `l` has at least two elements, that each element of `l` is at least every later
element, and that each element of `l` is positive. For a literal list, `decide` supplies it. -/
def splitOf (x : Pool) (l : List Nat)
    (h : 2 ≤ l.length ∧ l.Pairwise (fun a b => b ≤ a) ∧ ∀ m ∈ l, 0 < m := by decide) : ChangeMode :=
  .shielded x (splitOutputs l h)

/-- The fixed context `requestSearch`, with the closure states from NU8 (Sapling and Orchard in the
first stage of closure, Ironwood open), the dust action `reject` with the policy dust threshold
11,000, an account that can receive change in Sapling and Orchard only, and the standard ZIP 317
rule with the marginal fee 5,000. For every attempt, the change strategy lists one change output in
Orchard when the notes of Orchard are the only source class, one change output in Sapling when the
notes of Sapling are the only source class, and no change mode otherwise. The layout context
`nu8Layout` of `requestSearch` has the default padding, and the limits are the default limits. -/
def closedSourcesSearch : SearchContext :=
  { requestSearch with
    closures := fromNU8
    settings := { rejectSettings with
      dustPolicy := { action := .reject, dustThreshold := 11_000 } }
    canReceiveChange := PoolSet.ofBools true true false
    feeRule := .standard 5_000 .standardBeforeNU8
    listedModes := fun _ src =>
      if src.OnlySource .orchard then [orchardOne]
      else if src.OnlySource .sapling then [saplingOne] else [] }

/-- The fixed context `closedSourcesSearch` has the guarantees, by `decide`. -/
theorem closedSourcesSearch_guarantees : closedSourcesSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Orchard note of 100,000. -/
def hundredOrchardLists : SearchLists :=
  unlockedLists (notesOf [] [note 100_000 0] []) (notesOf [] [note 100_000 0] [])

/-- The attempt of the kind `general` with the only source value pool Orchard and the unlocked lock
class alone. -/
def orchardAttempt : Attempt :=
  { sources := PoolSet.single .orchard
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- Two change outputs in Orchard with the least values 11,000 and 11,000. -/
def orchardSplitEleven : ChangeMode := splitOf .orchard [11_000, 11_000]

end InputSelection.Examples.SplitFixtures
