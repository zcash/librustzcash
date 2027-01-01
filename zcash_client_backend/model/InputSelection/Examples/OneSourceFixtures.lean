import InputSelection.OneSourceComplete
import InputSelection.Examples.Fixtures

/-!
# Values for the examples of the search within an attempt with one source value pool

A fixed context with the guarantees (`oneSearch`): the fixed context `evalSearch` of the module
`Fixtures` with one change output in Ironwood for the attempt in the value pool of the payments, and
one change output in Sapling and then one in Ironwood for every other attempt; and the same with a
change memo (`oneMemoSearch`). The attempt of the kind `paymentPool` in Ironwood
(`paymentIronwood`), written-out note lists of Ironwood notes (`ironwoodLists`), the notes of a
candidate in Ironwood (`ironwoodOnly`, `ironwoodNotes`), the record after a search as values that
`decide` compares (`recordOf`), and three limits (`globalThree`, `globalTwo`, `capTwo`). The modules
`OneSourceCases`, `OneSourceModeCases`, `RoundFixtures`, `RequestSearchCases` and
`AttemptOutputCases` use these values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OneSourceFixtures

open InputSelection
open InputSelection.Examples.Fixtures
  (defaultLimits saplingOne ironwoodOne note evalSearch ironwoodAttempt listWith)

/-! ## The fixed context, the attempts and the note lists -/

/-- The change modes of `oneSearch`. For the attempt in the value pool of the payments, the change
strategy lists one change output in Ironwood. For every other attempt, it lists one change output in
Sapling and then one in Ironwood. -/
def oneModes : AttemptKind → PoolSet → List ChangeMode
  | .paymentPool, _ => [ironwoodOne]
  | .general, _ => [saplingOne, ironwoodOne]

/-- The fixed context `evalSearch` with the change modes `oneModes`. -/
def oneSearch : SearchContext :=
  { evalSearch with listedModes := fun k src => oneModes k src.pools }

/-- The fixed context `oneSearch` has the guarantees, by `decide`. -/
theorem oneSearch_guarantees : oneSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The fixed context `oneSearch` with a change memo. -/
def oneMemoSearch : SearchContext := oneSearch.withMemo true

/-- The attempt of the kind `paymentPool` with the only source value pool Ironwood and the unlocked
lock class alone. -/
def paymentIronwood : Attempt := { ironwoodAttempt with kind := .paymentPool }

/-- Note lists with unlocked Ironwood notes and no other note. The argument `byAge` is the
oldest-first list of Ironwood and the unlocked lock class, and `byValue` is its most-valuable
list. -/
def ironwoodLists (byAge byValue : List Note) : SearchLists :=
  { oldestFirst := fun
      | .ironwood, ⟨.unlocked, _⟩ => listWith byAge
      | _, _ => listWith []
    mostValuable := fun
      | .ironwood, ⟨.unlocked, _⟩ => listWith byValue
      | _, _ => listWith [] }

/-- The notes `l` in Ironwood and no note in any other value pool. The argument `l` is the list of
notes. -/
def ironwoodOnly (l : List Note) : Pool → List Note := Fun.update (fun _ => []) .ironwood l

/-- The record after a search as values that `decide` compares. The argument `r` is the value of the
search. The result holds the change mode and the surplus of the record of the kind
`RecordKind.withChange`, if any. -/
def recordOf (r : AttemptRun) : Option (ChangeMode × Zatoshis) :=
  r.records.withChange.map fun d => (d.changeMode, d.surplus)

/-- The notes in Ironwood of each candidate of a list. The argument `l` is the list. -/
def ironwoodNotes (l : List (Pool → List Note)) : List (List Note) :=
  l.map fun notes => notes .ironwood

/-- The limits `defaultLimits` with the limit 3 on the sum of the ZIP 218 numbers. -/
def globalThree : Limits := { defaultLimits with globalLimit := 3 }

/-- The limits `defaultLimits` with the limit 2 on the sum of the ZIP 218 numbers. -/
def globalTwo : Limits := { defaultLimits with globalLimit := 2 }

/-- The limits `defaultLimits` with the limit 2 on the Ironwood bundle. The cap of Ironwood is
then 2. -/
def capTwo : Limits :=
  { defaultLimits with
    bundleLimit := fun
      | .ironwood => 2
      | y => defaultLimits.bundleLimit y }

end InputSelection.Examples.OneSourceFixtures
