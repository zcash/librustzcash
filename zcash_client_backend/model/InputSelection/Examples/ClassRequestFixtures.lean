import InputSelection.ClassRequest
import InputSelection.Examples.AllFundsFixtures
import InputSelection.Examples.SettingsFixtures

/-!
# Values for the examples of requests by class

A request by class with the fee rule, the settings and what it takes from each class as arguments
(`classRequest`), the same with other limits (`withLimits`), for an account that cannot receive
change (`withoutChangeReceiver`) and with another closure state of the value pool of the change
(`withChangeClosure`); limits with other bundle limits (`bundleLimits`); settings of rule V1
(`rejectFive`); and lists of notes with a remainder (`listsOf`, `cappedList`). The output of each
request has 42 bytes, the size of a post-quantum output, and the value pool of the change is
Ironwood. The module `ClassRequestCases` uses these values. The root module `InputSelection` and the
model modules import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.ClassRequestFixtures

open InputSelection
open InputSelection.Examples.Fixtures (allPools defaultLimits zat)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhCoinbase)
open InputSelection.Examples.AllFundsFixtures (allFunds)
open InputSelection.Examples.SettingsFixtures (settingsWith)

/-- A request by class. The fixed context is `allFunds`: Sapling and Orchard are in the first stage
of closure, Ironwood is open, and the account can receive change there. The legacy outputs are the
P2PKH outputs, with and without a coinbase transaction as their origin. The argument `rule` is the
fee rule, and `settings` is the settings of rule V1. The arguments `s`, `o` and `i` are what the
request takes from Sapling, Orchard and Ironwood, and `legacy` is what it takes from the legacy
outputs. -/
def classRequest (rule : FeeRule) (settings : ChangeSettings) (s o i : ClassTake)
    (legacy : ClassTake := .nothing) : ClassRequest :=
  { context := { allFunds allPools [p2pkh, p2pkhCoinbase] rule with settings := settings }
    pools := fun
      | .sapling => s
      | .orchard => o
      | .ironwood => i
    legacy := legacy
    outputSize := 42
    hasOutputReceiver := true
    poolOfChange := .ironwood }

/-- The request `q` with the limits `limits`. -/
def withLimits (q : ClassRequest) (limits : Limits) : ClassRequest :=
  { q with context := { q.context with limits := limits } }

/-- The request `q` for an account that can receive change in no value pool. -/
def withoutChangeReceiver (q : ClassRequest) : ClassRequest :=
  { q with context := { q.context with canReceiveChange := fun _ => false } }

/-- The request `q` with the closure state `state` of Ironwood. -/
def withChangeClosure (q : ClassRequest) (state : Closure) : ClassRequest :=
  { q with context := { q.context with
    closures := fun
      | .ironwood => state
      | y => q.context.closures y } }

/-- The default limits with the bundle limits `s` of Sapling, `o` of Orchard and `i` of
Ironwood. -/
def bundleLimits (s o i : Nat) : Limits :=
  { defaultLimits with bundleLimit := fun
      | .sapling => s
      | .orchard => o
      | .ironwood => i }

/-- The settings `reject` with the policy dust threshold 5,000 and the cap 20,000. -/
def rejectFive : ChangeSettings := settingsWith .reject 5_000 20_000

/-! ## Lists with a remainder -/

/-- The list of notes `notes` whose remainder has `count` notes worth `total` together. The argument
`h` is a proof that `total` is at most `MAX_MONEY`. -/
def cappedList (notes : List Note) (count total : Nat) (h : total ≤ MAX_MONEY := by decide) :
    NoteList :=
  { notes := notes, remainder := { count := count, totalValue := some (zat total h) } }

/-- The lists with the lists of notes `byAge` and `byValue` of each value pool, and no transparent
output. -/
def listsOf (byAge byValue : Pool → NoteList) : SearchLists :=
  { oldestFirst := fun x _ => byAge x, mostValuable := fun x _ => byValue x }

end InputSelection.Examples.ClassRequestFixtures
