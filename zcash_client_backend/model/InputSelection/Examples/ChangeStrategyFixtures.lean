import InputSelection.ChangeStrategy
import InputSelection.Examples.TransparentFixtures

/-!
# Values for the examples of the change strategies

Change strategies with a P2PKH change output and a post-quantum change output (`strategyWith`),
source summaries (`withoutNotes`, `coinbaseWith`), and the empty set of value pools (`noPools`). The
root module `InputSelection` and the model modules import no example module.
-/

namespace InputSelection.Examples.ChangeStrategyFixtures

open InputSelection
open InputSelection.Examples.TransparentFixtures (p2pkhChange pqChange)

/-- The change strategy with the policy `policy`, a change memo when `hasMemo` is `true`, the
fallback value pool Sapling, the P2PKH change output `p2pkhChange`, and the size and the size slot
of the change output `pqChange` for a source class with post-quantum outputs. -/
def strategyWith (policy : TransparentChangePolicy) (hasMemo : Bool) : ChangeStrategy :=
  { policy := policy
    hasMemo := hasMemo
    fallbackPool := .sapling
    accountTransparentChange? := some p2pkhChange
    postQuantumChange? := some { size := pqChange.size, slot := pqChange.slot } }

/-- The empty set of value pools. -/
def noPools : PoolSet := fun _ => false

/-- The source summary of a transaction that spends no note and no coinbase output. The argument
`postQuantum` is `true` when a source class holds post-quantum outputs. -/
def withoutNotes (postQuantum : Bool) : SourceSummary :=
  { pools := noPools, coinbase := false, postQuantum := postQuantum }

/-- The source summary of a transaction that spends notes of the value pools `U`, coinbase outputs,
and no post-quantum output. -/
def coinbaseWith (U : PoolSet) : SourceSummary :=
  { pools := U, coinbase := true, postQuantum := false }

end InputSelection.Examples.ChangeStrategyFixtures
