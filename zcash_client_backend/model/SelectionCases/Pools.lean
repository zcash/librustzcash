import InputSelection.Basic
import SelectionCases.Json

/-!
# The JSON form of value pools and of sets of value pools

This module defines the encoder and the decoder of a value pool (`encodePool`, `pool`), the value
pools as the domain of a function (`poolDomain`), and the decoder of a set of value pools
(`poolSet`).

No other module of `SelectionCases` names a particular value pool.
-/

namespace SelectionCases

open InputSelection
open Lean (Json)

/-- The name of a value pool: the name of its constructor. The argument is the value pool. -/
def poolName : Pool → String
  | .sapling => "sapling"
  | .orchard => "orchard"
  | .ironwood => "ironwood"

/-- The JSON form of a value pool. The argument `x` is the value pool. -/
def encodePool (x : Pool) : Json := .str (poolName x)

/-- The decoder of a value pool. -/
def pool : Decoder Pool := choice (Pool.all.map fun x => (poolName x, x))

/-- The value pools as the domain of a function. The key of a value pool is its name. -/
def poolDomain : Domain Pool where
  key := poolName
  collect f := do
    let atSapling ← f .sapling
    let atOrchard ← f .orchard
    let atIronwood ← f .ironwood
    return fun
      | .sapling => atSapling
      | .orchard => atOrchard
      | .ironwood => atIronwood

/-- The decoder of a set of value pools: a function from the value pools to the Booleans. -/
def poolSet : Decoder PoolSet := function poolDomain bool

end SelectionCases
