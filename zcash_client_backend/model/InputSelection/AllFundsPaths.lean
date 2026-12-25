import InputSelection.AllFundsRequest

/-!
# The requests of the three paths

Three kinds of request of a wallet are all-funds requests: a send-max, a shielding and a coinbase
shielding. This module defines the all-funds request of each
(`AllFundsRequest.sendMaxToPool`, `AllFundsRequest.sendMaxToTransparent`,
`AllFundsRequest.sendMaxZip320`, `AllFundsRequest.shielding`,
`AllFundsRequest.coinbaseShielding`). In each of them, the fixed context `sc` holds the other
payouts, the input classes that the spend policy or the caller permits, the settings and the limits.

A send-max to a shielded or to a transparent recipient has the least value 1. For a transparent
recipient, the least residual is then the relay dust threshold of the output, when that is greater.
In a send-max to a recipient of ZIP 320, the residual output is the ephemeral output of the first
transaction, and not an output to the recipient. A send-max with a transparent residual output has
no input class with coinbase outputs as a source class (`SearchContext.isSourceClass`). The least
value of a shielding and of a coinbase shielding is the threshold of the caller, and at least 1.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-- A send-max to a shielded recipient. The argument `sc` is the fixed context, and `x` is the value
pool in which the recipient is paid. -/
def sendMaxToPool (sc : SearchContext) (x : Pool) : AllFundsRequest where
  context := sc
  residualOutput := .shieldedPayment x
  leastValue := 1
  leastValue_pos := Nat.one_pos
  pathBound := .unbounded

/-- A send-max to a transparent recipient. The argument `sc` is the fixed context, and `size` is the
serialized size of the output of the payment in bytes. -/
def sendMaxToTransparent (sc : SearchContext) (size : Nat) : AllFundsRequest where
  context := sc
  residualOutput := .transparentOutput size
  leastValue := 1
  leastValue_pos := Nat.one_pos
  pathBound := .unbounded

/-- The first transaction of a send-max to a recipient of ZIP 320. The argument `sc` is the fixed
context, `secondFee` is the fee of the second transaction, and `size` is the serialized size in
bytes of the output of the second transaction that pays the recipient. The residual output is the
ephemeral output. Its least value is the fee of the second transaction plus the relay dust threshold
of the output that pays the recipient. The least residual of the request is the greater of that sum
and the relay dust threshold of the ephemeral output. The model takes the fee and the size as
given. -/
def sendMaxZip320 (sc : SearchContext) (secondFee size : Nat) : AllFundsRequest where
  context := sc
  residualOutput := .transparentOutput Payouts.ephemeralOutputSize
  leastValue := secondFee + relayDustThreshold size
  leastValue_pos := Nat.lt_of_lt_of_le (relayDustThreshold_pos size) (Nat.le_add_left ..)
  pathBound := .unbounded

/-- A shielding. The argument `sc` is the fixed context, `x` is the value pool of the change, and
`threshold` is the shielding threshold of the caller. The residual output is one shielded change
output. The request permits no value pool as a source. -/
def shielding (sc : SearchContext) (x : Pool) (threshold : Nat) : AllFundsRequest where
  context := { sc with permitted := fun _ => false }
  residualOutput := .shieldedChange x .one
  leastValue := max 1 threshold
  leastValue_pos := Nat.lt_of_lt_of_le Nat.one_pos (Nat.le_max_left ..)
  pathBound := .unbounded

/-- A coinbase shielding. The argument `sc` is the fixed context, `x` is the value pool of the
payment to the given address, `threshold` is the shielding threshold of the caller, and `limit` is
the count of the caller. The request permits no value pool, and of the transparent input classes of
`sc` only those with coinbase outputs. -/
def coinbaseShielding (sc : SearchContext) (x : Pool) (threshold limit : Nat) :
    AllFundsRequest where
  context :=
    { sc with
      permitted := fun _ => false
      transparentSources :=
        { sc.transparentSources with
          permitted := fun t => sc.transparentSources.permitted t && t.coinbase } }
  residualOutput := .shieldedPayment x
  leastValue := max 1 threshold
  leastValue_pos := Nat.lt_of_lt_of_le Nat.one_pos (Nat.le_max_left ..)
  pathBound := .coinbaseInputs limit

end AllFundsRequest

end InputSelection
