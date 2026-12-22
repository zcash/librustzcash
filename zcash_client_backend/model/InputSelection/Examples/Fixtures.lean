import InputSelection.ModeFeeContext
import InputSelection.Balance
import InputSelection.Limits
import InputSelection.Notes
import InputSelection.Attempts

/-!
# Values that several example modules use

The closure states under the consensus rules; payouts, settings of rule V1 and sets of value pools;
change modes; candidates; contexts of the rules with the closure states from NU8; the styles of the
bundles from NU5 until NU6.3 and from NU6.3, a partial size estimate after the formula of the
wallet, its two properties, and a layout context with it; the default limits; amounts of type
`Zatoshis`; inputs of `balanceInMode`; notes; a ZIP 317 rule with the marginal fee `MAX_MONEY / 3`;
a fixed context of a search with the closure states from NU6.3, and an attempt with the source value
pool Ironwood; note lists with an empty remainder, written-out note lists with unlocked notes alone,
and the notes of each value pool; three fixed contexts of the function for a request, three attempts
of it and note lists with one Sapling note; and change outputs and change modes with two or more
change outputs (`splitOutputs`, `splitOf`), with a full request whose unswept proposal has a split
in Orchard (`closedSourcesSearch`, `seventyThirtyLists`, `saplingOrchardAttempt`,
`orchardSplitEleven`); and a fixed context of the function for a request with the ZIP 317 rule,
whose change strategy lists change in Sapling for every set of source value pools with Sapling
(`paySearch`). A change to one of these values changes the examples of every module that uses it.
The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.Fixtures

open InputSelection

/-! ## Closure states -/

/-- The closure states under the consensus rules from NU5 until NU6.3: Sapling and
Orchard are open, and Ironwood is not active. -/
def fromNU5UntilNU6_3 : PoolClosures
  | .sapling => .notClosed
  | .orchard => .notClosed
  | .ironwood => .notActive

/-- The closure states under the consensus rules from NU6.3: Sapling is open, Orchard is
in the first stage of closure, and Ironwood is open. -/
def fromNU6_3 : PoolClosures
  | .sapling => .notClosed
  | .orchard => .firstStage
  | .ironwood => .notClosed

/-- The closure states under the consensus rules from NU8: Sapling and Orchard are in the
first stage of closure, and Ironwood is open. -/
def fromNU8 : PoolClosures
  | .sapling => .firstStage
  | .orchard => .firstStage
  | .ironwood => .notClosed

/-- Closure states with Sapling in the second stage of closure, Orchard in the first
stage of closure, and Ironwood open. -/
def saplingSecondStage : PoolClosures
  | .sapling => .secondStage
  | .orchard => .firstStage
  | .ironwood => .notClosed

/-! ## Payouts, settings of rule V1 and sets of value pools -/

/-- Payouts: a payment of the value zero in Sapling, and a payment of 40,000 in
Ironwood. -/
def zeroPaymentInSapling : Payouts :=
  { payments := fun
      | .sapling => [0]
      | .ironwood => [40_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- Payouts: one payment of 40,000 in Ironwood, and nothing outside the value pools. -/
def ironwoodPayment : Payouts :=
  { payments := fun
      | .ironwood => [40_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- The settings of rule V1 with the dust action `reject`, the policy dust threshold
5,000, the cap `maxSurplusToFee` 100,000 and the division in equal parts. -/
def rejectSettings : ChangeSettings :=
  { dustPolicy := { action := .reject, dustThreshold := 5_000 }
    maxSurplusToFee := 100_000
    splitDivision := .equalParts }

/-- The set of all value pools. -/
def allPools : PoolSet := fun _ => true

/-- The set whose only value pool is `x`. -/
def onlyPool (x : Pool) : PoolSet := fun p => decide (p = x)

/-! ## Change modes -/

/-- One change output in Ironwood. -/
def ironwoodOne : ChangeMode := .shielded .ironwood .one

/-- One change output in Orchard. -/
def orchardOne : ChangeMode := .shielded .orchard .one

/-- One change output in Sapling. -/
def saplingOne : ChangeMode := .shielded .sapling .one

/-- Two change outputs in Ironwood, with the least values 5,000 and 5,000. -/
def ironwoodSplit : ChangeMode :=
  .shielded .ironwood
    (.split { leastValues := [5_000, 5_000], two_le_length := by decide
              largestFirst := by decide })

/-! ## Spend counts and candidates -/

/-- The spend counts `s` in Sapling, `o` in Orchard and `i` in Ironwood. -/
def countsOf (s o i : Nat) : SpendCounts
  | .sapling => s
  | .orchard => o
  | .ironwood => i

/-- The spend counts with `n` spends in Ironwood and none elsewhere. -/
def ironwoodCounts (n : Nat) : SpendCounts := countsOf 0 0 n

/-- A candidate with one note worth `v` in the value pool `x`. -/
def oneNote (x : Pool) (v : Nat) : Candidate :=
  { counts := fun p => if p = x then 1 else 0
    totals := fun p => if p = x then v else 0 }

/-- A candidate with one note worth `v` in the value pool `x` and one note worth `w` in
the value pool `y`. The value pools `x` and `y` are different in every use. -/
def twoNotes (x : Pool) (v : Nat) (y : Pool) (w : Nat) : Candidate :=
  { counts := fun p => if p = x ∨ p = y then 1 else 0
    totals := fun p => if p = x then v else if p = y then w else 0 }

/-- A candidate with `n` Ironwood notes worth `total` in all. -/
def ironwoodCandidate (n total : Nat) : Candidate :=
  { counts := ironwoodCounts n, totals := countsOf 0 0 total }

/-! ## Contexts of the rules -/

/-- The closure states from NU8, one payment of 40,000 in Ironwood, the settings
`rejectSettings`, every value pool usable, the account able to receive change in every
value pool, the mode fee 10,000, and a change strategy that lists one change output in
Ironwood for every set of source value pools. -/
def nu8Context : RuleContext :=
  { closures := fromNU8
    payouts := ironwoodPayment
    settings := rejectSettings
    usable := allPools
    canReceiveChange := allPools
    modeFee := fun _ _ => 10_000
    changeModes := fun _ => [ironwoodOne] }

/-- The context `nu8Context`, with the account able to receive change only in Orchard,
and a change strategy that lists one change output in Orchard when Orchard is a source
value pool, and no change mode otherwise. -/
def orchardChangeContext : RuleContext :=
  { nu8Context with
    canReceiveChange := onlyPool .orchard
    changeModes := fun sources => if sources .orchard then [orchardOne] else [] }

/-! ## Bundle styles, a partial size estimate and a layout context -/

/-- The styles of the bundles from NU6.3: Sapling has separate spends and outputs, Orchard
has separate actions, and Ironwood has shared actions. -/
def stylesFromNU6_3 : Pool → BundleStyle
  | .sapling => .spendsAndOutputs
  | .orchard => .separateActions
  | .ironwood => .sharedActions

/-- The styles of the bundles from NU5 until NU6.3: Sapling has separate spends and
outputs, and Orchard and Ironwood have shared actions. Ironwood is not active in this
range of heights. -/
def stylesUntilNU6_3 : Pool → BundleStyle
  | .sapling => .spendsAndOutputs
  | .orchard => .sharedActions
  | .ironwood => .sharedActions

/-- The bytes of a bundle with separate spends and outputs for its spends, after the
formula of the wallet. The argument `b` is the layout of the bundle. The result is 0 for a
bundle with no spend, no real output and no dummy output, and `(b.spends + 2) * 384`
otherwise. The formula has two more spends than the bundle. -/
def spendBytes (b : BundleLayout) : Nat :=
  if b.spends = 0 ∧ b.realOutputs = 0 ∧ b.dummyOutputs = 0 then 0
  else (b.spends + 2) * 384

/-- The actions of an action bundle after the formula of the wallet. The argument `b` is
the layout of the bundle. The result is 0 for a bundle with no spend, no real output and
no dummy output, and `max (b.spends + b.realOutputs + 2) (b.realOutputs + b.dummyOutputs)`
otherwise. -/
def estimatedActions (b : BundleLayout) : Nat :=
  if b.spends = 0 ∧ b.realOutputs = 0 ∧ b.dummyOutputs = 0 then 0
  else max (b.spends + b.realOutputs + 2) (b.realOutputs + b.dummyOutputs)

/-- A partial size estimate of the shielded bundles of a transaction, after the formula of
the wallet. The argument `L` is the layout of the transaction. The result is
`spendBytes (L.shielded .sapling)`, plus 3,156 bytes for each action of
`estimatedActions (L.shielded .orchard)` and of `estimatedActions (L.shielded .ironwood)`.
The estimate holds only the spend term of the Sapling bundle and the action term of each
action bundle. It omits the header of the transaction, the overhead of each bundle, the
Sapling outputs, the fixed part of each proof of an action bundle, the transparent part,
and the framing of version 7. Its totals are less than the size estimate of the wallet,
and are not that estimate. -/
def partialEstimate (L : TransactionLayout) : Nat :=
  spendBytes (L.shielded .sapling) + estimatedActions (L.shielded .orchard) * 3_156 +
    estimatedActions (L.shielded .ironwood) * 3_156

/-- The number of bytes for each spend in `partialEstimate`, at transaction versions 5 and
6: 384 for Sapling, and 3,156 for Orchard and for Ironwood. -/
def walletSpendSize : Pool → Nat
  | .sapling => 384
  | .orchard => 3_156
  | .ironwood => 3_156

/-- The layout context with the styles `style`, the default padding for every value pool, the
bytes for each spend `walletSpendSize`, the partial estimate `partialEstimate`, and no logical
action outside the shielded bundles. -/
def partialContext (style : Pool → BundleStyle) : LayoutContext :=
  { style := style, padding := fun _ => BundlePadding.default, spendSize := walletSpendSize,
    sizeEstimate := partialEstimate, transparentActions := 0 }

/-! ### The properties of the partial size estimate -/

/-- If the numbers of `b'` are at least those of `b`, then `spendBytes b ≤ spendBytes b'`. -/
theorem spendBytes_le {b b' : BundleLayout} (h : BundleLayout.NumbersLe b b') :
    spendBytes b ≤ spendBytes b' := by
  have hs := h.spends_le
  have hr := h.realOutputs_le
  have ho := h.outputs_le
  unfold spendBytes
  split <;> split <;> omega

/-- If the numbers of `b'` are at least those of `b`, then
`estimatedActions b ≤ estimatedActions b'`. -/
theorem estimatedActions_le {b b' : BundleLayout} (h : BundleLayout.NumbersLe b b') :
    estimatedActions b ≤ estimatedActions b' := by
  have hs := h.spends_le
  have hr := h.realOutputs_le
  have ho := h.outputs_le
  unfold estimatedActions
  split <;> split <;> omega

/-- `spendBytes b` is at least 384 bytes for each spend of `b`. -/
theorem spends_mul_le_spendBytes (b : BundleLayout) : b.spends * 384 ≤ spendBytes b := by
  unfold spendBytes
  split <;> omega

/-- `estimatedActions b` is at least the spends of `b`. -/
theorem spends_le_estimatedActions (b : BundleLayout) : b.spends ≤ estimatedActions b := by
  unfold estimatedActions
  split <;> omega

/-- The partial estimate `partialEstimate` has the properties of
`LayoutContext.ValidEstimate` for all styles `style`. -/
theorem partialContext_validEstimate (style : Pool → BundleStyle) :
    (partialContext style).ValidEstimate where
  monotone := by
    intro L L' h
    change partialEstimate L ≤ partialEstimate L'
    have hsap := spendBytes_le (h.shielded .sapling)
    have horc := estimatedActions_le (h.shielded .orchard)
    have hiro := estimatedActions_le (h.shielded .ironwood)
    unfold partialEstimate
    omega
  coversSpends := by
    intro closures spends outputs x
    change spends x * walletSpendSize x ≤
      partialEstimate
        (TransactionLayout.ofCounts style closures (partialContext style).padding spends outputs 0)
    unfold partialEstimate
    cases x
    · have hsap := spends_mul_le_spendBytes
        ((TransactionLayout.ofCounts style closures (partialContext style).padding spends
          outputs 0).shielded .sapling)
      rw [TransactionLayout.spends_ofCounts] at hsap
      rw [show walletSpendSize .sapling = 384 from rfl]
      omega
    · have horc := spends_le_estimatedActions
        ((TransactionLayout.ofCounts style closures (partialContext style).padding spends
          outputs 0).shielded .orchard)
      rw [TransactionLayout.spends_ofCounts] at horc
      rw [show walletSpendSize .orchard = 3_156 from rfl]
      omega
    · have hiro := spends_le_estimatedActions
        ((TransactionLayout.ofCounts style closures (partialContext style).padding spends
          outputs 0).shielded .ironwood)
      rw [TransactionLayout.spends_ofCounts] at hiro
      rw [show walletSpendSize .ironwood = 3_156 from rfl]
      omega
  spendSize_pos := by
    intro x
    cases x <;> exact Nat.zero_lt_succ _

/-- The layout context with the styles of the bundles from NU6.3, which also hold from NU8:
Sapling has separate spends and outputs, Orchard has separate actions, and Ironwood has
shared actions. The size estimate is `partialEstimate`, and no transaction has a logical
action outside the shielded bundles. -/
def nu8Layout : LayoutContext := partialContext stylesFromNU6_3

/-- The context `nu8Context` with the mode fee under the standard rule with the marginal
fee 5,000. -/
def fee5000Context : RuleContext := nu8Context.withModeFee nu8Layout (.standard 5_000)

/-! ## Limits -/

/-- The default limits: the constants of `zcash_protocol::zip218` and a size bound of
320,000 bytes, the relay bound `MaxTransactionSize::ZIP_273_DEFAULT`. The bundle limit is
300 for Sapling and 330 for Orchard and for Ironwood, and the global limit is 330. -/
def defaultLimits : Limits :=
  { bundleLimit := fun
      | .sapling => 300
      | .orchard => 330
      | .ironwood => 330
    globalLimit := 330
    sizeBound := 320_000 }

/-! ## Amounts -/

/-- The amount `n`. The argument `h` is a proof that `n` is at most `MAX_MONEY`, which
`decide` supplies for a literal `n`. -/
def zat (n : Nat) (h : n ≤ MAX_MONEY := by decide) : Zatoshis := ⟨n, h⟩

/-! ## Inputs of `balanceInMode` -/

/-- The inputs of a candidate with one note worth `v` in the value pool `x`. -/
def oneNoteInputs (x : Pool) (v : Zatoshis) : BalanceInputs :=
  { counts := fun p => if p = x then 1 else 0
    totals := fun p => if p = x then v else zat 0 }

/-! ## Notes -/

/-- The note worth `value` zatoshis at the position `position`. -/
def note (value position : Nat) : Note := { value := value, position := position }

/-! ## A fee rule with a large marginal fee -/

/-- A ZIP 317 rule with the marginal fee `MAX_MONEY / 3`, which is 700,000,000,000,000, and 2 grace
actions. -/
def thirdRule : FeeRule := .zip317 (MAX_MONEY / 3) 2

/-! ## A fixed context of a search, an attempt and note lists -/

/-- The fixed context with the closure states from NU6.3, one payment of 40,000 in Ironwood, the
settings `rejectSettings`, every value pool usable and permitted, the account able to receive change
in every value pool, the policy `preferUnlocked`, the note selection `accumulate`, the layout
context `nu8Layout`, the standard ZIP 317 rule with the marginal fee 5,000, the default limits, and
a change strategy that lists one change output in Sapling and then one change output in Ironwood
for every attempt. -/
def evalSearch : SearchContext :=
  { closures := fromNU6_3
    payouts := ironwoodPayment
    settings := rejectSettings
    usable := allPools
    canReceiveChange := allPools
    permitted := allPools
    policy := .preferUnlocked
    noteSelection := .accumulate
    layout := nu8Layout
    feeRule := .standard 5_000
    limits := defaultLimits
    changeModes := fun _ _ => [saplingOne, ironwoodOne] }

/-- The attempt of the kind `general` with the only source value pool Ironwood and the unlocked
lock class alone. -/
def ironwoodAttempt : Attempt :=
  { sources := PoolSet.single .ironwood
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- A note list with the notes `notes` and an empty remainder. -/
def listWith (notes : List Note) : NoteList :=
  { notes := notes, remainder := { count := 0, totalValue := some (zat 0) } }

/-- Note lists with unlocked notes alone. The argument `byAge` holds the oldest-first list of each
value pool for the unlocked lock class, and `byValue` holds its most-valuable list. Every list of
the admitted-locked lock class is empty. -/
def unlockedLists (byAge byValue : Pool → List Note) : SearchLists :=
  { oldestFirst := fun y c => match c with
      | .unlocked => listWith (byAge y)
      | .admittedLocked => listWith []
    mostValuable := fun y c => match c with
      | .unlocked => listWith (byValue y)
      | .admittedLocked => listWith [] }

/-- The notes `s` in Sapling, `o` in Orchard and `i` in Ironwood. -/
def notesOf (s o i : List Note) : Pool → List Note
  | .sapling => s
  | .orchard => o
  | .ironwood => i

/-! ## Fixed contexts, attempts and note lists of the function for a request -/

/-- The fixed context with every value pool open, one payment of 40,000 in Ironwood, the settings
`rejectSettings`, every value pool usable and permitted, the account able to receive change in every
value pool, the policy `preferUnlocked`, the note selection `accumulate`, the layout context
`nu8Layout`, the fixed fee 10,000, the default limits, and one change output in Ironwood for every
attempt. -/
def requestSearch : SearchContext :=
  { closures := fun _ => .notClosed
    payouts := ironwoodPayment
    settings := rejectSettings
    usable := allPools
    canReceiveChange := allPools
    permitted := allPools
    policy := .preferUnlocked
    noteSelection := .accumulate
    layout := nu8Layout
    feeRule := .fixed 10_000
    limits := defaultLimits
    changeModes := fun _ _ => [ironwoodOne] }

/-- The attempt of the kind `paymentPool` in Ironwood with the unlocked lock class alone. -/
def payIronwood : Attempt :=
  { sources := PoolSet.single .ironwood
    locks := { preferred := .unlocked, both := false }
    kind := .paymentPool }

/-- The attempt of the kind `general` with the source value pool Sapling and the unlocked lock class
alone. -/
def generalSapling : Attempt :=
  { sources := PoolSet.single .sapling
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- The attempt of the kind `general` with the source value pool Sapling and both lock classes, the
unlocked lock class first. -/
def generalSaplingBoth : Attempt :=
  { generalSapling with locks := { preferred := .unlocked, both := true } }

/-- The fixed context `requestSearch` with one payment of the value zero in Ironwood, the dust
action `allowDustChange`, the ZIP 317 rule with the marginal fee 1 and 2 grace actions, and
`MAX_MONEY - 5` logical actions outside the shielded bundles. The number of logical actions outside
the shielded bundles is not a realistic value. The number is chosen so that the mode fee lies at the
boundary of the range. The change strategy lists one change output in Orchard for the attempt of the
kind `general` in Sapling alone, and one change output in Ironwood for every other attempt. -/
def errorSearch : SearchContext :=
  { requestSearch with
    payouts := { payments := fun | .ironwood => [0] | _ => [], transparentPayments := [],
                 ephemeralOutput := none, zip233Amount := 0 }
    settings := { rejectSettings with
      dustPolicy := { action := .allowDustChange, dustThreshold := 5_000 } }
    feeRule := .zip317 1 2
    layout := { nu8Layout with transparentActions := MAX_MONEY - 5 }
    changeModes := fun k U => match k with
      | .general => if U = PoolSet.single .sapling then [orchardOne] else [ironwoodOne]
      | .paymentPool => [ironwoodOne] }

/-- The fixed context `errorSearch` with one change output in Ironwood and then one in Orchard for
the attempt of the kind `general` in Sapling alone, and one change output in Ironwood for every
other attempt. -/
def stepSearch : SearchContext :=
  { errorSearch with
    changeModes := fun k U => match k with
      | .general => if U = PoolSet.single .sapling then [ironwoodOne, orchardOne] else [ironwoodOne]
      | .paymentPool => [ironwoodOne] }

/-- One unlocked Sapling note of `MAX_MONEY`. -/
def maxSaplingLists : SearchLists :=
  unlockedLists (notesOf [note MAX_MONEY 0] [] []) (notesOf [note MAX_MONEY 0] [] [])

/-! ## Splits and a full request with a split -/

/-- The change outputs of a split with the least values `l`. The argument `h` is a proof that `l`
has at least two elements and that each element of `l` is at least every later element, which
`decide` supplies for a literal list. -/
def splitOutputs (l : List Nat)
    (h : 2 ≤ l.length ∧ l.Pairwise (fun a b => b ≤ a) := by decide) : ChangeOutputs :=
  .split { leastValues := l, two_le_length := h.1, largestFirst := h.2 }

/-- Two or more change outputs in the value pool `x` with the least values `l`. The argument `h` is
a proof that `l` has at least two elements and that each element of `l` is at least every later
element, which `decide` supplies for a literal list. -/
def splitOf (x : Pool) (l : List Nat)
    (h : 2 ≤ l.length ∧ l.Pairwise (fun a b => b ≤ a) := by decide) : ChangeMode :=
  .shielded x (splitOutputs l h)

/-- The fixed context `requestSearch`, with the closure states from NU8 (Sapling and Orchard in the
first stage of closure, Ironwood open), the dust action `reject` with the policy dust threshold
11,000, an account that can receive change in Sapling and Orchard only, and the standard ZIP 317
rule with the marginal fee 5,000. For every attempt, the change strategy lists one change output in
Orchard when Orchard is a source value pool, and then one change output in Sapling when Sapling is a
source value pool. The layout context `nu8Layout` of `requestSearch` has the default padding, and
the limits are the default limits. -/
def closedSourcesSearch : SearchContext :=
  { requestSearch with
    closures := fromNU8
    settings := { rejectSettings with
      dustPolicy := { action := .reject, dustThreshold := 11_000 } }
    canReceiveChange := PoolSet.ofBools true true false
    feeRule := .standard 5_000
    changeModes := fun _ U =>
      (if U .orchard then [orchardOne] else []) ++ (if U .sapling then [saplingOne] else []) }

/-- The fixed context `closedSourcesSearch` has the guarantees, by `decide`. -/
theorem closedSourcesSearch_guarantees : closedSourcesSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Sapling note of 70,000 and one unlocked Orchard note of 30,000. -/
def seventyThirtyLists : SearchLists :=
  unlockedLists (notesOf [note 70_000 0] [note 30_000 0] [])
    (notesOf [note 70_000 0] [note 30_000 0] [])

/-- The attempt of the kind `general` with the source value pools Sapling and Orchard and the
unlocked lock class alone. -/
def saplingOrchardAttempt : Attempt :=
  { sources := PoolSet.ofBools true true false
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- Two change outputs in Orchard with the least values 11,000 and 11,000. -/
def orchardSplitEleven : ChangeMode := splitOf .orchard [11_000, 11_000]

/-! ## A payment for the free inputs -/

/-- The fixed context `requestSearch` with the ZIP 317 rule with the marginal fee 1,000 and 2 grace
actions, and a change strategy that lists one change output in Sapling for every set of source value
pools with Sapling, and one change output in Ironwood for every other set. -/
def paySearch : SearchContext :=
  { requestSearch with
    feeRule := .zip317 1_000 2
    changeModes := fun _ U => if U .sapling then [saplingOne] else [ironwoodOne] }

/-- The fixed context `paySearch` has the guarantees, by `decide`. -/
theorem paySearch_guarantees : paySearch.Guarantees where
  rules := fun k => by cases k <;> decide
  oneOutput := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

end InputSelection.Examples.Fixtures
