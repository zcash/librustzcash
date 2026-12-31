import InputSelection.ModeFeeContext
import InputSelection.Balance
import InputSelection.Cap
import InputSelection.Notes
import InputSelection.Rounds

/-!
# Values that several example modules use

The closure states under the consensus rules; payouts, settings of rule V1 and sets of value pools;
change modes; candidates; contexts of the rules with the closure states from NU8; the styles of the
bundles from NU5 until NU6.3 and from NU6.3, a partial size estimate after the formula of the
wallet, its two properties, and a layout context with it; the default limits; amounts of type
`Zatoshis`; inputs of `balanceInMode`; notes; a ZIP 317 rule with the marginal fee `MAX_MONEY / 3`,
and the fixed rule with the fee 10,000; a fixed context of a search with the closure states from
NU6.3, and an attempt with the source value pool Ironwood; the lock classes of attempts
(`unlockedAlone`, `unlockedFirst`, `lockedAlone`, `lockedFirst`); note lists with an empty
remainder, written-out note lists with unlocked notes alone, and the notes of each value pool; a
fixed context of the function for a request and two attempts of it; and a fixed context of the
function for a request with the ZIP 317 rule, whose change strategy lists change in Sapling for
every set of source value pools with Sapling (`paySearch`). The splits are in the module
`SplitFixtures`, and the fixed contexts at the boundary of the range of the mode fee are in the
module `BoundaryFixtures`. A change to one of these values changes the examples of every module that
uses it. The root module `InputSelection` and the model modules import no example module.
`lake build` checks every example module. -/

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

/-- Payouts without a payment, and without a ZIP 233 amount. -/
def noPayouts : Payouts :=
  { payments := fun _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- The settings of rule V1 with the dust action `reject`, the policy dust threshold
5,000, the cap `maxSurplusToFee` 100,000 and the division in equal parts, and without a change
memo. -/
def rejectSettings : ChangeSettings :=
  { dustPolicy := { action := .reject, dustThreshold := 5_000 }
    maxSurplusToFee := 100_000
    splitDivision := .equalParts
    hasMemo := false }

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
              largestFirst := by decide, leastValues_pos := by decide })

/-! ## Spend counts and candidates -/

/-- The note counts `s` in Sapling, `o` in Orchard and `i` in Ironwood. -/
def noteCountsOf (s o i : Nat) : NoteCounts
  | .sapling => s
  | .orchard => o
  | .ironwood => i

/-- The spend counts `s` in the notes of Sapling, `o` in the notes of Orchard and `i` in the notes
of Ironwood, and 0 in every other input class. -/
def countsOf (s o i : Nat) : SpendCounts := InputClass.ofPools (noteCountsOf s o i) 0

/-- The spend counts with `n` spends in Ironwood and none elsewhere. -/
def ironwoodCounts (n : Nat) : SpendCounts := countsOf 0 0 n

/-- A candidate with one note worth `v` in the value pool `x`. -/
def oneNote (x : Pool) (v : Nat) : Candidate :=
  { counts := InputClass.ofPools (fun p => if p = x then 1 else 0) 0
    totals := InputClass.ofPools (fun p => if p = x then v else 0) 0 }

/-- A candidate with one note worth `v` in the value pool `x` and one note worth `w` in
the value pool `y`. The value pools `x` and `y` are different in every use. -/
def twoNotes (x : Pool) (v : Nat) (y : Pool) (w : Nat) : Candidate :=
  { counts := InputClass.ofPools (fun p => if p = x ∨ p = y then 1 else 0) 0
    totals := InputClass.ofPools (fun p => if p = x then v else if p = y then w else 0) 0 }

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

/-- The context `nu8Context` of a request with a change memo. -/
def nu8MemoContext : RuleContext := nu8Context.withMemo true

/-- The context `nu8Context`, with the account able to receive change only in Orchard, and a change
strategy that lists one change output in Orchard when the notes of Orchard are the only source class
(`SourceSummary.OnlySource`), and no change mode otherwise. -/
def orchardChangeContext : RuleContext :=
  { nu8Context with
    canReceiveChange := onlyPool .orchard
    changeModes := fun src => if src.OnlySource .orchard then [orchardOne] else [] }

/-- The context `orchardChangeContext` with one change output in Orchard listed for every source
summary with the source value pool Orchard, also beside another source class. Orchard is in the
first stage of closure, so this context breaks the guarantee
`RuleContext.ListedFirstStageOnlySource`. The examples of rule V2 use it for candidates with change
in Orchard and inputs of another input class. -/
def orchardSourceContext : RuleContext :=
  { orchardChangeContext with
    changeModes := fun src => if src.pools .orchard then [orchardOne] else [] }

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

/-- A partial size estimate of a transaction, after the formula of the wallet. The argument `L`
is the layout of the transaction. The result is `spendBytes (L.shielded .sapling)`, plus 3,156
bytes for each action of `estimatedActions (L.shielded .orchard)` and of
`estimatedActions (L.shielded .ironwood)`, plus the transparent input bytes
`L.transparent.totalInputBytes`. The estimate holds only the spend term of the Sapling bundle, the
action term of each action bundle and the transparent inputs. It omits the header of the
transaction, the overhead of each bundle, the Sapling outputs, the fixed part of each proof of an
action bundle, the transparent outputs, and the framing of version 7. Its totals are less than the
size estimate of the wallet, and are not that estimate. -/
def partialEstimate (L : TransactionLayout) : Nat :=
  spendBytes (L.shielded .sapling) + estimatedActions (L.shielded .orchard) * 3_156 +
    estimatedActions (L.shielded .ironwood) * 3_156 + L.transparent.totalInputBytes

/-- The number of bytes for each spend in `partialEstimate`, at transaction versions 5 and
6: 384 for Sapling, and 3,156 for Orchard and for Ironwood. -/
def walletSpendSize : Pool → Nat
  | .sapling => 384
  | .orchard => 3_156
  | .ironwood => 3_156

/-- The layout context with the styles `style`, the default padding for every value pool, the
bytes for each spend `walletSpendSize`, the partial estimate `partialEstimate`, and the size 0 for
an input of every transparent input class. The examples with this context have no transparent
input, and the transparent input bytes of `partialEstimate` are 0 for every value of
`(partialContext style).layout`. -/
def partialContext (style : Pool → BundleStyle) : LayoutContext :=
  { style := style, padding := fun _ => BundlePadding.default, spendSize := walletSpendSize,
    sizeEstimate := partialEstimate, inputSize := fun _ _ => 0 }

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
    have htr := TransparentLayout.totalInputBytes_le_of_numbersLe h.transparent
    unfold partialEstimate
    omega
  coversSpends := by
    intro closures spends outputs transparent x
    change spends x * walletSpendSize x ≤
      partialEstimate
        (TransactionLayout.ofCounts style closures (partialContext style).padding spends outputs
          transparent)
    unfold partialEstimate
    cases x
    · have hsap := spends_mul_le_spendBytes
        ((TransactionLayout.ofCounts style closures (partialContext style).padding spends
          outputs transparent).shielded .sapling)
      rw [TransactionLayout.spends_ofCounts] at hsap
      rw [show walletSpendSize .sapling = 384 from rfl]
      omega
    · have horc := spends_le_estimatedActions
        ((TransactionLayout.ofCounts style closures (partialContext style).padding spends
          outputs transparent).shielded .orchard)
      rw [TransactionLayout.spends_ofCounts] at horc
      rw [show walletSpendSize .orchard = 3_156 from rfl]
      omega
    · have hiro := spends_le_estimatedActions
        ((TransactionLayout.ofCounts style closures (partialContext style).padding spends
          outputs transparent).shielded .ironwood)
      rw [TransactionLayout.spends_ofCounts] at hiro
      rw [show walletSpendSize .ironwood = 3_156 from rfl]
      omega
  spendSize_pos := by
    intro x
    cases x <;> exact Nat.zero_lt_succ _

/-- The layout context with the styles of the bundles from NU6.3, which also hold from NU8:
Sapling has separate spends and outputs, Orchard has separate actions, and Ironwood has
shared actions. The size estimate is `partialEstimate`, and every transparent input class has
the input size 0. -/
def nu8Layout : LayoutContext := partialContext stylesFromNU6_3

/-- The context `nu8Context` with the mode fee under the standard rule with the marginal
fee 5,000 and the rates before NU8. -/
def fee5000Context : RuleContext := nu8Context.withModeFee nu8Layout (.standard 5_000
    .standardBeforeNU8)

/-! ## Limits -/

/-- The default limits: the constants of `zcash_protocol::zip218`, a size bound of 320,000 bytes,
the relay bound `MaxTransactionSize::ZIP_273_DEFAULT`, and a byte budget of 200,000 bytes, 10
percent of the block size `MAX_BLOCK_BYTES`. The bundle limit is 300 for Sapling and 330 for Orchard
and for Ironwood, and the global limit is 330. -/
def defaultLimits : Limits :=
  { bundleLimit := fun
      | .sapling => 300
      | .orchard => 330
      | .ironwood => 330
    globalLimit := 330
    sizeBound := 320_000
    transparentInputBudget := 200_000 }

/-! ## Amounts -/

/-- The amount `n`. The argument `h` is a proof that `n` is at most `MAX_MONEY`, which
`decide` supplies for a literal `n`. -/
def zat (n : Nat) (h : n ≤ MAX_MONEY := by decide) : Zatoshis := ⟨n, h⟩

/-! ## Inputs of `balanceInMode` -/

/-- The inputs of a candidate with one note worth `v` in the value pool `x`. -/
def oneNoteInputs (x : Pool) (v : Zatoshis) : BalanceInputs :=
  { counts := InputClass.ofPools (fun p => if p = x then 1 else 0) 0
    totals := InputClass.ofPools (fun p => if p = x then v else zat 0) (zat 0) }

/-! ## Notes -/

/-- The note worth `value` zatoshis at the position `position`. -/
def note (value position : Nat) : Note := { value := value, position := position }

/-! ## Fee rules -/

/-- A ZIP 317 rule with the marginal fee `MAX_MONEY / 3`, which is 700,000,000,000,000, and 2 grace
actions. -/
def thirdRule : FeeRule := .zip317 (MAX_MONEY / 3) 2 .standardFromNU8

/-- The fixed rule with the fee 10,000. Its floor is 0. -/
def fixedRule : FeeRule := .fixed 10_000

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
    transparentSources := .none
    policy := .preferUnlocked
    noteSelection := .accumulate
    layout := nu8Layout
    feeRule := .standard 5_000 .standardBeforeNU8
    limits := defaultLimits
    listedModes := fun _ _ => [saplingOne, ironwoodOne] }

/-- The attempt of the kind `general` with the only source value pool Ironwood and the unlocked
lock class alone. -/
def ironwoodAttempt : Attempt :=
  { sources := PoolSet.single .ironwood
    locks := { preferred := .unlocked, both := false }
    kind := .general }

/-- The unlocked class alone. -/
def unlockedAlone : AttemptLocks := { preferred := .unlocked, both := false }

/-- Both lock classes, the unlocked class first. -/
def unlockedFirst : AttemptLocks := { preferred := .unlocked, both := true }

/-- The admitted-locked class alone. -/
def lockedAlone : AttemptLocks := { preferred := .admittedLocked, both := false }

/-- Both lock classes, the admitted-locked class first. -/
def lockedFirst : AttemptLocks := { preferred := .admittedLocked, both := true }

/-- A note list with the notes `notes` and an empty remainder. -/
def listWith (notes : List Note) : NoteList :=
  { notes := notes, remainder := { count := 0, totalValue := some (zat 0) } }

/-- Note lists with unlocked notes alone. The argument `byAge` holds the oldest-first list of each
value pool for lock classes that include the unlocked lock class, and `byValue` holds its
most-valuable list. With both lock classes, the merge with the empty list of the admitted-locked
lock class is the list of the unlocked lock class. Every list for the admitted-locked lock class
alone is empty. -/
def unlockedLists (byAge byValue : Pool → List Note) : SearchLists :=
  { oldestFirst := fun y L => match L with
      | ⟨.admittedLocked, false⟩ => listWith []
      | _ => listWith (byAge y)
    mostValuable := fun y L => match L with
      | ⟨.admittedLocked, false⟩ => listWith []
      | _ => listWith (byValue y) }

/-- The notes `s` in Sapling, `o` in Orchard and `i` in Ironwood. -/
def notesOf (s o i : List Note) : Pool → List Note
  | .sapling => s
  | .orchard => o
  | .ironwood => i

/-! ## A fixed context and attempts of the function for a request -/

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
    transparentSources := .none
    policy := .preferUnlocked
    noteSelection := .accumulate
    layout := nu8Layout
    feeRule := .fixed 10_000
    limits := defaultLimits
    listedModes := fun _ _ => [ironwoodOne] }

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

/-! ## A payment for the free inputs -/

/-- The fixed context `requestSearch` with the ZIP 317 rule with the marginal fee 1,000 and 2 grace
actions, and a change strategy that lists one change output in Sapling for every set of source value
pools with Sapling, and one change output in Ironwood for every other set. -/
def paySearch : SearchContext :=
  { requestSearch with
    feeRule := .zip317 1_000 2 .standardFromNU8
    listedModes := fun _ src => if src.pools .sapling then [saplingOne] else [ironwoodOne] }

/-- The fixed context `paySearch` has the guarantees, by `decide`. -/
theorem paySearch_guarantees : paySearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-! ## A payment in Sapling, and the forms of rule V2 -/

/-- Payouts: one payment of 40,000 in Sapling, and nothing outside the value pools. -/
def saplingPayment : Payouts :=
  { payments := fun
      | .sapling => [40_000]
      | _ => []
    transparentPayments := []
    ephemeralOutput := none
    zip233Amount := 0 }

/-- The forms of rule V2 for the candidate `c` in the change mode `m` under the context
`ctx`: the right side of the equivalence of `ruleV2_iff_forms_of_ruleV3`. -/
abbrev FormsHold (ctx : RuleContext) (c : Candidate) (m : ChangeMode) : Prop :=
  RuleV2Forms ctx.closures c.totals ctx.payouts m.destination (ctx.modeFee m c.counts)

end InputSelection.Examples.Fixtures
