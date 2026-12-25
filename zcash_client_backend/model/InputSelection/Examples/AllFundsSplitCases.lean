import InputSelection.AllFundsMaxSpendable
import InputSelection.AllFundsSplit
import InputSelection.Examples.AllFundsFixtures
import InputSelection.Examples.SplitFixtures

/-!
# Examples for the split of the change of an all-funds request

A split into three outputs that the wallet skips for the least value of the request, and the split
into two outputs after it, which it takes; a split that a limit or the fee rule excludes; the splits
of a list that the wallet does not take: in another value pool, and after the change mode of the
request; a missing list; the division of the residual among the outputs; a request without a change
output; and the theorems, instantiated. The root module `InputSelection` and the model modules
import no example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.AllFundsSplitCases

open InputSelection
open InputSelection.Examples.Fixtures (ironwoodOne defaultLimits zat)
open InputSelection.Examples.TransparentFixtures
open InputSelection.Examples.AllFundsFixtures
open InputSelection.Examples.SplitFixtures (splitOf)

/-- Three change outputs in Ironwood with the least value 2,000 each. -/
def threeOutputs : ChangeMode := splitOf .ironwood [2_000, 2_000, 2_000]

/-- Two change outputs in Ironwood with the least value 2,000 each. -/
def twoOutputs : ChangeMode := splitOf .ironwood [2_000, 2_000]

/-- The proposal that spends one P2PKH output of `value`, with the change mode `m`, the change
values `change` and the fee `fee`. The argument `h` is a proof that `value` is positive, which
`decide` supplies for a literal `value`. -/
def spendOne (value : Nat) (m : ChangeMode) (change : List Zatoshis) (fee : Zatoshis)
    (h : 0 < value := by decide) : Proposal :=
  allFundsProposal (fun _ => []) [output p2pkh value 0 h] m change fee

/-! ## The choice of the split -/

/-- One output of 13,000 and the least value 10,000 of the request. The fee is 3,000 with one change
output, and the residual of the first proposal is 10,000. With three outputs the fee is 4,000, and
the residual 9,000 is less than the least value of the request, although it is more than the sum
6,000 of the least values of the outputs. The wallet skips that split. With two outputs the fee is
3,000 again, so the split costs nothing, and the wallet takes it. -/
example :
    let q := shieldAbove .allowDustChange fromNU8Rule 10_000
    let lists := (viewOf [output p2pkh 13_000 0]).searchLists q.params
    let P := spendOne 13_000 ironwoodOne [zat 10_000] (zat 3_000)
    q.maxSpendable lists = .ok (.result P) ∧
      (q.splitRequest? threeOutputs).map (fun u => u.residualOf P.candidate) = some 9_000 ∧
      (q.splitRequest? threeOutputs).map AllFundsRequest.leastResidual = some 10_000 ∧
      (q.unswept (some [threeOutputs, twoOutputs, ironwoodOne]) P).2 =
        spendOne 13_000 twoOutputs [zat 5_000, zat 5_000] (zat 3_000) := by
  decide

/-- With the least value 9,000 of the request, the wallet takes the split into three outputs, the
first of the list. The fee rises by 1,000, and the residual falls from 10,000 to 9,000. -/
example :
    let q := shieldAbove .allowDustChange fromNU8Rule 9_000
    (q.unswept (some [threeOutputs, twoOutputs, ironwoodOne])
        (spendOne 13_000 ironwoodOne [zat 10_000] (zat 3_000))).2 =
      spendOne 13_000 threeOutputs [zat 3_000, zat 3_000, zat 3_000] (zat 4_000) := by
  decide

/-- A split that a limit excludes. With at most two actions in the Ironwood bundle, the wallet skips
the split into three outputs, and takes the split into two. -/
example :
    let q := shieldAbove .allowDustChange fromNU8Rule 100
    let atMostTwo : AllFundsRequest :=
      { q with context := { q.context with limits := { defaultLimits with bundleLimit := fun
        | .ironwood => 2
        | y => defaultLimits.bundleLimit y } } }
    (atMostTwo.unswept (some [threeOutputs, twoOutputs, ironwoodOne])
        (spendOne 13_000 ironwoodOne [zat 10_000] (zat 3_000))).2 =
      spendOne 13_000 twoOutputs [zat 5_000, zat 5_000] (zat 3_000) := by
  decide

/-- A split whose fee is not available. With the marginal fee 630,000,000,000,000, three logical
actions cost 1,890,000,000,000,000, and the four of the split into three outputs cost more than
`MAX_MONEY`. The wallet skips that split without an error, and takes the split into two outputs. No
standard rule has this marginal fee. -/
example :
    let q := shieldAbove .allowDustChange (.zip317 630_000_000_000_000 2 .standardFromNU8) 100
    let P := spendOne 2_000_000_000_000_000 ironwoodOne [zat 110_000_000_000_000]
      (zat 1_890_000_000_000_000)
    (q.splitRequest? threeOutputs).map (fun u => u.modeFee? P.candidate.counts) = some none ∧
      (q.unswept (some [threeOutputs, twoOutputs, ironwoodOne]) P).2 =
        spendOne 2_000_000_000_000_000 twoOutputs [zat 55_000_000_000_000, zat 55_000_000_000_000]
          (zat 1_890_000_000_000_000) := by
  decide

/-! ## Change modes that the wallet does not take, and a missing list -/

/-- A split after the change mode of the request, in a list that is no list with splits. The split
would pass, and the wallet ends before it: the first proposal stays. No change strategy that meets
the assumptions of the model lists such a list (`ListWithSplits`). -/
example :
    let q := shieldAbove .allowDustChange fromNU8Rule 10_000
    let P := spendOne 13_000 ironwoodOne [zat 10_000] (zat 3_000)
    ¬ ListWithSplits [q.mode] [ironwoodOne, twoOutputs] ∧
      (q.splitProposal? P twoOutputs).isSome = true ∧
      (q.unswept (some [ironwoodOne, twoOutputs]) P).2 = P := by
  decide

/-- A split in another value pool than that of the change, in a list that is no list with splits, as
in the example before. The wallet skips the split in Orchard and takes the split in Ironwood after
it. -/
example :
    let q := shieldAbove .allowDustChange fromNU8Rule 10_000
    let P := spendOne 13_000 ironwoodOne [zat 10_000] (zat 3_000)
    ¬ ListWithSplits [q.mode] [splitOf .orchard [2_000, 2_000], twoOutputs, ironwoodOne] ∧
      (q.splitRequest? (splitOf .orchard [2_000, 2_000])).isNone = true ∧
      (q.unswept (some [splitOf .orchard [2_000, 2_000], twoOutputs, ironwoodOne]) P).2 =
        spendOne 13_000 twoOutputs [zat 5_000, zat 5_000] (zat 3_000) := by
  decide

/-- Without a list, and with a list that has no split, the first proposal stays. -/
example :
    let q := shieldAbove .allowDustChange fromNU8Rule 10_000
    let P := spendOne 13_000 ironwoodOne [zat 10_000] (zat 3_000)
    (q.unswept none P).2 = P ∧ (q.unswept (some [ironwoodOne]) P).2 = P := by
  decide

/-- A send-max and a coinbase shielding have no change output, so the first proposal stays for every
list, by `AllFundsRequest.unswept_eq_self`. -/
example (modes? : Option (List ChangeMode)) (P : Proposal) (limit : Nat) :
    sendMaxNotes.unswept modes? P = (sendMaxNotes, P) ∧
      (shieldCoinbase limit).unswept modes? P = (shieldCoinbase limit, P) :=
  ⟨AllFundsRequest.unswept_eq_self id modes? P, AllFundsRequest.unswept_eq_self id modes? P⟩

/-! ## The values of the outputs -/

/-- The division of the residual among three outputs with the least value 1,000 each. With ten grace
actions the fee is 10,000. The residual 3,002 is divided into 1,002, 1,000 and 1,000, and the
residual 3,003 into three times 1,001: the first output is worth less, with more residual. When the
wallet adds the rest to the first output, the residual 3,003 is divided into 1,003, 1,000 and
1,000. -/
example :
    let q := shieldAbove .allowDustChange (.zip317 1_000 10 .standardFromNU8) 100
    let toFirst : AllFundsRequest :=
      { q with context := { q.context with
        settings := { q.context.settings with splitDivision := .allToFirst } } }
    let three := splitOf .ironwood [1_000, 1_000, 1_000]
    let modes := some [three, ironwoodOne]
    (q.unswept modes (spendOne 13_002 ironwoodOne [zat 3_002] (zat 10_000))).2 =
        spendOne 13_002 three [zat 1_002, zat 1_000, zat 1_000] (zat 10_000) ∧
      (q.unswept modes (spendOne 13_003 ironwoodOne [zat 3_003] (zat 10_000))).2 =
        spendOne 13_003 three [zat 1_001, zat 1_001, zat 1_001] (zat 10_000) ∧
      (toFirst.unswept modes (spendOne 13_003 ironwoodOne [zat 3_003] (zat 10_000))).2 =
        spendOne 13_003 three [zat 1_003, zat 1_000, zat 1_000] (zat 10_000) := by
  decide

/-- Each change value of a split is at least its least value, by
`AllFundsRequest.changeValues_of_split`. -/
example (q : AllFundsRequest) (hmode : q.mode = twoOutputs) (c : Candidate) (r : Nat)
    (hadm : q.AdmissibleAt c r) (b : TransactionBalance)
    (hb : c.balanceCall q.context.layout q.context.feeRule (q.rules r) q.mode = .ok b) :
    ListNat.PointwiseLe [2_000, 2_000] (b.changeValues.map Zatoshis.val) :=
  (AllFundsRequest.changeValues_of_split hmode hadm.residualOf_eq.1 hb).2.2

/-! ## The facts of the unswept proposal -/

/-- The unswept proposal of a shielding. Under the assumptions, for every list of change modes, it
has the inputs of the first proposal, pays exactly its mode fee, and has a residual of at most that
of the first proposal, by `AllFundsRequest.unswept_isUnswept` and the theorems on
`AllFundsRequest.IsUnswept`. -/
example (action : DustAction) {lists : SearchLists} {v : WalletView}
    (ha : (shieldP2pkh action).Assumptions lists v) {P : Proposal}
    (h : (shieldP2pkh action).maxSpendable lists = .ok (.result P))
    (modes? : Option (List ChangeMode)) :
    let u := ((shieldP2pkh action).unswept modes? P).1
    let U := ((shieldP2pkh action).unswept modes? P).2
    ∃ r r', (shieldP2pkh action).IsGreatest lists v P r ∧ u.AdmissibleAt U.candidate r' ∧
      r' ≤ r ∧ U.notes = P.notes ∧ U.attempt = P.attempt ∧ U.candidate = P.candidate ∧
      U.balance.feePaid.val = u.modeFee U.candidate.counts := by
  obtain ⟨r, hP⟩ := AllFundsRequest.greatestProposal_isGreatest ha
    ((AllFundsRequest.maxSpendable_eq_result_iff P).mp h).2
  obtain ⟨r', hU⟩ :=
    AllFundsRequest.unswept_isUnswept hP.toIsAnswer.toProposalDelivers (modes? := modes?) rfl
  exact ⟨r, r', hP, hU.admissible, hU.residual_le fun hsplit => hsplit rfl, hU.notes_eq,
    hU.attempt_eq, hU.candidate_eq, hU.balance.2⟩

/-- A list with splits. Every change mode before the last is a split of the change mode of the
request, by `AllFundsRequest.modesBefore_of_listWithSplits`. -/
example :
    let q := shieldAbove .allowDustChange fromNU8Rule 10_000
    ∀ m ∈ q.modesBefore [threeOutputs, twoOutputs, ironwoodOne],
      ∃ u, q.splitRequest? m = some u ∧ u.mode = m :=
  (AllFundsRequest.modesBefore_of_listWithSplits
    (q := shieldAbove .allowDustChange fromNU8Rule 10_000) (by decide)).2

/-- A request with a split meets the preconditions when the request without it does, by
`AllFundsRequest.meetsPreconditions_of_splitRequest?`. -/
example (m : ChangeMode) (u : AllFundsRequest)
    (h : (shieldAbove .allowDustChange fromNU8Rule 10_000).splitRequest? m = some u) :
    u.MeetsPreconditions :=
  AllFundsRequest.meetsPreconditions_of_splitRequest? h (by decide)

end InputSelection.Examples.AllFundsSplitCases
