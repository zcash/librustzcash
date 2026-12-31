import InputSelection.StrategyReport
import InputSelection.Examples.ExactPaymentFixtures
import InputSelection.Examples.NoChangeFixtures

/-!
# Examples of the report of a surplus for a request with a change strategy

The report "the surplus has no destination" has whether the change strategy lists a change mode with
a change output for the attempt of the candidate of the report. The examples are:

* an account without a receiver for a change output, with each policy for transparent change;
* an account with a receiver for Ironwood change and none for transparent change, with each policy;
* a coinbase output, for an account with a receiver for transparent change alone;
* two requests whose attempts have lists with and without a change output: the record comes from the
  first attempt, whose list has none, while the list for another attempt has one, or from the
  second, whose list has one;
* the theorems about the value in the report, instantiated.

The payments are 20,000 in Ironwood with the fixed fee 1,000, but for the request with two lock
classes. The lists of a view use `List.mergeSort`, which does not reduce under plain `decide`, so
the proofs on a view are `decide +kernel`. For the example with both lock classes, `#guard` runs the
function, because `List.merge` does not reduce under `decide`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module. -/

namespace InputSelection.Examples.StrategyReportCases

open InputSelection
open InputSelection.Examples.Fixtures
  (note notesOf zat ironwoodOne orchardOne unlockedLists)
open InputSelection.Examples.SweepFixtures (noSplits)
open InputSelection.Examples.TransparentFixtures
  (p2pkh pqSingle p2pkhCoinbase p2pkhChange p2pkhMode twoTransparentPayments output)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.NoChangeFixtures (noChangeLast)
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.ExactPaymentFixtures (paid fixedFeePayment)
open InputSelection.Examples.FreeOutputFixtures (gracePayment)

/-! ## Reports for a list without a change output -/

/-- An account without a receiver for shielded change and without one for a transparent change
output. The note of 30,000 leaves the surplus 9,000, which has no destination under every policy and
every dust action. The value in the report is `false`: under each policy, the list for the note is
the change mode without a change output alone. -/
example (policy : TransparentChangePolicy) (action : DustAction) :
    proposalFor (withoutShieldedReceiver (fixedFeePayment action)) (withoutTransparentChange policy)
        (viewWith .ironwood [note 30_000 0] []) =
      .ok (.failure (some (.surplusHasNoDestination (zat 9_000) false))) := by
  cases policy <;> cases action <;> decide +kernel

/-- An account with a receiver for Ironwood change and without one for a transparent change output.
With the policy `requireTransparentChange`, the surplus 9,000 has no destination, and the value in
the report is `false`. The value is about the list of the change strategy and not about the account:
with the two other policies, the note pays, with Ironwood change of 9,000. -/
example (policy : TransparentChangePolicy) :
    proposalFor (fixedFeePayment .reject) (withoutTransparentChange policy)
        (viewWith .ironwood [note 30_000 0] []) =
      if policy = .requireTransparentChange then
        .ok (.failure (some (.surplusHasNoDestination (zat 9_000) false)))
      else paid 30_000 ironwoodOne [zat 9_000] (zat 1_000) := by
  cases policy <;> decide +kernel

/-- A P2PKH coinbase output of 30,000, for an account without a receiver for shielded change and
with a P2PKH receiver as its only receiver for a transparent change output. A transaction that
spends a coinbase output has no transparent output. So with the policies `shieldChange` and
`transparentChangeAllowed`, the list has no change output (`false`), and the surplus 9,000 has no
destination. -/
example :
    let sc := withoutShieldedReceiver (outputPayment (ironwoodPayoutOf 20_000) [p2pkhCoinbase])
    ∀ policy ∈ [TransparentChangePolicy.shieldChange, .transparentChangeAllowed],
      proposalFor sc (withP2pkhChangeAlone policy)
          (viewWith .ironwood [] [output p2pkhCoinbase 30_000 0]) =
        .ok (.failure (some (.surplusHasNoDestination (zat 9_000) false))) := by
  decide +kernel

/-! ## Attempts with different lists -/

/-- The fixed context of a payment of 20,000 in Ironwood from notes alone, for an account that can
receive shielded change in Orchard alone. Orchard is in the first stage of closure. -/
def orchardChangeNotes : SearchContext :=
  { outputPayment (ironwoodPayoutOf 20_000) [] with canReceiveChange := PoolSet.single .orchard }

/-- The note lists with one unlocked Orchard note of 5,000 and one unlocked Ironwood note of 30,000.
-/
def orchardAndIronwoodNote : SearchLists :=
  unlockedLists (notesOf [] [note 5_000 0] [note 30_000 0])
    (notesOf [] [note 5_000 0] [note 30_000 0])

/-- The value in the report is about one attempt, and not about the request. With the policy
`shieldChange`, the request has three attempts: the Ironwood note alone, the Orchard note alone, and
both. The list for the Orchard note alone has Orchard change, because the notes of Orchard are the
only source class. The lists for the two others are the change mode without a change output alone:
Orchard is no source value pool, or is one beside Ironwood. The Ironwood note alone leaves the
surplus 9,000, and the wallet keeps the record. The Orchard note alone is too low. Both notes leave
the greater surplus 14,000, and the record of the first attempt stays. The report is about that
record, and its value is `false`, although the change strategy lists a change output for the second
attempt. -/
example :
    let sc := orchardChangeNotes.withStrategy (strategyWith .shieldChange)
    let withOrchardChange := [.noChangeOutput (some (.shielded .orchard)), orchardOne]
    (sc.attempts orchardAndIronwoodNote).map
        (fun a => (a.sources .orchard, a.sources .ironwood,
          sc.listedModes a.kind a.sourceSummary)) =
      [(false, true, [noChangeLast]), (true, false, withOrchardChange),
        (true, true, [noChangeLast])] ∧
      sc.proposeRequest orchardAndIronwoodNote noSplits none =
        .ok (.failure (some (.surplusHasNoDestination (zat 9_000) false))) := by
  decide +kernel

/-- Two transparent payments of 25,000 under `reject`, with P2PKH and post-quantum outputs as
sources, for an account that can receive no shielded change. The policy for locked inputs is
`preferUnlocked`. The fee rule is the ZIP 317 rule with the marginal fee 1,000 and 2 grace actions.
The byte budget of the transparent inputs is 7,903, the size of one post-quantum input, and the size
bound is the default. -/
def twoLockClasses : SearchContext :=
  let sc := (gracePayment twoTransparentPayments [p2pkh, pqSingle] 2).withDustAction .reject
  { withSizes (withoutShieldedReceiver sc) 7_903 sc.limits.sizeBound with
    policy := .preferUnlocked }

/- The attempt of the record need not be the first attempt. The view has an unlocked post-quantum
output of 20,000 and an admitted-locked P2PKH output of 52,100. The only receiver for change is a
P2PKH receiver, so the list has no change output for a set with a post-quantum output. The request
has two attempts. The first, with the unlocked class alone, has the post-quantum output, and its
list is the change mode without a change output alone. The output is short of the payments of 50,000
and leaves no record. With the policy `exclude`, which permits this class alone, the report is
"insufficient funds". The second attempt, with both lock classes, has the P2PKH output alone,
because both inputs together exceed the byte budget. Its list has P2PKH change. Without a change
output, the fee is 2,000 and the surplus is 100. With one, the fee is 3,000 and the output is 900
short. The report is about the record of the second attempt, and its value is `true`, although the
change strategy lists no change output for the first. -/
#guard
    let s := withP2pkhChangeAlone .transparentChangeAllowed
    let v := viewWith .ironwood [] [output pqSingle 20_000 0] [output p2pkh 52_100 1]
    let sc := twoLockClasses.withStrategy s
    let lists := listsFor twoLockClasses s v
    (sc.attempts lists).map (fun a => (a.outputs, sc.listedModes a.kind a.sourceSummary)) =
        [([output pqSingle 20_000 0], [noChangeLast]),
          ([output p2pkh 52_100 1],
            [.noChangeOutput (some (.transparent p2pkhChange)), p2pkhMode])] ∧
      (sc.runRequest lists).toOption.map (fun run =>
          run.records.withoutChange.map fun rec => (rec.attempt.outputs, rec.record.surplus)) =
        some (some ([output p2pkh 52_100 1], zat 100)) ∧
      proposalFor { twoLockClasses with policy := .exclude } s v =
        .ok (.failure (some (.insufficientFunds (zat 20_000) (some (zat 60_000))))) ∧
      proposalFor twoLockClasses s v =
        .ok (.failure (some (.surplusHasNoDestination (zat 100) true)))

/-! ## The theorems about the value in the report -/

/-- For an account that can receive shielded change in no value pool, the value in every report "the
surplus has no destination" is `false` with the policy `shieldChange`, by
`SearchContext.runRequestReport_not_listed_of_shieldChange`. The hypotheses are that the fixed
context has the guarantees, that the lists agree with a view, and that the size estimate is valid.
-/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView}
    (hrecv : ∀ x, sc.canReceiveChange x = false)
    (hg : (sc.withStrategy (strategyWith .shieldChange)).Guarantees)
    (hagree : lists.AgreesWith v (sc.withStrategy (strategyWith .shieldChange)).params)
    (hvalid : sc.layout.ValidEstimate) {surplus : Zatoshis} {listed : Bool}
    (h : (sc.withStrategy (strategyWith .shieldChange)).runRequestReport lists =
      .ok (.failure (some (.surplusHasNoDestination surplus listed)))) : listed = false := by
  refine SearchContext.runRequestReport_not_listed_of_shieldChange rfl (fun a _ => ?_) hg hagree
    hvalid h
  refine List.map_eq_nil_iff.mpr (List.eq_nil_iff_forall_not_mem.mpr fun x hx => ?_)
  have hx := (ChangeStrategy.of_mem_changePools hx).1
  rw [hrecv x] at hx
  nomatch hx

/-- When the value in the report is `false`, the list for some attempt of the request is the change
mode without a change output alone. The example follows from
`SearchContext.runRequestReport_not_listed_facts`, which also says that this attempt is that of the
record. -/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView} (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (hvalid : sc.layout.ValidEstimate) {surplus : Zatoshis}
    (h : sc.runRequestReport lists =
      .ok (.failure (some (.surplusHasNoDestination surplus false)))) :
    ∃ a ∈ sc.attempts lists, sc.listedModes a.kind a.sourceSummary = [noChangeLast] := by
  obtain ⟨_, rec, _, _, _, hfacts, hlist⟩ :=
    SearchContext.runRequestReport_not_listed_facts hg hagree hvalid h
  exact ⟨rec.attempt, hfacts.attemptMem, hlist⟩

/-- A report from an all-notes call, for a request without a result and without a record: the list
has a change mode with a change output in which rule V0 or rule V2 fails. The list has such a change
mode by `SearchContext.EntrySurplusFacts.listsChangeOutput`. One of the two rules fails in it by
`SearchContext.EntrySurplusFacts.not_ruleV0_or_not_ruleV2`, which says the same for every listed
change mode with a change output. -/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView} (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) (hvalid : sc.layout.ValidEstimate) {run : SearchRun}
    (hrun : sc.runRequest lists = .ok run) (hno : run.outcome = .noResult)
    (hrec : run.records = .empty) {surplus : Zatoshis} {entries pre post : List AllNotesEntry}
    {e : AllNotesEntry} (h : sc.EntrySurplusFacts lists surplus entries pre e post) :
    ∃ m ∈ sc.listedModes e.attempt.kind e.attempt.sourceSummary, m.HasChangeOutput ∧
      (¬ RuleV0 (sc.attemptContext e.attempt) e.candidate m ∨
        ¬ (sc.attemptContext e.attempt).RuleV2Holds e.candidate m) := by
  obtain ⟨m, hm, hchange⟩ := h.listsChangeOutput (hg.baseLists _ _).successorsFollow
  exact ⟨m, hm, hchange, h.not_ruleV0_or_not_ruleV2 hg hagree hvalid hrun hno hrec m hm hchange⟩

/-- Let the list of a change strategy for an attempt have the change mode
`.noChangeOutput successor?`. Then the list has a change mode with a change output exactly when
`successor?` is not `none`, by `ChangeStrategy.listsChangeOutput_modes_iff_successor`. -/
example (sc : SearchContext) (s : ChangeStrategy) (a : Attempt) (successor? : Option Successor)
    (hm : .noChangeOutput successor? ∈ (sc.withStrategy s).listedModes a.kind a.sourceSummary) :
    ListsChangeOutput ((sc.withStrategy s).listedModes a.kind a.sourceSummary) ↔
      successor? ≠ none :=
  ChangeStrategy.listsChangeOutput_modes_iff_successor hm

end InputSelection.Examples.StrategyReportCases
