import InputSelection.FurtherAttemptSearch
import InputSelection.Examples.AllFundsFixtures
import InputSelection.Examples.FurtherAttemptCases

/-!
# Examples for the theorems about the further attempts

* A set of transparent outputs that pays before the further attempt of its group.
* A group with an ordinary attempt that has the notes of one value pool alone, and so without a
  further attempt.
* The third condition of a further attempt for an account that can receive change in an open value
  pool, and the fourth condition for a group with a legacy output.
* Rule V2, and the error "closed pool deposit", for the notes of one value pool alone.
* Completeness for the notes of one value pool alone, and the preferred lock class alone.

The fee is the fixed fee 1,000, and Sapling and Orchard are in the first stage of closure. Each view
gives the lists of the search (`WalletView.searchLists`). These lists use `List.mergeSort`, which
does not reduce under plain `decide`, so the proofs about the value of a request are
`decide +kernel`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module. -/

namespace InputSelection.Examples.FurtherAttemptFactCases

open InputSelection
open InputSelection.Examples.Fixtures (note notesOf zat saplingOne orchardOne unlockedAlone)
open InputSelection.Examples.TransparentFixtures (p2pkh pqSingle pqChange output classSources)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures
open InputSelection.Examples.AllFundsFixtures (outputBytesLayout_validEstimate)
open InputSelection.Examples.FurtherAttemptCases
  (saplingChangePayment noteAndOutput twoGroups lockedIronwoodView furtherProposal)

/-! ## The ordinary attempts first -/

/-- The fixed context `saplingChangePayment` with post-quantum outputs as a second transparent
source. -/
def postQuantumPayment : SearchContext :=
  { saplingChangePayment with transparentSources := classSources [p2pkh, pqSingle] }

/-- The change strategy `strategyWith policy` for an account whose only receiver for a transparent
change output is a post-quantum receiver. -/
def withPostQuantumChangeAlone (policy : TransparentChangePolicy) : ChangeStrategy :=
  { strategyWith policy with accountTransparentChange? := none }

/-- The view with a Sapling note of 50,000, a P2PKH output of 30,000 and a post-quantum output of
5,000. -/
def threeInputs : WalletView :=
  viewWith .sapling [note 50_000 0] [output p2pkh 30_000 0, output pqSingle 5_000 1]

/-- A set of transparent outputs pays before the further attempt. The P2PKH output alone leaves
9,000, and the account has no P2PKH change receiver. Sapling change of 59,000 for that output and
the note fails rule V2. The two transparent outputs leave 14,000, and the account can receive
post-quantum change. So the wallet spends the two outputs, although the group has a further attempt
with the note alone, which would pay too. -/
example :
    let s := withPostQuantumChangeAlone .transparentChangeAllowed
    let sc := postQuantumPayment.withStrategy s
    let lists := listsFor postQuantumPayment s threeInputs
    sc.furtherAttempts lists unlockedAlone = [.further unlockedAlone .sapling] ∧
      proposalFor postQuantumPayment s threeInputs =
        .ok (.result (paymentProposal [output p2pkh 30_000 0, output pqSingle 5_000 1] []
          (.transparent pqChange) (zat 14_000))) := by
  decide +kernel

/-- For every request, when the search over the ordinary attempts of the first group has a result or
ends with an error, it is the search of the request, by
`SearchContext.search_eq_searchFrom_ordinaryAttempts`. -/
example {sc : SearchContext} {lists : SearchLists} {L : AttemptLocks} {post : List AttemptLocks}
    (hgroups : sc.policy.attemptLocks = L :: post)
    (h : (sc.searchFrom lists (sc.ordinaryAttempts lists L)).outcome ≠ .noResult) :
    sc.search lists = sc.searchFrom lists (sc.ordinaryAttempts lists L) :=
  SearchContext.search_eq_searchFrom_ordinaryAttempts (pre := []) hgroups h

/-! ## The conditions of a further attempt -/

/-- The fixed context `saplingChangePayment` without a transparent source. -/
def notesAlone : SearchContext :=
  { saplingChangePayment with transparentSources := classSources [] }

/-- The note alone in an ordinary attempt. Without a transparent source, the first ordinary attempt
has the Sapling notes as its only source class. So the fourth condition fails for Sapling, and the
group has no further attempt. The note pays, with Sapling change of 29,000. -/
example :
    let s := strategyWith .shieldChange
    let v := viewWith .sapling [note 50_000 0] []
    let sc := notesAlone.withStrategy s
    let lists := listsFor notesAlone s v
    sc.ordinaryAttempts lists unlockedAlone = [.further unlockedAlone .sapling] ∧
      sc.furtherAttempts lists unlockedAlone = [] ∧
      proposalFor notesAlone s v =
        .ok (.result
          (furtherProposal .sapling (notesOf [note 50_000 0] [] []) saplingOne (zat 29_000))) := by
  decide +kernel

/-- The third condition. When the account can receive change in Ironwood too, which is open, no
group has a further attempt with the notes of Sapling, for every change strategy and all lists, by
`SearchContext.exists_mem_listedModes_withStrategy_iff`. -/
example (s : ChangeStrategy) (lists : SearchLists) (L : AttemptLocks) :
    ¬ ({ saplingChangePayment with canReceiveChange := fun _ => true }.withStrategy s).FurtherPool
      lists L .sapling := fun h =>
  ((SearchContext.exists_mem_listedModes_withStrategy_iff _ s rfl).mp h.changeListed).2.2
    .ironwood rfl rfl

/-- The fourth condition. The P2PKH output alone is the last first set of the group. So no ordinary
attempt has the notes of Sapling as its only source class, by
`SearchContext.exists_ordinaryAttempt_single_iff`. -/
example :
    let s := strategyWith .shieldChange
    let sc := saplingChangePayment.withStrategy s
    let lists := listsFor saplingChangePayment s (noteAndOutput 50_000)
    ¬ ∃ a ∈ sc.ordinaryAttempts lists unlockedAlone,
      a.sources = PoolSet.single .sapling ∧ a.outputs = [] := fun h =>
  absurd ((SearchContext.exists_ordinaryAttempt_single_iff rfl (by decide)).mp h).2
    (by decide +kernel)

/-! ## Rule V2 in a further attempt -/

/-- The fixed context `saplingChangePayment` with the lists of a change strategy has the guarantees.
-/
theorem guarantees (s : ChangeStrategy) : (saplingChangePayment.withStrategy s).Guarantees :=
  SearchContext.guarantees_withStrategy s (by decide) (by decide) (by decide) (by decide)

/-- Rule V2 in a further attempt. The payment is more than 0, so the rule holds at the surplus for
every selection of Sapling notes that passes rules V3 and V0, with Sapling change, by
`SearchContext.ruleV2Holds_further_iff`. -/
example {s : ChangeStrategy} {lists : SearchLists} {v : WalletView} {L : AttemptLocks}
    (ha : .further L .sapling ∈ (saplingChangePayment.withStrategy s).attempts lists)
    {n : Selection (v.attemptEligible (saplingChangePayment.withStrategy s).params.floor
      (PoolSet.single .sapling) L)}
    (hv3 : RuleV3 ((saplingChangePayment.withStrategy s).attemptContext (.further L .sapling))
      n.candidate saplingOne)
    (hv0 : RuleV0 ((saplingChangePayment.withStrategy s).attemptContext (.further L .sapling))
      n.candidate saplingOne) :
    ((saplingChangePayment.withStrategy s).attemptContext (.further L .sapling)).RuleV2Holds
      n.candidate saplingOne :=
  (SearchContext.ruleV2Holds_further_iff (guarantees s) ha rfl rfl hv3 hv0).mpr
    (Nat.add_pos_left (show 0 < saplingChangePayment.payouts.total by decide) _)

/-- No call of a further attempt ends with the error "closed pool deposit" for this payment, by
`SearchContext.total_add_modeFee_eq_zero_of_closedPoolDeposit`. -/
example {s : ChangeStrategy} {lists : SearchLists} {v : WalletView} {L : AttemptLocks}
    {entries : List AllNotesEntry} {e : AllNotesEntry}
    (hagree : lists.AgreesWith v (saplingChangePayment.withStrategy s).params)
    (hpass : (saplingChangePayment.withStrategy s).passesRange lists = true)
    (h : (saplingChangePayment.withStrategy s).allNotesCalls lists = .ok entries)
    (he : e ∈ entries) {x : Pool} (hfurther : e.attempt = .further L x) (y : Pool) :
    e.result ≠ .error (.closedPoolDeposit y) := fun hr =>
  absurd (SearchContext.total_add_modeFee_eq_zero_of_closedPoolDeposit (x := x) (guarantees s)
      hagree hpass h he hr (congrArg Attempt.sources hfurther) (congrArg Attempt.outputs hfurther))
    (Nat.ne_of_gt (Nat.add_pos_left (show 0 < saplingChangePayment.payouts.total by decide) _))

/-! ## Completeness for the notes of one value pool alone -/

/-- Completeness for the note alone. The Sapling note of 50,000 is sufficient with Sapling change,
and within the limits. So the function for a request does not return "no result", by
`SearchContext.runRequest_ne_noResult_of_further`. -/
example :
    let sc := saplingChangePayment.withStrategy (strategyWith .shieldChange)
    ∃ r, sc.runRequest ((noteAndOutput 50_000).searchLists sc.params) = .ok r ∧
      r.outcome ≠ .noResult :=
  SearchContext.runRequest_ne_noResult_of_further (L := unlockedAlone) (x := .sapling)
    (m := saplingOne) (s := ((noteAndOutput 50_000).attemptEligible _ _ _).allNotes)
    (guarantees _) (by decide) (WalletView.searchLists_agreesWith _ _)
    ((SearchContext.passesRange_iff_of_agreesWith (WalletView.searchLists_agreesWith _ _)).mpr
      (by decide))
    outputBytesLayout_validEstimate (by decide) rfl (by decide) rfl (by decide) (by decide)
    (by decide)

/-- The preferred lock class alone. The Orchard note of 60,000 is unlocked and sufficient with
Orchard change. So the attempt of each result of the request has the unlocked class alone, by
`SearchContext.both_eq_false_of_further`, although the locked Ironwood note would pay. -/
example {a : Attempt} {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (h : ((twoGroups.withStrategy (strategyWith .shieldChange)).search
      (listsFor twoGroups (strategyWith .shieldChange) lockedIronwoodView)).outcome =
        .result a notes m b) : a.locks.both = false :=
  SearchContext.both_eq_false_of_further
    (sc := twoGroups.withStrategy (strategyWith .shieldChange)) (v := lockedIronwoodView)
    (L := unlockedAlone) (x := .orchard) (m := orchardOne)
    (s := (lockedIronwoodView.attemptEligible _ _ _).allNotes)
    (SearchContext.guarantees_withStrategy _ (by decide) (by decide) (by decide) (by decide))
    (WalletView.searchLists_agreesWith _ _)
    ((SearchContext.passesRange_iff_of_agreesWith (WalletView.searchLists_agreesWith _ _)).mpr
      (by decide))
    outputBytesLayout_validEstimate (by decide) rfl rfl (by decide) rfl (by decide) (by decide)
    (by decide) h

end InputSelection.Examples.FurtherAttemptFactCases
