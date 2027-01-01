import InputSelection.ClassInputs
import InputSelection.DustNotes
import InputSelection.FreeOutputs
import InputSelection.FurtherTests
import InputSelection.DownwardSearch

/-!
# The free inputs of one input class

After the search has a result, the wallet chooses the change mode of the unswept proposal. It then
adds free inputs. A free input is a dust note or an uneconomic transparent output that the wallet
spends in addition to the inputs of the result, where the mode fee with the spend is at most the
mode fee without it. For a payment, its value goes to the change. This module defines the work of
the wallet for the inputs of one input class (`ClassInputs`). The tests of a candidate with further
inputs are in the module `FurtherTests`, the transparent outputs among which the wallet looks for
free inputs are in the module `FreeOutputs`, and the procedure is in the module `FreeInputs`.

The wallet keeps fixed, for the whole procedure, the change mode `m` of the unswept proposal, the
mode fee `F` of `m` for the spend counts of the candidate of the result (the mode fee of the unswept
proposal), and the test of a new candidate (`CandidateTest`). The test is an argument of the search
and of the step. For a payment, the wallet applies the tests of a candidate with further inputs, and
the fee that the unswept proposal pays is the bound on the fee of every candidate with free inputs.
This module defines:

* the fee test (`AdmitsFee`): a mode fee with free inputs passes it when it is at most `F`;

* the value pools in which the wallet looks for free inputs (`SearchContext.searchesFreeNotes`),
  their dust notes (`SearchContext.dustIn`), and the list of the free inputs of each value pool
  (`SearchContext.freeNoteLists`): its dust notes, when the wallet looks for free inputs in it, and
  no note otherwise;
* the inputs of the steps of the procedure, in order (`SearchContext.stepInputs`): the dust notes of
  each value pool in which the wallet looks for free inputs, and then the free outputs of each
  source class of the request, in order (`SearchContext.orderedSourceClasses`);
* whether a number of further spends in an input class passes the fee test
  (`SearchContext.passesFeeTest`), and the greatest such number, up to the number of the inputs of
  the step (`SearchContext.freeCount`);
* the test of a new candidate for a payment (`SearchContext.freeInputBalance?`): the candidate
  passes the tests of a candidate with further inputs, and pays at most the fee of the unswept
  proposal (`TransactionBalance.PaysAtMost`);
* the search of one step (`SearchContext.keptSearch`) and the step (`SearchContext.freeInputStep`)
  on a proposal: the wallet goes through the counts from `SearchContext.freeCount` down to 1, and
  keeps the first new candidate for which the test returns a balance.

The module holds these theorems:

* a value pool in which the wallet looks for free inputs has queries, when the rule context of the
  attempt has the guarantees of a context of the rules
  (`SearchContext.queried_of_searchesFreeNotes`), and every note of a list of free inputs is a dust
  note of its value pool, worth more than 0 (`SearchContext.mem_freeNoteLists`,
  `SearchContext.value_pos_of_mem_freeNoteLists`). For lists that agree with the view, it is a dust
  note of the view (`SearchContext.mem_dust_of_mem_freeNoteLists`), and eligible notes of the value
  pool followed by first free notes have distinct positions
  (`SearchContext.distinctPositions_append_take_freeNoteLists`);
* of the counts from 1 to the number of the inputs of the step, those up to
  `SearchContext.freeCount` pass the fee test, and no other does
  (`SearchContext.passesFeeTest_iff_le_freeCount`), because fewer further spends pass it too
  (`SearchContext.passesFeeTest_of_le`). The count 0 passes when the checked mode fee without a
  further spend holds an amount of at most `F`. So the wallet makes no fee test for the counts below
  `SearchContext.freeCount`. That number is at most the number of the inputs
  (`SearchContext.freeCount_le`), and it is 0 when one further spend does not pass the fee test
  (`SearchContext.freeCount_eq_zero_of_passesFeeTest_one`);
* let the mode fee of the proposal that the wallet has kept be at least `F`. In every step of the
  procedure the two are equal. Then a count passes the fee test exactly when the mode fee with it is
  `F`, and `F` is an amount (`SearchContext.passesFeeTest_iff_modeFeeUnder_eq`): the mode fee of the
  model does not fall with further spends;
* the test for a payment returns a balance exactly when the candidate passes the tests with the
  balance and the balance pays at most the fee (`SearchContext.freeInputBalance?_eq_some_iff`);
* in the step, the wallet keeps the greatest count from 1 to `SearchContext.freeCount` for whose new
  candidate the test returns a balance, and the proposal that it had when there is no such count
  (`SearchContext.keptSearch_eq_some_iff`, `SearchContext.keptSearch_eq_none_iff`,
  `SearchContext.freeInputStep_of_some`, `SearchContext.freeInputStep_of_none`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-- The fee test for free inputs. The argument `F` is the mode fee of the unswept proposal, which
has no free input, and `F'` is the mode fee of a new candidate with free inputs. The wallet admits a
number of free inputs only when the proposition holds: `F' ≤ F`. -/
def AdmitsFee (F F' : Nat) : Prop :=
  F' ≤ F

/-- `AdmitsFee` is decidable. -/
instance (F F' : Nat) : Decidable (AdmitsFee F F') :=
  inferInstanceAs (Decidable (F' ≤ F))

/-- The mode fee without free inputs passes the fee test. -/
theorem AdmitsFee.refl (F : Nat) : AdmitsFee F F :=
  Nat.le_refl F

/-- A test of a new candidate with free inputs. The value of a test for the notes and the
transparent inputs of the new candidate is the balance with which the wallet keeps the candidate, or
`none` when the wallet does not keep it. -/
abbrev CandidateTest : Type :=
  (Pool → List Note) → List SpendableOutput → Option TransactionBalance

namespace SearchContext

variable {sc : SearchContext}

/-! ## The value pools in which the wallet looks for free inputs -/

/-- Whether the wallet looks for free inputs in a value pool. The argument `sc` is the fixed
context, `a` is the attempt of the result, `m` is the change mode of the unswept proposal, and `x`
is the value pool. The result is `true` when three conditions hold:

* `x` is a source value pool of `a`, or `x` holds a payment, or the change of `m` goes to `x`;
* `x` is a value pool of the request (`SearchContext.requestPools`);
* the cap of `x` is at least 1.

A value pool whose bundle only the padding of the caller requires does not satisfy the first
condition. -/
def searchesFreeNotes (sc : SearchContext) (a : Attempt) (m : ChangeMode) (x : Pool) : Bool :=
  (a.sources x || decide (0 < sc.payouts.paymentCount x) ||
      decide (changePool m.destination = some x)) &&
    sc.requestPools x && decide (1 ≤ sc.cap x)

/-- The wallet looks for free inputs in a value pool exactly when the three conditions hold. -/
theorem searchesFreeNotes_eq_true_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode)
    (x : Pool) :
    sc.searchesFreeNotes a m x = true ↔
      (a.sources x = true ∨ 0 < sc.payouts.paymentCount x ∨ changePool m.destination = some x) ∧
        sc.requestPools x = true ∧ 1 ≤ sc.cap x := by
  rw [searchesFreeNotes, Bool.and_eq_true, Bool.and_eq_true, Bool.or_eq_true, Bool.or_eq_true,
    decide_eq_true_iff, decide_eq_true_iff, decide_eq_true_iff, or_assoc, and_assoc]

/-- A value pool in which the wallet looks for free inputs has queries.

Hypotheses: the rule context of `a` has the guarantees of a context of the rules; every source value
pool of `a` is usable; rule V3 holds for a candidate `c` and `m` in the rule context of `a`; and the
wallet looks for free inputs in `x`.

Conclusion: `x` is usable, is a value pool of the request and has a cap of at least 1, so the wallet
has its lists. -/
theorem queried_of_searchesFreeNotes {a : Attempt} {m : ChangeMode} {c : Candidate}
    (hrules : (sc.attemptContext a).Guarantees)
    (hsrc : ∀ y, a.sources y = true → sc.usable y = true)
    (hv3 : RuleV3 (sc.attemptContext a) c m) {x : Pool} (h : sc.searchesFreeNotes a m x = true) :
    sc.queried x = true := by
  obtain ⟨hcases, hperm, hcap⟩ := (sc.searchesFreeNotes_eq_true_iff a m x).mp h
  have husable : sc.usable x = true := by
    rcases hcases with hs | hpay | hdest
    · exact hsrc x hs
    · exact hrules.paymentsUsable x hpay
    · obtain ⟨m', hm', hdest'⟩ := ruleV3_listed hv3 hdest
      obtain ⟨hu, _⟩ := hrules.receiveChangeUsable x
        (hrules.listedCanReceiveChange c.sourceSummary m' hm' x hdest')
      exact hu
  exact (sc.queried_eq_true_iff x).mpr ⟨husable, hperm, hcap⟩

/-- The dust notes of a value pool for the attempt of the result. The argument `sc` is the fixed
context, `lists` is the note lists of the search, `a` is the attempt of the result, and `x` is the
value pool. The result is `lists.dustNotes sc.params.floor a.locks x`: the notes of the
most-valuable list of `x` for the lock classes of `a` that are worth more than 0 and at most the
floor of the fee rule, in the order of the list. -/
def dustIn (sc : SearchContext) (lists : SearchLists) (a : Attempt) (x : Pool) : List Note :=
  lists.dustNotes sc.params.floor a.locks x

/-- The list of the free inputs of a value pool. The argument `sc` is the fixed context, `lists` is
the note lists of the search, `a` is the attempt of the result, `m` is the change mode of the
unswept proposal, and `x` is the value pool. The result is `sc.dustIn lists a x` when the wallet
looks for free inputs in `x`, and the empty list otherwise. -/
def freeNoteLists (sc : SearchContext) (lists : SearchLists) (a : Attempt) (m : ChangeMode)
    (x : Pool) : List Note :=
  if sc.searchesFreeNotes a m x then sc.dustIn lists a x else []

/-- In a value pool in which the wallet looks for free inputs, the list is the dust notes. -/
theorem freeNoteLists_of_searches {lists : SearchLists} {a : Attempt} {m : ChangeMode} {x : Pool}
    (h : sc.searchesFreeNotes a m x = true) :
    sc.freeNoteLists lists a m x = sc.dustIn lists a x :=
  ite_eq_left h

/-- In every other value pool, the list is empty. -/
theorem freeNoteLists_of_not_searches {lists : SearchLists} {a : Attempt} {m : ChangeMode}
    {x : Pool} (h : sc.searchesFreeNotes a m x = false) : sc.freeNoteLists lists a m x = [] :=
  ite_eq_right (by rw [h]; exact Bool.false_ne_true)

/-- A note of the list of the free inputs of a value pool is a dust note of that value pool, in
which the wallet looks for free inputs. -/
theorem mem_freeNoteLists {lists : SearchLists} {a : Attempt} {m : ChangeMode} {x : Pool}
    {note : Note} (h : note ∈ sc.freeNoteLists lists a m x) :
    sc.searchesFreeNotes a m x = true ∧ note ∈ sc.dustIn lists a x := by
  cases hs : sc.searchesFreeNotes a m x with
  | false =>
    rw [freeNoteLists_of_not_searches hs] at h
    exact absurd h List.not_mem_nil
  | true =>
    rw [freeNoteLists_of_searches hs] at h
    exact ⟨rfl, h⟩

/-- Every note of the list of the free inputs of a value pool is worth more than 0. -/
theorem value_pos_of_mem_freeNoteLists {lists : SearchLists} {a : Attempt} {m : ChangeMode}
    {x : Pool} {note : Note} (h : note ∈ sc.freeNoteLists lists a m x) : 0 < note.value :=
  SearchLists.value_pos_of_mem_dustNotes (mem_freeNoteLists h).2

/-- A free note is a dust note of the view.

Hypotheses: the lists agree with the view for the parameters `params` and the sets of lock classes
`locks`; `params` has the floor of the fixed context; the lock classes of `a` are in `locks`; when
the wallet looks for free inputs in `x`, the value pool `x` has queries in `params`; and `note` is a
note of the list of the free inputs of `x`.

Conclusion: `note` is a dust note of a lock class of `a` in the spendable notes `v x`. -/
theorem mem_dust_of_mem_freeNoteLists {lists : SearchLists} {v : WalletView}
    {params : SearchParams} {locks : List AttemptLocks} {a : Attempt} {m : ChangeMode} {x : Pool}
    {note : Note} (hagree : lists.AgreesFor v params locks)
    (hfloor : params.floor = sc.params.floor) (hL : a.locks ∈ locks)
    (hq : sc.searchesFreeNotes a m x = true → params.queried x = true)
    (h : note ∈ sc.freeNoteLists lists a m x) :
    ∃ c, c ∈ a.locks.classes ∧ note ∈ (v x).dust c sc.params.floor := by
  obtain ⟨hsearch, hdust⟩ := mem_freeNoteLists h
  rw [dustIn] at hdust
  rw [← hfloor] at hdust ⊢
  exact WalletView.mem_dust_of_mem_dustNotes hagree (hq hsearch) hL hdust

/-- Eligible notes of a value pool and first free notes have distinct positions.

Hypotheses: those of `SearchContext.mem_dust_of_mem_freeNoteLists` on the lists, the parameters, the
lock classes and the value pool `x`; the notes `notes` have distinct positions; and each of them is
an eligible note of some lock class in the spendable notes `v x`.

Conclusion: the notes `notes`, followed by the first `j` notes of the list of the free inputs of
`x`, have distinct positions. -/
theorem distinctPositions_append_take_freeNoteLists {lists : SearchLists} {v : WalletView}
    {params : SearchParams} {locks : List AttemptLocks} {a : Attempt} {m : ChangeMode} {x : Pool}
    {notes : List Note} (hagree : lists.AgreesFor v params locks)
    (hfloor : params.floor = sc.params.floor) (hL : a.locks ∈ locks)
    (hq : sc.searchesFreeNotes a m x = true → params.queried x = true)
    (hnotes : Note.DistinctPositions notes)
    (heligible : ∀ note ∈ notes, ∃ c, note ∈ (v x).eligible c sc.params.floor) (j : Nat) :
    Note.DistinctPositions (notes ++ (sc.freeNoteLists lists a m x).take j) := by
  refine hnotes.append (Note.DistinctPositions.sublist (List.take_sublist j _) ?_)
    fun d hd hpos => ?_
  · cases hsearch : sc.searchesFreeNotes a m x with
    | false =>
      rw [freeNoteLists_of_not_searches hsearch]
      exact List.nodup_nil
    | true =>
      rw [freeNoteLists_of_searches hsearch, dustIn, ← hfloor]
      exact WalletView.distinctPositions_dustNotes hagree (hq hsearch) hL
  · obtain ⟨e, he, hep⟩ := List.mem_map.mp hpos
    obtain ⟨c, hec⟩ := heligible e he
    obtain ⟨c', _, hdc⟩ :=
      mem_dust_of_mem_freeNoteLists hagree hfloor hL hq (List.mem_of_mem_take hd)
    exact SpendableNotes.position_ne_of_mem_eligible_of_mem_dust hec hdc hep

/-- The inputs of the steps of the procedure with free inputs, in the order of the steps. The
argument `sc` is the fixed context, `lists` is the note lists of the search, `a` is the attempt of
the result, and `m` is the change mode of the unswept proposal. The result holds, for each value
pool `x` in which the wallet looks for free inputs, in the pool order, the notes
`sc.dustIn lists a x` of `x`, and then, for each class `t` of `sc.orderedSourceClasses`, in order,
the outputs `sc.freeOutputsIn lists a t` of `t`. -/
def stepInputs (sc : SearchContext) (lists : SearchLists) (a : Attempt) (m : ChangeMode) :
    List ClassInputs :=
  ((Pool.all.filter (sc.searchesFreeNotes a m)).map fun x => .notes x (sc.dustIn lists a x)) ++
    sc.orderedSourceClasses.map fun t => .outputs t (sc.freeOutputsIn lists a t)

/-! ## The fee test and the number of further spends that pass it -/

/-- Whether the mode fee with `j` further spends in an input class passes the fee test. The argument
`sc` is the fixed context, `a` is the attempt of the result, `m` is the change mode of the unswept
proposal, `F` is the mode fee of `m` for the spend counts of the candidate of the result, `counts`
is the spend counts of the proposal that the wallet has kept, `k` is the input class, and `j` is the
number of further spends. The result is `true` when the checked mode fee of `m` for the spend counts
`counts.addMany k j` holds an amount that passes the fee test for `F` (`AdmitsFee`). For a number of
spends for which the fee rule returns an error, the result is `false`. The spend counts hold all
inputs of the candidate together. So under a ZIP 317 rule the logical actions of the transparent
inputs are the sum of the weighted bytes of all of them, rounded once. -/
def passesFeeTest (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : SpendCounts) (k : InputClass) (j : Nat) : Bool :=
  (sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext a) m (counts.addMany k j)).any
    fun fee => decide (AdmitsFee F fee.val)

/-- The number `j` of further spends passes the fee test exactly when the mode fee with them
satisfies `AdmitsFee F` and is at most `MAX_MONEY`. -/
theorem passesFeeTest_eq_true_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : SpendCounts) (k : InputClass) (j : Nat) :
    sc.passesFeeTest a m F counts k j = true ↔
      AdmitsFee F
          (sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m (counts.addMany k j)) ∧
        sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m (counts.addMany k j) ≤
          MAX_MONEY := by
  rw [passesFeeTest, LayoutContext.modeFeeUnder?]
  by_cases hle : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (counts.addMany k j) ≤ MAX_MONEY
  · rw [Zatoshis.ofNat?_of_le hle, Option.any_some, decide_eq_true_iff]
    exact (and_iff_left hle).symm
  · rw [(Zatoshis.ofNat?_eq_none_iff _).mpr (Nat.lt_of_not_le hle), Option.any_none]
    exact iff_of_false Bool.false_ne_true fun h => hle h.2

/-- Fewer further spends. If `j` further spends pass the fee test, then every number `i ≤ j` of
further spends passes it. The mode fee of the model, a natural number, does not fall when the counts
grow (`LayoutContext.modeFeeUnder_le_of_counts_le`), also with the first input of the class. The fee
rule returns an error exactly when the mode fee exceeds `MAX_MONEY`. Both facts hold for the two fee
rules of the model. -/
theorem passesFeeTest_of_le {a : Attempt} {m : ChangeMode} {F : Nat} {counts : SpendCounts}
    {k : InputClass} {i j : Nat} (hij : i ≤ j) (hj : sc.passesFeeTest a m F counts k j = true) :
    sc.passesFeeTest a m F counts k i = true := by
  obtain ⟨hF, hmax⟩ := (sc.passesFeeTest_eq_true_iff a m F counts k j).mp hj
  have hle := LayoutContext.modeFeeUnder_le_of_counts_le
    (counts.addMany_le_addMany k hij) sc.layout sc.feeRule (sc.attemptContext a) m
  exact (sc.passesFeeTest_eq_true_iff a m F counts k i).mpr
    ⟨Nat.le_trans hle hF, Nat.le_trans hle hmax⟩

/-- A number of further spends that passes the fee test leaves the mode fee equal to `F`. Let `F` be
at most the mode fee of `m` for `counts`. In every step of the procedure the two are equal
(`SearchContext.KeepsModeAndFee.modeFee_eq`). Then `j` further spends pass the fee test exactly when
the mode fee with them is `F` and `F` is at most `MAX_MONEY`: the mode fee does not fall with
further spends, so it is at most `F` only when it is `F`. -/
theorem passesFeeTest_iff_modeFeeUnder_eq {a : Attempt} {m : ChangeMode} {F : Nat}
    {counts : SpendCounts}
    (hF : F ≤ sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m counts) (k : InputClass)
    (j : Nat) :
    sc.passesFeeTest a m F counts k j = true ↔
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m (counts.addMany k j) = F ∧
        F ≤ MAX_MONEY := by
  rw [passesFeeTest_eq_true_iff]
  have hle := LayoutContext.modeFeeUnder_le_of_counts_le
    (counts.addMany_le_addMany k (Nat.zero_le j)) sc.layout sc.feeRule (sc.attemptContext a) m
  rw [SpendCounts.addMany_zero] at hle
  constructor
  · intro ⟨hadmits, hmax⟩
    have hge := Nat.le_trans hF hle
    exact ⟨Nat.le_antisymm hadmits hge, Nat.le_trans hge hmax⟩
  · intro ⟨heq, hmax⟩
    rw [heq]
    exact ⟨AdmitsFee.refl F, hmax⟩

/-- The greatest number of further spends in an input class that passes the fee test. The argument
`sc` is the fixed context, `a` is the attempt of the result, `m` is the change mode of the unswept
proposal, `F` is the mode fee of `m` for the spend counts of the candidate of the result, `counts`
is the spend counts of the proposal that the wallet has kept, `k` is the input class, and `n` is the
number of the inputs of the step. The result is the greatest count `j` from 1 to `n` for which `j`
further spends in `k` pass the fee test (`SearchContext.passesFeeTest`), and 0 when no such count
exists. -/
def freeCount (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat) (counts : SpendCounts)
    (k : InputClass) (n : Nat) : Nat :=
  DownwardSearch.greatest (sc.passesFeeTest a m F counts k) n

/-- The number of further spends is at most the number `n` of the inputs of the step. -/
theorem freeCount_le (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : SpendCounts) (k : InputClass) (n : Nat) : sc.freeCount a m F counts k n ≤ n :=
  DownwardSearch.greatest_le _ n

/-- The counts of further spends that pass the fee test, among the counts from 1 to `n`, are those
up to the greatest one. For every count `j` up to `n`, `j` further spends pass the fee test exactly
when `j` is at most `sc.freeCount a m F counts k n`. For `j = 0`, let 0 further spends pass: the
mode fee for `counts` is at most `F`, and is an amount. -/
theorem passesFeeTest_iff_le_freeCount {a : Attempt} {m : ChangeMode} {F : Nat}
    {counts : SpendCounts} {k : InputClass} {n j : Nat}
    (h0 : j = 0 → sc.passesFeeTest a m F counts k 0 = true) (hj : j ≤ n) :
    sc.passesFeeTest a m F counts k j = true ↔ j ≤ sc.freeCount a m F counts k n :=
  DownwardSearch.eq_true_iff_le_greatest (fun _ _ hij h => passesFeeTest_of_le hij h) h0 hj

/-- The number of further spends is 0 when one further spend does not pass the fee test: the mode
fee with it is more than `F`, or the fee rule returns an error. Then `sc.freeCount a m F counts k n`
is 0, for every `n`. -/
theorem freeCount_eq_zero_of_passesFeeTest_one {a : Attempt} {m : ChangeMode} {F : Nat}
    {counts : SpendCounts} {k : InputClass} (h1 : sc.passesFeeTest a m F counts k 1 = false)
    (n : Nat) : sc.freeCount a m F counts k n = 0 := by
  cases Nat.eq_zero_or_pos (sc.freeCount a m F counts k n) with
  | inl hz => exact hz
  | inr hpos =>
    rw [passesFeeTest_of_le (Nat.succ_le_of_lt hpos)
      (DownwardSearch.greatest_spec_of_pos hpos)] at h1
    nomatch h1

/-! ## The step of one input class -/

/-- The test of a new candidate for a payment. The argument `sc` is the fixed context, `splits?` is
the optional lists with splits, `a` is the attempt of the result, `m` is the change mode of the
unswept proposal, `fee` is the fee that the unswept proposal pays, and `notes` and `outputs` are the
notes and the transparent inputs of the new candidate. The result is the balance of
`sc.furtherBalance? splits? a m notes outputs` when it pays at most `fee`
(`TransactionBalance.PaysAtMost`), and `none` otherwise. -/
def freeInputBalance? (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (m : ChangeMode) (fee : Zatoshis) (notes : Pool → List Note)
    (outputs : List SpendableOutput) : Option TransactionBalance :=
  (sc.furtherBalance? splits? a m notes outputs).filter fun b => decide (b.PaysAtMost fee.val)

/-- The test for a payment returns the balance `b` exactly when the candidate of `notes` and
`outputs` passes the tests of a candidate with further inputs with the balance `b`, and `b` pays at
most `fee`. -/
theorem freeInputBalance?_eq_some_iff (sc : SearchContext)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (m : ChangeMode) (fee : Zatoshis) (notes : Pool → List Note) (outputs : List SpendableOutput)
    (b : TransactionBalance) :
    sc.freeInputBalance? splits? a m fee notes outputs = some b ↔
      sc.PassesFurtherTests splits? a m notes b outputs ∧ b.PaysAtMost fee.val := by
  rw [freeInputBalance?, Option.filter_eq_some_iff, furtherBalance?_eq_some_iff, decide_eq_true_iff]

/-- The search of one step. The argument `sc` is the fixed context, `test` is the test of a new
candidate, `a` is the attempt of the result, `m` is the change mode of the unswept proposal, `F` is
the mode fee of `m` for the spend counts of the candidate of the result, `P` is the proposal that
the wallet has kept, and `s` is the inputs of the step. The wallet goes through the counts `j` from
`sc.freeCount a m F P.candidate.counts s.cls s.length` down to 1. The new candidate for `j` has the
inputs of `P` and the first `j` inputs of `s`. The result is `some (j, b)` for the first count `j`
for whose new candidate `test` returns the balance `b`, and `none` when there is no such count. -/
def keptSearch (sc : SearchContext) (test : CandidateTest) (a : Attempt)
    (m : ChangeMode) (F : Nat) (P : Proposal) (s : ClassInputs) :
    Option (Nat × TransactionBalance) :=
  DownwardSearch.firstSome (fun j => test ((s.take j).addNotes P.notes)
      ((s.take j).addOutputs P.attempt.outputs))
    (sc.freeCount a m F P.candidate.counts s.cls s.length)

/-- The step of one input class. The argument `sc` is the fixed context, `test` is the test of a new
candidate, `a` is the attempt of the result, `m` is the change mode of the unswept proposal, `F` is
the mode fee of `m` for the spend counts of the candidate of the result, `P` is the proposal that
the wallet has kept, and `s` is the inputs of the step. When the search of the step
(`SearchContext.keptSearch`) returns `some (j, b)`, the result is the proposal of the inputs of `P`
and the first `j` inputs of `s`, with the change mode `m` and the balance `b`
(`Proposal.withNotes`). When the search returns `none`, the result is `P`. -/
def freeInputStep (sc : SearchContext) (test : CandidateTest) (a : Attempt)
    (m : ChangeMode) (F : Nat) (P : Proposal) (s : ClassInputs) : Proposal :=
  match sc.keptSearch test a m F P s with
  | some (j, b) =>
    Proposal.withNotes a ((s.take j).addNotes P.notes) m b
      ((s.take j).addOutputs P.attempt.outputs)
  | none => P

variable {test : CandidateTest} {a : Attempt} {m : ChangeMode} {F : Nat} {P : Proposal}
  {s : ClassInputs}

/-- The step when the search returns `some (j, b)`. -/
theorem freeInputStep_of_some {j : Nat} {b : TransactionBalance}
    (h : sc.keptSearch test a m F P s = some (j, b)) :
    sc.freeInputStep test a m F P s =
      Proposal.withNotes a ((s.take j).addNotes P.notes) m b
        ((s.take j).addOutputs P.attempt.outputs) := by
  rw [freeInputStep, h]

/-- The step when the search returns `none`. -/
theorem freeInputStep_of_none (h : sc.keptSearch test a m F P s = none) :
    sc.freeInputStep test a m F P s = P := by
  rw [freeInputStep, h]

/-- After the step of the inputs `s`, a value pool `y` whose notes are not the input class of `s`
has the notes that it had before the step. -/
theorem freeInputStep_notes_of_ne {y : Pool} (hy : s.cls ≠ .notes y) (sc : SearchContext)
    (test : CandidateTest) (a : Attempt)
    (m : ChangeMode) (F : Nat) (P : Proposal) :
    (sc.freeInputStep test a m F P s).notes y = P.notes y := by
  cases hs : sc.keptSearch test a m F P s with
  | none => rw [freeInputStep_of_none hs]
  | some r =>
    obtain ⟨j, b⟩ := r
    rw [freeInputStep_of_some hs]
    exact ClassInputs.addNotes_of_ne (by rw [ClassInputs.cls_take]; exact hy) _

/-- The wallet keeps the greatest count of one step with a balance. The search of the step returns
`some (j, b)` exactly when three conditions hold. The count `j` is from 1 to the greatest number of
further spends `sc.freeCount a m F P.candidate.counts s.cls s.length`. The test returns `b` for the
new candidate with the first `j` inputs of `s`. For every greater count up to that number, the test
returns `none`. -/
theorem keptSearch_eq_some_iff (sc : SearchContext) (test : CandidateTest) (a : Attempt)
    (m : ChangeMode) (F : Nat) (P : Proposal) (s : ClassInputs) (j : Nat)
    (b : TransactionBalance) :
    sc.keptSearch test a m F P s = some (j, b) ↔
      1 ≤ j ∧
        j ≤ sc.freeCount a m F P.candidate.counts s.cls s.length ∧
        test ((s.take j).addNotes P.notes) ((s.take j).addOutputs P.attempt.outputs) = some b ∧
        ∀ i, j < i → i ≤ sc.freeCount a m F P.candidate.counts s.cls s.length →
          test ((s.take i).addNotes P.notes) ((s.take i).addOutputs P.attempt.outputs) = none := by
  rw [keptSearch, DownwardSearch.firstSome_eq_some_iff]

/-- No count with a balance. The search of the step returns `none` exactly when the test returns
`none` for every new candidate with a count from 1 to
`sc.freeCount a m F P.candidate.counts s.cls s.length`. The wallet then keeps the proposal that it
had (`SearchContext.freeInputStep_of_none`). -/
theorem keptSearch_eq_none_iff (sc : SearchContext) (test : CandidateTest) (a : Attempt)
    (m : ChangeMode) (F : Nat) (P : Proposal) (s : ClassInputs) :
    sc.keptSearch test a m F P s = none ↔
      ∀ i, 1 ≤ i → i ≤ sc.freeCount a m F P.candidate.counts s.cls s.length →
        test ((s.take i).addNotes P.notes) ((s.take i).addOutputs P.attempt.outputs) = none := by
  rw [keptSearch, DownwardSearch.firstSome_eq_none_iff]

end SearchContext

end InputSelection
