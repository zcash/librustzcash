import InputSelection.FurtherTests
import InputSelection.DownwardSearch

/-!
# The free inputs of one value pool

After the search has a result, the wallet chooses the change mode of the unswept proposal. It then
adds free inputs. A free input is a dust note that the wallet spends in addition to the notes of the
result, where the mode fee with the spend is the mode fee without it. Its value goes to the change.
This module defines the work of the wallet for one value pool. The tests of a candidate with further
notes are in the module `FurtherTests`, and the procedure over the value pools is in the module
`FreeInputs`.

The wallet keeps fixed, for the whole procedure, the change mode `m` of the unswept proposal, the
mode fee `F` of `m` for the spend counts of the candidate of the result (the mode fee of the unswept
proposal), and the fee that the unswept proposal pays: the bound on the fee of every candidate with
free inputs. This module defines:

* the value pools in which the wallet looks for free inputs (`SearchContext.searchesFreeInputs`),
  their dust notes (`SearchContext.dustIn`), and the list of the free inputs of each value pool
  (`SearchContext.freeInputLists`): its dust notes, when the wallet looks for free inputs in it, and
  no note otherwise;
* the condition on the fee that a candidate with free inputs pays (`TransactionBalance.PaysAtMost`):
  at most the fee of the unswept proposal;
* whether the mode fee with a number of further spends in a value pool is the mode fee of the
  unswept proposal (`SearchContext.sameModeFee`), and the number `k` of further spends
  (`SearchContext.freeCount`): the greatest such count up to the number of dust notes;
* the search of one value pool (`SearchContext.keptSearch`) and its step
  (`SearchContext.freeInputStep`) on a proposal: the wallet goes through the counts from `k` down to
  1, and keeps the first new candidate that passes the tests and pays at most the fee of the
  unswept proposal.

The module holds these theorems:

* a value pool in which the wallet looks for free inputs has queries, under the guarantees
  (`SearchContext.queried_of_searchesFreeInputs`), and every note of a list of free inputs is a dust
  note of its value pool, worth more than 0 (`SearchContext.mem_freeInputLists`,
  `SearchContext.value_pos_of_mem_freeInputLists`);
* the counts of further spends with the mode fee of the unswept proposal are the counts from 0 to
  `k` (`SearchContext.sameModeFee_iff_le_freeCount`), `k` is at most the number of dust notes
  (`SearchContext.freeCount_le`), and `k` is 0 when the mode fee with one further spend is not the
  mode fee of the unswept proposal (`SearchContext.freeCount_eq_zero_of_sameModeFee_one`);
* in the step, the wallet keeps the greatest count from 1 to `k` whose new candidate passes the
  tests and pays at most the fee, and the proposal that it had when no count passes
  (`SearchContext.keptSearch_eq_some_iff`, `SearchContext.keptSearch_eq_none_iff`,
  `SearchContext.freeInputStep_of_some`, `SearchContext.freeInputStep_of_none`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- The condition on the fee that a candidate with free inputs pays. The argument `b` is the balance
of the candidate, and `fee` is the fee that the unswept proposal pays. The proposition is
`b.feePaid.val ≤ fee.val`: the transaction pays at most `fee`. -/
def TransactionBalance.PaysAtMost (b : TransactionBalance) (fee : Zatoshis) : Prop :=
  b.feePaid.val ≤ fee.val

/-- `TransactionBalance.PaysAtMost` is decidable. -/
instance (b : TransactionBalance) (fee : Zatoshis) : Decidable (b.PaysAtMost fee) :=
  inferInstanceAs (Decidable (b.feePaid.val ≤ fee.val))

namespace SearchContext

variable {sc : SearchContext}

/-! ## The value pools in which the wallet looks for free inputs -/

/-- Whether the wallet looks for free inputs in a value pool. The argument `sc` is the fixed
context, `a` is the attempt of the result, `m` is the change mode of the unswept proposal, and `x`
is the value pool. The result is `true` when three conditions hold:

* `x` is a source value pool of `a`, or `x` holds a payment, or the change of `m` goes to `x`;
* the spend policy permits `x`;
* the cap of `x` is at least 1.

A value pool whose bundle only the padding of the caller requires does not satisfy the first
condition. -/
def searchesFreeInputs (sc : SearchContext) (a : Attempt) (m : ChangeMode) (x : Pool) : Bool :=
  (a.sources x || decide (0 < sc.payouts.paymentCount x) ||
      decide (changePool m.destination = some x)) &&
    sc.permitted x && decide (1 ≤ sc.cap x)

/-- The wallet looks for free inputs in a value pool exactly when the three conditions hold. -/
theorem searchesFreeInputs_eq_true_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode)
    (x : Pool) :
    sc.searchesFreeInputs a m x = true ↔
      (a.sources x = true ∨ 0 < sc.payouts.paymentCount x ∨ changePool m.destination = some x) ∧
        sc.permitted x = true ∧ 1 ≤ sc.cap x := by
  rw [searchesFreeInputs, Bool.and_eq_true, Bool.and_eq_true, Bool.or_eq_true, Bool.or_eq_true,
    decide_eq_true_iff, decide_eq_true_iff, decide_eq_true_iff, or_assoc, and_assoc]

/-- A value pool in which the wallet looks for free inputs has queries. Let the fixed context have
the guarantees, let every source value pool of `a` be usable, and let rule V3 hold for a candidate
`c` and `m` in the rule context of `a`. Then every value pool in which the wallet looks for free
inputs is usable, permitted and has a cap of at least 1, so the wallet has its lists. -/
theorem queried_of_searchesFreeInputs (hg : sc.Guarantees) {a : Attempt} {m : ChangeMode}
    {c : Candidate}
    (hsrc : ∀ y, a.sources y = true → sc.usable y = true)
    (hv3 : RuleV3 (sc.attemptContext a) c m) {x : Pool} (h : sc.searchesFreeInputs a m x = true) :
    sc.queried x = true := by
  obtain ⟨hcases, hperm, hcap⟩ := (sc.searchesFreeInputs_eq_true_iff a m x).mp h
  have hrules := hg.rules a.kind
  have husable : sc.usable x = true := by
    rcases hcases with hs | hpay | hdest
    · exact hsrc x hs
    · exact hrules.paymentsUsable x hpay
    · obtain ⟨m', hm', hdest'⟩ := ruleV3_listed hv3 hdest
      obtain ⟨hu, _⟩ := hrules.receiveChangeUsable x
        (hrules.listedCanReceiveChange c.sources m' hm' x hdest')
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
def freeInputLists (sc : SearchContext) (lists : SearchLists) (a : Attempt) (m : ChangeMode)
    (x : Pool) : List Note :=
  if sc.searchesFreeInputs a m x then sc.dustIn lists a x else []

/-- In a value pool in which the wallet looks for free inputs, the list is the dust notes. -/
theorem freeInputLists_of_searches {lists : SearchLists} {a : Attempt} {m : ChangeMode} {x : Pool}
    (h : sc.searchesFreeInputs a m x = true) :
    sc.freeInputLists lists a m x = sc.dustIn lists a x :=
  ite_eq_left h

/-- In every other value pool, the list is empty. -/
theorem freeInputLists_of_not_searches {lists : SearchLists} {a : Attempt} {m : ChangeMode}
    {x : Pool} (h : sc.searchesFreeInputs a m x = false) : sc.freeInputLists lists a m x = [] :=
  ite_eq_right (by rw [h]; exact Bool.false_ne_true)

/-- A note of the list of the free inputs of a value pool is a dust note of that value pool, in
which the wallet looks for free inputs. -/
theorem mem_freeInputLists {lists : SearchLists} {a : Attempt} {m : ChangeMode} {x : Pool}
    {note : Note} (h : note ∈ sc.freeInputLists lists a m x) :
    sc.searchesFreeInputs a m x = true ∧ note ∈ sc.dustIn lists a x := by
  cases hs : sc.searchesFreeInputs a m x with
  | false =>
    rw [freeInputLists_of_not_searches hs] at h
    exact absurd h List.not_mem_nil
  | true =>
    rw [freeInputLists_of_searches hs] at h
    exact ⟨rfl, h⟩

/-- Every note of the list of the free inputs of a value pool is worth more than 0. -/
theorem value_pos_of_mem_freeInputLists {lists : SearchLists} {a : Attempt} {m : ChangeMode}
    {x : Pool} {note : Note} (h : note ∈ sc.freeInputLists lists a m x) : 0 < note.value :=
  SearchLists.value_pos_of_mem_dustNotes (mem_freeInputLists h).2

/-! ## The number of further spends with the mode fee of the unswept proposal -/

/-- Whether the mode fee with `j` further spends in a value pool is the mode fee of the unswept
proposal. The argument `sc` is the fixed context, `a` is the attempt of the result, `m` is the
change mode of the unswept proposal, `F` is the mode fee of `m` for the spend counts of the
candidate of the result, `counts` is the note counts of the notes that the wallet has kept, `p` is
the value pool, and `j` is the number of further spends. The result is `true` when the checked
mode fee of `m` for the spend counts `InputClass.ofPools (Pool.update counts p (counts p + j)) 0`
holds an amount with the value `F`: `counts` with `counts p + j` notes in `p`, and no input of any
other input class.
For a number of spends for which the fee rule returns an error, the result is `false`. -/
def sameModeFee (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat) (counts : NoteCounts)
    (p : Pool) (j : Nat) : Bool :=
  decide ((sc.layout.modeFeeUnder? sc.feeRule (sc.attemptContext a) m
    (InputClass.ofPools (Pool.update counts p (counts p + j)) 0)).map Zatoshis.val = some F)

/-- The mode fee with `j` further spends is the mode fee of the unswept proposal exactly when it is
`F` and `F` is at most `MAX_MONEY`. The spend counts in this statement are those of candidates of
notes: 0 in every input class without a value pool. -/
theorem sameModeFee_eq_true_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : NoteCounts) (p : Pool) (j : Nat) :
    sc.sameModeFee a m F counts p j = true ↔
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
          (InputClass.ofPools (Pool.update counts p (counts p + j)) 0) = F ∧ F ≤ MAX_MONEY := by
  rw [sameModeFee, decide_eq_true_iff, LayoutContext.modeFeeUnder?]
  by_cases hle : sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m
      (InputClass.ofPools (Pool.update counts p (counts p + j)) 0) ≤ MAX_MONEY
  · rw [Zatoshis.ofNat?_of_le hle, Option.map_some, Option.some.injEq]
    constructor
    · intro h
      exact ⟨h, by rw [← h]; exact hle⟩
    · intro ⟨h, _⟩
      exact h
  · rw [(Zatoshis.ofNat?_eq_none_iff _).mpr (Nat.lt_of_not_le hle), Option.map_none]
    constructor
    · intro h
      nomatch h
    · intro ⟨h, hF⟩
      rw [h] at hle
      exact absurd hF hle

/-- Fewer further spends. Let the mode fee with 0 further spends and with `j` further spends be the
mode fee of the unswept proposal. Then the mode fee with every number `i ≤ j` of further spends is
the mode fee of the unswept proposal. The proof uses that the mode fee of the model, a natural
number, does not fall when the counts grow, and that the fee rule returns an error exactly when the
mode fee exceeds `MAX_MONEY`; both hold for the two fee rules of the model. -/
theorem sameModeFee_of_le {a : Attempt} {m : ChangeMode} {F : Nat} {counts : NoteCounts} {p : Pool}
    (h0 : sc.sameModeFee a m F counts p 0 = true) {i j : Nat} (hij : i ≤ j)
    (hj : sc.sameModeFee a m F counts p j = true) : sc.sameModeFee a m F counts p i = true := by
  obtain ⟨hf0, hF⟩ := (sc.sameModeFee_eq_true_iff a m F counts p 0).mp h0
  obtain ⟨hfj, _⟩ := (sc.sameModeFee_eq_true_iff a m F counts p j).mp hj
  have hlo := LayoutContext.modeFeeUnder_le_of_counts_le
    (InputClass.ofPools_le_ofPools (NoteCounts.update_add_le_update_add counts p (Nat.zero_le i)))
    sc.layout sc.feeRule (sc.attemptContext a) m
  have hhi := LayoutContext.modeFeeUnder_le_of_counts_le
    (InputClass.ofPools_le_ofPools (NoteCounts.update_add_le_update_add counts p hij)) sc.layout
    sc.feeRule (sc.attemptContext a) m
  exact (sc.sameModeFee_eq_true_iff a m F counts p i).mpr ⟨by omega, hF⟩

/-- The mode fee with no further spend is the mode fee of the unswept proposal exactly when the mode
fee of `m` for `counts` is `F` and `F` is at most `MAX_MONEY`. The spend counts in this statement
are those of candidates of notes: 0 in every input class without a value pool. -/
theorem sameModeFee_zero_iff (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : NoteCounts) (p : Pool) :
    sc.sameModeFee a m F counts p 0 = true ↔
      sc.layout.modeFeeUnder sc.feeRule (sc.attemptContext a) m (InputClass.ofPools counts 0) = F ∧
        F ≤ MAX_MONEY := by
  rw [sameModeFee_eq_true_iff, Nat.add_zero, Pool.update_eq_self]

/-- The number `k` of further spends in a value pool. The argument `sc` is the fixed context, `a` is
the attempt of the result, `m` is the change mode of the unswept proposal, `F` is the mode fee of
`m` for the spend counts of the candidate of the result, `counts` is the note counts of the
notes that the wallet has kept, `p` is the value pool, and `n` is the number of dust notes of
`p`. The result is the greatest count `j` from 1 to `n` for which the mode fee with `j` further
spends in `p` is the mode fee of the unswept proposal (`SearchContext.sameModeFee`), and 0 when no
such count exists. -/
def freeCount (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat) (counts : NoteCounts)
    (p : Pool) (n : Nat) : Nat :=
  DownwardSearch.greatest (sc.sameModeFee a m F counts p) n

/-- The number `k` is at most the number of dust notes. -/
theorem freeCount_le (sc : SearchContext) (a : Attempt) (m : ChangeMode) (F : Nat)
    (counts : NoteCounts) (p : Pool) (n : Nat) : sc.freeCount a m F counts p n ≤ n :=
  DownwardSearch.greatest_le _ n

/-- The counts of further spends with the mode fee of the unswept proposal are the counts from 0 to
`k`. Let the mode fee with 0 further spends be the mode fee of the unswept proposal. Then, for every
count `j` up to `n`, the mode fee with `j` further spends is the mode fee of the unswept proposal
exactly when `j` is at most `sc.freeCount a m F counts p n`. -/
theorem sameModeFee_iff_le_freeCount {a : Attempt} {m : ChangeMode} {F : Nat} {counts : NoteCounts}
    {p : Pool} {n : Nat} (h0 : sc.sameModeFee a m F counts p 0 = true) {j : Nat} (hj : j ≤ n) :
    sc.sameModeFee a m F counts p j = true ↔ j ≤ sc.freeCount a m F counts p n :=
  DownwardSearch.eq_true_iff_le_greatest h0 (fun _ _ hij h => sameModeFee_of_le h0 hij h) hj

/-- With a positive number `k` of further spends, the mode fee is the mode fee of the unswept
proposal. -/
theorem sameModeFee_freeCount_of_pos {a : Attempt} {m : ChangeMode} {F : Nat}
    {counts : NoteCounts} {p : Pool} {n : Nat} (hpos : 0 < sc.freeCount a m F counts p n) :
    sc.sameModeFee a m F counts p (sc.freeCount a m F counts p n) = true :=
  DownwardSearch.greatest_spec_of_pos hpos

/-- With the number `k` of further spends, the mode fee is the mode fee of the unswept proposal,
when it is with 0 further spends. -/
theorem sameModeFee_freeCount {a : Attempt} {m : ChangeMode} {F : Nat} {counts : NoteCounts}
    {p : Pool} (h0 : sc.sameModeFee a m F counts p 0 = true) (n : Nat) :
    sc.sameModeFee a m F counts p (sc.freeCount a m F counts p n) = true :=
  DownwardSearch.greatest_spec h0 n

/-- The number `k` is 0 when the mode fee with one further spend is not the mode fee of the unswept
proposal. Let the mode fee with 0 further spends in `p` be the mode fee of the unswept proposal, and
let the mode fee with one further spend not be: the mode fee rises, or the fee rule returns an
error. Then `k` is
0. -/
theorem freeCount_eq_zero_of_sameModeFee_one {a : Attempt} {m : ChangeMode} {F : Nat}
    {counts : NoteCounts} {p : Pool} (h0 : sc.sameModeFee a m F counts p 0 = true)
    (h1 : sc.sameModeFee a m F counts p 1 = false) (n : Nat) :
    sc.freeCount a m F counts p n = 0 := by
  cases Nat.eq_zero_or_pos (sc.freeCount a m F counts p n) with
  | inl hz => exact hz
  | inr hpos =>
    have hk := sameModeFee_freeCount_of_pos hpos
    rw [sameModeFee_of_le h0 (Nat.succ_le_of_lt hpos) hk] at h1
    nomatch h1

/-! ## The step of one value pool -/

/-- The balance of the new candidate with the first `j` notes of the list of the free inputs of a
value pool, when the wallet keeps the candidate. The argument `sc` is the fixed context, `splits?`
is the optional lists with splits, `a` is the attempt of the result, `m` is the change mode of the
unswept proposal, `fee` is the fee that the unswept proposal pays, `notes` holds the notes of the
proposal that the wallet has kept, `p` is the value pool, `dust` is the list of the free inputs of
`p`, and `j` is the count. The result is the balance of
`sc.furtherBalance? splits? a m (Note.appendIn notes p (dust.take j))` when it pays at most `fee`
(`TransactionBalance.PaysAtMost`), and `none` otherwise. -/
def freeInputBalance? (sc : SearchContext)
    (splits? : Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt) (m : ChangeMode)
    (fee : Zatoshis) (notes : Pool → List Note) (p : Pool) (dust : List Note) (j : Nat) :
    Option TransactionBalance :=
  (sc.furtherBalance? splits? a m (Note.appendIn notes p (dust.take j))).filter
    fun b => decide (b.PaysAtMost fee)

/-- The search of one value pool. The argument `sc` is the fixed context, `lists` is the note lists
of the search, `splits?` is the optional lists with splits, `a` is the attempt of the result, `m`
is the change mode of the unswept proposal, `F` is the mode fee of `m` for the spend counts of the
candidate of the result, `fee` is the fee that the unswept proposal pays, `P` is the proposal that
the wallet has kept, and `p` is the value pool. The wallet goes through the counts `j` from `k` down
to 1, for `k = sc.freeCount a m F (NoteCounts.ofNotes P.notes) p n` and `n` the number of
notes of the list of the free inputs of `p`. The result is `some (j, b)` for the first count `j`
whose new candidate passes the tests and pays at most `fee` with the balance `b`
(`SearchContext.freeInputBalance?`), and `none` when no count passes. -/
def keptSearch (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt) (m : ChangeMode)
    (F : Nat) (fee : Zatoshis) (P : Proposal) (p : Pool) : Option (Nat × TransactionBalance) :=
  DownwardSearch.firstSome
    (sc.freeInputBalance? splits? a m fee P.notes p (sc.freeInputLists lists a m p))
    (sc.freeCount a m F (NoteCounts.ofNotes P.notes) p
      (sc.freeInputLists lists a m p).length)

/-- The step of one value pool. The arguments are those of `SearchContext.keptSearch`. When the
search of the value pool returns `some (j, b)`, the result is the proposal of the notes of `P` with
the first `j` notes of the list of the free inputs of `p` after the notes of `p`, the change mode
`m` and the balance `b` (`Proposal.withNotes`). When the search returns `none`, the result is
`P`. -/
def freeInputStep (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt) (m : ChangeMode)
    (F : Nat) (fee : Zatoshis) (P : Proposal) (p : Pool) : Proposal :=
  match sc.keptSearch lists splits? a m F fee P p with
  | some (j, b) =>
    Proposal.withNotes a (Note.appendIn P.notes p ((sc.freeInputLists lists a m p).take j)) m b
  | none => P

variable {lists : SearchLists} {splits? : Option (AttemptKind → PoolSet → List ChangeMode)}
  {a : Attempt} {m : ChangeMode} {F : Nat} {fee : Zatoshis} {P : Proposal} {p : Pool}

/-- The step when the search returns `some (j, b)`. -/
theorem freeInputStep_of_some {j : Nat} {b : TransactionBalance}
    (h : sc.keptSearch lists splits? a m F fee P p = some (j, b)) :
    sc.freeInputStep lists splits? a m F fee P p =
      Proposal.withNotes a (Note.appendIn P.notes p ((sc.freeInputLists lists a m p).take j)) m
        b := by
  rw [freeInputStep, h]

/-- The step when the search returns `none`. -/
theorem freeInputStep_of_none (h : sc.keptSearch lists splits? a m F fee P p = none) :
    sc.freeInputStep lists splits? a m F fee P p = P := by
  rw [freeInputStep, h]

/-- After the step of a value pool `p`, every other value pool `y` has the notes that it had before
the step. -/
theorem freeInputStep_notes_of_ne {y : Pool} (hy : y ≠ p) (sc : SearchContext)
    (lists : SearchLists) (splits? : Option (AttemptKind → PoolSet → List ChangeMode))
    (a : Attempt) (m : ChangeMode) (F : Nat) (fee : Zatoshis) (P : Proposal) :
    (sc.freeInputStep lists splits? a m F fee P p).notes y = P.notes y := by
  cases hs : sc.keptSearch lists splits? a m F fee P p with
  | none => rw [freeInputStep_of_none hs]
  | some r =>
    obtain ⟨j, b⟩ := r
    rw [freeInputStep_of_some hs]
    exact Note.appendIn_of_ne hy _ _

/-- The wallet keeps the greatest passing count of one value pool. The search of the value pool
returns `some (j, b)` exactly when `j` is a count from 1 to `k`, the new candidate with the first
`j` notes of the list of the free inputs passes the tests with the balance `b`, `b` pays at most
`fee`, and no new candidate with a count from `j + 1` to `k` passes the tests and pays at most
`fee`. Here `k` is `sc.freeCount a m F (NoteCounts.ofNotes P.notes) p n` for the number `n` of
notes of the list of the free inputs of `p`. -/
theorem keptSearch_eq_some_iff (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt) (m : ChangeMode)
    (F : Nat) (fee : Zatoshis) (P : Proposal) (p : Pool) (j : Nat) (b : TransactionBalance) :
    sc.keptSearch lists splits? a m F fee P p = some (j, b) ↔
      1 ≤ j ∧
        j ≤ sc.freeCount a m F (NoteCounts.ofNotes P.notes) p
          (sc.freeInputLists lists a m p).length ∧
        (sc.PassesFurtherTests splits? a m
          (Note.appendIn P.notes p ((sc.freeInputLists lists a m p).take j)) b ∧ b.PaysAtMost fee) ∧
        ∀ i, j < i →
          i ≤ sc.freeCount a m F (NoteCounts.ofNotes P.notes) p
            (sc.freeInputLists lists a m p).length →
          sc.freeInputBalance? splits? a m fee P.notes p (sc.freeInputLists lists a m p) i =
            none := by
  rw [keptSearch, DownwardSearch.firstSome_eq_some_iff, freeInputBalance?,
    Option.filter_eq_some_iff, furtherBalance?_eq_some_iff, decide_eq_true_iff]

/-- No count passes. The search of the value pool returns `none` exactly when no new candidate with
a count from 1 to `k` passes the tests and pays at most the fee, for the number `k` of
`SearchContext.keptSearch_eq_some_iff`. The wallet then keeps the proposal that it had
(`SearchContext.freeInputStep_of_none`). -/
theorem keptSearch_eq_none_iff (sc : SearchContext) (lists : SearchLists)
    (splits? : Option (AttemptKind → PoolSet → List ChangeMode)) (a : Attempt) (m : ChangeMode)
    (F : Nat) (fee : Zatoshis) (P : Proposal) (p : Pool) :
    sc.keptSearch lists splits? a m F fee P p = none ↔
      ∀ i, 1 ≤ i →
        i ≤ sc.freeCount a m F (NoteCounts.ofNotes P.notes) p
          (sc.freeInputLists lists a m p).length →
        sc.freeInputBalance? splits? a m fee P.notes p (sc.freeInputLists lists a m p) i =
          none := by
  rw [keptSearch, DownwardSearch.firstSome_eq_none_iff]

end SearchContext

end InputSelection
