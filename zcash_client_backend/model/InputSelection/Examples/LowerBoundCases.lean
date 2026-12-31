import InputSelection.LowerBoundFacts
import InputSelection.Examples.Fixtures
import InputSelection.Examples.TransparentFixtures

/-!
# Examples for lower-bound modes and candidates with more value

Candidates with more value in a context with the closure states from NU8 and a fee rule; form 2 with
more value in the only source value pool, and form 3 with more value in another source value pool,
in contexts in which the account can receive change only in Orchard; form 2 for one note in Orchard
(`LowerBoundMode.sumClassesExcept_totals_eq_zero`); one counterexample for each hypothesis of
`sufficient_of_totals_le`, among them the lower-bound mode, each of the two conditions of
`Candidate.TotalsLe`, and the same input totals in every input class without a value pool, with more
value in a transparent input class; one more note in a source value pool under the ZIP 317 rule and
under a fixed rule, also a note worth exactly the floor; one counterexample each for the fee rule
and for the range in `sufficient_of_addNote`; one more note in a mode that is not a lower-bound
mode; and an admissible candidate that is not admissible with more value.

The context `orchardSourceContext` does not have the guarantees (`RuleContext.Guarantees`): it lists
change in Orchard, in the first stage of closure, also beside another source class. No change
strategy of the model has such a list. The examples with change in Orchard beside an input of
another input class use this context: those of form 3, of more value in a transparent input class,
and of a mode that is not a lower-bound mode.

With the closure states from NU8, Sapling and Orchard are in the first stage of closure,
and Ironwood is open. The root module `InputSelection` and the model modules import no
example module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.LowerBoundCases

open InputSelection
open InputSelection.Examples.Fixtures
  (nu8Context nu8MemoContext orchardChangeContext orchardSourceContext oneNote twoNotes ironwoodOne
    orchardOne fee5000Context ironwoodCandidate nu8Layout countsOf)
open InputSelection.Examples.TransparentFixtures (p2pkh)

/-! ## More value under a fee rule -/

/-- In `fee5000Context`, two Ironwood notes worth 60,000 pay the payment of 40,000 and the
mode fee of 10,000, with the surplus 10,000. The candidate is sufficient in one change
output in Ironwood, which is a lower-bound mode, because Ironwood is open. Two Ironwood
notes worth 90,000 have the surplus 40,000 and are sufficient too. -/
example :
    LowerBoundMode fee5000Context (ironwoodCandidate 2 60_000) ironwoodOne ∧
      fee5000Context.surplus (ironwoodCandidate 2 60_000) ironwoodOne = 10_000 ∧
      Sufficient fee5000Context (ironwoodCandidate 2 60_000) ironwoodOne ∧
      fee5000Context.surplus (ironwoodCandidate 2 90_000) ironwoodOne = 40_000 ∧
      Sufficient fee5000Context (ironwoodCandidate 2 90_000) ironwoodOne := by
  decide

/-- The same two candidates. The second candidate is sufficient by
`sufficient_of_totals_le`. -/
example : Sufficient fee5000Context (ironwoodCandidate 2 90_000) ironwoodOne :=
  sufficient_of_totals_le (c := ironwoodCandidate 2 60_000) (by decide) (by decide)
    ⟨rfl, by decide⟩ (by decide) (by decide) (by decide) (by decide)

/-- The same two candidates have the same spend counts. So the layout of the second
candidate is within the limits exactly when the layout of the first candidate is within the
limits. -/
example (limits : Limits) :
    limits.WithinLimits nu8Layout (nu8Layout.layout fee5000Context ironwoodOne
        (ironwoodCandidate 2 90_000).counts) ↔
      limits.WithinLimits nu8Layout (nu8Layout.layout fee5000Context ironwoodOne
        (ironwoodCandidate 2 60_000).counts) := by
  obtain ⟨_, hlimits⟩ := sufficient_and_withinLimits_iff_of_totals_le (ctx := fee5000Context)
    (m := ironwoodOne) (c := ironwoodCandidate 2 60_000) (c' := ironwoodCandidate 2 90_000)
    (by decide) (by decide) ⟨rfl, by decide⟩ (by decide) (by decide) (by decide) (by decide)
    limits
    nu8Layout
  exact hlimits

/-! ## Change only in a value pool in the first stage of closure -/

/-- Form 2 with more value in the only source value pool. In `orchardChangeContext`, the
account can receive change only in Orchard, which is in the first stage of closure. One
note of 60,000 in Orchard has the surplus 10,000. One change output in Orchard is a
lower-bound mode for it, because Orchard is the only source value pool. With one note of
90,000 in Orchard, the candidate stays sufficient. -/
example :
    orchardChangeContext.Guarantees ∧
      LowerBoundMode orchardChangeContext (oneNote .orchard 60_000) orchardOne ∧
      Sufficient orchardChangeContext (oneNote .orchard 60_000) orchardOne ∧
      Sufficient orchardChangeContext (oneNote .orchard 90_000) orchardOne := by
  decide

/-- The same two candidates. The second candidate is sufficient by
`sufficient_of_totals_le`. -/
example : Sufficient orchardChangeContext (oneNote .orchard 90_000) orchardOne :=
  sufficient_of_totals_le (c := oneNote .orchard 60_000) (by decide) (by decide)
    ⟨rfl, by decide⟩ (by decide) (by decide) (by decide) (by decide)

/-- Form 2 for one note of 60,000 in Orchard. The candidate is a candidate of notes
(`Candidate.NotesOnly`), and one change output in Orchard is a lower-bound mode for it. So the input
totals of the input classes other than the notes of Orchard sum to 0, by
`LowerBoundMode.sumClassesExcept_totals_eq_zero`. -/
example : sumClassesExcept (oneNote .orchard 60_000).totals (.notes .orchard) = 0 :=
  LowerBoundMode.sumClassesExcept_totals_eq_zero (ctx := orchardChangeContext) (m := orchardOne)
    (by decide) (by decide) (by decide) rfl rfl

/-- Form 3 with more value in another source value pool, in `orchardSourceContext`, a context
without the guarantees that lists change in Orchard also beside another source class. A note of
50,000 in Orchard and a note of 5,000 in Ironwood have the surplus 5,000, and the candidate is
sufficient. One change output in Orchard is not a lower-bound mode for it, because Ironwood is
another source value pool. With 60,000 in Ironwood instead of 5,000, the input total of Ironwood is
not less than 50,000, the value that leaves the transaction apart from the payments in Orchard, and
the candidate is not sufficient. -/
example :
    let c := twoNotes .orchard 50_000 .ironwood 5_000
    let c' := twoNotes .orchard 50_000 .ironwood 60_000
    ¬ LowerBoundMode orchardSourceContext c orchardOne ∧
      Sufficient orchardSourceContext c orchardOne ∧
      ¬ Sufficient orchardSourceContext c' orchardOne := by
  decide

/-- The restriction to lower-bound modes is needed. Without the hypothesis that `m` is a
lower-bound mode for `c`, the statement of `sufficient_of_totals_le` is false: the two
candidates of the example above satisfy every other hypothesis. -/
example :
    ¬ ∀ (ctx : RuleContext) (c c' : Candidate) (m : ChangeMode),
      c.CountsAgree → c.TotalsLe c' → c'.CountsAgree →
      (∀ k, k.pool? = none → c'.totals k = c.totals k) →
      sumClasses c'.totals ≤ MAX_MONEY → Sufficient ctx c m → Sufficient ctx c' m := by
  intro h
  have hsuff := h orchardSourceContext (twoNotes .orchard 50_000 .ironwood 5_000)
    (twoNotes .orchard 50_000 .ironwood 60_000) orchardOne (by decide) ⟨rfl, by decide⟩
    (by decide) (by decide) (by decide) (by decide)
  exact absurd hsuff (by decide)

/-! ## Each hypothesis of `sufficient_of_totals_le` is needed -/

/-- The sum of the input totals of the second candidate must be at most `MAX_MONEY`. In
`nu8Context`, a note of 10 in Sapling and a note of `MAX_MONEY - 10` in Ironwood are
sufficient, with the sum `MAX_MONEY`. With a note of 20 in Sapling, the sum exceeds
`MAX_MONEY`, and the candidate is not sufficient. Every other hypothesis of
`sufficient_of_totals_le` holds. -/
example :
    ¬ ∀ (ctx : RuleContext) (c c' : Candidate) (m : ChangeMode),
      c.CountsAgree → LowerBoundMode ctx c m → c.TotalsLe c' → c'.CountsAgree →
      (∀ k, k.pool? = none → c'.totals k = c.totals k) →
      Sufficient ctx c m → Sufficient ctx c' m := by
  intro h
  have hsuff := h nu8Context (twoNotes .sapling 10 .ironwood (MAX_MONEY - 10))
    (twoNotes .sapling 20 .ironwood (MAX_MONEY - 10)) ironwoodOne (by decide) (by decide)
    ⟨rfl, by decide⟩ (by decide) (by decide) (by decide)
  exact absurd hsuff.admissible.inRange (by decide)

/-- One note of 60,000 in Orchard, with the spend counts of the candidate
`oneNote .orchard 60_000` and a positive input total also in Ironwood, which is not a
source value pool. -/
def orchardCountsWithIronwoodTotal : Candidate :=
  { counts := (oneNote .orchard 60_000).counts
    totals := countsOf 0 60_000 60_000 }

/-- The spend counts and the input totals of the second candidate must agree. In
`orchardChangeContext`, one note of 60,000 in Orchard is sufficient. The candidate
`orchardCountsWithIronwoodTotal` has the same spend counts, and also the input total 60,000
in Ironwood, which is not a source value pool. That input total is not less than 50,000,
the value that leaves the transaction apart from the payments in Orchard, so rule V2 fails
for Orchard. Every other hypothesis of `sufficient_of_totals_le` holds. -/
example :
    ¬ ∀ (ctx : RuleContext) (c c' : Candidate) (m : ChangeMode),
      c.CountsAgree → LowerBoundMode ctx c m → c.TotalsLe c' →
      (∀ k, k.pool? = none → c'.totals k = c.totals k) →
      sumClasses c'.totals ≤ MAX_MONEY → Sufficient ctx c m → Sufficient ctx c' m := by
  intro h
  have hsuff := h orchardChangeContext (oneNote .orchard 60_000) orchardCountsWithIronwoodTotal
    orchardOne (by decide) (by decide) ⟨rfl, by decide⟩ (by decide) (by decide) (by decide)
  exact absurd hsuff (by decide)

/-- One note worth `v` in Orchard and one transparent input worth `w` in the legacy class
`p2pkh`. -/
def orchardAndLegacy (v w : Nat) : Candidate :=
  { counts := fun k => if k = .notes .orchard ∨ k = .transparent p2pkh then 1 else 0
    totals := fun k =>
      if k = .notes .orchard then v else if k = .transparent p2pkh then w else 0 }

/-- In every input class without a value pool, the second candidate must have the input totals of
the first. In `orchardSourceContext`, the change goes to Orchard, which is in the first stage of
closure. One note of 60,000 in Orchard with a transparent input of 40,000 is sufficient: the
transparent input total 40,000 is less than 50,000, the payment of 40,000 in Ironwood plus the mode
fee 10,000. With a transparent input of 50,000 in the same class, the spend counts are the same and
no input total is less, and rule V2 fails for Orchard. Every other hypothesis of
`sufficient_of_totals_le` holds. The layout holds the number of inputs of each transparent input
class. Under a ZIP 317 rule, the wallet computes the mode fee `LayoutContext.modeFeeUnder` from the
layout, these numbers included; under the fixed rule, the mode fee is one constant. In its search,
the wallet builds candidates of notes and of the outputs of a set of transparent outputs. For a
request without a transparent source class, the spend count and the input total are 0 at every
transparent input class. `orchardSourceContext.modeFee` is the constant 10,000, so the
counterexample does not depend on the layout. -/
example :
    ¬ ∀ (ctx : RuleContext) (c c' : Candidate) (m : ChangeMode),
      c.CountsAgree → LowerBoundMode ctx c m → c.TotalsLe c' → c'.CountsAgree →
      sumClasses c'.totals ≤ MAX_MONEY → Sufficient ctx c m → Sufficient ctx c' m := by
  intro h
  have hsuff := h orchardSourceContext (orchardAndLegacy 60_000 40_000)
    (orchardAndLegacy 60_000 50_000) orchardOne (by decide) (by decide) ⟨rfl, by decide⟩
    (by decide) (by decide) (by decide)
  exact absurd hsuff.admissible.v2 (by decide)

/-- The two candidates must have the same spend counts. In `fee5000Context`, two Ironwood
notes worth 60,000 are sufficient. Five Ironwood notes worth 62,000 have larger input
totals, but the mode fee for five spends is 25,000, and rule V0 fails. Every other
hypothesis of `sufficient_of_totals_le` holds. -/
example :
    ¬ ∀ (ctx : RuleContext) (c c' : Candidate) (m : ChangeMode),
      c.CountsAgree → LowerBoundMode ctx c m → (∀ k, c.totals k ≤ c'.totals k) →
      c'.CountsAgree → (∀ k, k.pool? = none → c'.totals k = c.totals k) →
      sumClasses c'.totals ≤ MAX_MONEY →
      Sufficient ctx c m → Sufficient ctx c' m := by
  intro h
  have hsuff := h fee5000Context (ironwoodCandidate 2 60_000) (ironwoodCandidate 5 62_000)
    ironwoodOne (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
    (by decide)
  exact absurd hsuff.admissible.v0 (by decide)

/-- Each input total of the second candidate must be at least the input total of the first
candidate in the same value pool. In `fee5000Context`, two Ironwood notes worth 60,000 are
sufficient. Two Ironwood notes worth 49,000 have the same spend counts, and the same mode
fee 10,000, but 49,000 is less than the payment of 40,000 plus the mode fee, and rule V0
fails. Every other hypothesis of `sufficient_of_totals_le` holds. -/
example :
    ¬ ∀ (ctx : RuleContext) (c c' : Candidate) (m : ChangeMode),
      c.CountsAgree → LowerBoundMode ctx c m → c.counts = c'.counts → c'.CountsAgree →
      (∀ k, k.pool? = none → c'.totals k = c.totals k) →
      sumClasses c'.totals ≤ MAX_MONEY → Sufficient ctx c m → Sufficient ctx c' m := by
  intro h
  have hsuff := h fee5000Context (ironwoodCandidate 2 60_000) (ironwoodCandidate 2 49_000)
    ironwoodOne (by decide) (by decide) rfl (by decide) (by decide) (by decide) (by decide)
  exact absurd hsuff.admissible.v0 (by decide)

/-- The context `orchardChangeContext` with no payouts, the mode fee 0 for every change mode
and all spend counts, the dust action `allowDustChange`, and a change memo. -/
def emptyOrchardMemoContext : RuleContext :=
  (({ orchardChangeContext with
      payouts :=
        { payments := fun _ => [], transparentPayments := [], ephemeralOutput := none,
          zip233Amount := 0 }
      modeFee := fun _ _ => 0 }).withDustAction .allowDustChange).withMemo true

/-- One spend in Orchard with the input total 0: a note of the value 0 in Orchard. -/
def zeroOrchardNote : Candidate :=
  { counts := (oneNote .orchard 0).counts, totals := fun _ => 0 }

/-- The spend counts and the input totals of the first candidate must agree. In
`emptyOrchardMemoContext`, the candidate `zeroOrchardNote` has the surplus 0, and its change
output in Orchard is worth 0, so rule V2 holds for Orchard and the candidate is sufficient.
A note of 1,000 in Orchard has the surplus 1,000, and its change output in Orchard is not
worth less than the input total 1,000 of Orchard, so rule V2 fails. Every other hypothesis
of `sufficient_of_totals_le` holds. -/
example :
    ¬ ∀ (ctx : RuleContext) (c c' : Candidate) (m : ChangeMode),
      LowerBoundMode ctx c m → c.TotalsLe c' → c'.CountsAgree →
      (∀ k, k.pool? = none → c'.totals k = c.totals k) →
      sumClasses c'.totals ≤ MAX_MONEY → Sufficient ctx c m → Sufficient ctx c' m := by
  intro h
  have hsuff := h emptyOrchardMemoContext zeroOrchardNote (oneNote .orchard 1_000) orchardOne
    (by decide) ⟨rfl, by decide⟩ (by decide) (by decide) (by decide) (by decide)
  exact absurd hsuff.admissible.v2 (by decide)

/-! ## One more note in a source value pool -/

/-- In `fee5000Context`, the candidate with three Ironwood notes worth 66,000 is the
candidate with two Ironwood notes worth 60,000 and one more note worth 6,000, more than the
floor 5,000. The mode fee grows from 10,000 to 15,000, the surplus from 10,000 to 11,000,
and both candidates are sufficient. -/
example :
    fee5000Context.surplus (ironwoodCandidate 2 60_000) ironwoodOne = 10_000 ∧
      fee5000Context.surplus (ironwoodCandidate 3 66_000) ironwoodOne = 11_000 ∧
      Sufficient fee5000Context (ironwoodCandidate 3 66_000) ironwoodOne := by
  decide

/-- The spend counts of `ironwoodCandidate (n + 1) total` are those of
`ironwoodCandidate n total'` with one more Ironwood spend. -/
theorem ironwoodCandidate_counts_succ (n total total' : Nat) :
    (ironwoodCandidate (n + 1) total).counts =
      (ironwoodCandidate n total').counts.addOne (.notes .ironwood) := by
  funext k
  cases k with
  | notes p => cases p <;> rfl
  | transparent _ => rfl

/-- `ironwoodCandidate n total` and `ironwoodCandidate n' total'` have the same input total
0 in every input class other than the notes of Ironwood. -/
theorem ironwoodCandidate_totals_of_ne (n n' total total' : Nat) :
    ∀ k, k ≠ .notes .ironwood →
      (ironwoodCandidate n total).totals k = (ironwoodCandidate n' total').totals k := by
  intro k hk
  cases k with
  | transparent _ => rfl
  | notes y =>
    cases y
    · rfl
    · rfl
    · exact absurd rfl hk

/-- `ironwoodCandidate (n + 1) (total + v)` is `ironwoodCandidate n total` with one more
Ironwood note worth `v`. -/
theorem ironwoodCandidate_addsNote (n total v : Nat) :
    (ironwoodCandidate n total).AddsInput (ironwoodCandidate (n + 1) (total + v))
    (.notes .ironwood) v :=
  ⟨ironwoodCandidate_counts_succ n (total + v) total, rfl,
    ironwoodCandidate_totals_of_ne (n + 1) n (total + v) total⟩

/-- The same candidates. The larger candidate is sufficient by `sufficient_of_addNote`. -/
example : Sufficient fee5000Context (ironwoodCandidate 3 66_000) ironwoodOne :=
  sufficient_of_addNote (nu8Context.withModeFee_hasModeFee nu8Layout (.standard 5_000
      .standardBeforeNU8))
    (by decide) (by decide) (ironwoodCandidate_addsNote 2 60_000 6_000) (by decide) (by decide)
    (by decide) (by decide)

/-- A note worth exactly the floor. With one more Ironwood note worth 5,000, the mode fee
grows by 5,000, and the surplus stays 10,000. The larger candidate is sufficient by
`sufficient_of_addNote`, whose hypothesis on the value of the note is `rule.floor ≤ v`. -/
example : Sufficient fee5000Context (ironwoodCandidate 3 65_000) ironwoodOne :=
  sufficient_of_addNote (nu8Context.withModeFee_hasModeFee nu8Layout (.standard 5_000
      .standardBeforeNU8))
    (by decide) (by decide) (ironwoodCandidate_addsNote 2 60_000 5_000) (by decide) (by decide)
    (by decide) (by decide)

/-- The context `nu8Context` with the mode fee under the fixed rule with the fee 10,000. -/
def fixedContext : RuleContext := nu8Context.withModeFee nu8Layout (.fixed 10_000)

/-- Under the fixed rule, the floor is 0. One Ironwood note worth 60,000 has the surplus
10,000. With one more Ironwood note worth 1, the mode fee stays 10,000, and the larger
candidate is sufficient. -/
example :
    (FeeRule.fixed 10_000).floor = 0 ∧
      fixedContext.surplus (ironwoodCandidate 1 60_000) ironwoodOne = 10_000 ∧
      fixedContext.surplus (ironwoodCandidate 2 60_001) ironwoodOne = 10_001 ∧
      Sufficient fixedContext (ironwoodCandidate 2 60_001) ironwoodOne := by
  decide

/-- The same candidates, by `sufficient_of_addNote`. -/
example : Sufficient fixedContext (ironwoodCandidate 2 60_001) ironwoodOne :=
  sufficient_of_addNote (nu8Context.withModeFee_hasModeFee nu8Layout (.fixed 10_000))
    (by decide) (by decide) (ironwoodCandidate_addsNote 1 60_000 1) (by decide) (by decide)
    (by decide) (by decide)

/-- The context `nu8Context` with a mode fee that comes from no fee rule: 10,000 for at most
two Ironwood spends, and 1,000,000 for more. -/
def jumpFeeContext : RuleContext :=
  { nu8Context with
    modeFee := fun _ counts => if counts (.notes .ironwood) ≤ 2 then 10_000 else 1_000_000 }

/-- The mode fee must come from a fee rule. In `jumpFeeContext`, two Ironwood notes worth
60,000 are sufficient. With one more Ironwood note worth 6,000, the mode fee is 1,000,000,
and rule V0 fails. Every hypothesis of `sufficient_of_addNote` other than
`ctx.HasModeFee lctx rule` holds, with the fixed rule with the fee 10,000 and the floor 0
as `rule`. -/
example :
    ¬ ∀ (ctx : RuleContext) (rule : FeeRule) (c c' : Candidate) (m : ChangeMode) (x : Pool)
      (v : Nat),
      c.CountsAgree → LowerBoundMode ctx c m → c.AddsInput c' (.notes x) v →
      0 < c.counts (.notes x) → rule.floor ≤ v → sumClasses c'.totals ≤ MAX_MONEY →
      Sufficient ctx c m → Sufficient ctx c' m := by
  intro h
  have hsuff := h jumpFeeContext (.fixed 10_000) (ironwoodCandidate 2 60_000)
    (ironwoodCandidate 3 66_000) ironwoodOne .ironwood 6_000 (by decide) (by decide)
    (ironwoodCandidate_addsNote 2 60_000 6_000) (by decide) (by decide) (by decide)
    (by decide)
  exact absurd hsuff.admissible.v0 (by decide)

/-- The sum of the input totals of the larger candidate must be at most `MAX_MONEY`. In
`fee5000Context`, two Ironwood notes worth `MAX_MONEY` are sufficient. With one more
Ironwood note worth 6,000, the sum exceeds `MAX_MONEY`. Every other hypothesis of
`sufficient_of_addNote` holds. -/
example :
    ¬ ∀ (ctx : RuleContext) (lctx : LayoutContext) (rule : FeeRule) (c c' : Candidate)
      (m : ChangeMode) (x : Pool) (v : Nat),
      ctx.HasModeFee lctx rule → c.CountsAgree → LowerBoundMode ctx c m →
      c.AddsInput c' (.notes x) v → 0 < c.counts (.notes x) → rule.floor ≤ v → Sufficient ctx c m →
      Sufficient ctx c' m := by
  intro h
  have hsuff := h fee5000Context nu8Layout (.standard 5_000 .standardBeforeNU8) (ironwoodCandidate 2
      MAX_MONEY)
    (ironwoodCandidate 3 (MAX_MONEY + 6_000)) ironwoodOne .ironwood 6_000
    (nu8Context.withModeFee_hasModeFee nu8Layout (.standard 5_000 .standardBeforeNU8)) (by decide)
        (by decide)
    (ironwoodCandidate_addsNote 2 MAX_MONEY 6_000) (by decide) (by decide) (by decide)
  exact absurd hsuff.admissible.inRange (by decide)

/-! ## One more note in a mode that is not a lower-bound mode -/

/-- The context `orchardSourceContext` with the mode fee under the fixed rule with the fee 10,000.
-/
def orchardFixedContext : RuleContext :=
  orchardSourceContext.withModeFee nu8Layout (.fixed 10_000)

/-- A note of 50,000 in Orchard and a note of 5,000 in Ironwood. -/
def orchardAndIronwood : Candidate :=
  { counts := countsOf 0 1 1, totals := countsOf 0 50_000 5_000 }

/-- `orchardAndIronwood` with one more note of 50,000 in Ironwood. -/
def moreIronwood : Candidate :=
  { counts := countsOf 0 1 2, totals := countsOf 0 50_000 55_000 }

/-- `orchardAndIronwood` with one more note of 50,000 in Orchard. -/
def moreOrchard : Candidate :=
  { counts := countsOf 0 2 1, totals := countsOf 0 100_000 5_000 }

/-- In `orchardFixedContext`, one change output in Orchard is not a lower-bound mode for
`orchardAndIronwood`, which is sufficient. With one more note in Ironwood, the input total
55,000 of Ironwood is not less than 50,000, and the candidate is not sufficient. With one
more note in Orchard, the value pool of the change, the candidate stays sufficient. -/
example :
    ¬ LowerBoundMode orchardFixedContext orchardAndIronwood orchardOne ∧
      Sufficient orchardFixedContext orchardAndIronwood orchardOne ∧
      ¬ Sufficient orchardFixedContext moreIronwood orchardOne ∧
      Sufficient orchardFixedContext moreOrchard orchardOne := by
  decide

/-- The same candidates. With the note in Orchard, the larger candidate is sufficient by
`sufficient_of_addNote_of_changePool`. -/
example : Sufficient orchardFixedContext moreOrchard orchardOne :=
  sufficient_of_addNote_of_changePool (c := orchardAndIronwood) (x := .orchard) (v := 50_000)
    (orchardSourceContext.withModeFee_hasModeFee nu8Layout (.fixed 10_000)) (by decide)
    ⟨by decide, rfl, by decide⟩
    (by decide) (by decide) (by decide) (by decide) (by decide)

/-! ## Admissible candidates with more value -/

/-- An admissible candidate does not stay admissible with more value in general. In
`nu8MemoContext`, the request has a change memo, the dust action is `reject` and the policy dust
threshold is 5,000. One Ironwood note of 50,000 has the surplus 0 and is admissible. One Ironwood
note of 52,000 has the surplus 2,000, which is positive and less than the policy dust threshold, and
is not admissible. -/
example :
    nu8MemoContext.surplus (oneNote .ironwood 50_000) ironwoodOne = 0 ∧
      Admissible nu8MemoContext (oneNote .ironwood 50_000) ironwoodOne ∧
      nu8MemoContext.surplus (oneNote .ironwood 52_000) ironwoodOne = 2_000 ∧
      ¬ Admissible nu8MemoContext (oneNote .ironwood 52_000) ironwoodOne := by
  decide

/-- The statement of `sufficient_of_totals_le` with "admissible" in place of "sufficient" is
false. The two candidates of the example above satisfy every hypothesis. -/
example :
    ¬ ∀ (ctx : RuleContext) (c c' : Candidate) (m : ChangeMode),
      c.CountsAgree → LowerBoundMode ctx c m → c.TotalsLe c' → c'.CountsAgree →
      (∀ k, k.pool? = none → c'.totals k = c.totals k) →
      sumClasses c'.totals ≤ MAX_MONEY → Admissible ctx c m → Admissible ctx c' m := by
  intro h
  have hadm := h nu8MemoContext (oneNote .ironwood 50_000) (oneNote .ironwood 52_000) ironwoodOne
    (by decide) (by decide) ⟨rfl, by decide⟩ (by decide) (by decide) (by decide) (by decide)
  exact absurd hadm (by decide)

/-- Under `allowDustChange` with a change memo, the change threshold of one change output is 0, and
the larger candidate is admissible by `admissible_of_totals_le`. -/
example :
    Admissible (nu8MemoContext.withDustAction .allowDustChange) (oneNote .ironwood 52_000)
      ironwoodOne :=
  admissible_of_totals_le (c := oneNote .ironwood 50_000) (by decide) (by decide)
    ⟨rfl, by decide⟩ (by decide) (by decide) (by decide) (Or.inl (by decide)) (by decide)

/-- Without a change memo, the larger candidate is admissible under every dust action, by
`admissible_of_totals_le`, also where the change threshold is positive. In `nu8Context`, under
`reject` with the policy dust threshold 5,000, one Ironwood note of 55,000 has the surplus 5,000 and
is admissible, and so is one Ironwood note of 60,000. -/
example :
    Admissible nu8Context (oneNote .ironwood 60_000) ironwoodOne :=
  admissible_of_totals_le (c := oneNote .ironwood 55_000) (by decide) (by decide)
    ⟨rfl, by decide⟩ (by decide) (by decide) (by decide) (Or.inr (Or.inr rfl)) (by decide)

end InputSelection.Examples.LowerBoundCases
