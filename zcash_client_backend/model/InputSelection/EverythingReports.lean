import InputSelection.InputClass

/-!
# The reports of storage for a request for everything

For an all-funds request that asks for every input, storage reports the unspent inputs that the
request cannot spend, from the view of the wallet of which it returns the lists. This module defines
the four reports (`EverythingReports`):

* the inputs at the receivers of the request that qualify in no lock class of the policy, for each
  named input class, such as a locked note or an immature coinbase output, without the outputs at
  ephemeral receivers when the request names all receivers of the account;
* for a request that names all receivers of the account, unspent outputs at the ephemeral receivers
  of the account, for each transparent input class that the spend policy permits. The paragraph
  after this list has the condition for such an output;
* the outputs at the receivers of the request in a class that the spend policy permits and the
  transaction excludes, for each such class, without the outputs at ephemeral receivers when the
  request names all receivers of the account. A transaction with a transparent payout has no
  coinbase class as a source. A transparent residual output is such a payout;
* the notes of the account in a value pool that the spend policy permits and that is not usable, for
  each such value pool, whatever the lock class and the confirmations of a note.

For a request that names all receivers of the account, an unspent output at an ephemeral receiver of
the account, of a class that the spend policy permits, is in the second report when the transaction
that created it has no input of the wallet, or when storage has seen the output unspent at a height
above the expiry height of that transaction. The lock class, the confirmations and the maturity of
the output do not matter for the report. For such a request, every other unspent output at an
ephemeral receiver is in no report. Such a request does not ask for that output, and can have a
proposal without it.

A request that names an ephemeral receiver asks for no note. The wallet counts no reported note for
such a request, so storage need not compute the fourth report for it.

Each unspent note or output is in at most one report. The notes of a value pool that is not usable
are not in the first report, because the notes of such a value pool are no named input class. For a
request that names all receivers, an output at an ephemeral receiver is in no other report than the
second. An output of a class that the transaction excludes is not in the first report, also when it
is locked or immature. For a request that names all receivers of the account, an output of such a
class that is worth more than the floor and is not at an ephemeral receiver is in the third report.
For another request, every output of such a class at a receiver of the request that is worth more
than the floor is in the third report. A request can name one ephemeral receiver alone. Then the
second report is empty, and that receiver is a receiver of the request.

The first, the second and the fourth report hold a count, a total value and a greatest value of all
reported inputs of a class (`UnqualifiedInputs`). The class of the notes of a value pool is the
input class of these notes, also when the value pool is not usable. The wallet compares the greatest
value with the floor of the class. Storage has no floor for these reports, so the count and the
total value can have inputs worth at most the floor. The third report holds the count and the total
value of the outputs worth more than the floor alone (`ExcludedOutputs`). Lists with a different
number of such outputs can agree in all three numbers of `UnqualifiedInputs`.

The model takes the reports as given. What each report holds, and that no unspent note or output is
in two reports, is the contract of storage, and the model has no theorem about them.
`UnqualifiedInputs.ofValues` and `ExcludedOutputs.ofValues` are the numbers that a report has for
the values of the reported inputs of one class. The greatest value is more than a floor exactly when
some value is (`UnqualifiedInputs.lt_greatest_ofValues_iff`), and the count of `ExcludedOutputs` is
positive exactly then (`ExcludedOutputs.count_ofValues_pos_iff`). The function `reportedClasses` has
the classes of a report with an input worth more than the floor of the class.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-- The numbers of a report for the inputs of one class that a request cannot spend, whatever their
values. The numbers are natural numbers: a total value can exceed `MAX_MONEY`. -/
structure UnqualifiedInputs where
  /-- The number of the inputs. -/
  count : Nat
  /-- The total value of the inputs. -/
  total : Nat
  /-- The greatest value of an input, and 0 without an input. -/
  greatest : Nat
  deriving DecidableEq, Repr

/-- The numbers of a report for inputs with the values `values`. The result has the number of the
values, their sum and the greatest of them, and three times 0 for the empty list. -/
def UnqualifiedInputs.ofValues (values : List Nat) : UnqualifiedInputs :=
  { count := values.length, total := values.sum, greatest := values.foldr max 0 }

/-- The greatest value of a report is more than a floor exactly when some value is. The argument
`values` is the values of the inputs. -/
theorem UnqualifiedInputs.lt_greatest_ofValues_iff (floor : Nat) (values : List Nat) :
    floor < (ofValues values).greatest ↔ ∃ v ∈ values, floor < v := by
  show floor < values.foldr max 0 ↔ _
  induction values with
  | nil => exact ⟨fun h => absurd h (Nat.not_lt_zero _), fun ⟨_, h, _⟩ => absurd h List.not_mem_nil⟩
  | cons v rest ih =>
    have hmax : floor < max v (rest.foldr max 0) ↔ floor < v ∨ floor < rest.foldr max 0 := by omega
    rw [List.foldr_cons, hmax, ih]
    constructor
    · rintro (h | ⟨w, hw, h⟩)
      · exact ⟨v, List.mem_cons_self, h⟩
      · exact ⟨w, List.mem_cons_of_mem _ hw, h⟩
    · intro ⟨w, hw, h⟩
      rcases List.mem_cons.mp hw with rfl | hw
      · exact Or.inl h
      · exact Or.inr ⟨w, hw, h⟩

/-- The numbers of a report for the outputs of one class that the transaction excludes, of those
worth more than the floor of the class. The numbers are natural numbers: the total value can exceed
`MAX_MONEY`. -/
structure ExcludedOutputs where
  /-- The number of the outputs worth more than the floor. -/
  count : Nat
  /-- The total value of these outputs. -/
  total : Nat
  deriving DecidableEq, Repr

/-- The numbers of a report for the excluded outputs with the values `values`. The argument `floor`
is the floor of the class. The result has the number and the sum of the values that are more than
`floor`. -/
def ExcludedOutputs.ofValues (floor : Nat) (values : List Nat) : ExcludedOutputs :=
  let economic := values.filter fun v => decide (floor < v)
  { count := economic.length, total := economic.sum }

/-- The count of the report is positive exactly when some value is more than the floor. -/
theorem ExcludedOutputs.count_ofValues_pos_iff (floor : Nat) (values : List Nat) :
    0 < (ofValues floor values).count ↔ ∃ v ∈ values, floor < v := by
  show 0 < (values.filter fun v => decide (floor < v)).length ↔ _
  rw [List.length_pos_iff_exists_mem]
  exact exists_congr fun v => by rw [List.mem_filter, decide_eq_true_iff]

/-- The reports of storage for a request for everything, from the view of the wallet of which
storage returns the lists. By the contract of storage, each unspent note or output is in at most one
report, and no reported input is in a list or in a total of the test of the range. The model takes
the contract as given. -/
structure EverythingReports where
  /-- For each named input class, the unspent inputs at the receivers of the request that qualify in
  no lock class of the policy, without the outputs at ephemeral receivers when the request names all
  receivers of the account. -/
  unqualified : InputClass → UnqualifiedInputs
  /-- For a request that names all receivers of the account, and for each transparent input class
  that the spend policy permits, also a class that the transaction excludes: unspent outputs at the
  ephemeral receivers of the account. Such an output is in the report when the transaction that
  created it has no input of the wallet, or when storage has seen the output unspent at a height
  above the expiry height of that transaction. The lock class, the confirmations and the maturity of
  the output do not matter for the report. For such a request, every other unspent output at an
  ephemeral receiver is in no report. The numbers are 0 for another request. -/
  ephemeral : TransparentClass → UnqualifiedInputs
  /-- For each transparent input class that the spend policy permits and the transaction excludes:
  the unspent outputs at the receivers of the request worth more than the floor of the class, also
  locked and immature ones, without the outputs at ephemeral receivers when the request names all
  receivers of the account. -/
  excluded : TransparentClass → ExcludedOutputs
  /-- For each value pool that the spend policy permits and that is not usable: the unspent notes of
  the account in the value pool, whatever their lock class and their confirmations. For a request
  that names an ephemeral receiver, the wallet does not read the numbers. -/
  notUsable : Pool → UnqualifiedInputs

/-- The classes of a report with an input worth more than the floor of the class, each with its
numbers. The argument `classes` is the list of classes, `report` is the numbers of each class, and
`hasInput` is the test of a class and its numbers for such an input. The result has each such class
of `classes`, in the same order. -/
def reportedClasses {Class Numbers : Type} (classes : List Class) (report : Class → Numbers)
    (hasInput : Class → Numbers → Bool) : List (Class × Numbers) :=
  (classes.map fun k => (k, report k)).filter fun p => hasInput p.1 p.2

end InputSelection
