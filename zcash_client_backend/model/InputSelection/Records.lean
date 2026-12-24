import InputSelection.Basic

/-!
# One optional record for each kind of record

This module defines the kinds of records (`RecordKind`), a pair with one optional record for each
kind (`Records`), and the record of a kind in such a pair (`Records.get`). It also defines the pair
without a record (`Records.empty`), the pair with at most one record of a given kind
(`Records.single`), the records of one pair completed with those of another (`Records.or`), and a
function applied to each record (`Records.map`). Two pairs with the same record for every kind are
equal (`Records.ext_get`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-- The kinds of the records that the wallet keeps of a candidate that fails rule V1: `withChange`
for a change mode with a change output, and `withoutChange` for a change mode without a change
output. In this model every change mode has a change output, so the wallet sets no record of the
kind `withoutChange`. -/
inductive RecordKind where
  /-- The record of a change mode with a change output. -/
  | withChange
  /-- The record of a change mode without a change output. -/
  | withoutChange
  deriving DecidableEq, Repr

/-- A pair of optional records, one for each kind of record. The argument `α` is the type of a
record. -/
structure Records (α : Type) where
  /-- The record of the kind `RecordKind.withChange`, if any. -/
  withChange : Option α
  /-- The record of the kind `RecordKind.withoutChange`, if any. -/
  withoutChange : Option α

namespace Records

variable {α β : Type}

/-- The record of a kind. The argument `r` is the pair of records, and `k` is the kind. The result
is the field of `r` for `k`. -/
def get (r : Records α) (k : RecordKind) : Option α :=
  match k with
  | .withChange => r.withChange
  | .withoutChange => r.withoutChange

/-- Two pairs with the same record for every kind are equal. -/
theorem ext_get {r s : Records α} (h : ∀ k, r.get k = s.get k) : r = s := by
  obtain ⟨r₁, r₂⟩ := r
  obtain ⟨s₁, s₂⟩ := s
  rw [Records.mk.injEq]
  exact ⟨h .withChange, h .withoutChange⟩

/-- The pair without a record of either kind. -/
def empty : Records α :=
  { withChange := none, withoutChange := none }

/-- `Records.empty` has no record of the kind `k`. -/
theorem get_empty (k : RecordKind) : (empty : Records α).get k = none := by
  cases k <;> rfl

/-- A pair without a record of either kind is `Records.empty`. -/
theorem eq_empty_of_none {r : Records α} (h : r.withChange = none) (h' : r.withoutChange = none) :
    r = empty :=
  ext_get fun k => by
    cases k with
    | withChange => exact h
    | withoutChange => exact h'

/-- The pair with at most one record. The argument `k` is the kind, and `d?` is the record of that
kind, if any. The pair has no record of the other kind. -/
def single (k : RecordKind) (d? : Option α) : Records α :=
  match k with
  | .withChange => { withChange := d?, withoutChange := none }
  | .withoutChange => { withChange := none, withoutChange := d? }

/-- The record of the kind `k` in `single k d?` is `d?`. -/
theorem get_single_self (k : RecordKind) (d? : Option α) : (single k d?).get k = d? := by
  cases k <;> rfl

/-- For another kind `k'`, the pair `single k d?` has no record. -/
theorem get_single_of_ne {k k' : RecordKind} (h : k' ≠ k) (d? : Option α) :
    (single k d?).get k' = none := by
  cases k <;> cases k' <;> first | rfl | exact absurd rfl h

/-- The records of one pair, completed with those of another. The arguments `r` and `s` are the
pairs. For each kind, the result has the record of `r` when `r` has one, and otherwise the record of
`s`. -/
def or (r s : Records α) : Records α :=
  { withChange := r.withChange.or s.withChange
    withoutChange := r.withoutChange.or s.withoutChange }

/-- The record of the kind `k` in `r.or s` is that of `r` when `r` has one, and otherwise that of
`s`. -/
theorem get_or (r s : Records α) (k : RecordKind) : (r.or s).get k = (r.get k).or (s.get k) := by
  cases k <;> rfl

/-- `r` completed with no record is `r`. -/
theorem or_empty (r : Records α) : r.or empty = r :=
  ext_get fun k => by rw [get_or, get_empty, Option.or_none]

/-- No record completed with `r` is `r`. -/
theorem empty_or (r : Records α) : empty.or r = r :=
  ext_get fun k => by rw [get_or, get_empty, Option.none_or]

/-- `Records.or` is associative. -/
theorem or_assoc (r s t : Records α) : (r.or s).or t = r.or (s.or t) :=
  ext_get fun k => by rw [get_or, get_or, get_or, get_or, Option.or_assoc]

/-- `r` completed with `r` is `r`. -/
theorem or_self (r : Records α) : r.or r = r :=
  ext_get fun k => by rw [get_or, Option.or_self]

/-- A function applied to each record. The argument `f` is the function, and `r` is the pair. For
each kind, the result has the value of `f` for the record of `r`, and no record when `r` has
none. -/
def map (f : α → β) (r : Records α) : Records β :=
  { withChange := r.withChange.map f, withoutChange := r.withoutChange.map f }

/-- The record of the kind `k` in `r.map f` is the value of `f` for the record of `r`. -/
theorem get_map (f : α → β) (r : Records α) (k : RecordKind) :
    (r.map f).get k = (r.get k).map f := by
  cases k <;> rfl

end Records

end InputSelection
