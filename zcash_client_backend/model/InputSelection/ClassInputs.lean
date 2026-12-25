import InputSelection.FurtherInputs

/-!
# Inputs of one input class

This module defines some inputs of one input class (`ClassInputs`): notes of one value pool, or
transparent outputs of one transparent input class, in the order in which the wallet adds them to a
candidate. For such inputs, the module defines their input class (`ClassInputs.cls`), their number
(`ClassInputs.length`), the first of them (`ClassInputs.take`), and the notes and the transparent
outputs of a candidate after the wallet adds them (`ClassInputs.addNotes`,
`ClassInputs.addOutputs`). A type with two constructors is needed because a note and a transparent
output have different types. The case analysis on the constructors is in this module alone. No step
of the procedure with free inputs has transparent outputs.

The module holds these theorems:

* the first `j` inputs have the length `j` and the same input class
  (`ClassInputs.length_take_of_le`, `ClassInputs.cls_take`);
* when every transparent output has the class of the inputs (`ClassInputs.OfClass`), a candidate
  with the inputs has its spend counts with that number of further spends in their input class
  (`ClassInputs.counts_add`). The hypothesis holds when the inputs add no transparent output
  (`ClassInputs.OfClass.of_addOutputs_eq`);
* the notes of a value pool stay the same when the inputs are no notes of the value pool
  (`ClassInputs.addNotes_of_ne`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-- Some inputs of one input class, in the order in which the wallet adds them to a candidate. -/
inductive ClassInputs where
  /-- The notes `list` of the value pool `pool`. -/
  | notes (pool : Pool) (list : List Note)
  /-- The transparent outputs `list` of the transparent input class `cls`. The type does not require
  that each output has this class (`ClassInputs.OfClass`). -/
  | outputs (cls : TransparentClass) (list : List SpendableOutput)

namespace ClassInputs

/-- The input class of the inputs. The argument is the inputs. The result is the notes of the value
pool, or the transparent input class. -/
def cls : ClassInputs → InputClass
  | notes x _ => .notes x
  | outputs t _ => .transparent t

/-- The number of the inputs. The argument is the inputs. The result is the length of their list. -/
def length : ClassInputs → Nat
  | notes _ l => l.length
  | outputs _ l => l.length

/-- The first `j` of the inputs. The argument `s` is the inputs, and `j` is the number. The result
has the same input class and the first `j` elements of the list, or all when there are fewer. -/
def take (s : ClassInputs) (j : Nat) : ClassInputs :=
  match s with
  | notes x l => notes x (l.take j)
  | outputs t l => outputs t (l.take j)

/-- The notes of a candidate after the wallet adds the inputs. The argument `s` is the inputs, and
`ns` holds the notes of the candidate in each value pool. For notes of a value pool `x`, the result
is `ns` with these notes after the notes of `x` (`Note.appendIn`). For transparent outputs, the
result is `ns`. -/
def addNotes (s : ClassInputs) (ns : Pool → List Note) : Pool → List Note :=
  match s with
  | notes x l => Note.appendIn ns x l
  | outputs _ _ => ns

/-- The transparent outputs of a candidate after the wallet adds the inputs. The argument `s` is the
inputs, and `os` is the transparent outputs of the candidate. For transparent outputs, the result is
`os` followed by them. For notes, the result is `os`. -/
def addOutputs (s : ClassInputs) (os : List SpendableOutput) : List SpendableOutput :=
  match s with
  | notes _ _ => os
  | outputs _ l => os ++ l

/-- Every transparent output of the inputs has their transparent input class. The argument is the
inputs. The proposition holds for all notes: the type of a note has no value pool. -/
def OfClass : ClassInputs → Prop
  | notes _ _ => True
  | outputs t l => ∀ o ∈ l, o.cls = t

/-- For `j` at most the number of the inputs, the first `j` of them are `j` inputs. -/
theorem length_take_of_le {s : ClassInputs} {j : Nat} (h : j ≤ s.length) :
    (s.take j).length = j := by
  cases s <;> exact List.length_take_of_le h

/-- The first `j` of the inputs have the input class of the inputs. -/
theorem cls_take (s : ClassInputs) (j : Nat) : (s.take j).cls = s.cls := by
  cases s <;> rfl

/-- When every transparent output of the inputs has their class, so has every one of the first
`j`. -/
theorem OfClass.take {s : ClassInputs} (h : s.OfClass) (j : Nat) : (s.take j).OfClass := by
  cases s with
  | notes _ _ => trivial
  | outputs _ _ => exact fun o ho => h o (List.mem_of_mem_take ho)

/-- When the first of the inputs adds no transparent output, every transparent output of the inputs
has their class, because there is none: let `(s.take 1).addOutputs os = os` when `s` has at least
one input. Then `s.OfClass` holds. -/
theorem OfClass.of_addOutputs_eq {s : ClassInputs} {os : List SpendableOutput}
    (h : 1 ≤ s.length → (s.take 1).addOutputs os = os) : s.OfClass := by
  cases s with
  | notes _ _ => trivial
  | outputs t l =>
    cases l with
    | nil => exact fun _ ho => absurd ho List.not_mem_nil
    | cons o rest =>
      exact absurd (List.append_right_eq_self.mp (h (Nat.succ_pos _))) (List.cons_ne_nil _ _)

/-- When the wallet adds the inputs, the notes of every other input class stay the same: if the
input class of `s` is not the notes of the value pool `y`, then `s.addNotes ns y = ns y`. -/
theorem addNotes_of_ne {s : ClassInputs} {y : Pool} (h : s.cls ≠ .notes y)
    (ns : Pool → List Note) : s.addNotes ns y = ns y := by
  cases s with
  | notes x l => exact Note.appendIn_of_ne (fun hy => h (congrArg InputClass.notes hy.symm)) _ _
  | outputs _ _ => rfl

/-- The spend counts of a candidate with the inputs. Let every transparent output of `s` have the
class of `s`. Then the candidate of the notes `s.addNotes ns` and the outputs `s.addOutputs os` has
the spend counts of the candidate of `ns` and `os`, with `s.length` more spends in the input class
of `s`. -/
theorem counts_add {s : ClassInputs} (h : s.OfClass) (ns : Pool → List Note)
    (os : List SpendableOutput) :
    (Candidate.ofNotes (s.addNotes ns) (s.addOutputs os)).counts =
      (Candidate.ofNotes ns os).counts.addMany s.cls s.length := by
  funext k
  cases s with
  | notes x l =>
    change InputClass.ofParts (NoteCounts.ofNotes (Note.appendIn ns x l)) _ k = _
    rw [NoteCounts.ofNotes_appendIn]
    by_cases hk : k = .notes x
    · subst hk
      exact (Pool.update_self _ _ _).trans
        (SpendCounts.addMany_self (Candidate.ofNotes ns os).counts (.notes x) l.length).symm
    · refine Eq.trans ?_ (SpendCounts.addMany_of_ne (k := .notes x) hk _ _).symm
      exact InputClass.ofParts_eq_of_ne (fun y hy => Pool.update_of_ne hy _ _) _ hk
  | outputs t l =>
    by_cases hk : k = .transparent t
    · subst hk
      refine Eq.trans ?_ (SpendCounts.addMany_self (Candidate.ofNotes ns os).counts
        (.transparent t) l.length).symm
      change SpendableOutput.countIn (os ++ l) t = SpendableOutput.countIn os t + l.length
      rw [SpendableOutput.countIn, List.filter_append, List.length_append,
        List.filter_eq_self.mpr fun o ho => decide_eq_true (h o ho)]
      rfl
    · refine Eq.trans ?_ (SpendCounts.addMany_of_ne (k := .transparent t) hk _ _).symm
      refine InputClass.ofParts_eq_of_ne_transparent _ (fun u hu => ?_) hk
      have hnil : (l.filter fun o => decide (o.cls = u)) = [] :=
        List.filter_eq_nil_iff.mpr fun o ho heq =>
          hu ((of_decide_eq_true heq).symm.trans (h o ho))
      change SpendableOutput.countIn (os ++ l) u = SpendableOutput.countIn os u
      rw [SpendableOutput.countIn, List.filter_append, hnil, List.append_nil]
      rfl

end ClassInputs

end InputSelection
