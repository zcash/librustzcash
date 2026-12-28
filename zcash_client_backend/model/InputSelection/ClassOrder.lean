import InputSelection.SearchContext
import InputSelection.InsertionSort

/-!
# The order of the transparent input classes

This module defines the order in which the wallet goes through transparent input classes. Of two
classes, the one with the smaller input comes first, and for equal sizes the one without coinbase
outputs (`SearchContext.classBefore`). The wallet goes through the classes with a property in this
order: first the classes of the kinds that it spends before notes (`TransparentKind.beforeNotes`),
and then those of the other kinds, each part by `SearchContext.classBefore`
(`SearchContext.orderedClasses`, `SearchContext.orderedClassesOf`). The source classes of the
request in this order are `SearchContext.orderedSourceClasses`.

The module holds these theorems:

* the comparison of classes is total and transitive (`SearchContext.classBefore_total`,
  `SearchContext.classBefore_trans`);
* the classes with a property in the order are all classes with the property, each once
  (`SearchContext.mem_orderedClasses_iff`, `SearchContext.orderedClasses_nodup`), and they have the
  order (`SearchContext.orderedClasses_pairwise`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SearchContext

/-! ## The comparison of classes -/

/-- Whether a transparent input class may come before another in the order by the size of an input
and the coinbase status. The argument `sc` is the fixed context, and `t` and `u` are the classes.
The result is `true` when an input of `t` is smaller than an input of `u`, and when the two have the
same size and `t` has no coinbase outputs or `u` has coinbase outputs. Two classes of one size slot
have the same size. When two size slots have the same size, the classes without coinbase outputs of
both slots come before those with coinbase outputs. -/
def classBefore (sc : SearchContext) (t u : TransparentClass) : Bool :=
  decide (sc.layout.classSize t < sc.layout.classSize u ∨
    (sc.layout.classSize t = sc.layout.classSize u ∧ (t.coinbase = true → u.coinbase = true)))

/-- Of two transparent input classes, one may come before the other. -/
theorem classBefore_total (sc : SearchContext) (t u : TransparentClass) :
    sc.classBefore t u = true ∨ sc.classBefore u t = true := by
  unfold classBefore
  rw [decide_eq_true_iff, decide_eq_true_iff]
  have hstatus : (t.coinbase = true → u.coinbase = true) ∨
      (u.coinbase = true → t.coinbase = true) := by
    cases t.coinbase <;> cases u.coinbase <;> decide
  rcases Nat.lt_trichotomy (sc.layout.classSize t) (sc.layout.classSize u) with h | h | h
  · exact Or.inl (Or.inl h)
  · exact hstatus.imp (fun hs => Or.inr ⟨h, hs⟩) fun hs => Or.inr ⟨h.symm, hs⟩
  · exact Or.inr (Or.inl h)

/-- If `t` may come before `u`, and `u` before `w`, then `t` may come before `w`. -/
theorem classBefore_trans (sc : SearchContext) (t u w : TransparentClass)
    (h : sc.classBefore t u = true) (h' : sc.classBefore u w = true) :
    sc.classBefore t w = true := by
  unfold classBefore at h h' ⊢
  rw [decide_eq_true_iff] at h h' ⊢
  rcases h with h | ⟨h, hs⟩ <;> rcases h' with h' | ⟨h', hs'⟩
  · exact Or.inl (Nat.lt_trans h h')
  · exact Or.inl (h' ▸ h)
  · exact Or.inl (h ▸ h')
  · exact Or.inr ⟨h.trans h', fun ht => hs' (hs ht)⟩

/-! ## The classes with a property, in order -/

/-- The classes of some kinds with a property, in the order by the size of an input and the coinbase
status. The argument `sc` is the fixed context, `p` is `true` for the classes with the property, and
`keep` is `true` for the kinds. The result holds the classes `t` with `p t = true` whose kind
satisfies `keep`, in the order of `SearchContext.classBefore`. Two classes that may each come before
the other have the order of `TransparentClass.all`. -/
def orderedClassesOf (sc : SearchContext) (p : TransparentClass → Bool)
    (keep : TransparentKind → Bool) : List TransparentClass :=
  InsertionSort.sort sc.classBefore (TransparentClass.all.filter fun t => p t && keep t.kind)

/-- The classes with a property, in the order in which the wallet goes through classes. The argument
`sc` is the fixed context, and `p` is `true` for the classes with the property. The classes of the
kinds that the wallet spends before notes (`TransparentKind.beforeNotes`) come first, and those of
the other kinds after them. Each of the two parts is in the order of `SearchContext.classBefore`
(`SearchContext.orderedClassesOf`). The values of the outputs have no part in the order. -/
def orderedClasses (sc : SearchContext) (p : TransparentClass → Bool) : List TransparentClass :=
  sc.orderedClassesOf p TransparentKind.beforeNotes ++
    sc.orderedClassesOf p fun kind => !kind.beforeNotes

/-- The source classes of the request (`SearchContext.isSourceClass`), in the order in which the
wallet goes through classes (`SearchContext.orderedClasses`). The argument `sc` is the fixed
context. -/
def orderedSourceClasses (sc : SearchContext) : List TransparentClass :=
  sc.orderedClasses sc.isSourceClass

/-- A class is in `sc.orderedClassesOf p keep` exactly when it has the property and its kind
satisfies `keep`. -/
theorem mem_orderedClassesOf_iff (sc : SearchContext) (p : TransparentClass → Bool)
    (keep : TransparentKind → Bool) (t : TransparentClass) :
    t ∈ sc.orderedClassesOf p keep ↔ p t = true ∧ keep t.kind = true := by
  rw [orderedClassesOf, (InsertionSort.sort_perm _ _).mem_iff, List.mem_filter, Bool.and_eq_true]
  exact and_iff_right (TransparentClass.mem_all t)

/-- A class is in `sc.orderedClasses p` exactly when it has the property. -/
theorem mem_orderedClasses_iff (sc : SearchContext) (p : TransparentClass → Bool)
    (t : TransparentClass) : t ∈ sc.orderedClasses p ↔ p t = true := by
  rw [orderedClasses, List.mem_append, mem_orderedClassesOf_iff, mem_orderedClassesOf_iff,
    ← and_or_left]
  refine and_iff_left ?_
  cases t.kind.beforeNotes <;> decide

/-- `sc.orderedClasses p` has each class once. -/
theorem orderedClasses_nodup (sc : SearchContext) (p : TransparentClass → Bool) :
    (sc.orderedClasses p).Nodup := by
  refine List.nodup_append.mpr ⟨(InsertionSort.sort_perm _ _).nodup_iff.mpr
    (TransparentClass.all_nodup.filter _), (InsertionSort.sort_perm _ _).nodup_iff.mpr
    (TransparentClass.all_nodup.filter _), fun t ht u hu heq => ?_⟩
  have hfirst := ((mem_orderedClassesOf_iff ..).mp ht).2
  have hother := ((mem_orderedClassesOf_iff ..).mp hu).2
  rw [← heq, hfirst] at hother
  nomatch hother

/-- The order of the classes. Let `t` come before `u` in `sc.orderedClasses p`. When the wallet
spends the outputs of the kind of `u` before notes, it does so for the kind of `t`. When it does so
for both kinds or for neither, `t` may come before `u` in the order of
`SearchContext.classBefore`. -/
theorem orderedClasses_pairwise (sc : SearchContext) (p : TransparentClass → Bool) :
    (sc.orderedClasses p).Pairwise fun t u =>
      (u.kind.beforeNotes = true → t.kind.beforeNotes = true) ∧
        (t.kind.beforeNotes = u.kind.beforeNotes → sc.classBefore t u = true) := by
  have hsort := fun l => InsertionSort.pairwise_sort sc.classBefore_total sc.classBefore_trans l
  refine List.pairwise_append.mpr ⟨?_, ?_, fun t ht u hu => ?_⟩
  · exact (hsort _).imp_of_mem fun ht _ h =>
      ⟨fun _ => ((mem_orderedClassesOf_iff ..).mp ht).2, fun _ => h⟩
  · refine (hsort _).imp_of_mem fun _ hu h => ⟨fun hfirst => ?_, fun _ => h⟩
    have hother := ((mem_orderedClassesOf_iff ..).mp hu).2
    rw [hfirst] at hother
    nomatch hother
  · have hfirst := ((mem_orderedClassesOf_iff ..).mp ht).2
    have hother := ((mem_orderedClassesOf_iff ..).mp hu).2
    refine ⟨fun _ => hfirst, fun heq => ?_⟩
    rw [← heq, hfirst] at hother
    nomatch hother

end SearchContext

end InputSelection
