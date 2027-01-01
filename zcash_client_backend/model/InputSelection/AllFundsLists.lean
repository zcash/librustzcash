import InputSelection.AllFundsRequest
import InputSelection.ClassOrder
import InputSelection.OutputSets

/-!
# The named input classes of an all-funds request and their lists

This module defines what the wallet reads from its lists for an all-funds request. A request has no
attempts and no groups of lock classes. For each named input class, storage returns one list for all
lock classes of the policy together (`AllFundsRequest.locks`): the inputs of the class, most
valuable first, and at most as many as the cap of the class. This is the list from storage. The
eligible inputs are at its front. When the cap leaves room, uneconomic inputs are behind them.

The list of a class is the eligible inputs alone. The selection reads this list, and every
definition and theorem of this module on a list is about it. The module `AllFundsFreeInputs` has the
step in which the wallet adds uneconomic inputs of the lists from storage. The argument `lists`
holds the lists from storage.

The named input classes are the notes of the usable value pools of the request
(`SearchContext.requestPools`, `AllFundsRequest.namedPool`), and the source classes of the request.
A value pool with the cap 0 is named too, and its list is empty. So the parameters of the call
(`AllFundsRequest.params`) differ from those of a payment in the value pools with queries alone.

The module defines:

* the named input classes in order (`AllFundsRequest.classes`): the value pools in the pool order,
  and then the source classes of the request in order (`SearchContext.orderedSourceClasses`);
* the values of the inputs of the list of each input class (`AllFundsRequest.values`), with their
  number (`AllFundsRequest.lengths`);
* the classes with a non-empty list (`AllFundsRequest.populated`);
* the candidate of a choice of counts (`AllFundsRequest.candidateOf`): the first inputs of each
  list, as many as the choice has.

The module holds these theorems: a value pool that is no value pool of the request is not named
(`AllFundsRequest.namedPool_eq_false`), the membership of the named classes, each once
(`AllFundsRequest.notes_mem_classes_iff`, `AllFundsRequest.transparent_mem_classes_iff`,
`AllFundsRequest.nodup_classes`), the membership of the classes with a non-empty list, each once
(`AllFundsRequest.mem_populated_iff`, `AllFundsRequest.nodup_populated`), and every value of a list
is more than the floor of its class (`AllFundsRequest.classFloor_lt_of_mem_values`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-! ## The named input classes -/

/-- Whether a request names the notes of a value pool. The argument `q` is the request, and `x` is
the value pool. The result is `true` when `x` is usable and is a value pool of the request
(`SearchContext.requestPools`), also when its cap is 0. -/
def namedPool (q : AllFundsRequest) (x : Pool) : Bool :=
  q.context.usable x && q.context.requestPools x

/-- A value pool that is no value pool of the request is no named value pool. -/
theorem namedPool_eq_false {q : AllFundsRequest} {x : Pool}
    (hx : q.context.requestPools x = false) : q.namedPool x = false := by
  rw [namedPool, hx, Bool.and_false]

/-- The parameters of the call for a request. The argument `q` is the request. The result has the
floors, the caps, the policy and the source classes of the fixed context with the residual output,
and as the value pools with queries the named value pools. -/
def params (q : AllFundsRequest) : SearchParams :=
  { (q.contextWith 0).params with queried := q.namedPool }

/-- The lock classes of the lists of a request: all lock classes of the policy together, the
preferred lock class first among inputs of equal value. The argument `q` is the request. -/
def locks (q : AllFundsRequest) : AttemptLocks :=
  q.context.policy.largestLocks

/-- The named input classes, in order. The argument `q` is the request. The result holds the notes
of each named value pool in the pool order, and then the source classes of the request in the order
in which the wallet goes through classes. -/
def classes (q : AllFundsRequest) : List InputClass :=
  (Pool.all.filter q.namedPool).map .notes ++
    (q.contextWith 0).orderedSourceClasses.map .transparent

/-- The notes of the value pool `x` are a named input class exactly when `x` is a named value
pool. -/
theorem notes_mem_classes_iff (q : AllFundsRequest) (x : Pool) :
    .notes x ∈ q.classes ↔ q.namedPool x = true := by
  rw [classes, List.mem_append, List.mem_map, List.mem_map]
  constructor
  · rintro (⟨y, hy, hxy⟩ | ⟨t, _, ht⟩)
    · rw [← InputClass.notes.inj hxy]
      exact (List.mem_filter.mp hy).2
    · exact absurd ht.symm (InputClass.notes_ne_transparent x t)
  · exact fun h => Or.inl ⟨x, List.mem_filter.mpr ⟨Pool.mem_all x, h⟩, rfl⟩

/-- The transparent input class `t` is a named input class exactly when it is a source class of the
request. -/
theorem transparent_mem_classes_iff (q : AllFundsRequest) (t : TransparentClass) :
    .transparent t ∈ q.classes ↔ q.params.sourceClasses t = true := by
  rw [classes, List.mem_append, List.mem_map, List.mem_map]
  constructor
  · rintro (⟨y, _, hy⟩ | ⟨u, hu, htu⟩)
    · exact absurd hy (InputClass.notes_ne_transparent y t)
    · rw [← InputClass.transparent.inj htu]
      exact (SearchContext.mem_orderedClasses_iff ..).mp hu
  · exact fun h => Or.inr ⟨t, (SearchContext.mem_orderedClasses_iff ..).mpr h, rfl⟩

/-- No named input class comes twice. -/
theorem nodup_classes (q : AllFundsRequest) : q.classes.Nodup := by
  refine List.nodup_append.mpr
    ⟨List.Pairwise.map _ (fun _ _ hne heq => hne (InputClass.notes.inj heq))
      (Pool.all_nodup.filter _),
    List.Pairwise.map _ (fun _ _ hne heq => hne (InputClass.transparent.inj heq))
      (SearchContext.orderedClasses_nodup ..), fun a ha b hb heq => ?_⟩
  obtain ⟨x, _, rfl⟩ := List.mem_map.mp ha
  obtain ⟨t, _, rfl⟩ := List.mem_map.mp hb
  exact InputClass.notes_ne_transparent x t heq

/-! ## The lists -/

/-- The values of the inputs of the list of an input class, in the order of the list. The argument
`q` is the request, `lists` is the lists from storage, and the last argument is the input class. The
result is the values of the eligible notes of a value pool, and of the eligible outputs of a
transparent input class. -/
def values (q : AllFundsRequest) (lists : SearchLists) : InputClass → List Nat :=
  InputClass.ofParts (fun x => (lists.eligibleByValue q.params q.locks x).map Note.value)
    fun t => ((q.contextWith 0).eligibleOutputsIn lists q.locks t).map SpendableOutput.value

/-- The length of the list of each input class. The argument `q` is the request, and `lists` is the
lists. -/
def lengths (q : AllFundsRequest) (lists : SearchLists) : SpendCounts :=
  fun k => (q.values lists k).length

/-- The named input classes with a non-empty list, in order. The argument `q` is the request, and
`lists` is the lists. -/
def populated (q : AllFundsRequest) (lists : SearchLists) : List InputClass :=
  q.classes.filter fun k => decide (0 < q.lengths lists k)

/-- An input class is a named class with a non-empty list exactly when it is named and the length of
its list is positive. -/
theorem mem_populated_iff (q : AllFundsRequest) (lists : SearchLists) (k : InputClass) :
    k ∈ q.populated lists ↔ k ∈ q.classes ∧ 0 < q.lengths lists k := by
  rw [populated, List.mem_filter, decide_eq_true_iff]

/-- No named input class with a non-empty list comes twice. -/
theorem nodup_populated (q : AllFundsRequest) (lists : SearchLists) :
    (q.populated lists).Nodup :=
  q.nodup_classes.filter _

/-- Every value of a list is more than the floor of its input class. -/
theorem classFloor_lt_of_mem_values (q : AllFundsRequest) (lists : SearchLists) (k : InputClass) :
    ∀ v ∈ q.values lists k, q.context.layout.classFloor q.context.feeRule k < v := by
  refine InputClass.of_notes_of_transparent (P := fun k => ∀ v ∈ q.values lists k,
    q.context.layout.classFloor q.context.feeRule k < v) (fun x v hv => ?_) (fun t v hv => ?_) k
  · obtain ⟨note, hnote, rfl⟩ := List.mem_map.mp hv
    exact of_decide_eq_true (List.mem_filter.mp hnote).2
  · obtain ⟨o, ho, rfl⟩ := List.mem_map.mp hv
    exact (SearchContext.mem_eligibleOutputsIn_iff.mp ho).2.2

/-- The candidate of a choice of counts. The argument `q` is the request, `lists` is the lists, and
`counts` is the choice. The candidate has the spend counts `counts`, and its input total in each
input class is the value of the first inputs of the list, as many as the choice has. -/
def candidateOf (q : AllFundsRequest) (lists : SearchLists) (counts : SpendCounts) : Candidate :=
  { counts := counts, totals := fun k => ((q.values lists k).take (counts k)).sum }

end AllFundsRequest

end InputSelection
