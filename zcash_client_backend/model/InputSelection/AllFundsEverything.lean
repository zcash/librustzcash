import InputSelection.AllFundsNumbers
import InputSelection.AllFundsReasons
import InputSelection.RequestCheckOrder

/-!
# The function for a request for everything

An all-funds request for everything asks for every unspent input that the spend policy permits and
that is worth more than the floor of its class. A request that names an ephemeral receiver asks for
no note, whatever the spend policy permits (`SearchContext.requestPools`). A request that names all
receivers of the account does not ask for an output at an ephemeral receiver that is in no report of
storage (`EverythingReports`). The request fails when a report of storage has an input worth more
than the floor of its class, in a named input class or outside the named input classes. The wallet
makes no selection: the candidate has every eligible input (`AllFundsRequest.everything`). The
function makes the test of the range first. It then tests the conditions of the reasons that need no
fee, in this order (`AllFundsRequest.everythingReason?`): some report of storage has an input worth
more than the floor of its class; there is no eligible input; the spend counts do not satisfy the
bound of the request; the layout breaks a limit. The spend counts are the numbers of eligible inputs
(`AllFundsRequest.eligibleCounts`), and not the lengths of the lists. When none of these reasons
applies, the wallet computes the mode fee and the residual.

When the numbers of eligible inputs are within the limits, the lists hold every eligible input. So
the wallet has the inputs of the proposal. The proposal is the first proposal of the request: the
wallet can then split the change, and adds free inputs. The module `AllFundsFinal` has the function
for the whole request.

The outcome depends on the reports only through the four lists of the reason `inputsDoNotQualify`
(`AllFundsRequest.everything_congr_reports`): the classes and the value pools with an input worth
more than the floor of its class, each with its numbers. The fourth list is about the value pools of
the request that are not usable. No such value pool has a reported note worth more than the floor of
its class exactly when the greatest reported value of each is at most that floor
(`AllFundsRequest.notUsableNotes_eq_nil_iff`). The module also holds these theorems, under the
assumptions of `AllFundsRequest.Assumptions` and for numbers of eligible inputs within the limits:
the first inputs of the lists are all eligible inputs of the view
(`AllFundsRequest.mem_first_of_withinLimits`), and the input totals of the candidate are the totals
that the wallet has for the test of the range (`AllFundsRequest.totals_candidateOf_eligibleCounts`).
The theorems on the outcomes are in the module `AllFundsEverythingFacts`.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-! ## The inputs that stand in the way of a request for everything -/

/-- Whether the transaction excludes a transparent input class that the spend policy permits. The
argument `q` is the request, and `t` is the class. The result is `true` when the spend policy
permits `t` and `t` is no source class of the request: `t` has coinbase outputs, and the transaction
has a transparent payout, such as a transparent residual output. -/
def excludedClass (q : AllFundsRequest) (t : TransparentClass) : Bool :=
  q.context.transparentSources.permitted t && !q.params.sourceClasses t

/-- The named input classes with an input that qualifies in no lock class of the policy and is worth
more than the floor of its class. The argument `q` is the request, and `reports` is the reports of
storage. The result has each such class, in the order of `AllFundsRequest.classes`, with the numbers
that storage reports for it. -/
def unqualifiedInputs (q : AllFundsRequest) (reports : EverythingReports) :
    List (InputClass × UnqualifiedInputs) :=
  reportedClasses q.classes reports.unqualified fun k numbers =>
    decide (q.context.layout.classFloor q.context.feeRule k < numbers.greatest)

/-- The transparent input classes that the spend policy permits and that have a reported output at
an ephemeral receiver (`EverythingReports.ephemeral`) worth more than the floor of the class. The
argument `q` is the request, and `reports` is the reports of storage. The result has each such
class, in the order of `SearchContext.orderedClasses`, with the numbers that storage reports for it.
A class that the transaction excludes counts too, and a class that the spend policy does not permit
is not in the result. -/
def ephemeralOutputs (q : AllFundsRequest) (reports : EverythingReports) :
    List (TransparentClass × UnqualifiedInputs) :=
  reportedClasses (q.context.orderedClasses q.context.transparentSources.permitted)
    reports.ephemeral fun t numbers =>
      decide (q.context.layout.classFloor q.context.feeRule (.transparent t) < numbers.greatest)

/-- The transparent input classes that the transaction excludes and that have an output worth more
than the floor of the class. The argument `q` is the request, and `reports` is the reports of
storage. The result has each such class, in the order of `SearchContext.orderedClasses`, with the
numbers that storage reports for it. -/
def excludedOutputs (q : AllFundsRequest) (reports : EverythingReports) :
    List (TransparentClass × ExcludedOutputs) :=
  reportedClasses (q.context.orderedClasses q.excludedClass) reports.excluded fun _ numbers =>
    decide (0 < numbers.count)

/-- Whether a value pool of the request is not usable. The argument `q` is the request, and `x` is
the value pool. The result is `true` when `x` is a value pool of the request
(`SearchContext.requestPools`) and `x` is not usable. Such a value pool is no named value pool
(`AllFundsRequest.namedPool`). -/
def permittedNotUsable (q : AllFundsRequest) (x : Pool) : Bool :=
  q.context.requestPools x && !q.context.usable x

/-- The value pools of the request that are not usable and that have a note worth more than the
floor of the class of their notes. The argument `q` is the request, and `reports` is the reports of
storage. The result has each such value pool, in the pool order, with the numbers that storage
reports for it. -/
def notUsableNotes (q : AllFundsRequest) (reports : EverythingReports) :
    List (Pool × UnqualifiedInputs) :=
  reportedClasses (Pool.all.filter q.permittedNotUsable) reports.notUsable fun x numbers =>
    decide (q.context.layout.classFloor q.context.feeRule (.notes x) < numbers.greatest)

/-- No value pool is in the list of `AllFundsRequest.notUsableNotes` exactly when, for each value
pool of the request that is not usable, the greatest reported value is at most the floor of the
class of its notes. -/
theorem notUsableNotes_eq_nil_iff (q : AllFundsRequest) (reports : EverythingReports) :
    q.notUsableNotes reports = [] ↔ ∀ x, q.context.requestPools x = true →
      q.context.usable x = false → (reports.notUsable x).greatest ≤
        q.context.layout.classFloor q.context.feeRule (.notes x) := by
  rw [notUsableNotes, reportedClasses, List.filter_eq_nil_iff]
  constructor
  · intro h x hpermitted husable
    refine Nat.le_of_not_lt fun hlt => h (x, reports.notUsable x) (List.mem_map.mpr
      ⟨x, List.mem_filter.mpr ⟨Pool.mem_all x, ?_⟩, rfl⟩) (decide_eq_true hlt)
    rw [permittedNotUsable, hpermitted, husable]
    rfl
  · intro h p hp hlt
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hp
    obtain ⟨hpermitted, husable⟩ := Bool.and_eq_true_iff.mp (List.mem_filter.mp hx).2
    exact Nat.not_lt_of_le (h x hpermitted ((Bool.not_eq_true' _).mp husable))
      (of_decide_eq_true hlt)

/-- No report of storage has an input worth more than the floor of its class: the lists of the named
classes, of the permitted classes, of the excluded classes and of the value pools of the request
that are not usable are empty. The argument `q` is the request, and `reports` is the reports of
storage. -/
def EveryInputQualifies (q : AllFundsRequest) (reports : EverythingReports) : Prop :=
  q.unqualifiedInputs reports = [] ∧ q.ephemeralOutputs reports = [] ∧
    q.excludedOutputs reports = [] ∧ q.notUsableNotes reports = []

/-- `EveryInputQualifies` is decidable. -/
instance (q : AllFundsRequest) (reports : EverythingReports) :
    Decidable (q.EveryInputQualifies reports) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _))

/-! ## The function -/

/-- The first reason that needs no fee, for a request for everything. The argument `q` is the
request, `reports` is the reports of storage, and `lists` is the lists. The result is the first of
these reasons that applies, and `none` when none applies. Some report has an input worth more than
the floor of its class: `inputsDoNotQualify`. No named input class has an eligible input:
`noEligibleInput`. The numbers of eligible inputs do not satisfy the bound of the request:
`outsidePathBound`. The layout for these numbers breaks a limit: `limitExceeded` with the first that
it breaks. -/
def everythingReason? (q : AllFundsRequest) (reports : EverythingReports) (lists : SearchLists) :
    Option AllFundsReason :=
  if ¬ q.EveryInputQualifies reports then
    some (.inputsDoNotQualify (q.unqualifiedInputs reports) (q.ephemeralOutputs reports)
      (q.excludedOutputs reports) (q.notUsableNotes reports))
  else if ∀ k, q.eligibleCounts lists k = 0 then some .noEligibleInput
  else if q.pathBound.holds (q.eligibleCounts lists) = false then some .outsidePathBound
  else (q.context.limits.firstBreak? q.context.layout
    (q.layoutOf (q.eligibleCounts lists))).map .limitExceeded

/-- The function for an all-funds request for everything. The argument `q` is the request, `reports`
is the reports of storage, and `lists` is the lists. The result is the error `inputsOutOfRange` when
the lists fail the test of the range of the request (`AllFundsRequest.passesRange`), the same test
as that of `AllFundsRequest.maxSpendable`. Otherwise the outcome is the failure with the reason
`q.everythingReason? reports lists` when that reason is present. Without such a reason, the wallet
computes the mode fee and the residual for all eligible inputs (`AllFundsRequest.price`). The
outcome is the error of the price, and otherwise the outcome for the priced choice
(`AllFundsRequest.choiceOutcome`): a proposal, or the missing value. A proposal of the function is
the first proposal of the request, before a split and free inputs.

By the contract of storage (`EverythingReports`), each unspent note or output is in at most one
report. The model takes this contract as given, and the function does not test it.

Under the preconditions of the request, a failure for the priced choice always has a reason
(`AllFundsRequest.choiceOutcome_cases`).

The wallet makes the checks of the request before it calls the function, and the function does not
repeat them: the preconditions of the request (`AllFundsRequest.MeetsPreconditions`), and the
further checks that the doc of `MeetsPreconditions` names. One of these is the check for a send-max
to a transparent recipient under a spend policy that permits coinbase outputs alone. The wallet
returns the error of that check, and neither `noEligibleInput` nor `inputsDoNotQualify` with the
coinbase outputs that the transaction excludes. -/
def everything (q : AllFundsRequest) (reports : EverythingReports) (lists : SearchLists) :
    Except RequestError (ProposalOutcome AllFundsReason) :=
  if q.passesRange lists = true then
    .ok (match q.everythingReason? reports lists with
      | some reason => .failure (some reason)
      | none =>
        match q.price lists (q.eligibleCounts lists) with
        | .error e => .error e
        | .ok c => q.choiceOutcome lists c)
  else .error .inputsOutOfRange

variable {q : AllFundsRequest} {reports : EverythingReports} {lists : SearchLists} {v : WalletView}

/-! ## The function and the reports -/

/-- The outcome of the function depends on the reports only through the four lists of the reason
`inputsDoNotQualify`: the classes and the value pools with an input worth more than the floor of its
class, each with its numbers. Let `reports` and `reports'` have the same four lists of the reason
`inputsDoNotQualify` for the request `q`. Then the function has the same value for both, for all
lists of the search. In particular, with reports that have no such input, the function has the value
that it has with empty reports. -/
theorem everything_congr_reports {reports' : EverythingReports}
    (hunqualified : q.unqualifiedInputs reports = q.unqualifiedInputs reports')
    (hephemeral : q.ephemeralOutputs reports = q.ephemeralOutputs reports')
    (hexcluded : q.excludedOutputs reports = q.excludedOutputs reports')
    (hnotUsable : q.notUsableNotes reports = q.notUsableNotes reports') (lists : SearchLists) :
    q.everything reports lists = q.everything reports' lists := by
  have hiff : q.EveryInputQualifies reports ↔ q.EveryInputQualifies reports' := by
    unfold EveryInputQualifies
    rw [hunqualified, hephemeral, hexcluded, hnotUsable]
  have hreason : q.everythingReason? reports lists = q.everythingReason? reports' lists := by
    unfold everythingReason?
    rw [hunqualified, hephemeral, hexcluded, hnotUsable]
    by_cases h : q.EveryInputQualifies reports
    · rw [ite_eq_right (Decidable.not_not.mpr h), ite_eq_right (Decidable.not_not.mpr (hiff.mp h))]
    · rw [ite_eq_left h, ite_eq_left (mt hiff.mpr h)]
  rw [everything, everything, hreason]

/-! ## Within the limits, the lists hold every eligible input -/

/-- Within the limits, the list of a named value pool holds every eligible note. Let the assumptions
hold, and let the numbers of eligible inputs be within the limits of the request. Then the eligible
notes of the list of a named value pool `x` are all eligible notes of the view, in the order of the
list. -/
theorem eligibleByValue_eq_of_withinLimits (ha : q.Assumptions lists v)
    (hwithin : q.withinLimits (q.eligibleCounts lists) = true) {x : Pool}
    (hx : q.namedPool x = true) :
    lists.eligibleByValue q.params q.locks x =
      (v x).orderWhere .mostValuableFirst q.locks fun note =>
        decide (q.params.floor < note.value) := by
  have hcap := (counts_le_caps ha.validEstimate ha.coversTransparentInputs (fun t hpos =>
    ha.classSize_pos t ((q.transparent_mem_classes_iff t).mp
      (mem_classes_of_eligibleCounts_pos hpos))) hwithin).1 x
  rw [← length_orderWhere_eq_eligibleCounts ha.agrees hx] at hcap
  rw [eligibleByValue_eq ha.agrees hx]
  exact List.take_of_length_le hcap

/-- Within the limits, the list of a source class holds every eligible output. The hypotheses are
those of `AllFundsRequest.eligibleByValue_eq_of_withinLimits`. The eligible outputs of the list of a
source class `t` are all eligible outputs of the view, in the order of the list. -/
theorem eligibleOutputsIn_eq_of_withinLimits (ha : q.Assumptions lists v)
    (hwithin : q.withinLimits (q.eligibleCounts lists) = true) {t : TransparentClass}
    (ht : q.params.sourceClasses t = true) :
    (q.contextWith 0).eligibleOutputsIn lists q.locks t =
      (v.outputsFor q.locks t).filter fun o => decide (q.params.outputFloor t < o.value) := by
  have hcap := (counts_le_caps ha.validEstimate ha.coversTransparentInputs (fun u hpos =>
    ha.classSize_pos u ((q.transparent_mem_classes_iff u).mp
      (mem_classes_of_eligibleCounts_pos hpos))) hwithin).2 t
  rw [eligibleCounts_transparent ha.agrees ht] at hcap
  rw [eligibleOutputsIn_eq ha.agrees ht]
  exact List.take_of_length_le hcap

/-- Within the limits, the first inputs of the lists are every eligible input.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`), and the numbers of eligible inputs
are within the limits of the request.

Conclusion: of each named value pool, every eligible note of the view is a first note of the list,
as many as there are eligible notes; and every output of the view in a lock class of the policy,
with a source class of the request and worth more than the floor of its class, is a first output. -/
theorem mem_first_of_withinLimits (ha : q.Assumptions lists v)
    (hwithin : q.withinLimits (q.eligibleCounts lists) = true) :
    (∀ x note, q.namedPool x = true → note ∈ (v x).eligibleFor q.locks q.params.floor →
        note ∈ q.firstNotes lists (q.eligibleCounts lists) x) ∧
      ∀ o, q.params.sourceClasses o.cls = true → o ∈ q.locks.classes.flatMap v.outputs →
        q.params.outputFloor o.cls < o.value →
          o ∈ q.firstOutputs lists (q.eligibleCounts lists) := by
  constructor
  · intro x note hx hnote
    unfold firstNotes
    rw [eligibleByValue_eq_of_withinLimits ha hwithin hx,
      ← length_orderWhere_eq_eligibleCounts ha.agrees hx,
      List.take_length]
    exact ((v x).orderWhere_perm ..).mem_iff.mpr hnote
  · intro o ht hview hvalue
    refine List.mem_flatMap.mpr ⟨o.cls, ((q.contextWith 0).mem_orderedClasses_iff _ _).mpr ht, ?_⟩
    rw [eligibleOutputsIn_eq_of_withinLimits ha hwithin ht, eligibleCounts_transparent ha.agrees ht,
      List.take_of_length_le (Nat.le_refl _)]
    exact List.mem_filter.mpr ⟨(v.outputsFor_perm q.locks o.cls).mem_iff.mpr
      (List.mem_filter.mpr ⟨hview, decide_eq_true rfl⟩), decide_eq_true hvalue⟩

/-- Within the limits, the input totals of the candidate are the totals of the wallet.

Hypotheses: the assumptions hold (`AllFundsRequest.Assumptions`); the numbers of eligible inputs are
within the limits of the request; and `k` is a named input class.

Conclusion: the total value that the wallet has for `k` in the test of the range is the input total
of the candidate of all eligible inputs. -/
theorem totals_candidateOf_eligibleCounts (ha : q.Assumptions lists v)
    (hwithin : q.withinLimits (q.eligibleCounts lists) = true) (k : InputClass) :
    k ∈ q.classes → q.eligibleTotal? lists k =
      some ((q.candidateOf lists (q.eligibleCounts lists)).totals k) := by
  intro hk
  obtain ⟨total, htotal⟩ := Option.isSome_iff_exists.mp
    (((q.passesRange_eq_true_iff lists).mp ha.passesRange).1 k hk)
  rw [htotal, eq_of_eligibleTotal? ha.agrees k hk total htotal]
  refine congrArg some (InputClass.of_notes_of_transparent (P := fun k => k ∈ q.classes →
    InputClass.ofParts _ _ k = (q.candidateOf lists (q.eligibleCounts lists)).totals k)
    (fun x hk => ?_) (fun t hk => ?_) k hk)
  · have hx := (q.notes_mem_classes_iff x).mp hk
    show _ = (((lists.eligibleByValue q.params q.locks x).map Note.value).take _).sum
    rw [eligibleByValue_eq_of_withinLimits ha hwithin hx, ← List.map_take,
      ← length_orderWhere_eq_eligibleCounts ha.agrees hx, List.take_length]
    rfl
  · have ht := (q.transparent_mem_classes_iff t).mp hk
    show _ = ((((q.contextWith 0).eligibleOutputsIn lists q.locks t).map
      SpendableOutput.value).take _).sum
    rw [eligibleOutputsIn_eq_of_withinLimits ha hwithin ht, eligibleCounts_transparent ha.agrees ht,
      ← List.map_take, List.take_length]
    rfl

end AllFundsRequest

end InputSelection
