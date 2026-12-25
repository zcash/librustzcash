import InputSelection.AllFundsMaxSpendable
import InputSelection.ClassRequest
import InputSelection.FewestNotes

/-!
# The two selections of a request by class

For a request by class, the wallet makes at most two selections. In both, it takes from a list of
each exact class the fewest first notes that are worth at least the amount
(`ClassRequest.exactNotes?`). What these notes are worth above the amounts is the excess
(`ClassRequest.excess`), and the excess has a use (`ClassRequest.exactUse?`): a change mode, or
none.

* In the first selection, the notes of each exact class come from its list by age. The candidate has
  these notes and every eligible input of every class with "all" (`ClassRequest.firstSelection`).
  The wallet makes no choice of counts.
* In the second selection, the notes of each exact class come from its list by value. The fixed
  inputs are these notes and every eligible input of the classes with `everything`. The wallet makes
  a selection of counts over the classes with `maxSpendable` (`ClassRequest.secondSelection`).

This module defines the stages of the function for a request, each as a function of its own:

* the reasons that depend on no selection (`ClassRequest.reasonBeforeSelection?`);
* the first stage (`ClassRequest.firstStage`). Its candidate passes when it is within the limits and
  the output of the request has at least its least value. When the first stage has no candidate that
  passes, the wallet goes on to the second stage. There are four causes: some exact class gives no
  notes, the excess has no use, the layout breaks a limit, or the value is less than the least
  value. An error of the fee rule ends the request;
* the second stage (`ClassRequest.secondStage`);
* the three together (`ClassRequest.step`).

The value of a stage is a `ClassStep`: selected inputs (`SelectedInputs`), a failure with its reason
(`ClassReason`), or an error. Selected inputs of the second stage can leave the output with less
than its least value. The wallet then has no proposal, and it can still report the fee for them.

The candidate of the selected inputs (`ClassRequest.candidateOf`) and the value that the output has
with them (`ClassRequest.valueOf`) are functions of the selected inputs. The model does not store
them. The theorems on the selections are in the module `ClassSelectionFacts`.

No definition of this module names a particular value pool, a particular input class or a kind of
transparent output.
-/

namespace InputSelection

/-! ## The reasons -/

/-- The cause for which the wallet refuses a positive excess. -/
inductive ChangeRefusal where
  /-- The transaction can have a change output, and the excess is less than the change threshold
  `threshold` of that output. The threshold is a natural number, and can exceed `MAX_MONEY`. -/
  | belowThreshold (threshold : Nat)
  /-- The value pool of the change is closed: it is in the first or the second stage of closure. -/
  | changePoolClosed
  /-- The account cannot receive change in the value pool of the change, which is in neither stage
  of closure. The value pool can be open, or not active, which a caller can specify. -/
  | cannotReceiveChange
  deriving DecidableEq, Repr

/-- The reason for which a request by class has no proposal. -/
inductive ClassReason where
  /-- A reason that an all-funds request has too. For a request by class, it is one of four: inputs
  of a class with `everything` do not qualify; the request has no exact class, and no class with
  "all" has an eligible input; a layout breaks a limit; or a value is missing. -/
  | allFunds (reason : AllFundsReason)
  /-- The eligible notes of the exact class `pool` are worth `total` together, which is less than
  the amount `amount`. It is the first such class in the pool order. -/
  | exactAmountMissing (pool : Pool) (total amount : Nat)
  /-- The amount of the exact class `pool` needs more notes than its cap. It is the first such class
  in the pool order. The layout of one note more than the cap, with the output of the request and
  without a change output, breaks the limit `limit` first. -/
  | exactAmountOverCap (pool : Pool) (limit : Limit)
  /-- The wallet refuses the excess `excess` of the second selection, for the cause `cause`. -/
  | changeRefused (excess : Nat) (cause : ChangeRefusal)
  deriving DecidableEq, Repr

/-! ## Selected inputs -/

/-- The inputs that the wallet selects for a request by class, with the use of their excess. -/
structure SelectedInputs where
  /-- The notes of the exact classes. The value is the empty list for every other value pool. -/
  exactNotes : Pool → List Note
  /-- The use of the excess of these notes. -/
  use : ExcessUse
  /-- For each class with "all", the number of its inputs. The inputs are the first ones of its
  list. The number is 0 for every other input class. -/
  counts : SpendCounts

/-- Equality of selected inputs is decidable. Two values are equal exactly when they have the same
notes in each value pool, the same use and the same count in each input class. The instance is the
conjunction of the three equalities, so `decide` can evaluate it. -/
instance : DecidableEq SelectedInputs := fun s s' =>
  decidable_of_iff (s.exactNotes = s'.exactNotes ∧ s.use = s'.use ∧ s.counts = s'.counts) (by
    cases s
    cases s'
    rw [SelectedInputs.mk.injEq])

/-- The value of a stage of the function for a request by class. -/
inductive ClassStep where
  /-- The wallet selects the inputs `inputs`. -/
  | selected (inputs : SelectedInputs)
  /-- There is no selection, for the reason `reason`. In the value of `ClassRequest.step`, which has
  the stages in their order, the reason is present under `ClassRequest.Assumptions`. A stage outside
  that order can have a failure without a reason. -/
  | failure (reason : Option ClassReason)
  /-- The error `err` ends the request. -/
  | error (err : SearchError)

/-- Equality of the values of a stage is decidable. For two selections, the instance is that of the
selected inputs, and `decide` can evaluate it. -/
instance : DecidableEq ClassStep
  | .selected s, .selected s' => decidable_of_iff (s = s') (by rw [ClassStep.selected.injEq])
  | .failure r, .failure r' => decidable_of_iff (r = r') (by rw [ClassStep.failure.injEq])
  | .error e, .error e' => decidable_of_iff (e = e') (by rw [ClassStep.error.injEq])
  | .selected _, .failure _ => isFalse fun h => nomatch h
  | .selected _, .error _ => isFalse fun h => nomatch h
  | .failure _, .selected _ => isFalse fun h => nomatch h
  | .failure _, .error _ => isFalse fun h => nomatch h
  | .error _, .selected _ => isFalse fun h => nomatch h
  | .error _, .failure _ => isFalse fun h => nomatch h

namespace ClassRequest

/-! ## The notes of the exact classes -/

/-- The notes of the exact classes from a list of each. The argument `q` is the request, and `list`
is the list of notes of each value pool. The result has, for each value pool, the fewest first notes
of its list that are worth at least its exact amount, and so no note without an exact amount. It is
`none` when the list of some exact class is worth less than its amount. -/
def exactNotes? (q : ClassRequest) (list : Pool → List Note) : Option (Pool → List Note) :=
  if ∀ x, (fewestNotesWorth? (q.exactAmount x) (list x)).isSome = true then
    some fun x => (fewestNotesWorth? (q.exactAmount x) (list x)).getD []
  else none

/-- The excess in zatoshis: what the notes of the exact classes are worth above the amounts, over
all exact classes together. The argument `q` is the request, and `notes` is the notes of the exact
classes, which are worth at least the amount in each class. -/
def excess (q : ClassRequest) (notes : Pool → List Note) : Nat :=
  sumPools fun x => Note.valueSum (notes x) - q.exactAmount x

/-- The use of the excess of the notes of the exact classes, or `none` when the wallet refuses the
excess. The argument `q` is the request, and `notes` is the notes. The inputs of the classes with
"all" have no effect on it. -/
def exactUse? (q : ClassRequest) (notes : Pool → List Note) : Option ExcessUse :=
  excessUse? q.settings q.changePool? (q.excess notes)

/-! ## The selections of counts -/

/-- The fixed context with the output of the request at a value. The argument `q` is the request,
and `r` is the value. The spend policy permits the classes with "all" alone, and the listed change
modes are those for an excess (`excessModes`). -/
def contextWith (q : ClassRequest) (r : Nat) : SearchContext :=
  { q.allPart.contextWith r with listedModes := fun _ _ => excessModes q.changePool? }

/-- The context of rules V0 to V3 with the output of the request at a value. The argument `q` is the
request, and `r` is the value. -/
def rules (q : ClassRequest) (r : Nat) : RuleContext :=
  (q.contextWith r).ruleContext .general

/-- The residual context of a request, for the notes of the exact classes and a change mode. The
argument `q` is the request, `notes` is the notes, and `mode` is the change mode. The residual is
the value of the output of the request: the input totals, less the excess, less the mode fee. The
excess is change or a part of the fee, and is no part of that value in either case. -/
def residualContext (q : ClassRequest) (notes : Pool → List Note) (mode : ChangeMode) :
    ResidualContext :=
  { layout := q.context.layout
    feeRule := q.context.feeRule
    limits := q.context.limits
    rules := q.rules 0
    mode := mode
    pathBound := .unbounded
    deducted := q.excess notes }

/-- The first selection. The argument `q` is the request, `lists` is the lists, `notes` is the notes
of the exact classes, and `mode` is the change mode. The notes are the fixed inputs, and the classes
are those with "all". The wallet uses it for one choice alone: the full numbers of eligible inputs,
`q.allPart.eligibleCounts lists`. These numbers can be above the caps, and so above the lengths of
the lists. The candidate of the choice then has a greater count than its input total has values, and
its layout breaks a limit. So the wallet computes the price of the choice only when the choice is
within the limits. -/
def firstSelection (q : ClassRequest) (lists : SearchLists) (notes : Pool → List Note)
    (mode : ChangeMode) : CountSelection :=
  { q.residualContext notes mode with
    fixed := Candidate.ofNotes notes []
    classes := q.allPart.classes
    values := q.allPart.values lists }

/-- The second selection. The argument `q` is the request, `lists` is the lists, `notes` is the
notes of the exact classes, and `mode` is the change mode. The fixed inputs are every eligible input
of the classes with `everything`, and the notes. The classes of the choices are those with
`maxSpendable`. The counts of the inputs of the classes with `everything` are their full numbers of
eligible inputs. -/
def secondSelection (q : ClassRequest) (lists : SearchLists) (notes : Pool → List Note)
    (mode : ChangeMode) : CountSelection :=
  { q.residualContext notes mode with
    fixed := (q.everythingPart.candidateOf lists (q.everythingPart.eligibleCounts lists)).add
      (Candidate.ofNotes notes [])
    classes := q.maxSpendablePart.classes
    values := q.maxSpendablePart.values lists }

/-! ## The stages -/

/-- The reason that depends on no selection. The argument `q` is the request, `reports` is the
reports of storage, and `lists` is the lists. The result is the first of these reasons that applies,
and `none` when none applies:

* an input of a class with `everything` does not qualify (`AllFundsRequest.EveryInputQualifies` for
  the classes with `everything` alone);
* the eligible notes of some exact class are worth less than its amount. The reason has the first
  such class;
* there is no exact class, and no class with "all" has an eligible input. -/
def reasonBeforeSelection? (q : ClassRequest) (reports : EverythingReports) (lists : SearchLists) :
    Option ClassReason :=
  if ¬ q.everythingPart.EveryInputQualifies reports then
    some (.allFunds (.inputsDoNotQualify (q.everythingPart.unqualifiedInputs reports)
      (q.everythingPart.ephemeralOutputs reports) (q.everythingPart.excludedOutputs reports)))
  else
    match Pool.first? fun x =>
      decide ((lists.eligibleTotal? q.locks x).getD 0 < q.exactAmount x) with
    | some x =>
      some (.exactAmountMissing x ((lists.eligibleTotal? q.locks x).getD 0) (q.exactAmount x))
    | none =>
      if (∀ x, q.exactAmount x = 0) ∧ ∀ k, q.allPart.eligibleCounts lists k = 0 then
        some (.allFunds .noEligibleInput)
      else none

/-- The first stage for given notes. The argument `q` is the request, `lists` is the lists, `notes`
is the notes of the exact classes, and `use` is the use of their excess. The wallet tests the limits
for these notes and the full numbers of eligible inputs of the classes with "all". Within the
limits, it computes the price. The result is the error of the price, which ends the request. It is
the selected inputs when the output has at least its least value, and `none` otherwise. -/
def firstStageWith (q : ClassRequest) (lists : SearchLists) (notes : Pool → List Note)
    (use : ExcessUse) : Except SearchError (Option SelectedInputs) :=
  let s := q.firstSelection lists notes use.mode
  if s.choiceWithinLimits (q.allPart.eligibleCounts lists) = true then
    match s.price (q.allPart.eligibleCounts lists) with
    | .error err => .error err
    | .ok c =>
      if (q.leastValue : Int) ≤ c.residual then
        .ok (some { exactNotes := notes, use := use, counts := c.counts })
      else .ok none
  else .ok none

/-- The first stage. The argument `q` is the request, and `lists` is the lists. The notes of the
exact classes come from the lists by age. The result is `none` when some exact class gives no notes,
and when the wallet refuses the excess. Otherwise it is `ClassRequest.firstStageWith` for the notes
and the use of their excess. For the result `none`, the wallet goes on to the second stage. -/
def firstStage (q : ClassRequest) (lists : SearchLists) :
    Except SearchError (Option SelectedInputs) :=
  match q.exactNotes? (lists.eligibleByAge q.locks) with
  | none => .ok none
  | some notes =>
    match q.exactUse? notes with
    | none => .ok none
    | some use => q.firstStageWith lists notes use

/-- The layout of one note more than the cap of an exact class. The argument `q` is the request, and
`x` is the value pool. The layout has the output of the request and no change output: the notes
beyond the cap are in no list, so their excess and its use are not known. -/
def overCapLayout (q : ClassRequest) (x : Pool) : TransactionLayout :=
  q.context.layout.layout (q.rules 0) (.noChangeOutput (q.changePool?.map .shielded))
    (SpendCounts.single (.notes x) (q.params.cap x + 1))

/-- The reason for an exact class that needs more notes than its cap. The argument `q` is the
request, and `lists` is the lists. The class is the first exact class whose list by value is worth
less than its amount. The reason has the first limit that the layout of one note more than the cap
of the class breaks (`ClassRequest.overCapLayout`). The result is `none` when there is no such
class, or when that layout is within the limits. -/
def overCapReason? (q : ClassRequest) (lists : SearchLists) : Option ClassReason :=
  (Pool.first? fun x => (fewestNotesWorth? (q.exactAmount x)
      (lists.eligibleByValue q.params q.locks x)).isNone).bind fun x =>
    (q.context.limits.firstBreak? q.context.layout (q.overCapLayout x)).map (.exactAmountOverCap x)

/-- The cause for which the wallet refuses a positive excess. The argument `q` is the request. The
wallet first tests whether the value pool of the change is in the first or the second stage of
closure. In every other state without a change output, the cause is that the account cannot receive
change there. That includes a value pool that is not active. -/
def changeRefusal (q : ClassRequest) : ChangeRefusal :=
  match q.changePool? with
  | some _ => .belowThreshold (changeThreshold q.settings .one)
  | none =>
    if q.context.closures q.poolOfChange = .firstStage ∨
        q.context.closures q.poolOfChange = .secondStage then .changePoolClosed
    else .cannotReceiveChange

/-- The second stage for given notes. The argument `q` is the request, `lists` is the lists, `notes`
is the notes of the exact classes, and `use` is the use of their excess. The result is the first of
these that applies:

* there are fixed inputs, and they break a limit alone: the failure with the first broken limit. The
  wallet computes no fee;
* the selection of counts ends with an error: that error;
* the wallet takes no choice, which it can do without fixed inputs alone: the reason of an all-funds
  request over the classes with `maxSpendable` (`AllFundsRequest.noChoiceReason?`);
* the selected inputs of the kept choice. The counts are those of the choice and the full numbers of
  eligible inputs of the classes with `everything`. The output can have less than its least
  value. -/
def secondStageWith (q : ClassRequest) (lists : SearchLists) (notes : Pool → List Note)
    (use : ExcessUse) : ClassStep :=
  let s := q.secondSelection lists notes use.mode
  if s.HasFixed ∧ s.withinLimits s.fixed.counts = false then
    .failure ((s.limits.firstBreak? s.layout (s.layoutOf s.fixed.counts)).map
      fun limit => .allFunds (.limitExceeded limit))
  else
    match s.select with
    | .error err => .error err
    | .ok none => .failure ((q.maxSpendablePart.noChoiceReason? lists).map .allFunds)
    | .ok (some c) => .selected
        { exactNotes := notes
          use := use
          counts := fun k => c.counts k + q.everythingPart.eligibleCounts lists k }

/-- The second stage. The argument `q` is the request, and `lists` is the lists. The notes of the
exact classes come from the lists by value. When some exact class gives no notes, the result is the
failure `q.overCapReason? lists`. When the wallet refuses the excess, it is the failure
`changeRefused` with the excess and its cause. Otherwise it is `ClassRequest.secondStageWith` for
the notes and the use of their excess. -/
def secondStage (q : ClassRequest) (lists : SearchLists) : ClassStep :=
  match q.exactNotes? (lists.eligibleByValue q.params q.locks) with
  | none => .failure (q.overCapReason? lists)
  | some notes =>
    match q.exactUse? notes with
    | none => .failure (some (.changeRefused (q.excess notes) q.changeRefusal))
    | some use => q.secondStageWith lists notes use

/-- The stages of a request in their order. The argument `q` is the request, `reports` is the
reports of storage, and `lists` is the lists. The result is the failure with the reason that depends
on no selection, when there is one. Otherwise it is the value of the first stage, when that stage
has an error or selected inputs, and the value of the second stage when it has neither. -/
def step (q : ClassRequest) (reports : EverythingReports) (lists : SearchLists) : ClassStep :=
  match q.reasonBeforeSelection? reports lists with
  | some reason => .failure (some reason)
  | none =>
    match q.firstStage lists with
    | .error err => .error err
    | .ok (some inputs) => .selected inputs
    | .ok none => q.secondStage lists

/-! ## The candidate of the selected inputs -/

/-- The notes of the selected inputs in each value pool. The argument `q` is the request, `lists` is
the lists, and `s` is the selected inputs. For a class with "all" the result has the first eligible
notes of its list, and for an exact class its notes. -/
def notesOf (q : ClassRequest) (lists : SearchLists) (s : SelectedInputs) : Pool → List Note :=
  fun x => q.allPart.firstNotes lists s.counts x ++ s.exactNotes x

/-- The transparent outputs of the selected inputs. The argument `q` is the request, `lists` is the
lists, and `s` is the selected inputs. -/
def outputsOf (q : ClassRequest) (lists : SearchLists) (s : SelectedInputs) :
    List SpendableOutput :=
  q.allPart.firstOutputs lists s.counts

/-- The candidate of the selected inputs. The argument `q` is the request, `lists` is the lists, and
`s` is the selected inputs. -/
def candidateOf (q : ClassRequest) (lists : SearchLists) (s : SelectedInputs) : Candidate :=
  Candidate.ofNotes (q.notesOf lists s) (q.outputsOf lists s)

/-- The value that the output of the request has with the selected inputs, as an integer that can be
less than 0. The argument `q` is the request, `lists` is the lists, and `s` is the selected inputs.
-/
def valueOf (q : ClassRequest) (lists : SearchLists) (s : SelectedInputs) : Int :=
  (q.residualContext s.exactNotes s.use.mode).residualOf (q.candidateOf lists s)

end ClassRequest

end InputSelection
