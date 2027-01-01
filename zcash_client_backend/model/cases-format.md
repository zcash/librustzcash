# The format of the cases

The program `selection-cases` calls functions of the Lean model on cases in JSON. A person or a
program that writes cases for another implementation of input selection can compare the results of
that implementation with the results of the model. This document gives the commands of the program,
the form of a case and of a result, and the JSON form of each Lean type in them. The
[README](README.md#build) tells how to build the program.

Contents:

- [The commands](#the-commands)
- [Errors](#errors)
- [The form of a case](#the-form-of-a-case)
- [General rules](#general-rules)
- [Keys for the elements of a finite domain](#keys-for-the-elements-of-a-finite-domain)
- [The entry point `balanceInMode`](#the-entry-point-balanceinmode)
- [The types of the input of `balanceInMode`](#the-types-of-the-input-of-balanceinmode)
- [The types of the result of `balanceInMode`](#the-types-of-the-result-of-balanceinmode)
- [A complete case](#a-complete-case)
- [The cases from the examples](#the-cases-from-the-examples)

## The commands

Each command reads the whole document into memory before it answers. The program has no limit on the
size of a document. So a caller must send documents that fit in memory, and can divide a large
number of cases among several documents.

### `selection-cases run`

The program reads one JSON document from the standard input:

```json
{"cases": []}
```

The program writes one JSON document to the standard output, on one line that ends with a line feed:

```json
{"results": []}
```

The array `results` has one result for each case, in the order of the cases. The exit status is 0. A
file for the command `check` is also an input for `run`: the program ignores the expected results.
The result of a call that returns an error of the model, for example `feeUnavailable`, is an
ordinary result, and the exit status is still 0.

### `selection-cases check <file>`

The program reads one JSON document with cases from the file. Each case has an expected result. The
program computes the result of each case and compares it with the expected one. The program compares
the values of the Lean type, so the order of keys and the white space make no difference.

For each mismatch, the program writes one line to the standard output, with the index of the case
(the first case has the index 0), the name of the case when it has one, the expected result and the
computed result:

```text
cases[1] "rule V0 fails": expected {"error":{"required":71,"type":"valueTooLow"}}, computed {"error":{"required":70,"type":"valueTooLow"}}
```

The last line on the standard output has the two numbers, for example `cases: 37, mismatches: 1`.
The exit status is 0 when every result equals its expected result, and 1 otherwise. For a file whose
array `cases` is empty, the exit status is 0.

## Errors

The exit status is 2, and the program writes a message to the standard error and nothing to the
standard output, in these cases:

- The command line is not one of the two commands.
- The program cannot read the input, or the input is not UTF-8.
- The program cannot decode the document. One error in one case is enough: the program gives no
  result for the other cases.

The exit status is also 2 when the program cannot write its output. A part of the output can then be
written.

The program checks a document in three stages, and each stage begins only when the stage before it
finds no problem in the whole document:

1. The program reads the characters of the document. It looks for a number that does not consist of
   digits alone, for an unpaired surrogate escape in a string, and for a key that an object has
   twice.
2. The JSON parser of Lean reads the document. It finds every other error of the JSON syntax.
3. The decoder compares the document with the form of its types.

The program reports the first problem that it detects. Because of the three stages and of the order
in which the decoder reads the keys of an object, this problem need not be the first one in the
order of the document.

A message for a problem in the document has a place, a colon, a space and the problem:

```text
cases[3].input.context.payouts.payments: missing field "sapling"
cases[0].input.inputs.totals["notes.orchard"]: the amount 2100000000000001 exceeds MAX_MONEY, which is 2100000000000000
document: not a JSON document: offset 16: expected: true
```

- **The place.** A place is a path of keys and array indexes from the whole document to a value. The
  word `document` stands for the whole document.
  - An index is in brackets and begins at 0: `[3]`.
  - A simple key is not empty and has only ASCII letters, digits, `_` and `?`. A simple key follows
    a full stop, and the first step of a path has no full stop: `cases`, `cases[3].input`.
  - Every other key is a JSON string in brackets: `["notes.orchard"]`. The empty key is `[""]`.
  - For a missing key, an unknown key, a duplicate key and an unpaired surrogate escape in a key,
    the place is that of the object. The message then has the key or the escape.
- **The offset.** Only a message of stage 2 has an offset, in bytes from the start of the document,
  and its place is always `document`. The messages of the other stages have no offset, also when the
  document is not JSON. For example, the message for `{"cases":[],"a":1e}` is that of stage 1 for
  the number `1e`, with the place `a`.

The messages for a wrong command line, for an input that the program cannot read and for an input
that is not UTF-8 have no place and no offset.

The wording of the messages is for people. A program must use the exit status alone.

## The form of a case

A case is an object with these keys:

| Key | Value | `run` | `check` |
| --- | --- | --- | --- |
| `name` | a string that says what the case is about | optional, ignored | optional |
| `entry` | the name of a function of the model, a string | required | required |
| `input` | the arguments of the function, an object | required | required |
| `expected` | the expected result | optional, ignored | required |

The keys `name` and `expected` are the only optional keys of the format. The command `run` accepts
every JSON value for each of the two, and its results do not depend on these values. The rules for
numbers, for surrogate escapes and for duplicate keys [below](#general-rules) apply to the whole
document, so they apply to the ignored values too. For the command `check`, `name` must be a string
when the case has it, and `expected` must have the form of a result.

The only value of `entry` that the program knows is `"balanceInMode"`.

## General rules

The JSON form of a value follows from its Lean type. The first row of this table that fits a type
gives its form. So the forms of `Nat`, `Bool`, `Option`, `List` and `Except` come before the rules
for structures and for inductive types:

| Lean type | JSON form |
| --- | --- |
| a natural number (`Nat`) | an integer |
| a Boolean (`Bool`) | `true` or `false` |
| an option (`Option α`) | `null` for `none`, and the form of `a` for `some a` |
| a list (`List α`) | an array, in the order of the list |
| a result (`Except ε α`) | `{"ok": a}` or `{"error": e}`, with the form of the value of type `α` or `ε` |
| a structure with exactly one field that is not a proof | the form of the value of that field |
| every other structure | an object with one key for each field that is not a proof: the Lean name of the field |
| every other inductive type, without constructor arguments | the name of the constructor, a string |
| every other inductive type, with a constructor argument | an object with the key `type`, see below |
| a function on a finite domain | an object with one key for each element of the domain |

- **Proofs.** A field of a structure that is a proof has no key. The program checks the condition
  that the proof states, and a value that breaks the condition is an error.
- **Structures with one value.** A structure with exactly one field that is not a proof has the form
  of the value of that field, without an object. These types of this document have such a form:
  - `Zatoshis`, with the field `val`: an integer of at most `MAX_MONEY`, for example `70`;
  - `Split`, with the field `leastValues`: an array of integers, for example `[10, 5]`;
  - `SizeSlot`, which is `Fin 2`, with the field `val`: the integer `0` or `1`.

  An amount of the type `Zatoshis` and an amount of the type `Nat` have the same form.
- **Inductive types.** This rule is for the types without a form of their own in the table. When
  some constructor of such a type takes an argument, every value of the type is an object. The value
  of the key `type` is the name of the constructor. The object has one more key for each argument,
  which is the Lean name of the argument. A constructor without an argument has the key `type`
  alone: `{"type": "one"}`. A Lean name can end in `?`, and the key then also ends in `?`:
  `{"type": "noChangeOutput", "successor?": null}`.
- **The context.** `RuleContext` is the one exception to the rule for structures: two of its fields
  have no key. The [entry point](#the-entry-point-balanceinmode) tells why.
- **Numbers.** An integer consists of the digits `0` to `9` alone. Only the integer `0` begins with
  the digit `0`. The program refuses a number with a sign, a fraction or an exponent, also when its
  value is a natural number: `-0`, `1.0` and `1e2` are errors. An integer can have any size, and the
  program keeps every digit. A field of the type `Nat` has no upper bound, so a value can exceed 64
  bits.
- **Keys.** Every key of a form is required, with the exception of `name` and `expected` in a case.
  A key that the form does not have is an error, and so is a key that an object has twice. The
  program compares keys and names exactly: the name `Sapling` is an error in the place of
  `sapling`.
- **Strings.** The program compares two strings after it has replaced the escape sequences of JSON.
  So `"\u0061"` and `"a"` are the same key. The program does not normalize Unicode: two strings with
  different code points are different. An escape of a UTF-16 surrogate must be in a pair of a high
  and a low surrogate, for example `"\ud83d\ude00"`. An unpaired surrogate escape, for example
  `"\ud800"`, is an error in every string of the document.
- **Order.** The order of the keys of an object has no meaning in the input. A reader of a result
  must not depend on the order of the keys.
- **Strictness.** The program never supplies a value for a missing key and never corrects a value. A
  field with a default value in Lean is also required.

## Keys for the elements of a finite domain

A JSON object represents a function on a finite domain. Three domains occur in the input of
`balanceInMode`. The key of a constructor with an argument is the name of the constructor, a full
stop and the key of the argument. The key of a structure is the keys of its fields, in the order of
the fields, with a full stop between two of them. The key of a Boolean is `true` or `false`, and the
key of a number is its digits.

### `Pool`

`Pool` is the type of the value pools. There are 3 keys, which are the names of the constructors:
`sapling`, `orchard` and `ironwood`.

### `TransparentClass`

A transparent input class has the fields `kind`, `slot` and `coinbase`. Its key is
`<kind>.<slot>.<coinbase>`. There are 8 keys:

- `legacy.0.false`, `legacy.0.true`, `legacy.1.false`, `legacy.1.true`
- `postQuantum.0.false`, `postQuantum.0.true`, `postQuantum.1.false`, `postQuantum.1.true`

### `InputClass`

An input class is the notes of a value pool, or a transparent input class. Its key is
`notes.<value pool>` or `transparent.<transparent input class>`. There are 11 keys:

- `notes.sapling`, `notes.orchard`, `notes.ironwood`
- `transparent.legacy.0.false`, `transparent.legacy.0.true`, `transparent.legacy.1.false`,
  `transparent.legacy.1.true`
- `transparent.postQuantum.0.false`, `transparent.postQuantum.0.true`,
  `transparent.postQuantum.1.false`, `transparent.postQuantum.1.true`

## The entry point `balanceInMode`

The function is `balanceInMode` in
[`InputSelection/Balance.lean`](InputSelection/Balance.lean). The input is an object with one key
for each argument of the function, and the key `listedChangeModes`:

| Key | Argument | Lean type |
| --- | --- | --- |
| `context` | `ctx`: the context of the rules, without two of its fields | `RuleContext` |
| `listedChangeModes` | a part of `ctx`: the [listed change modes](#the-listed-change-modes) | `List ChangeMode` |
| `changeMode` | `m`: the change mode | `ChangeMode` |
| `inputs` | `inputs`: the spend counts and the input totals of the candidate | `BalanceInputs` |
| `fee` | `fee?`: the fee, or `none` when the wallet could not compute it | `Option Zatoshis` |
| `auxiliaryFee` | `aux?`: the auxiliary fee, or `none` | `Option Zatoshis` |

The caller supplies `auxiliaryFee`. The program does not check that `null` goes with a change mode
without a successor, because `balanceInMode` does not require that.

The result has the Lean type `Except ModeError TransactionBalance`.

### The mode fee

`RuleContext` has the field `modeFee`, a function on the change modes and the spend counts. Its
domain is infinite, so the field has no JSON form, and the key `modeFee` is an error. The result of
`balanceInMode` does not depend on the mode fee, by the theorem `balanceInMode_eq_of_modeFee` in
[`SelectionCases/Balance.lean`](SelectionCases/Balance.lean). The program uses a context with the
mode fee 0.

### The listed change modes

`RuleContext` has the field `changeModes`, a function from source summaries (`SourceSummary`) to
lists of change modes. For each source summary, its value is the list of the change modes that the
change strategy of the wallet lists. `balanceInMode` uses this function only in rule V3, and only at
one source summary, that of the candidate of `inputs`. So the context has no key for the field, and
the key `changeModes` is an error. The input has the key `listedChangeModes` instead.

The value of `listedChangeModes` must be the list of the change modes that the change strategy lists
for the source summary of the candidate of `inputs`, in the order of the change strategy. The list
can be empty. The counts of `inputs` determine that source summary:

- its field `pools` is the set of the value pools with a positive count of notes: the value pools
  `x` for which `counts` has a positive value at the key `notes.x`;
- its field `coinbase` is `true` when `counts` has a positive value at a key that begins with
  `transparent.` and ends with `.true`, and `false` otherwise;
- its field `postQuantum` is `true` when `counts` has a positive value at a key that begins with
  `transparent.postQuantum.`, and `false` otherwise.

The program cannot check that the list is the right one, because a case does not have the change
strategy. The program uses a context that lists these change modes for every source summary. By the
theorem `balanceInMode_eq_of_changeModes` in
[`SelectionCases/Balance.lean`](SelectionCases/Balance.lean), `balanceInMode` returns the same
result for every context that has this list at the source summary of the candidate, and the same
other fields.

For a `changeMode` that is not a split, rule V3 holds exactly when the list contains `changeMode`.
For a split, rule V3 holds exactly when the list contains the change mode with one change output in
the same value pool. For a split in Ironwood, this element of the list is:

```json
{"type": "shielded", "pool": "ironwood", "outputs": {"type": "one"}}
```

## The types of the input of `balanceInMode`

Each type has its Lean definition in the file that the heading names, in the directory
`InputSelection/`. The doc comments there tell what each field means.

### `Zatoshis` (`Amounts.lean`)

An amount in zatoshis. The form is the number of zatoshis, an integer from 0 to `MAX_MONEY`, which
is 2100000000000000. A greater value is an error.

```json
70
```

### `Option Zatoshis`

`null`, or the form of `Zatoshis`.

```json
70
```

```json
null
```

### `Pool` (`Basic.lean`)

A value pool: `"sapling"`, `"orchard"` or `"ironwood"`.

```json
"ironwood"
```

### `PoolSet` (`Basic.lean`)

A set of value pools: a function from `Pool` to `Bool`. The value is `true` for each value pool in
the set.

```json
{"sapling": true, "orchard": false, "ironwood": true}
```

### `Closure` (`Closure.lean`)

A closure state: `"notClosed"`, `"firstStage"`, `"secondStage"` or `"notActive"`.

```json
"firstStage"
```

### `PoolClosures` (`Closure.lean`)

A closure state for each value pool: a function from `Pool` to `Closure`.

```json
{"sapling": "firstStage", "orchard": "firstStage", "ironwood": "notClosed"}
```

### `TransparentOutput` (`Payouts.lean`)

A transparent output. The keys `value` (in zatoshis) and `size` (in bytes) are integers.

```json
{"value": 25000, "size": 34}
```

### `Payouts` (`Payouts.lean`)

The payouts of a request, with these keys:

- `payments`: a function from `Pool` to `List Nat`, with the values of the payments in each value
  pool;
- `transparentPayments`: a list of `TransparentOutput`;
- `ephemeralOutput`: an `Option Nat`;
- `zip233Amount`: an integer.

The amounts in this type are of the type `Nat` and not `Zatoshis`, so an amount above `MAX_MONEY` is
no error.

The payouts can pay nothing: no payment, no transparent payment, no ephemeral output and the ZIP 233
amount 0. A case is a call of a balance function, and the program makes no check of a request. So it
returns the result of the balance function for such payouts, and not the error of the request.

```json
{
  "payments": {"sapling": [], "orchard": [], "ironwood": [60, 0]},
  "transparentPayments": [{"value": 25000, "size": 34}],
  "ephemeralOutput": null,
  "zip233Amount": 0
}
```

### `DustAction` (`RuleV1.lean`)

A dust action: `"reject"`, `"allowDustChange"` or `"addDustToFee"`.

```json
"reject"
```

### `DustOutputPolicy` (`RuleV1.lean`)

A dust output policy. The key `action` is a `DustAction`, `dustThreshold` is an integer, and
`transparentDustThreshold` is a function from `TransparentClass` to `Nat`. In Lean, the last field
has a default value, which is `dustThreshold` for every class. In JSON, all 8 keys are required.

```json
{
  "action": "reject",
  "dustThreshold": 5,
  "transparentDustThreshold": {
    "legacy.0.false": 5,
    "legacy.0.true": 5,
    "legacy.1.false": 5,
    "legacy.1.true": 5,
    "postQuantum.0.false": 5,
    "postQuantum.0.true": 5,
    "postQuantum.1.false": 5,
    "postQuantum.1.true": 5
  }
}
```

### `SplitDivision` (`ChangeOutputs.lean`)

The way in which the wallet divides an amount among the outputs of a split: `"equalParts"` or
`"allToFirst"`.

```json
"equalParts"
```

### `ChangeSettings` (`RuleV1.lean`)

The settings of rule V1. The key `dustPolicy` is a `DustOutputPolicy`, `maxSurplusToFee` is an
integer, `splitDivision` is a `SplitDivision`, and `hasMemo` is a Boolean.

```json
{
  "dustPolicy": {
    "action": "addDustToFee",
    "dustThreshold": 5,
    "transparentDustThreshold": {
      "legacy.0.false": 5,
      "legacy.0.true": 5,
      "legacy.1.false": 5,
      "legacy.1.true": 5,
      "postQuantum.0.false": 5,
      "postQuantum.0.true": 5,
      "postQuantum.1.false": 5,
      "postQuantum.1.true": 5
    }
  },
  "maxSurplusToFee": 100,
  "splitDivision": "equalParts",
  "hasMemo": true
}
```

### `Split` (`ChangeOutputs.lean`)

A split of the change. The form is the list of the least values, an array of integers. The list has
at least two elements, each element is positive, and each is at least every later one. Every other
list is an error.

```json
[10, 5]
```

### `ChangeOutputs` (`ChangeOutputs.lean`)

The shielded change outputs of a change mode. The constructor `one` has no argument. The constructor
`split` has the argument `s`, a `Split`.

```json
{"type": "one"}
```

```json
{"type": "split", "s": [10, 5]}
```

### `TransparentKind` (`InputClass.lean`)

The kind of a transparent output: `"legacy"` or `"postQuantum"`.

```json
"legacy"
```

### `SizeSlot` (`InputClass.lean`)

A size slot: the integer 0 or 1. A greater value is an error.

```json
0
```

### `TransparentChange` (`TransparentChange.lean`)

A transparent change output. The key `size` is an integer (in bytes), `kind` is a `TransparentKind`,
and `slot` is a `SizeSlot`.

```json
{"size": 34, "kind": "legacy", "slot": 0}
```

### `Successor` (`Mode.lean`)

The successor of a change mode without a change output. The constructor `shielded` has the argument
`pool`, a `Pool`. The constructor `transparent` has the argument `output`, a `TransparentChange`.

```json
{"type": "shielded", "pool": "ironwood"}
```

```json
{"type": "transparent", "output": {"size": 34, "kind": "legacy", "slot": 0}}
```

### `ChangeMode` (`Mode.lean`)

A change mode has one of these forms:

- `shielded`, with the arguments `pool`, a `Pool`, and `outputs`, a `ChangeOutputs`;
- `transparent`, with the argument `output`, a `TransparentChange`;
- `noChangeOutput`, with the argument `successor?`, an `Option Successor`.

```json
{"type": "shielded", "pool": "ironwood", "outputs": {"type": "one"}}
```

```json
{"type": "transparent", "output": {"size": 34, "kind": "legacy", "slot": 0}}
```

```json
{"type": "noChangeOutput", "successor?": {"type": "shielded", "pool": "ironwood"}}
```

### `RuleContext` (`RuleContext.lean`)

The context of the rules, with these keys:

- `closures`: a `PoolClosures`;
- `payouts`: a `Payouts`;
- `settings`: a `ChangeSettings`;
- `usable` and `canReceiveChange`: each a `PoolSet`.

The fields [`modeFee`](#the-mode-fee) and [`changeModes`](#the-listed-change-modes) have no key. The
case [below](#a-complete-case) has an example of a context.

### `SpendCounts` (`Sums.lean`)

The spend counts: a function from `InputClass` to `Nat`.

```json
{
  "notes.sapling": 0,
  "notes.orchard": 0,
  "notes.ironwood": 1,
  "transparent.legacy.0.false": 2,
  "transparent.legacy.0.true": 0,
  "transparent.legacy.1.false": 0,
  "transparent.legacy.1.true": 0,
  "transparent.postQuantum.0.false": 0,
  "transparent.postQuantum.0.true": 0,
  "transparent.postQuantum.1.false": 0,
  "transparent.postQuantum.1.true": 0
}
```

### `BalanceInputs` (`Balance.lean`)

The spend counts and the input totals of a candidate. The key `counts` is a `SpendCounts`, and
`totals` is a function from `InputClass` to `Zatoshis`. The program does not compare the two: a
class with the count 0 can have a positive total.

The case [below](#a-complete-case) has an example.

## The types of the result of `balanceInMode`

### `Except ModeError TransactionBalance`

An object with exactly one key: `ok` with a `TransactionBalance`, or `error` with a `ModeError`.

```json
{"ok": {"changeValues": [18, 12], "feePaid": 10}}
```

```json
{"error": {"type": "feeUnavailable"}}
```

### `TransactionBalance` (`Balance.lean`)

A balance. The key `changeValues` is a list of `Zatoshis`, in the order of the change outputs, and
`feePaid` is a `Zatoshis`.

```json
{"changeValues": [30], "feePaid": 10}
```

### `ModeError` (`Balance.lean`)

An error of `balanceInMode`. The type has 6 constructors:

| Constructor | Argument |
| --- | --- |
| `changeModeNotPermitted` | none |
| `feeUnavailable` | none |
| `inputTotalOutOfRange` | none |
| `valueTooLow` | `required`, an `Option Zatoshis` |
| `closedPoolDeposit` | `valuePool`, a `Pool` |
| `changeBelowThreshold` | `surplus`, a `Zatoshis` |

One example of each, in the same order:

```json
{"type": "changeModeNotPermitted"}
```

```json
{"type": "feeUnavailable"}
```

```json
{"type": "inputTotalOutOfRange"}
```

```json
{"type": "valueTooLow", "required": 70}
```

```json
{"type": "closedPoolDeposit", "valuePool": "sapling"}
```

```json
{"type": "changeBelowThreshold", "surplus": 2}
```

For `valueTooLow`, the key `required` is present also without an amount:
`{"type": "valueTooLow", "required": null}`.

## A complete case

This document has one case with an expected result, and is an input for both commands. The candidate
has one note of 100 in Ironwood. So the source summary of the candidate has the source value pool
Ironwood, and its fields `coinbase` and `postQuantum` are `false`. The change strategy lists one
change output in Ironwood for this source summary.

```json
{
  "cases": [
    {
      "name": "one change output in Ironwood",
      "entry": "balanceInMode",
      "input": {
        "context": {
          "closures": {"sapling": "firstStage", "orchard": "firstStage", "ironwood": "notClosed"},
          "payouts": {
            "payments": {"sapling": [], "orchard": [], "ironwood": [60]},
            "transparentPayments": [],
            "ephemeralOutput": null,
            "zip233Amount": 0
          },
          "settings": {
            "dustPolicy": {
              "action": "reject",
              "dustThreshold": 5,
              "transparentDustThreshold": {
                "legacy.0.false": 5,
                "legacy.0.true": 5,
                "legacy.1.false": 5,
                "legacy.1.true": 5,
                "postQuantum.0.false": 5,
                "postQuantum.0.true": 5,
                "postQuantum.1.false": 5,
                "postQuantum.1.true": 5
              }
            },
            "maxSurplusToFee": 100,
            "splitDivision": "equalParts",
            "hasMemo": false
          },
          "usable": {"sapling": true, "orchard": true, "ironwood": true},
          "canReceiveChange": {"sapling": true, "orchard": true, "ironwood": true}
        },
        "listedChangeModes": [{"type": "shielded", "pool": "ironwood", "outputs": {"type": "one"}}],
        "changeMode": {"type": "shielded", "pool": "ironwood", "outputs": {"type": "one"}},
        "inputs": {
          "counts": {
            "notes.sapling": 0,
            "notes.orchard": 0,
            "notes.ironwood": 1,
            "transparent.legacy.0.false": 0,
            "transparent.legacy.0.true": 0,
            "transparent.legacy.1.false": 0,
            "transparent.legacy.1.true": 0,
            "transparent.postQuantum.0.false": 0,
            "transparent.postQuantum.0.true": 0,
            "transparent.postQuantum.1.false": 0,
            "transparent.postQuantum.1.true": 0
          },
          "totals": {
            "notes.sapling": 0,
            "notes.orchard": 0,
            "notes.ironwood": 100,
            "transparent.legacy.0.false": 0,
            "transparent.legacy.0.true": 0,
            "transparent.legacy.1.false": 0,
            "transparent.legacy.1.true": 0,
            "transparent.postQuantum.0.false": 0,
            "transparent.postQuantum.0.true": 0,
            "transparent.postQuantum.1.false": 0,
            "transparent.postQuantum.1.true": 0
          }
        },
        "fee": 10,
        "auxiliaryFee": null
      },
      "expected": {"ok": {"changeValues": [30], "feePaid": 10}}
    }
  ]
}
```

The command `run` answers with this document:

```json
{"results":[{"ok":{"changeValues":[30],"feePaid":10}}]}
```

## The cases from the examples

The directory `cases/` has one file for each example module with an example that states a value of
`balanceInMode`:

- [`cases/balance.json`](cases/balance.json), for
  [`InputSelection/Examples/BalanceCases.lean`](InputSelection/Examples/BalanceCases.lean). The part
  of a name before the colon stands for the heading of the example in the Lean file, and the rest
  tells what the example is about.
- [`cases/transparent-change.json`](cases/transparent-change.json), for
  [`InputSelection/Examples/TransparentChangeCases.lean`](InputSelection/Examples/TransparentChangeCases.lean).
- [`cases/change-mode-balance.json`](cases/change-mode-balance.json), for
  [`InputSelection/Examples/ChangeModeBalanceCases.lean`](InputSelection/Examples/ChangeModeBalanceCases.lean).
  These cases have a change mode without a change output, a split in Orchard or in Sapling, a P2SH
  change output or a post-quantum change output.

In the last two files, a name begins with the name of the module.

An example that states the values of several calls has one case for each call. An example about
every dust action has one case for each stated call and each dust action: with two calls and three
dust actions, it has six cases. The cases are in the order of the examples. For an example about
every dust action, all cases of one dust action come before the cases of the next one. The expected
result of a case is the value that the example states. An example that states no value has no case.
Among these is the last example of `BalanceCases.lean`, which states only that a balance exists.
