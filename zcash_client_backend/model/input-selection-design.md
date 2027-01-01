# Input selection: model, rules and design

Status: draft. This document specifies **new rules** for input selection
and for change. It does not transcribe the current behaviour. Section 11 lists every
difference from the current behaviour. Section 14 lists the open questions. Section 15
specifies transparent inputs, shielding, send-max and the post-quantum transfer.
Section 19 describes the formal statement of the rules in Lean, which is in the
directory of this document.

The code references of sections 4 to 10 are to `zcash/librustzcash` at commit
`1e6d71817c`. #3715, #3749 and #3728 merged after that commit, and the release followed.
Sections 11 and 15 describe the released code, at commit `d43baaf3fb`. The files
`fees/common.rs` and `fees.rs` are the same at both commits.

## 1. Purpose

Input selection in `zcash_client_backend` has a family of long-standing defects. The
current rules grew case by case and have gaps. This document gives a model of the
problem, a set of rules that follows from the model, and a design that implements the
rules.

The design divides the work between three parties:

- **Storage** (`zcash_client_sqlite` and other implementations of `InputSource`) decides
  which notes are spendable, and returns them in a requested order.
- **The change strategy** (an implementation of `ChangeStrategy`) knows the fee rule and
  the policy for change.
- **The selector** (`GreedyInputSelector`) chooses the notes. It knows the consensus
  limits and the spend policy of the caller.

## 2. Summary

1. A transaction has discrete properties: which value pools it spends from, where its
   change goes, and how many change outputs it has. This document calls one choice of
   these properties a **mode** (section 6.2).
2. Today the change strategy chooses the mode inside `compute_balance`. It chooses from
   the values of the selected notes, and it does not know the limits. The selector
   therefore cannot predict the result of a selection (section 4).
3. Under the new rules the selector chooses the mode. The change strategy lists the change
   modes that its policy permits. It prices a selection in a given mode from two small
   vectors: the number of notes spent from each value pool, and their total value in each
   value pool.
4. A transaction has exactly the change outputs of its mode. Without a change memo, a
   transaction whose inputs are consumed by its payouts and its fee has no change output.
   A change output has the value zero only when the caller gave a change memo, which the
   output then carries. The selector records the fee and the form of each bundle in the
   proposal, and the builder uses the recorded fee and the recorded forms.
5. The rules are built so that four laws hold (section 8.3). Under those laws, a selection
   that is **sufficient** in a **lower-bound mode** stays sufficient when its notes are
   replaced by more valuable notes (sections 3.1, 6.8 and 6.9). For each choice of note
   counts, the selector then needs to test only the most valuable notes. The search is
   complete for those selections.
6. Where dust or a fee of zero would need special machinery, the selector refuses the
   transaction.
7. Storage returns lists of spendable notes: for each value pool and each set of lock
   classes of an attempt (the preferred lock class alone, or both), one
   list with the oldest notes first and one with the most valuable notes first. The
   selector states the greatest length of each list. That length is the cap of the value
   pool (section 6.3): no transaction within the configured limits can spend more notes
   of the value pool. With the default limits the cap is 298 for Sapling (300 in the
   second stage of closure), and 101 for Orchard and for Ironwood. Storage applies every spendability condition before it
   truncates a list. For each list, storage also reports the count and the total value of
   the notes beyond the list. Storage receives numbers and never a fee rule. The
   oldest-first list holds only notes worth more than the floor. The most-valuable list
   has no such bound, so it can end in dust notes (item 12).
8. An ordinary payment prefers a transaction that does not cross value pools. A
   transaction that crosses draws on Sapling, then Orchard, then Ironwood. Its shielded change
   goes to an open value pool. If the account can receive change in no open value pool, the
   change can go to a source value pool in the first stage of closure (sections 8.4 and 10.1).
   For a strategy that can list that change, the selector tries the notes of each such value
   pool alone at the end of each group of lock classes, unless it has already tried them alone in
   that group.
9. The design has a place for two further inputs: a ZIP 233
   amount that the request carries, and note management in the manner of #3036
   (sections 6.1, 8.7 and 10.6).
10. Which value pools are closed is an input, and any value pool can be closed. Closure
    has two stages. In the first stage, the outputs of a transaction in the value pool
    must be worth zero, or strictly less than its spends there. In the second stage, a transaction
    creates no output in the value pool, also none of the value zero. A value pool can
    also be not active: a transaction then neither spends from it nor creates an output
    in it. The caller supplies the closure state of each value pool. The rules for
    payments, for change and for spends are stated for a closure state, and never for a
    named value pool. The selector chooses the padding of a Sapling bundle and the
    `enableOutputs` flag of an Orchard or an Ironwood bundle from the closure state of the value
    pool alone. The padding of an Orchard or an Ironwood bundle comes from the caller. In the
    first stage of closure every bundle keeps its default form (sections 6.1 and 6.6).
11. The selector does not shape a payment as a ZIP 318 migration transfer. Privacy for a
    migration is the task of `zcash_pool_migration`. The selector still prefers a
    transaction that does not cross value pools, and it respects the locks of a migration
    in progress. The design therefore has no canonical crossing, no Ironwood bundle that
    the selector leaves unpadded, no flag for an exact fee, no exception to law S3, and no
    search for a single
    note (sections 10.2 and 10.7).
12. A dust note is a note worth no more than the floor. The search never selects one.
    After the search, the selector adds dust notes as free inputs, where their spends do
    not raise the fee and an output of the transaction takes their value. A payment
    without a change output gets no free input. A free input can be in any permitted value pool whose bundle the
    transaction already has, also one that the search took no note from. The dust notes
    come from the end of the most-valuable lists, so free inputs need no storage call of
    their own (sections 9.2 and 10.6). The selector
    adds uneconomic transparent outputs in the same way, where the spend policy permits
    them, and only at the address of an input that the transaction has without them.
13. This document keeps two thresholds apart that are both called "dust". The **policy
    dust threshold** is a setting of the wallet for change. The **relay dust threshold**
    is the value below which nodes do not relay a transaction with a transparent output:
    54 zatoshis for a P2PKH or P2SH output, and 57 for a post-quantum output. A proposal
    never has a transparent output below its relay dust threshold (sections 6.5, 15.1 and 15.3).
14. A transaction that spends a transparent coinbase output has no transparent output,
    and the coinbase output is mature. The selector enforces these two consensus rules
    and no rule beyond them (section 15.4).

## 3. Terms

"Logical action", "marginal fee" and "grace actions" are terms of ZIP 317. "Canonical
denomination" and "anchor grid" are terms of ZIP 318.

### 3.1 Terms that this document defines

| Term | Meaning |
|---|---|
| Value pool | A shielded value pool: Sapling, Orchard or Ironwood (`ShieldedPool`). This document never uses "pool" for a set of notes. |
| Usable value pool | A value pool that a transaction can use as a source, for a payment or for change. The closure state of the value pool is not "not active", the transaction version can carry its bundle, storage can compute its anchor (section 9.2), and the wallet can build every form of bundle that the closure state can need (section 6.6). The closure state of the value pool can still rule out a payment or change (section 6.6). |
| Closure state | Of a value pool, at the target height: open, in the first stage of closure, in the second stage of closure, or not active. Each state is stricter than the state before it. The caller supplies the closure states, and any value pool can be closed (section 6.1). |
| First stage of closure | A closure state. The outputs of a transaction in the value pool must be worth zero, or strictly less than the notes that the transaction spends from the value pool (section 6.6). |
| Second stage of closure | A closure state. A transaction creates no real output in the value pool: no payment and no change output, also none of the value zero. A Sapling bundle of the value pool then has no output at all. An Orchard or an Ironwood bundle has its outputs disabled, and each of its actions carries a dummy output. A transaction can still spend the notes of the value pool (section 6.6). |
| Not active | A closure state. A transaction neither spends a note of the value pool nor creates an output in it. A value pool is not active before the network upgrade that introduces it, and after the protocol has retired it, as Sprout is today (section 6.6). |
| Closed value pool | A value pool in the first or the second stage of closure. |
| Form | Of a shielded bundle: its padding, and, for an Orchard or an Ironwood bundle, the value of its `enableOutputs` flag. The selector chooses the padding of a Sapling bundle and the flags from the closure state of the value pool, and takes the padding of an Orchard or an Ironwood bundle from its caller (section 6.6). |
| Open value pool | A value pool whose closure state is "open". |
| Crossing | A transaction crosses value pools if value moves between two value pools, or between a value pool and the transparent pool. A transaction does not cross if its inputs, its payouts and its change are all in one value pool. |
| Pool order | Sapling, Orchard, Ironwood: the order in which a transaction that crosses draws on the value pools. This is the order in which the network upgrades introduced the value pools, and a later value pool takes its place at the end. The pool order does not depend on the closure states. |
| Lock class | A spendable note has one of two lock classes, or none. The note is **unlocked** if it carries no lock, or the expiry height of its lock is below the target height. The note is **admitted-locked** if it carries a lock whose expiry height is not below the target height, and the `LockedInputPolicy` admits the owner of the lock. A note that carries a lock of any other owner that has not expired has no lock class, and the selector does not select it. No note has both lock classes. |
| Preferred lock class | Admitted-locked under `PreferLocked`. Unlocked under `PreferUnlocked` and under `Exclude`; under `Exclude` no admitted-locked note exists. The **lock classes of the policy** are both lock classes, and under `Exclude` the unlocked lock class alone. The **lock classes of an attempt** are the preferred lock class alone, or both lock classes; every query that the selector makes names one of these two sets (section 9.1). The contract of section 9.2 also covers a query for the other lock class alone, because it defines the answer for both lock classes from the answers for each. |
| Fixed context | The inputs of a search that the search does not change (section 6.1). |
| Source value pools | The set of value pools that a transaction spends from. Each contributes at least one note. For a candidate, they are the value pools with a positive spend count. With the input classes of section 15.1, they are the value pools whose notes are a source class. |
| Permitted value pool | A value pool that the spend policy of the caller allows as a source (section 6.1). This document says "listed", not "permitted", for a change mode that a strategy returns from `change_modes`. |
| Attempt | One try by the selector. An attempt fixes the source value pools, the lock classes (the preferred lock class alone, or both), and `Crossing` (section 8.1): whether the attempt is the attempt without a crossing of section 10.1, or not. The other attempts and the further attempts of section 10.1 have the same value of `Crossing`. Two attempts can have the same source value pools and lock classes and differ in `Crossing`; the selector makes each of them for which the strategy lists a change mode. `Crossing` names the kind of attempt. It does not say that value moves between value pools: a transaction of one of the other attempts can have its inputs, its payouts and its change in one value pool. "The attempt without a crossing" is likewise the name of a kind of attempt: its transaction does not cross when it has no change output or when its change stays in its value pool, and it crosses when section 8.4 gives it another destination of the change. An attempt does not fix the change mode. |
| Floor | The greatest amount by which one more logical action raises the fee, under the fee rule of the change strategy. The fee rule states its floor: no change strategy and no selector computes the floor from another number of the rule, and none has a default in its place. The fee here is a natural number, before any test of the range of `Zatoshis`. For a ZIP 317 rule the floor is the marginal fee of that rule at the target height. The standard rule has `zip317::marginal_fee`: 1,000 zatoshis from the fee reduction of ZIP 2009, and 5,000 zatoshis before it. A strategy with a non-standard ZIP 317 rule has the marginal fee of its own rule. No rule of this document depends on a number. For a fee rule with a fixed fee the floor is zero. The released ZIP 317 rules hold the marginal fee as `Zatoshis`, and the rule with a fixed fee holds a fixed fee, so this floor is within the range of `Zatoshis`. Section 15.1 gives a floor for each class of transparent input, which can be outside that range. |
| Eligible note | A spendable note that has a lock class and is worth more than the floor. Section 9.2 defines "spendable". The eligible notes of a value pool and a lock class are the eligible notes in that value pool with that lock class. The eligible notes of an attempt are the eligible notes in its source value pools with its lock classes. Two notes of one value pool are the same note exactly when they have the same position in the note commitment tree. Notes of different value pools can have the same position. |
| Oldest-first order | Of the eligible notes of an attempt, in one value pool: by position in the note commitment tree. In an attempt with both lock classes, the notes of the preferred lock class come first. |
| Dust note | A spendable note worth more than 0 and no more than the floor. Its spend can cost as much as the note is worth, so the note is an uneconomic input. The search never selects one. "Dust" has two other uses in this document, both for outputs: the policy dust threshold and the relay dust threshold. |
| Uneconomic input | An input worth more than 0 and no more than the floor of its class (section 15.1): a dust note, or a transparent output of that kind. The code uses the word in `check_for_uneconomic_inputs`. |
| Policy dust threshold | The value `T` of section 6.5: the threshold of the `DustOutputPolicy`, or, when the policy has none, the floor of the input class of an input that spends the change output, under every fee rule (section 6.5). A change output worth more than zero and less than that default would be an uneconomic input. `T` is a setting of the wallet. The released ZIP 317 strategies use the marginal fee as the default (`fees/zip317.rs:185-195`), and the released strategy with a fixed fee uses the fixed fee. |
| Relay dust threshold | Of a transparent output: the value below which nodes do not relay a transaction with that output. It is 54 zatoshis for a P2PKH or P2SH output, and 57 zatoshis for a post-quantum output (section 15.1). It is relay policy, not a consensus rule. A shielded output has none, because a node cannot see its value. |
| Free input | A dust note or an uneconomic transparent output that the selector adds to a result, where its spend does not raise the fee. A free transparent input is at the address of a transparent input that the transaction has without its free inputs (section 10.6). |
| Candidate | A set of distinct notes that the selector can evaluate in an attempt. In the search of section 10, its notes are eligible notes of the attempt, at least one in each source value pool of the attempt (section 6.2). The selector also evaluates the numbers of a candidate that it does not build, such as an all-notes candidate above a cap (section 10.8). After the search, a result can gain free inputs and the notes of a sweep (section 10.6). Section 15 extends candidates to transparent inputs. |
| Spend counts | Of a candidate: the number of its notes in each value pool. A vector with one entry for each value pool. In section 15.1 the vector has one entry for each input class. |
| Input totals | Of a candidate: the total value of its notes in each value pool. A vector with one entry for each value pool. In section 15.1 the vector has one entry for each input class. |
| Oldest-first candidate | For given spend counts: in each source value pool, the first eligible notes in the oldest-first order, as many as the spend count of that value pool. It exists when the spend counts are positive in exactly the source value pools of the attempt, and no spend count exceeds the number of eligible notes of its value pool. |
| Most-valuable candidate | For given spend counts: in each source value pool, the most valuable eligible notes, as many as the spend count of that value pool. It exists when the spend counts are positive in exactly the source value pools of the attempt, and no spend count exceeds the number of eligible notes of its value pool. Notes of equal value can give several such candidates, and all of them have the same input totals (section 6.9). |
| All-notes candidate | Of an attempt: all its eligible notes. |
| Payouts | The outputs that the request fixes: the payments in each value pool, the transparent payments, and the ephemeral output of ZIP 320. Each transparent payment has the serialized size of its output, which the fee rule and the relay dust threshold need (section 15.1). |
| ZIP 233 amount | The value that a version 7 transaction removes from circulation (ZIP 233). The request states the amount. The amount is zero when the request has none. |
| Request that pays nothing | A payment request (section 15.2) with no payout and a ZIP 233 amount of zero, also when the caller gave the zero. A payment of the value zero is a payout, so a request with one is not such a request. An all-funds request is never such a request. A request that pays nothing is an error (section 6.1). |
| Change mode | Where the change of a transaction goes, and in how many outputs: `c` change outputs in one named value pool, for `c` at least 1. A change mode with two or more outputs also names the least value of each output. Section 15.3 adds the change modes without a shielded change output. By sections 8.4 and 15.3, a transaction that spends notes can have transparent change or no change output. |
| Mode | The source value pools of a transaction together with its change mode. Within an attempt the source value pools are fixed, so a change mode determines a mode. Section 15.1 defines the mode of a transaction with transparent inputs. |
| Layout | For each shielded bundle of a transaction: the number of spends, the number of real outputs, and the number of dummy outputs, together with the two numbers that the kind of bundle gives for them: the logical actions for the fee, and the number that ZIP 218 bounds (section 17.3). The three counts give the logical actions, and they do not give the number that ZIP 218 bounds without the kind of bundle. For the transparent part: the serialized size of each of its outputs, and the number of its inputs of each class with the serialized size of an input of the class (section 15.1). Section 6.3 gives the function that computes the layout. |
| Mode fee | The fee that the fee rule gives for the layout of a mode with given spend counts (section 6.4). |
| Surplus | For a candidate in a mode: the sum of the input totals, minus the value of the payouts and the ZIP 233 amount, minus the mode fee. |
| Admissible | A candidate is admissible in a mode if `balance_in_mode` (section 8.1) succeeds for the spend counts and the input totals of the candidate, with the `crossing` of the attempt. That is: rules V3, V0, V2 and V1 hold, the fee rule gives a mode fee, and the sum of the input totals is within the range of `Zatoshis`. |
| Change threshold | Of a change mode: a value that section 6.5 gives. Rule V1 admits every surplus of at least the change threshold. |
| Sufficient | A candidate is sufficient in a mode if it is admissible in the mode and its surplus is at least the change threshold. |
| Lower-bound mode | Defined in section 6.8. |
| Limits | The shielded action limits and the bound on the size of a transaction. Both are configuration, and the selector uses the lesser of each configured value and the consensus value (section 6.3). Section 15.1 adds the byte budget for transparent inputs: the consensus rules have no value for it, and the selector uses the lesser of the configured value and the size bound that it applies. |
| Cap | Of a value pool: an upper bound on the number of notes of that value pool that any transaction within the limits can spend, whatever its mode. Section 15.1 defines the cap of a transparent input class. The selector computes the cap from the limits that it applies, which are the lesser of each configured value and the consensus value (section 6.3), and passes the cap to storage as the greatest length of a list. |
| Remainder | Of a storage query: the count and total value of the qualifying notes beyond the notes that the query returned (section 9.2). |
| Padding | Dummy spends or dummy outputs in a shielded bundle. They give an Orchard or an Ironwood bundle at least a minimum number of actions, and a Sapling bundle in the default form at least a minimum number of outputs (section 6.6). In an Orchard bundle from NU6.3, the output that the builder creates for the action of a spend counts as a dummy output. |
| Unpadded Ironwood bundle | An Ironwood bundle with a minimum of one action, not two. A ZIP 318 migration transfer has one. The released code also builds one for a canonical crossing. The selector of this design never chooses a padding: a transaction of the selector has such a bundle only if the caller passes that padding. |
| Canonical crossing | In the released code: a payment that the selector shapes as a ZIP 318 migration transfer. The transaction has an unpadded Ironwood bundle, and its fee equals `fees::canonical_crossing_fee`. This design has none. |
| Shielding transaction | A transaction that spends transparent inputs and has outputs only to internal shielded addresses. |
| Note-management policy | A policy that keeps the notes of the account close to a target distribution of values (#3036). The policy gives a split plan for the change, and a sweep plan for small notes (section 8.7). |
| Managed value pool | The value pool in which a note-management policy keeps its distribution. In #3036 this is the most recent value pool: Ironwood from NU6.3. A value pool in the second stage of closure cannot be the managed value pool (section 8.7). |
| Split plan | A list of values for the change outputs of a transaction, largest first. |
| Sweep | The notes that the selector adds to a result for the note-management policy, beyond the inputs that fund the payouts (section 10.6). Those inputs are the notes of the result and, in a result with a fixed set of transparent inputs (section 15.4), the inputs of the set. |
| Sweep plan | What a note-management policy allows a sweep to do: the notes that the selector may add, in the order of the policy, and the greatest number of actions of the bundle (`ConsolidationPlan` in #3036). |

### 3.2 Existing types that this document refers to

| Type | Meaning |
|---|---|
| `DustAction` | What the change strategy does with a surplus that is positive and below the policy dust threshold: `Reject`, `AllowDustChange` or `AddDustToFee`. Section 6.5 gives the rule for a shielded change mode, and section 15.3 gives the rule for a transparent change mode and for "no change output". |
| `DustOutputPolicy` | A `DustAction` and an optional policy dust threshold. When the policy has no threshold, the default is the floor of the input class of an input that spends the change output (section 6.5); each released strategy supplies a default of its own. The threshold can be zero. |
| `SplitPolicy` | A policy that wants the account to hold a target number of notes. When the account holds fewer, the policy asks for several change outputs. Each must be worth at least a minimum value. #3036 replaces this type with a note-management policy. |
| Wallet metadata (`AccountMeta`) | The number and the total value of the notes of the account that are worth more than a minimum value. A split policy reads the wallet metadata to decide how many change outputs it wants. The caller excludes the notes that the transaction spends. |
| Change memo | A memo that the caller wants on the change. Only a shielded change output can carry a memo. Only with a change memo can a change output have the value zero (section 6.2). |
| `LockedInputPolicy` | `Exclude`, `PreferUnlocked(owners)` or `PreferLocked(owners)`. A proposal can lock its inputs, so that another proposal does not select them. A `LockOwner` identifies the holder of such a lock. A note is locked while the expiry height of its lock is at or above the target height. |
| `NoteSelection::Accumulate` | The default. The selector accumulates the oldest eligible notes until they cover the payouts. |
| `NoteSelection::PreferSingle` | In the released code: the caller prefers a transaction that spends one note. Only the first try for a canonical crossing sets it. This design removes it. |
| `NoteSelection::PreferFewest` | Added by #3036. The caller prefers the transaction that spends the fewest notes. |
| `ChangeError::DustInputs` | The error with which `compute_balance` reports shielded inputs that are worth no more than the marginal fee and whose spend raises the fee. |
| `ConfirmationsPolicy` | The number of confirmations that a trusted output needs, and the number that an untrusted output needs. |

## 4. Why the current selector cannot be made complete

`GreedyInputSelector::propose_transaction`
(`zcash_client_backend/src/data_api/wallet/input_selection.rs`) repeats three steps:

1. It asks storage for notes worth at least `required`.
2. It calls `ChangeStrategy::compute_balance` on those notes
   (`zcash_client_backend/src/fees.rs:797`).
3. On `ChangeError::InsufficientFunds { required, .. }`, it repeats with the new
   `required`.

`compute_balance` makes four decisions that the selector cannot predict. The shared
implementation is `single_pool_output_balance`
(`zcash_client_backend/src/fees/common.rs:352`).

| Decision of the change strategy | The decision depends on | Consequence |
|---|---|---|
| The value pool of the change (`select_change_pool`, `fees/common.rs:188`) | The input total of each value pool, compared with an estimate of the change | With one more note, the change can go to another value pool. The fee and the action counts then rise or fall. |
| The number of change outputs (`fees/common.rs:644,764`; `SplitPolicy::split_count`, `fees.rs:607`) | The value of the change, and the number of notes left in the wallet | A selection with more value gets more change outputs. It can then break a limit that a selection with less value meets. |
| Whether change below the policy dust threshold is an error (`fees/common.rs:856`) | The value of the change | A selection whose value equals the payouts plus the fee is valid. A selection worth one zatoshi more is not. |
| Which inputs are uneconomic (`check_for_uneconomic_inputs`, `fees/common.rs:1135`) | The value of each note | Two selections with the same counts and the same total can get different results. |

The change strategy makes these decisions without knowledge of the limits. The selector
can only reject the result after `compute_balance` returns it. Because of these
decisions, a search that tests only the first notes of an order is not complete. The new rules remove the first, second and
fourth decision. They keep the third in two cases: a change below the policy dust
threshold is an error under `Reject`, and under `AddDustToFee` when the surplus without
a change output is above `K` (section 15.3, "A candidate between the two").

Storage adds two more obstacles:

- SQLite removes notes worth no more than the standard ZIP 317 marginal fee, whatever fee
  rule the caller uses (`zcash_client_sqlite/src/wallet/common.rs:918,957`).
- In the query that accumulates notes up to a target, SQLite computes the running sum of
  note values in SQL. It applies the confirmations rule afterwards, in Rust
  (`zcash_client_sqlite/src/wallet/common.rs:1000`). A note that fails the rule still
  counts toward the target. This was read from the code and has not been reproduced.

## 5. Principles of the new rules

- **Principle 1. The proposal states the fee and the form of each bundle.** A proposal records the
  fee of its transaction and the form of each shielded bundle (section 6.6). The
  wallet passes both to the builder. The transaction pays the recorded fee and has the recorded
  forms.
- **Principle 2. A mode has one fee.** The mode fee depends on the fixed context, the mode and the
  spend counts, and on nothing else.
- **Principle 3. Constraints come before preferences.** The split policy, the preferred value pool of
  the change, the oldest-first order and `NoteSelection::PreferFewest` are preferences. The limits and
  the rules for closed value pools are constraints. The selector satisfies the
  constraints first.
- **Principle 4. The change strategy sees no note. The selector computes no fee.**
- **Principle 5. Storage filters, orders and truncates.** Storage receives no fee rule and applies
  no preference.
- **Principle 6. Marginal cases are refused.** Where a surplus below the policy dust
  threshold, or a fee of zero, would need machinery of its own, the selector refuses the
  transaction.

## 6. The model

### 6.1 Fixed context

The following are fixed before the search starts. The search does not change them.

- The network and the target height.
- The transaction version, which is 7 (section 15.4).
- The anchor height of the request, which the confirmations policy gives as today. If
  storage gives no target height or no anchor height, the request fails with
  `SyncRequired`, before the routing, as today. Of the checks of a request, only the first one
  below, for a request that pays nothing, comes before that error.
  The
  selection does not depend on which anchor the wallet uses for a value pool in the
  second stage of closure (section 6.6).
- The usable value pools. Before the search, the selector asks storage which anchors
  storage can compute. The anchor of a value pool is the one that section 9.2 defines
  for the target height and the anchor height of the request, so that this answer and
  the answer of the storage call of section 9 are about the same root.
  `InputSource::anchor_computable` exists today and takes a value pool and one height.
  For a value pool that the consensus rules have put in the second stage at the target
  height, it must answer for the root before the stage started, so it also takes the
  target height. The storage
  call of section 9 reports the same fact from its own view. If the two answers differ,
  the selector starts again once, with the second answer. If the answers differ a second
  time, the selector returns an error. To start again is to go back to the request as
  the caller gave it, with its addresses and its payment indices. The selector takes
  the usable value pools from the second answer, routes every payment again, makes
  every check again, and reads the lists of storage again. It keeps no routed payment
  and no list of the first run. The routing can then take another receiver of an
  address, or return an error. An error of the routing or a failed check ends the
  request before the storage call of section 9, so it causes no second answer.
- The closure state of each value pool at the target height (section 6.6). The caller
  supplies the closure states, as the caller supplies the limits.
  For each value pool the selector uses the stricter of two states: the
  state that the caller supplies, and the state that the consensus rules give at the
  target height. The selector computes the second state
  from the consensus parameters, with the function of section 6.6; no height is a literal
  in the selector. A state of the caller that is less strict than the consensus state has
  no effect. A closure state holds no height.
- The limits (section 6.3).
- The padding of the Orchard bundle and of the Ironwood bundle (`BundlePadding`). The
  caller passes both with the request, and can pass the default of the builder
  (section 6.3).
- The payouts. Each payment is routed to a value pool or to a transparent output before
  the search. From NU6.3, a payment to an Orchard receiver is routed to Ironwood, so no
  transaction has an Orchard payment. The routing reads the closure states. A receiver
  is eligible if the value pool that would hold the payment is usable and open, or if
  the receiver is transparent. No payment goes to a value pool in the first or the
  second stage of closure: a payment there puts the
  recipient at risk, and the second stage allows none. The routing takes the most
  preferred eligible receiver of an address: a shielded receiver before the
  transparent receiver, and among shielded receivers the order of ZIP 316.
  So a payment to a unified address whose shielded receivers are all
  in closing value pools goes to its transparent receiver, if it has one, without a
  word from the caller: the owner of the address published that receiver. The same
  holds when a shielded receiver is not eligible because its value pool is open and not
  usable, as while storage has no anchor for that value pool: if no shielded receiver
  that the routing reads is eligible, the payment goes to the transparent receiver.
  A wallet without that anchor can
  spend no note of the value pool either. The spend policy and the
  `TransparentChangePolicy` of the caller decide whether the wallet can make the
  transaction (sections 15.3 and 15.4). A unified address holds at
  most one transparent receiver, a legacy address or a post-quantum receiver
  (`UnifiedAddress::transparent`, `zcash_keys/src/address.rs`), so the two need no
  order. The proposal names the value pool of each payment, and an application can
  show it before the user confirms. No request has an argument that names a receiver
  of an address: a caller who wants one receiver passes an address with that receiver
  alone. The routing reads the receivers of an
  address that the wallet supports and that the path accepts. A payment and a send-max
  accept every kind of receiver. A coinbase shielding accepts shielded receivers alone
  (section 15.5). The routing cannot route every payment, and it has two errors:
  - *No receiver to read.* The address has no receiver of a kind that the wallet
    supports and the path accepts. The wallet can put the payment in no value pool
    and in no transparent output. The routing returns an error that has the address,
    as the released routing does for a unified address
    (`GreedyInputSelectorError::UnsupportedAddress`; its error for a TEX address that
    the build does not support has no address).
  - *"No usable receiver".* The routing reads at least one receiver of the address,
    and none of those receivers is eligible. Each of them is shielded: where the path
    accepts a transparent receiver, that receiver is eligible. The error has the
    payment index of the payment. For each receiver that the routing reads, in the
    order of the routing, the error also has the value pool that would hold the
    payment, and a reason. The list is not empty. The reason is "closing" if that
    value pool is in the first or the second stage of closure, and "not usable"
    otherwise. A value pool that is not active is not usable (section 3.1), so its
    reason is "not usable". No value pool is the value pool of the error. The two
    reasons are a classification, and "closing" comes first for a value pool that is
    both closing and not usable. A reason does not say whether its cause passes. A
    value pool is closing by the consensus rules or by the closure state of the
    caller (above). A value pool that is not closing is not usable for want of an
    anchor, which a later request with another anchor height can have, or because the
    value pool is not active. An application that knows the closure states can tell
    these cases apart. The rule covers an address with one receiver too: a payment to
    a Sapling address while Sapling is closing gets this error, with one receiver.

  A payment index is the key of the payment in the request
  (`TransactionRequest::payments`, ZIP 321). The keys of a request need not be
  consecutive, and the selector does not number the payments again. The routing goes
  through the payments in increasing order of their payment indices, and returns the
  error of the first payment that it cannot route, whichever of the two errors that
  is. Each error is about one payment. A later payment can have an error too, and the
  caller can then get that error from a later request. The released routing does not
  have the error "no usable receiver", and it reads no closure state (row D33 of
  section 11).

  A transparent output carries no memo, and the routing can place a payment that has a
  memo at the transparent receiver of a unified address. When the routing has placed
  every payment, the selector tests each payment that has a memo. If the receiver of
  such a payment is transparent, the request is an error that has the payment index,
  as the released check of a proposal has it (`Zip321Error::TransparentMemo`). The
  selector returns the error of the first such payment in increasing order of the
  payment indices. An error of the routing comes before this error, also when its
  payment has a greater payment index. The selector makes this test before the
  preconditions below.
- For a ZIP 320 payment: the ephemeral transparent output of the first transaction. The
  value of that output covers the payments and the fee of the second transaction. The
  second transaction does not depend on the selected notes.
- The ZIP 233 amount of the request. The amount is not an output, and adds no logical
  action. In a ZIP 320 payment the first transaction removes the amount.
- The value pools in which the account can receive change: the usable value pools for
  which the account has a receiver, and that are not in the second stage of closure.
- The change memo of the caller, if any.
- The spend policy of the caller: the permitted value pools, the `LockedInputPolicy`, and
  the `NoteSelection`. A value pool is a source only if it is permitted and usable.
  For a request that names an ephemeral receiver, the selector reads the permitted
  value pools as none, wherever a rule of this document has them as sources: in the
  checks of the sources, in the queries for notes, in the attempts, in the free inputs
  and in the reports of a failed request (section 15.1).
  Where this document says that the spend policy permits a value pool as a source, it
  means the permitted value pools as the selector reads them.

The first check is for a payment (section 15.2). If the request pays nothing (section 3.1),
the selector returns the error "the request pays nothing", and it makes no search. The
selector makes this check before the routing and before every other check, and the check
needs no answer of storage. Today `propose_transfer` reads the target height and the anchor
height first (`wallet.rs:846-850`), so the check must come before that call. The error is a
variant of its own. It reports that the request
has no payout and no ZIP 233 amount above zero. It has no payment index and no value pool,
because the request has no payment. A request with a payment of the value zero passes the
check. So does a
request whose only content is a ZIP 233 amount above zero. An all-funds request fixes one
output that receives what is left. So an all-funds request is never a request that pays
nothing. The reason for
the error: a payment request without a payout and with a ZIP 233 amount of zero asks for nothing. Its
transaction would only pay a fee, or move value to the account that sent it.

The selector then checks seven preconditions before the search. A failed precondition is an
error of the request. It is not one of the reasons of section 10.8. The selector
checks the sixth precondition first, then the first, then the seventh, and then the
others in the order of the list, and reports the first that fails. Section 15 has three
more checks of a request: a transparent payout below its relay dust threshold
(section 15.1), no source left beside coinbase outputs for a request with a transparent
payout or under `RequireTransparentChange` (section 15.4), and an ephemeral receiver
with another transparent receiver (section 15.1). The
selector makes them in that order, after the seventh precondition and before the
second. They come before the fourth because each is about what the request names
alone, and a request that fails the second of them has no source at all. The sixth comes first because a value pool in the second
stage of closure is not usable until the builder supports its bundle (section 6.6): the
change of a shielding in such a value pool would otherwise always be reported as change
in a value pool that is not usable. The test of the range of section 10.1 follows the
preconditions, because it needs the lists of storage. The order applies to the request
after routing. The routing puts a payment at an eligible receiver alone. So every
payment of a routed request is in a value pool that is usable and open, or in a
transparent output, and the first and the sixth precondition hold for the payments
that the routing placed. A payment that the routing cannot place gets an error of the
routing, and not the error of one of these two preconditions.
The two preconditions stay in the list
for two reasons. Section 6.6 uses them as facts about every request. And a shielding
tests with them the value pool of its change, which no routing chooses
(section 15.5). From NU6.3 the value pool of a payment to an Orchard receiver is
Ironwood.

- Every value pool that holds a payment is usable. The routing gives this for every
  payment that it places (above), and for the recipient of a send-max and of a
  coinbase shielding (section 15.5). The precondition can fail for the change of a
  shielding, whose value pool no routing chooses. The error has the value pool that
  fails. Where several value pools fail, as they can in
  the model of section 19, which has no routing, the error has the first in the pool
  order. The error has no payment index. The sixth precondition comes
  first, so the value pool of this error is in neither stage of closure.
- For a ZIP 320 payment, the account has a P2PKH receiver for the ephemeral output.
- For a ZIP 320 payment, the second transaction is within the limits.
- The change strategy lists at least one change mode for some **potential attempt**. The
  potential attempts are these. First, one of the other attempts of section 10.1 for
  each non-empty set of value pools with queries: each value pool of the set is usable
  and permitted and has a cap of at least 1 (sections 6.3 and 9.2). Second, the attempt
  without a crossing, if the request meets the condition of section 10.1 on its payouts
  and the value pool of its payments has queries. The precondition does not ask for an
  eligible note, so a request that passes it can have no attempt. For a request that
  permits transparent sources, section 15.4 adds the potential source sets with
  transparent classes ("The fourth precondition with transparent sources"). If the
  request fails this precondition, and the same request without its change memo passes
  it, the error of the request says that no change output that the request can have
  carries the change memo (section 8.4).
- Version 7 is valid at the target height (section 15.4).
  A ZIP 233 amount needs version 7, and every transaction of the selector has that
  version, so the amount needs no test of its own.
- No value pool in the first or the second stage of closure holds a payment, also none
  of the value zero. The rule of the first stage admits a
  payment of the value zero; this precondition is stricter than the rule.
  The routing gives this for every payment that it places, as it gives the first
  precondition, and this precondition too can fail for the change of a shielding.
  The error has the value pool that fails, the first in the pool order where several
  fail, and no payment index.
- Every value pool whose bundle the padding of the caller requires is usable
  (section 6.3). A request has a padding for the Orchard bundle and for the Ironwood bundle
  alone, so no padding for the Sapling value pool can fail the test. A required bundle needs
  the anchor of its value pool, a transaction version that carries the bundle, and a
  builder that can build it; it needs no permission to spend, no eligible note and no
  cap. If several value pools fail, the error names the first in the pool order. Both
  the seventh and the fourth precondition read the usable value pools, so one change of
  the wallet can make both fail; the order above says which error the caller then gets.
  Without this precondition, a result can have a bundle of dummy actions in a value
  pool that is not active.

### 6.2 Mode

A mode fixes the discrete properties that the search can choose:

- **The source value pools.** A non-empty set of usable permitted value pools. The
  transaction spends at least one note from each. For a candidate, the source value
  pools are the value pools with a positive spend count. An attempt (section 10.1)
  generates only candidates whose source value pools are those of the attempt. A free
  input can add a source value pool to the proposal (section 10.6).
- **The change mode.** `c` change outputs in one named value pool, for `c` at least 1.
  Section 15.3 adds two change modes without a shielded change output, and says how
  each rule of sections 6 to 10 reads for them. Until section 15.3, "change mode" means
  a change mode of this kind, which section 15.3 calls a shielded change mode.

A transaction has exactly the change outputs of its change mode. A change output has the
value zero only if the caller gave a change memo, which the output then carries. A
transaction without a change memo that needs no change output has the change mode "no
change output" of section 15.3.

Today a payment whose change would be shielded, and whose inputs pay exactly for the
transaction with a change output, has a change output of value zero. The exception is
`AddDustToFee` without a change memo and with a positive policy dust threshold
(`fees/common.rs:590-598,864-869,878-903`; row D35 of section 11). The released code
creates that output to hide the sum of the inputs from an observer who knows the
payments. In this design the builder adds dummy outputs when it builds the transaction
from the proposal, in every bundle whose form has them (sections 6.6 and 17.3). The layout
counts the dummy outputs, and none of them
is a change output of the proposal. Whether an observer can tell that a transaction has
no change output depends on that padding, and not on the proposal. The default padding
fills a bundle up to two outputs or two actions. With one Ironwood spend and two
Ironwood payments, the bundle has two actions without a change output and three with
one, so the default padding does not hide the missing output there. A Sapling bundle
without Output descriptions, in the second stage of closure (section 6.6), shows that the
transaction has no Sapling output.

### 6.3 Layout and limits

One function of `zcash_client_backend` computes the layout. Its arguments are the fixed
context, the mode and the spend counts. The function applies the rules by which the
builder pads a bundle (section 17.3), with the padding of the fixed context. The caller
passes that padding with the request, for the Orchard bundle and for the Ironwood bundle
(`BundlePadding`). A request has no padding for the
Sapling bundle. For that bundle the selector chooses the padding from the closure state of
Sapling: the default padding of `sapling-crypto`, at least two outputs, while Sapling is open or
in the first stage of closure, and a minimum of zero outputs in the second stage (section 6.6).

The function also gives each bundle its form (section 6.6). The padding of a Sapling bundle and
the `enableOutputs` flag of an Orchard or an Ironwood bundle follow from the
closure state of the value pool, which is in the fixed context. The padding of an Orchard or an
Ironwood bundle is that of the request. While Sapling is open or in
the first stage of closure, a Sapling bundle has two outputs or more, whatever the other
inputs of the transaction are. In the second stage of closure it has no output.

The selector records the form of each bundle in the proposal (section 6.6). The layout of a
step follows from the recorded inputs, the recorded outputs and the recorded forms. So the
least fee of the step and the numbers that the limits bound follow from the proposal too, and
nobody needs a closure state to compute them. The builder builds the recorded forms. The
layout and the transaction then have the same counts for each
bundle, and one fee rule gives the same mode fee for both. The fee that the transaction
pays can be greater than the mode fee: under rule V1 the strategy can assign a surplus to
the fee (sections 6.5
and 15.3). The proposal records the fee that the transaction pays, and the wallet gives
the builder that recorded fee (section 8.5).

The layout function and the builder count
the Sapling spends and outputs with the same two functions of `sapling-crypto`,
`sapling_crypto::builder::BundleType::num_spends` and
`BundleType::num_outputs`, for the recorded form. The bundle type of `sapling-crypto` holds the
padding of the
bundle. A Sapling bundle has no outputs if the minimum number of outputs of that padding is zero
and the transaction has no real output in Sapling (sections 15.9 and 17.3).

A padding holds a minimum number of actions and says whether it requires the bundle
(`pad_to_minimum`, `bundle_required`). Let a bundle have `r` requested actions
(section 17.3). If `r` is positive, the bundle has `r` actions or the minimum, whichever
is greater. If `r` is 0 and the padding requires the bundle, the bundle has the minimum
of actions, and at least one; each is a dummy action. If `r` is 0 and the padding does
not require the bundle, the transaction has no such bundle. A bundle that the padding
requires therefore adds its actions to the logical actions of the fee and to the numbers
that ZIP 218 bounds, also in a transaction that neither spends from its value pool nor
has an output in it. Rule V2 (section 6.6) is about the notes that a transaction spends and
about its payments and change outputs, and a dummy action has none of these. The form of a
bundle (section 6.6) is the requirement on dummy outputs, and it applies to a required
bundle too. The seventh precondition of section 6.1 excludes a
required bundle in a value pool that is not usable.

Three parties use the result:

- the change strategy computes the mode fee from the layout;
- the selector applies the limits to the layout;
- the proposal records the form of each bundle, from which the dummy outputs of the layout
  follow. The form of an Orchard or an Ironwood bundle has the padding that the caller passed.
  Today a proposal can record the numbers of dummy outputs. The wallet derives the
  padding of the Ironwood bundle from them (`Step::ironwood_bundle_padding`,
  `proposal.rs:1368-1385`) and passes that padding to the builder (`wallet.rs:2816`). A serialized
  proposal can leave the numbers out, and the wallet then uses the default padding.

  In this design both build paths read the forms from the
  proposal, and neither takes a padding from its caller. The fee and the build then use the
  same layout (row D31 of section 11).

**The selector does not choose the padding of an Orchard or an Ironwood bundle.** It takes
that padding from its caller. With the default padding, every Ironwood bundle of
the layout has at least two actions (section 17.3). The selector builds no canonical
crossing, and it never changes the padding that the caller
passed. The layout therefore does not depend on the ZIP 318 parameters of the
wallet, on the anchor height, or on the denomination of a payment. A ZIP 318 migration
transfer has an unpadded Ironwood bundle. `zcash_pool_migration` builds that transaction
itself (`zcash_pool_migration/src/build/transfer.rs`).

**The limits.** The limits are configuration. No limit is a literal in the selector.
The caller passes one value, here called
`TransactionLimits`. It holds the two limits below, and the byte budget for transparent
inputs of section 15.1 as a third:

- **The shielded action limits.** ZIP 218 bounds four numbers of a wallet transaction:
  the Sapling spends plus the Sapling outputs (at most 300), the Orchard actions (at most
  330), the Ironwood actions (at most 330), and the sum of those three numbers (at most
  330). ZIP 218 has a fifth limit, on Sprout JoinSplits, and a wallet transaction has
  none. The numbers include padding. The default is the constants of
  `zcash_protocol::zip218`. The consensus rules apply the limits from NU7
  (`zip218.rs:44-46`). The selector applies them at every target height.
- **The size bound.** The size estimate of `Proposal::check_transaction_size` must not
  exceed the bound. The estimate is an upper bound on the serialized size. The estimate
  reserves space for every field that can be present. The default is the relay bound of
  320,000 bytes (`MaxTransactionSize::ZIP_273_DEFAULT`, `proposal.rs:64-65`).

The selector applies the action limits first, and the size bound second. Among the
action limits it tests the bundle of each value pool in the pool order, and then the
sum. That order decides which limit the selector reports (section 10.8). The released
check of ZIP 218 tests Orchard, Ironwood, Sapling and then the sum
(`zip218.rs:133-142`). For each limit
the selector uses the lesser of the configured value and the consensus value. Where the
consensus rules have no value for a limit at the target height, the selector uses the
configured value. The checks
on a finished proposal apply the consensus values (section 10.8), so the selector never
selects what those checks refuse. Section 15.1 adds a third limit, the byte budget for
transparent inputs. The selector applies it after the size bound. The consensus rules
have no value for it. The selector uses the lesser of the configured budget and the size
bound that it applies (section 15.1). No check on a finished proposal tests the budget:
it is a policy of the selection, and a transaction that exceeds the budget alone breaks
no consensus rule.

**The cap.** The selector computes the cap of a value pool from those limits. The cap
does not depend on the padding. A padding with a minimum above the action limit of its
bundle can leave the cap positive, and every candidate with that bundle then breaks
that limit, so no such candidate is a result. The report is "limit exceeded" only if an
all-notes call covers the payouts (section 10.8). The cap stays as it is, so that a
change of the padding alone changes neither the queries nor what storage reports. The
reason of a failure can change with the padding: with two Ironwood payments of 10,000,
a note of 22,500, a marginal fee of 1,000, `Reject` and a limit of two Ironwood
actions, the reason is a surplus of 500 without a destination under a minimum of two
actions, and "insufficient funds" under a minimum of three. The cap is
the lesser of two numbers:

- the action limit on the bundle of the value pool. For Sapling the number is that limit
  minus 2, because a Sapling bundle has at least two outputs, while Sapling is open and in
  the first stage of closure. It is 0 if the limit is
  less than 2. For Sapling in the second stage of closure the number is the limit
  itself, because a Sapling bundle then has no outputs (sections 6.6 and 17.3).
- the size bound, divided by the number of bytes that the size estimate has for each
  spend of the value pool, rounded down. The size estimate of a transaction with more
  spends exceeds the bound.
  - For Sapling, the estimate has `SPEND_DESCRIPTION_SIZE` for each spend, which is
    384 bytes, plus 2 bytes of sighash information for each spend at transaction
    version 7: 386 bytes.
  - For Orchard and for Ironwood, a bundle has at least one action for each spend. The
    estimate has `ACTION_SIZE`, `SPEND_AUTH_SIG_SIZE` and the share of one action in the
    proof (`orchard::Proof::expected_proof_size`) for each action, together 3,156 bytes,
    plus 2 bytes of sighash information for each action at transaction version 7:
    3,158 bytes.
  - The size estimate is an upper bound, not the size of the layout. It counts two more
    Sapling spends than the bundle has, and at least `s + o + 2` actions for an Orchard
    or an Ironwood bundle (`proposal.rs:1944-1948,2024-2035`). Both only raise the
    estimate, so the quotient above is still an upper bound on the number of spends.

With the default limits the caps are:

| Value pool | From the action limit | From the size bound | Cap |
|---|---|---|---|
| Sapling, open or in the first stage of closure | 300 − 2 = 298 | 320,000 / 386 = 829 | 298 |
| Sapling, in the second stage of closure | 300 | 320,000 / 386 = 829 | 300 |
| Orchard | 330 | 320,000 / 3,158 = 101 | 101 |
| Ironwood | 330 | 320,000 / 3,158 = 101 | 101 |

The table uses the sizes of version 7, which every transaction of the selector has.
Each quotient is rounded down. Version 7 is valid from NU8 only (section 15.4), and from
NU8 the consensus states put Sapling in the first stage of closure (section 6.6). So the
cap of Sapling with the default limits is 298, or 300 if the caller puts Sapling in the second
stage.

With the default limits, the cap of Orchard and the cap of Ironwood come from the size
bound, and the cap of Sapling comes from the action limit. With a size bound of
2,000,000 bytes, which is the consensus value, the size bound gives 633 for Orchard and
for Ironwood, and their caps are 330.

The cap bounds only the length of a list that storage returns (section 9.2). The cap
takes no account of the outputs, of the other bundles, or of the sum that ZIP 218
bounds. The selector therefore tests the layout of every candidate against the limits
(section 10.5), whatever the cap.

A value pool whose cap is 0 is not a source.

The cap is an upper bound for two reasons that hold for every kind of bundle and every
closure state. The number that ZIP 218 bounds for a bundle is at least its spends, and
at least its spends plus 2 for a Sapling bundle with padded outputs. The size estimate
is at least the per-spend size times the spends, and the per-spend size is positive. The
cap is not always reached: with the default limits, 100 Ironwood spends already break
the size bound, and the cap of Ironwood is 101.

The design relies on two properties:

- **Property B1.** The numbers that the limits bound, among them the size estimate, are
  functions of the fixed context, the mode and the spend counts. This property holds by
  construction: the selector computes the numbers from the layout and the fixed context,
  and a transaction has exactly the change outputs of its mode.
- **Property B2.** For a fixed change mode, each of these numbers is non-decreasing in
  every spend count. For fixed spend counts and a fixed value pool of the change, each of
  these numbers is non-decreasing in the number of change outputs. The number of dummy
  outputs of a bundle is not one of these numbers: it can fall when a real output is
  added. The size estimate is non-decreasing in the spends and in the real outputs of a
  bundle, with the dummy outputs that the layout gives for them.

Property B2 is a claim about the size estimate, not about the exact serialized size. The
exact size of a version 7 transaction can fall when a spend is added, because a field
with the value zero is omitted.

One consequence: for a fixed change mode, if a vector of spend counts breaks one of the
limits, then every vector that is at least as large in each entry breaks it too. The
larger vector can have more source value pools.

The bundle of a value pool that is not active is empty: the value pool is not a source,
holds no payment and receives no change (section 6.6).

### 6.4 Mode fee and surplus

The **mode fee** `F` is the fee that the fee rule gives for the layout of the mode with
the given spend counts.

Write `P` for the total value of the payouts plus the ZIP 233 amount. `P` is the value
that the request takes out of the transaction. The **surplus** `r` of a candidate in a
mode is the sum of its input totals, minus `P`, minus `F`. Section 15.1 extends the input
totals to the transparent input classes. The sum then includes their entries.

The ZIP 233 amount does not change the layout or the mode fee. The amount is a public
field of the transaction.

### 6.5 Rule V1: what the strategy does with the surplus

Three values appear in the rule:

- `T` is the **policy dust threshold**: the threshold of the `DustOutputPolicy`, or the
  default when the policy has none. Under every fee rule, the default is the floor of
  the input class of an input that spends the change output, from the floor that the
  fee rule of the strategy states. For a note
  that is the floor of section 3.1, which is the marginal fee under a ZIP 317 rule. For a transparent change output it is the floor of the input class that the
  change mode holds (section 15.3). The strategy asks the fee rule, at the target
  height, for the floor of the input that spends this output: an input of a known kind,
  with its size at version 7, that is not a coinbase output (section 15.1). Under a
  ZIP 317 rule that floor is the marginal fee times the rounded number of actions of the
  input. With the standard byte rates the number is one for a P2PKH
  output. The released ZIP 317 strategies use the marginal fee
  whatever the change output is (`fees/zip317.rs:185-196,346-357`). So `T` belongs to
  the change mode when the caller sets no threshold. "No change output" has no change
  output and no `T` of its own: its rule V1 uses the dust cutoff of its successor
  (section 15.3). Under a fixed fee the floor is zero, so the default is 0, and the policy
  dust threshold refuses no positive surplus. The other conditions on a change
  output stay: a transparent change output is worth at least its relay dust
  threshold (section 15.3), and the account needs a receiver for the change. The released strategy with a fixed fee has the fixed
  fee as its default (`fees/fixed.rs:124-136`), and the released ZIP 317 strategies
  have the marginal fee; this design keeps neither as a default of a strategy.
  A caller who wants another threshold sets it in the
  `DustOutputPolicy`. `T` can be zero. `T` is a setting of
  the wallet. The relay dust threshold of a transparent output is another value
  (section 15.1). Section 15.3 applies both values to a transparent change output.
- `K` is ten times `zip317::minimum_fee` at the target height
  (`DUST_TO_FEE_CAP_MINIMUM_FEES`, `fees/common.rs:41,883`). `zip317::minimum_fee` is the
  least fee that the standard ZIP 317 rule gives for any transaction. `K` comes from the
  standard rule whatever the fee rule of the strategy is, also for a strategy with a
  fixed fee.
- `m_1`, ..., `m_c` are the least values of the outputs of a change mode with `c` outputs,
  for `c` at least 2, largest first. The change mode names them.

Rule V1 applies to a surplus `r` of at least 0.

**One shielded change output, without a change memo.**

| Dust action | Admits | Value of the change output | Fee that the transaction pays |
|---|---|---|---|
| `Reject` | `r ≥ T` and `r > 0` | `r` | `F` |
| `AllowDustChange` | `r > 0` | `r` | `F` |
| `AddDustToFee` | `r > 0` and (`r ≥ T` or `r > K`) | `r` | `F` |

The change output never has the value 0, and the transaction never pays more than `F`.
"No change output" is the change mode in which the strategy turns a surplus into fee
(section 15.3). Under `AddDustToFee`, a surplus above `K` and below `T` becomes a change
output worth less than `T`. The released code does the same.

**One shielded change output, with a change memo.**

| Dust action | Admits | Value of the change output | Fee that the transaction pays |
|---|---|---|---|
| `Reject` | `r = 0`, or `r ≥ T` | `r` | `F` |
| `AllowDustChange` | every `r` | `r` | `F` |
| `AddDustToFee`, when `r ≥ T` or `r > K` | every such `r` | `r` | `F` |
| `AddDustToFee`, when `r < T` and `r ≤ K` | every such `r` | 0 | `F + r` |

The two rows for `AddDustToFee` cover every surplus exactly once. The change output
carries the memo, also when the output has the value 0.

**`c` change outputs, for `c` at least 2.** Rule V1 admits `r` exactly when `r` is at
least the sum of the least values `m_1`, ..., `m_c`. Output `i` is worth at least `m_i`,
and the outputs together are worth `r`. The strategy divides the amount beyond the least
values as its policy states: in equal parts, or all to the first output. With equal
parts, the first output also receives the remainder of the division, as in the released
code (`fees/common.rs:834-836`). The transaction pays `F`. Unless the dust action is `AllowDustChange`, a strategy lists such a change mode
only if each least value is at least `T`. Under every dust action, a strategy lists such
a change mode only if each least value is at least 1, so that no output of a split has
the value 0. A policy whose least value for an output is 0
therefore gives no split, also under `AllowDustChange`.

Each change output carries the change memo, if the caller gave one.

The **change threshold** of a change mode is:

- one shielded change output, without a change memo: the greater of `T` and 1 under
  `Reject`; 1 under `AllowDustChange`; under `AddDustToFee` the greater of 1 and the
  lesser of `T` and `K + 1`;
- one shielded change output, with a change memo: `T` under `Reject`; 0 under
  `AllowDustChange` and `AddDustToFee`;
- `c` change outputs, `c` at least 2: the sum of the least values `m_1`, ..., `m_c`.

Rule V1 admits every surplus of at least the change threshold. Rule V1 admits a surplus
below the change threshold in one case only: the surplus is 0, the change mode has one
shielded change output, and the caller gave a change memo. If the
change threshold is outside the range of `Zatoshis`, no surplus reaches it, and the
change mode has no change threshold. A surplus is within the range of `Zatoshis`,
because the sum of the input totals is.

With a change memo, the change threshold is not always the least surplus that rule V1
admits. Fix a mode with one shielded change output, a request with a change memo, and a
candidate with the surplus 0 that passes rules V3, V0 and V2, and whose input totals sum
within the range of `Zatoshis`. The candidate is admissible under all three dust actions.
It is sufficient (section 3.1), except under `Reject` with a positive `T`: its surplus is
then below the change threshold. This is intended. Every surplus from the change threshold
upward is admitted, which is what law S2 needs, and section 6.10 says what the search does
with a candidate whose surplus is 0. Without a change memo, every admissible candidate is
sufficient in a mode with one shielded change output, and a candidate with the surplus 0
is not admissible in it. A change mode with several outputs never admits the surplus 0,
because each of its least values is at least 1 (above).

Under `AddDustToFee` the transaction can pay more than `F`. With one shielded change
output and a change memo, the excess is less than `T` and at most `K`. Without a change
output, the excess is the whole surplus, and at most `K` (section 15.3). Under `Reject`
and `AllowDustChange` the transaction can pay more than `F` in one case only: it has no
change output, and the change output of the successor would hold exactly 0 (section 15.3).
Principle 1 covers these cases: the wallet passes the recorded fee to the
builder. Section 8.5 has the check of the recorded fee.

### 6.6 Rule V2: closed value pools

**No payment in a closed value pool.** No request has a
payment in a value pool in the first or the second stage of closure (section 6.1). So
in a closed value pool the outputs of a transaction of the selector are change outputs
only. This section states rule V2 for payments too, as the consensus rule has it, and
the selector does not reach those cases.

**The closure states.** The closure of a value pool has two stages.
At the target height each value pool has one of four closure states. Each
state is stricter than the state before it.

| Closure state | Rule for a transaction |
|---|---|
| Open | None. |
| First stage of closure | The outputs in the value pool must be worth zero, or strictly less than the spends in the value pool. |
| Second stage of closure | The transaction has no output in the value pool. |
| Not active | The transaction has no spend and no output in the value pool. |

In the first three states a transaction can spend the notes of the value pool. An output
in this table is a payment or a change output.

The table gives the rules for payments, for change outputs and for spends. Rule V2 below
is the test of these rules, and the selector admits a candidate only if it passes that
test. Dummy outputs are the subject of a separate requirement, on the form of each bundle
("The form of a bundle" below). The form says what the transaction of an admitted
candidate looks like and what it costs. Rule V2 does not depend on the form.

The closure states are part of the fixed context (section 6.1). The caller supplies them,
and any value pool can be closed. No rule of the table names a value pool. The form of a
bundle depends on the kind of the bundle, because only an Orchard or an Ironwood bundle
has a flag for its outputs. The protocol closes a value pool to move its value to a newer value
pool, and the set of closed value pools changes with the network upgrades. A caller can
also close a value pool before the consensus rules do.

One type holds the closure states of all the value pools, here called `PoolClosures`.
One function gives the closure states of the consensus rules at a target height. The
names are illustrative.

```rust
pub enum PoolClosure { Open, FirstStage, SecondStage, NotActive }

pub struct PoolClosures { /* one `PoolClosure` for each `ShieldedPool` */ }

impl PoolClosures {
    /// The closure states that the consensus rules give at `height`.
    pub fn at_height<P: consensus::Parameters>(params: &P, height: BlockHeight) -> Self;
    /// For each value pool, the stricter of the two states.
    pub fn stricter(&self, other: &Self) -> Self;
}
```

The meaning of each state in the type is that of the consensus rules. In the first stage that is
the rule of ZIP 219 and of ZIP 2006: the outputs of a transaction in the value pool are
worth at most as much as its spends there. The selector applies the stricter rule of the
table above to a value pool in that state (below).

The closure states of the caller are an input of the selector alone. The selector and its change
strategy read them for the routing, for the lists of change modes, for rule V2 and for the parts
of the forms that the selector chooses. Nobody reads them after the selection. The wallet applies
the consensus rules when it checks a proposal, and the builder applies them when it builds a
transaction. The wallet and the builder read the
consensus states at the target height from the same function. Today three places each hold
a part of these rules, each with a network upgrade as a literal:

- `select_change_pool` (`fees/common.rs:231-243`);
- the check of a proposal (`proposal.rs:1057-1096`);
- the builder (`check_sapling_pool_deposit`,
  `zcash_primitives/src/transaction/builder.rs:1583`).

The builder is in `zcash_primitives`. The type and the function are therefore in
`zcash_protocol`, beside the consensus parameters.

The consensus rules of today give these states:

| Value pool | From NU5 until NU6.3 | From NU6.3 | From NU8 |
|---|---|---|---|
| Sapling | open | open | first stage |
| Orchard | open | first stage | first stage |
| Ironwood | not active | open | open |

Before NU5, Orchard is not active. A draft ZIP (zcash/zips#1582) would put Sapling and
Orchard in the second stage.

The table is for the target heights at which a wallet builds a transaction now, which
are after NU8. It leaves out a rule of the past. From block height 3,363,426 on Mainnet,
and from 4,048,500 on Testnet, until NU6.2, the protocol specification allows no
Orchard action in a transaction of version 5 or later, also no dummy action (the section
"Transaction Consensus Rules"). The function that gives the states for every height
makes Orchard not active in that range.

**The state "not active".** A value pool is not active
before the network upgrade that introduces it. A value pool is also not active once the
protocol allows neither spends from it nor outputs in it. Sprout is in that position
today. `ShieldedPool` has no Sprout value pool, so the table does not list Sprout. The
state is the strictest of the four, and it is one of the closure states for two reasons.
One function of the height then gives everything that the consensus rules say about a
value pool. And the statement "a stricter state admits less" then also covers a value
pool that becomes active or is retired. A value pool is usable only if its closure state
is not "not active" (section 3.1).

**The rule of the first stage.** Let `X` be a value pool in the first stage of closure.
In a transaction that has outputs of positive value in `X`, the value of the outputs in
`X` must be strictly less than the value of the spends in `X`. A transaction whose
outputs in `X` are worth zero satisfies the rule. Without the exception for outputs worth zero, a transaction that does not use `X`
would break the rule. The rule of the first stage alone
therefore admits a payment of the value zero in `X`, also in a transaction that spends
nothing from `X`. No request of the selector has such a payment: the sixth precondition
of section 6.1 refuses every payment in `X`.

The condition that matters in the first stage is that the value in the value pool goes
down. Every transaction that has an output of positive value in `X` and satisfies the rule meets
that condition. The rule has no condition on the other inputs of the transaction.

ZIP 219 has a requirement on wallets that this design does not apply. From NU8, "Wallets
MUST NOT create transactions that contain one or more Sapling outputs together with one or
more inputs from outside the *Sapling pool* (transparent inputs, or spends from any other
shielded pool)" (section "Requirements for wallets and node software"). ZIP 219 says that
this requirement is stricter than consensus, for usability reasons. A wallet of this design
can create a transaction that the requirement forbids: a transaction that has Sapling change
beside an input from outside Sapling. An instance: the transaction spends a Sapling note and a
P2PKH output, and its change goes to Sapling. The strategies of the repository list such
change only if the account can receive change in no open value pool (section 8.4). ZIP 219
does not say whether a dummy output is a Sapling output in the sense of the requirement. In
this design a Sapling bundle in the first stage has dummy outputs, or real outputs, or both, also
beside an input from outside Sapling ("The form of a bundle" below).

The wallet applies the rule of the first stage to Orchard today (`fees/common.rs:231-243`,
`proposal.rs:1057-1096`). For Sapling the
builder applies the consensus rule of ZIP 219, which
allows the two values to be equal (`check_sapling_pool_deposit`). The consensus rule for Orchard allows equal values too (ZIP 2006).
The rule of the first stage is stricter than both, so a transaction that satisfies it
satisfies them.

**The form of a bundle.** The selector chooses two parts of the forms from the closure state of
the value pool alone: the padding of a Sapling bundle, and the `enableOutputs` flag of an Orchard
or an Ironwood bundle. The inputs of the transaction do not change them. The padding of an Orchard
or an Ironwood bundle is that of the request, in every closure state (section 6.3). The table
gives the parts that the selector chooses:

| Closure state | Sapling bundle | Orchard or Ironwood bundle |
|---|---|---|
| Open | the default form | the default form |
| First stage of closure | the default form | the default form |
| Second stage of closure | no Output description | `enableOutputs` is 0 |
| Not active | no bundle | no bundle |

- **The default form.** A Sapling bundle that has a spend or a real output has at least two
  Output descriptions. Dummy outputs fill the bundle up to two. This is the form with the
  Sapling padding that the wallet uses (section 6.3). An Orchard or an Ironwood
  bundle has the default flags of its bundle version. Each of its actions has a spend and
  an output. The builder fills each missing side of every action with a dummy, also in the
  further actions that the minimum of the padding requires.
- **A Sapling bundle in the first stage.** The bundle keeps the default form, also beside a
  transparent input or a spend of a note of another value pool. The reasons:
  - The number of Sapling Output descriptions is public. In the default form, a bundle with no
    real output, with one and with two has two Output descriptions. So that number alone does
    not tell an observer which of the three the transaction has, and whether change went back to
    Sapling. With three or more change outputs the number is greater. It then shows change,
    because no payment goes to Sapling in the first stage (section 6.1).
  - If the number depended on the other inputs, it would be one more public fact about them.
    Other public data can show an input from outside Sapling. A transparent input is public. A
    value balance that takes value out of Orchard or Ironwood shows at least one spend of a note
    there. The actions themselves do not show which of them spends a note, because an observer
    cannot tell a dummy spend from the spend of a note. The number of Sapling Output descriptions of
    the default form adds no distinction between no, one and two real Sapling outputs.
  - ZIP 219 says the same of a migration transaction in its changes to ZIP 318: the Sapling
    bundle is "padded so that the presence or absence of a Sapling change output is not
    observable".
- **An Orchard or an Ironwood bundle in the first stage.** The bundle keeps the default form:
  its `enableOutputs` flag is 1. The reasons:
  - Every action has an output, also in a bundle with `enableOutputs` 0. The number of
    outputs of the bundle is the same with both values of the flag.
  - The flag is a public field of the transaction, and the released builder gives it the
    value 1 in every transaction. A bundle with the value 0 would set the transactions of
    this wallet apart from the transactions of other wallets that use the released builder.
    It would also show that the bundle has no change output.
- **The second stage.** The two forms follow from the draft ZIP below.

The form changes the layout, the mode fee and the numbers that the limits bound
(sections 6.3 and 17.3). It changes no test of rule V2.

**The proposal states the form of each bundle.** The selector records each form when it makes the
proposal. Each step of a proposal states the form of each shielded
bundle of its transaction:

- *The Sapling bundle:* its padding, as the minimum number of spends and the minimum number of
  outputs (`sapling_crypto::builder::Padding`). The selector chooses it from the closure state of
  Sapling. The minimum number of spends is 0. The minimum
  number of outputs is 2 in the default form, and 0 in the second stage.
- *The Orchard bundle and the Ironwood bundle, each:* the value of its `enableOutputs` flag, and
  its padding. The selector chooses the flag from the closure state of the value pool. It takes the
  padding from its caller, with the request (`BundlePadding`, section 6.3). With the padding,
  the caller states the minimum number of actions and whether the bundle is required.

No builder chooses a padding for a transaction of a proposal, for any kind of request.

A Sapling padding gives minimums alone. It does not say that a bundle has no output. If a
transaction has a spend or a real output in Sapling, the number of spends of its Sapling bundle is
the greater of the recorded spends and the minimum number of spends. The number of Output
descriptions is the greater of the recorded real outputs and the minimum number of outputs. The
Sapling bundle of a transaction is optional: if the step records neither a Sapling spend nor a
real Sapling output, the transaction has no Sapling bundle, whatever the minimums are. So every
Sapling padding can hold every number of real outputs. A Sapling bundle without Output descriptions is a bundle with a
minimum of zero outputs and no real output. An Orchard or an Ironwood bundle with `enableOutputs` 0
can hold no real output.

The wallet builds each transaction of a proposal with a builder that applies the consensus
rules of the target height, and that adds no dummy spend and no dummy output beyond what the
recorded form states. Each action of an Orchard or an Ironwood bundle has a spend and an output,
so that builder still fills an action with a dummy spend or a dummy output where the transaction
has no real one. The reasons:

- A proposal then says exactly what the builder must build.
- The fee code and the builder compute the counts of a bundle from one value, the recorded
  form, with the functions of the crate that defines the bundle. Today the fee code must
  repeat the Sapling padding that the builder uses. It also assumes a padding of the Orchard bundle
  that the caller of a build path can replace (row D31 of section 11).
- The padding is a choice for the privacy of the wallet, and no consensus rule. So the builder
  need not choose it.

The consensus checks of the builder stay. From NU8 the builder refuses a transaction whose Sapling
outputs are worth more than its Sapling spends (`Error::SaplingPoolDeposit`), as the consensus
rule of ZIP 219 has it. It also refuses a transaction of a version before 7 without an output that
counts (section 10.8).

Three facts belong to this rule:

- The released constructors `Builder::new` and `DeferredPcztBuilder::new` keep their padding, for
  a caller that states no form.
- A builder that applies the consensus rules alone pads nothing for a caller that states no form.
  Its transactions then differ visibly from those of the released constructors.
- The consensus states give the second stage at no height today (zcash/zips#1582 is a draft). Until
  they do, a proposal states the form of the second stage only because a caller put a value pool
  there, and no consensus check tests that form.

No release has this builder, and the proposal of the released code records no form
(section 15.9). zcash/librustzcash#3912 adds the builder to `zcash_primitives`. The items are in
the module `transaction::builder`:

- `Builder::new_with_forms` and `DeferredPcztBuilder::new_with_forms` take the form of every
  shielded bundle as one value (`BundleForms`). The form of the Sapling bundle is a
  `sapling_crypto::builder::Padding`. The form of the Orchard bundle and of the Ironwood bundle
  is an `ActionBundleForm`: a `BundlePadding`, and whether outputs are enabled.
  `BundleForms::UNPADDED` is the value without a padding.
- `BundleForms::shielded_counts` gives the counts of the bundles for given numbers of spends and
  of outputs. The builder computes its fee from these counts, and the fee code of a wallet can
  call the same function.
- A builder from one of these constructors refuses a form that it cannot build: an output in a
  bundle whose outputs are disabled, and a spend, an output or a required bundle in a value pool
  that is not active at the target height. Before version 7 it refuses a transaction without an
  input side or without an output side (`Error::NoInputs`, `Error::NoOutputs`).
- From NU6.3, a builder from every constructor refuses a transaction of version 5 or 6 that adds
  value to the Orchard pool (`Error::OrchardPoolDeposit`). A version 7 transaction has the error
  of its own rules for that.

No wallet code uses these constructors (section 15.9).

**The rule of the second stage.** Let `X` be a value pool in
the second stage of closure. A transaction creates no output in `X`: no payment and no
change output, also none of the value zero. The consensus rules cannot tell an output of
the value zero from any other output. If a flaw breaks the soundness of the proofs of a
value pool, the only defence inside that value pool is to forbid every output.

zcash/zips#1582 is a draft ZIP with rules of this kind. It was read on 2026-12-21:

- For Sapling, a transaction has no Output descriptions (`nOutputsSapling` is 0). The
  bundle then has no dummy outputs and no output padding.
- For Orchard and for Ironwood, the `enableOutputs` flag of the bundle is 0. Each action
  still carries an output, and every such output is a dummy note.
- For Orchard and for Ironwood, the anchor of the bundle refers to a block before the
  height at which the second stage starts.

The first two rules give the forms of the second stage in the table above. A Sapling bundle of a
value pool in the second stage has no outputs at all: no real output, no dummy output
and no padding. An Orchard or an Ironwood bundle of such a value pool has no real
output, and its `enableOutputs` flag is 0. That bundle keeps the minimum of its padding,
two actions by default, and the output of each action is a dummy note. Section 17.3 gives the counts, and
section 6.3 the cap. The layout of the formal statement of section 19 has the counts of the
forms in the table above, for an open value pool and for both stages of closure.

The builder of the released wallet cannot build a Sapling bundle without outputs, or a
bundle with `enableOutputs` 0 (section 15.9). A caller
can put a value pool in the second stage before the consensus rules do. A value pool is
usable only if the wallet can build every form of bundle that its closure state can need
(section 3.1). Until the wallet has that support, a value pool in the second stage of
closure is therefore not usable: the selector spends no note of it, and a request that
needs it fails. The first stage needs no form that the released builder cannot build: the
consensus states put Sapling in the first stage from NU8, and its bundle keeps the default
form. A value pool in the second stage that is not usable keeps its closure state, for
the reports of the selector
and for the time when the support exists. The layout rules for the second stage take effect
together
with that support.

**The anchor of a value pool in the second stage.**
The selector needs to know only that the value pool is in the second stage. It needs no
height. Which anchor the transaction uses for the value pool does not bear on the
soundness of the selection: the selector reads the notes that storage returns as
spendable, and whether the value pool is usable (section 6.1).

The anchor is a matter of the code that reads the notes and builds the transaction.
Call `h` the height at which the consensus rules put the value pool in the second stage.
For every target height of `h` or more, the wallet uses the root of the note commitment
tree after block `h - 1` as the anchor of the value pool, whatever the anchor height of
the request. That root is a valid anchor under both ways in
which the draft zcash/zips#1582, read on 2026-12-22, deploys the second stage. In a
Network Upgrade the tree does not change from `h`, so that root is the root at every
later height. By a soft fork each action still appends a note commitment, and the
anchor must refer to the final treestate of a block before `h`. The wallet must make
sure that this anchor stays constructable: storage keeps the root and can produce the
witnesses to it at every later height, beyond the bound on the checkpoints that it
keeps today. A note is spendable in the value pool only if storage can produce its
witness to that root (section 9.2). The rule holds for a bundle that has only dummy
actions too (section 6.3): the consensus rules ask for a valid anchor of every bundle
with actions. A value pool that only the caller puts in the second stage has a tree
that still grows, and has the anchor of any other value pool.

**The rule for a value pool that is not active.** A transaction has no spend and no
output in the value pool.

**Rule V2 is the rule of every value pool, applied to these outputs: in the value pool of
the shielded change, the payments in that value pool plus the whole surplus; in every
other value pool, the payments in it.** A mode without a shielded change output
(section 15.3) has no value pool of the change. Rule V2 then tests the payments alone in
every value pool, whatever the surplus is. A shielded change mode has at least one
change output in its value pool, also when the surplus is 0. So a transaction has an output in a value
pool exactly when the request has a payment there or the change goes there. Rule V1 never gives the change
outputs more than the surplus, and both rules still hold when the value of an output
falls. So a transaction that passes rule V2 satisfies
the rule of every closed value pool with the payments and the change outputs that the
transaction has. Its dummy outputs are worth zero, and the form of each bundle covers them
(above). Rule V2
is stated for the whole surplus so that rule V2 does not depend on the dust action.
Under `AddDustToFee` with a change memo, the selector therefore refuses some transactions
that would be valid (principle 6). In every other case the change outputs of a shielded
change mode hold the whole surplus.

Rule V2 is stated for a surplus of at least 0. `balance_in_mode` applies rule V0 before
rule V2 (section 6.7).

Rule V2 applies to each closed value pool on its own. For a closed value pool `X`,
write:

- `t_X` for the input total of `X`;
- `q_X` for the value of the payments in `X`;
- `E_X` for `P - q_X + F`: the value that leaves the transaction, apart from the payments
  in `X`.

The surplus is the sum of the input totals minus `P` minus `F`.

**A value pool in the second stage of closure.** By the sixth precondition of
section 6.1, the request has no payment in `X`. By rule V3 below, the change does not go
to `X`. The transaction then has no output in `X`, and rule V2 puts no condition on the
input totals.

**A value pool that is not active.** Such a value pool is not usable. It is not a source,
it holds no payment (the first precondition of section 6.1), and it receives no change.
The transaction then has no spend and no output in it.

**A value pool in the first stage of closure.** Rule V2 takes one of three forms for
`X`. Form 2 or form 3 applies when `X` is the value pool of the change. Form 1 applies
otherwise. The three forms of rule V2 are cases of one test. They are not the forms of a
bundle.

1. **The change does not go to `X`.** The outputs in `X` are the payments in `X`. Rule V2
   requires `q_X = 0`, or `t_X > q_X`. The requirement is a lower bound on the input
   total of `X`. If `X` is not a source value pool, the requirement holds only if the
   request has no payment of positive value in `X`.
2. **The change goes to `X`, and `X` is the only source value pool.** Rule V2 holds
   exactly when `E_X` is positive. The condition does not depend on the input totals.
3. **The change goes to `X`, and the mode has another source value pool.** Rule V2 bounds
   the input totals of the other source value pools from above: their sum must be less
   than `E_X`.

Forms 2 and 3 follow from one computation. With the whole surplus as change, the outputs
in `X` are worth `q_X` plus the surplus. That value is `t_X`, plus the input totals of
the other source value pools, minus `E_X`. It is less than `t_X` exactly when those
other input totals sum to less than `E_X`. In form 2 their sum is 0. The case of outputs
worth 0 needs no separate statement: `X` is a source value pool, so `t_X` is positive.
A source value pool contributes an eligible note, which is worth more than the floor, or
a free input, which is worth more than 0 (section 3.1). Without a positive `t_X` the
statement of forms 2 and 3 is false.

By rule V3 below, the change goes to a closed value pool only if that value pool is in
the first stage of closure and is a source value pool. The cases above therefore cover
every mode.

For a request that passes the preconditions, `q_X` is 0 for every value pool `X` in the
first stage of closure, by the sixth precondition of section 6.1.
Form 1 then always holds, form 2 holds exactly when `P + F` is positive,
and form 3 holds exactly when the input totals of the other source value pools sum to
less than `P + F`. The forms above keep `q_X`, as the consensus rule does.

**A stricter state admits less.** Take two assignments of closure states to the value
pools. Let the second be at least as strict as the first for every value pool. A
transaction that satisfies the rules of the table of the closure states under the second
assignment satisfies them under the first. The reasons, from the strictest state down: a
transaction without a spend and without an output in a value pool has no output there; a
transaction without an output in a value pool has outputs worth zero there; outputs
worth zero satisfy the rule of the first stage; and an open value pool has no rule.

This statement is about one transaction: its payouts and the destination of its change
are fixed. It is a statement about rule V2 alone. The two assignments can give a bundle
different forms, and so the transaction different fees. The statement does not say that the
selector
finds the same proposal, or the same change mode, under both assignments: the routing of
the payments (section 6.1) and the change modes that a strategy lists (section 8.4) read
the closure states.

The selector uses the stricter of the state of the caller and the consensus state
(section 6.1). So every proposal satisfies the rules that the consensus states put on
closed value pools, whatever the caller supplies. This statement covers no other
consensus rule.

### 6.7 Rules V3 and V0, and the order of the rules

**Rule V3.** The value pool of the change mode is one of the value pools that
`change_modes` lists, for the fixed context and the source facts of the mode
(section 8.1): the source value pools, and two facts about the transparent input classes. A
strategy lists a value pool only if the account can receive change in
it. A strategy never lists a value pool in the second stage of closure. A strategy lists
a value pool in the first stage of closure only if it is one of the source value pools.
Rule V3 does not test the number of change outputs or the
least value of an output. The selector passes only change modes that the strategy listed.
Rule V3 is a test of the value pool alone, because the list of change modes depends on
the split plan, and `balance_in_mode` does not receive the split plan. By law S4 of
section 8.3, the value pools of the list do not depend on the split plan, so the list
without a split plan gives the same test. The list also
depends on whether the attempt is the attempt without a crossing, and `balance_in_mode`
receives that (section 8.1).

**Rule V0.** The surplus is at least 0.

**What the rules assume about a candidate.** The rules do not test the candidate itself.
The selector passes only candidates that meet two conditions. The source value pools of
the candidate are usable and permitted (section 6.1). The spend counts and the input
totals agree: a spend count of 0 goes with an input total of 0, and a positive spend
count with a positive input total. The second condition holds because the selector
never spends a note worth 0 (sections 3.1 and 10.6).

`balance_in_mode` applies the rules in the order V3, V0, V2, V1, and reports the first
failure. Between rule V3 and rule V0 it does two things, in this order. It computes the
mode fee, and an error of the fee rule ends the call. It then tests that the sum of the
input totals is within the range of `Zatoshis` (section 8.1). Two consequences:

- A candidate whose value is too low is reported as such, whatever is wrong with it
  under rules V2 and V1. Three failures come first, in this order: a change mode whose
  value pool the strategy does not list, an error of the fee rule, and a sum of the
  input totals outside the range.
- A failure of rule V1 means that the surplus is at least 0 and that rules V3 and V2 hold.
  For a shielded change mode with one output, suppose that the surplus is positive or
  that the caller gave a change memo. The candidate is then admissible when rule
  V1 is applied as under `AllowDustChange` and nothing else changes. The mode fee is then
  the same: the mode fee does not depend on the dust action. Without a change memo, rule
  V1 of such a change mode refuses the surplus 0 under every dust action.

### 6.8 Lower-bound modes

A mode is a **lower-bound mode** unless the change goes to a value pool in the first
stage of closure and the mode has another source value pool. For a mode that rule V3
permits and a transaction whose inputs are all notes, that is the case in which rule V2
has form 3. Beside fixed transparent inputs, a lower-bound mode can have form 3
(section 15.1). By section 8.4, the change goes
to a closed value pool beside another source only if the account can receive change in
no value pool that is open. Section 15.3 adds a second exception: a mode without a
change output is not a lower-bound mode.

Law S2 of section 8.3 requires this property of every lower-bound mode:

> Fix the spend counts. Take input totals for which the candidate is sufficient. Replace
> the input totals of any of the source value pools by totals that are at least as
> great, so that the sum of all input totals stays within the range of `Zatoshis`. Then
> the candidate is still sufficient.

The statement is about candidates whose spend counts and input totals agree
(section 6.7), before and after: the input total of a value pool that is not a source is
0, and stays 0.

The rules of this section give that property, for these reasons:

- The spend counts are fixed, so the mode fee is fixed (law S1). A greater input total
  then gives a greater surplus. Rules V0 and V1 admit every surplus from the change
  threshold.
- In a lower-bound mode, rule V2 has form 1 or form 2 for each value pool in the first
  stage of closure. In form 1 the rule is a lower bound on an input total. In form 2 the
  rule depends on `P`, `q_X` and `F` only, because every other value pool has the input
  total 0: no other value pool is a source, and the spend counts and the input totals
  agree. If a value pool without a spend had a positive input total, a greater total
  there could make rule V2 fail. For a value pool in the second stage of closure, rule
  V2 puts no condition on the input totals.
- Rule V3 does not depend on the input totals.

This argument is for a transaction whose inputs are all notes. Section 15.1 states the
law for a search beside fixed transparent inputs, where rule V2 can have form 3 with a
constant on its left side.

### 6.9 The dominance lemma

**Lemma.** Let the inputs of the request pass the test of the range of section 10.1. Fix
an attempt, a lower-bound mode and spend counts. Let `C` be a candidate that consists of
eligible notes of the attempt, with those spend counts, and that is sufficient in the
mode. The lemma makes no claim about a candidate with a free input or a note of a sweep.
Let `C*` be a most-valuable candidate with the same spend counts. Then `C*` is
sufficient in the mode. `C*` is within the limits exactly when `C` is.

Notes of equal value can give several most-valuable candidates. All of them have the
same input totals, and the lemma holds for each.

Every candidate of an attempt has a note in each source value pool of the attempt
(sections 6.2 and 10.1). So the source value pools of `C` and of `C*` are those of the attempt,
and "lower-bound mode" means the same for the attempt and for the two candidates.

**Proof.**

1. `C*` exists, because the attempt has at least as many eligible notes in each value pool
   as `C` has.
2. In each value pool, `C*` consists of the most valuable eligible notes, and `C` has the
   same number of notes there. The notes of a candidate are distinct. So the input total
   of `C*` in each value pool is at least the input total of `C`.
3. `C` and `C*` have the same spend counts. Their spend counts and input totals agree,
   because every eligible note is worth more than 0. The input totals of `C*` sum within
   the range, by the test of section 10.1. By law S2, `C*` is therefore sufficient.
4. By property B1, `C` and `C*` have the same layout and the same size estimate. So both
   are within the limits, or neither is. ∎

**Consequence.** Fix an attempt and a lower-bound mode. To decide whether some candidate
is sufficient in the mode and within the limits, the selector needs to test only the
most-valuable candidate for each vector of spend counts that the eligible notes allow.

### 6.10 What the lemma does not cover

- **A candidate that is admissible and not sufficient.** The lemma is about sufficient
  candidates. In a lower-bound mode, with more value and the same spend counts, a
  sufficient candidate stays sufficient (law S2). An admissible candidate need not stay
  admissible. There are two cases. The first is a request with a change memo, a change
  mode with one shielded output, a positive policy dust threshold `T` and the dust action
  `Reject`: rule V1 then admits the surplus 0 and no surplus between 0 and `T`. The second
  is "no change output", in which no candidate is sufficient (section 15.3). In every
  other change mode, every admissible candidate is sufficient. Law S2 applies to it if
  the mode is a lower-bound mode.
- **An exact total.** A candidate can have a surplus of exactly 0 while no candidate with
  the same spend counts has a surplus of at least the change threshold. To find such a
  candidate in general, the selector would have to solve an instance of SUBSET-SUM over
  the eligible notes. SUBSET-SUM is NP-complete. Note values range up to about 2^51
  zatoshis, which rules out the algorithm that is polynomial in the target value.
- **A mode that is not a lower-bound mode.** A candidate can satisfy form 3 of rule V2
  only because its notes from the other source value pools are worth little.
- **Notes worth no more than the floor.** Today `compute_balance` accepts such a note when
  its spend adds no logical action, because the bundle already has as many outputs as
  spends. The search never selects such a note. After the
  search, the selector can add one as a free input (section 10.6).

The selector evaluates each candidate that it generates in the listed change modes, in
their order, until one passes (section 10.5). So it can return a candidate with an exact
total, and a candidate in a mode that is not a lower-bound mode. The selector makes no search of its own for an exact total. It finds one only among the
candidates that it generates. In an attempt with one source value pool, those are the
candidates of every size (section 10.3). In an attempt with several source value pools,
suppose that the strategy lists "no change output". The selector then evaluates, for each
family that the search reaches without an error, the candidate of the least count with a
surplus of at least 0 in that change mode (section 10.4). If a member of the family has the surplus 0 in that change mode, that
candidate is the member.

## 7. Contract of the selector

- **Soundness.** For every proposal that the selector returns, the candidate is admissible
  in the mode of the proposal and within the limits. The proposal records the fee that
  the transaction pays and the form of each bundle.
- **Completeness.** Suppose that the request passes the preconditions of section 6.1,
  that storage and the fee rule return no error during the
  search, and that the inputs of the request pass the test of the range
  of section 10.1. Suppose that, in some attempt that the selector makes (section 10.1),
  some subset of the eligible notes is
  sufficient in a lower-bound mode with one change output, and is within the limits in
  that mode. Let the subset hold a note of every source value pool of the attempt. Then
  the selector returns a proposal.
- **Preference.** Section 10 fixes the order in which the selector generates candidates,
  and which candidate it takes. The selector chooses the notes first. It then chooses the
  change mode for those notes (sections 8.6 and 10.6).
- **Failure.** When the selector returns no proposal, it returns one of the errors that
  section 10.8 names, or it reports one reason of section 10.8.

Completeness is an implication, not an equivalence. The selector can also succeed in the
cases of section 6.10.

**Why completeness holds.** Let `C` be a subset that satisfies the hypothesis, in the
attempt `U`. Let `m` be the mode of `C` and `n` the spend counts of `C`. Suppose that the
search has no result before it reaches the most-valuable candidates of `U`.

1. Take the most-valuable candidate with spend counts `n` that follows the order of
   the `MostValuableFirst` queries of the attempt (section 9.2): by value, among notes
   of equal value the preferred lock class first, and by position within a lock class.
   The lemma holds for every most-valuable candidate. So that candidate is sufficient in
   `m` and within the limits.
2. No entry of `n` exceeds the cap, by the definition of the cap. The selector asks
   storage for lists as long as the cap, so its lists hold the first eligible notes of
   each value pool of `U` in that order, up to the cap (section 9.2). So the lists hold
   the notes of that candidate. The lists need not hold the notes of another
   most-valuable candidate, which can have a different note of the same value.
3. **One source value pool.** The selector evaluates the most-valuable candidate of every
   size, until the size breaks the limits in every listed change mode (section 10.3). The
   size `n` is within the limits in `m`, so by property B2 the selector does not stop
   before that size. So the selector evaluates the candidate of step 1, or it has a
   result before.
4. **Several source value pools.** The selector goes through the counts of the earlier
   value pools downward, each from the lesser of its cap and its number of eligible
   notes (section 10.4). So it reaches the entries of `n`
   for the earlier value pools, or it finds a result before that. The vector with those
   entries and one note of the last value pool is within the limits in `m`, by property
   B2. For those entries and the mode `m`, the selector finds the least count `a'` of the
   last value pool among the most-valuable candidates. The most-valuable candidate `C'`
   with that count is sufficient in `m`. The count `a'` is no larger than the entry of
   `n`, so by property B2 `C'` is within the limits. The selector evaluates `C'`, or it
   has a result before: a candidate of the same family with a smaller count, which
   another listed mode generates, can pass the evaluation first (section 10.4).
5. By law S4, the change mode of `m` is in the list that the selector goes through for
   each candidate (section 10.5). So the candidate of step 3, or the candidate `C'` of
   step 4, passes the evaluation if the selector reaches it, and the search has a
   result.

Step 1 uses law S2, which needs input totals that sum within the range of `Zatoshis`.
The test of section 10.1 gives that for every candidate of eligible notes.

The argument has three assumptions. The methods of section 8.1 are pure functions of
their arguments. All note lists come from one view of the wallet. Storage and the fee
rule return no error. The first two are requirements of this design (sections 8.1 and
9.2). The argument also uses the laws of section 8.3 for the change strategy, and for
the layout property B2 and the argument for the cap of section 6.3.

Two conditions of the statement follow from the others in some cases. The change mode
is one that the strategy lists, by rule V3 and law S4. With one source value pool the
mode is a lower-bound mode (section 10.3). An error ends the search also when an attempt
after it would have had a result.

## 8. The change strategy

### 8.1 What changes

`ChangeStrategy` gains four methods, and the fee rule gains two: the floor of one
logical action and the floor of a transparent input. The
names are illustrative.

```rust
/// Where the change goes, and in how many outputs.
pub enum ChangeMode {
    Shielded {
        value_pool: ShieldedPool,
        outputs: NonZeroUsize,
        /// The least value of each output, largest first. Empty when `outputs` is 1.
        /// Otherwise the length is `outputs`. A type that cannot hold another length
        /// is better; the Lean model has one.
        least_values: Vec<Zatoshis>,
    },
    // Section 15.3 adds a transparent change output and "no change output".
}

/// The number of notes that a candidate spends from each value pool.
pub struct SpendCounts { /* one count for each value pool */ }

/// The total value of the notes of a candidate in each value pool.
pub struct InputTotals { /* one total for each value pool */ }

/// What a change strategy reads about the source classes of a transaction.
pub struct SourceFacts {
    /// The value pools from which the transaction spends notes.
    value_pools: BTreeSet<ShieldedPool>,
    /// Whether the transaction spends a transparent coinbase output.
    coinbase: bool,
    /// Whether the transaction spends a post-quantum output.
    post_quantum: bool,
}

pub trait FeeRule {
    // ... the existing `fee_required` ...

        /// Returns the floor: the greatest amount by which one more logical action
    /// raises the fee that this rule requires at `target_height`.
    fn floor<P: consensus::Parameters>(
        &self,
        params: &P,
        target_height: BlockHeight,
    ) -> Zatoshis;

        /// Returns the floor of a transparent input of a known kind and size: the
    /// greatest amount by which one more such input raises the fee that this rule
    /// requires at `target_height`. The result is a natural number, and it can be
    /// outside the range of `Zatoshis`.
    fn transparent_input_floor<P: consensus::Parameters>(
        &self,
        params: &P,
        target_height: BlockHeight,
        input: KnownInputSize,
    ) -> u128;
}

pub trait ChangeStrategy {
    // ... the existing associated types, `fee_rule` and `dust_output_policy` ...

    /// Returns the change modes that this strategy lists for a transaction with the
    /// source facts `sources`, most preferred first.
    fn change_modes(
        &self,
        context: &SelectionContext,
        sources: &SourceFacts,
        crossing: Crossing,
        split_plan: Option<&SplitPlan>,
    ) -> Vec<ChangeMode>;

    /// Returns the mode fee.
    fn mode_fee(
        &self,
        context: &SelectionContext,
        change_mode: &ChangeMode,
        spend_counts: &SpendCounts,
    ) -> Result<Zatoshis, Self::Error>;

    /// Returns the change threshold of `change_mode`, if it has one.
    fn change_threshold(
        &self,
        context: &SelectionContext,
        change_mode: &ChangeMode,
    ) -> Option<Zatoshis>;

    /// Applies these tests in this order: rule V3, the fee rule, the range of the sum of
    /// the input totals, rule V0, rule V2 and rule V1. Returns the change outputs, the fee
    /// that the transaction pays, and the dummy outputs of the layout.
    fn balance_in_mode(
        &self,
        context: &SelectionContext,
        crossing: Crossing,
        change_mode: &ChangeMode,
        spend_counts: &SpendCounts,
        input_totals: &InputTotals,
    ) -> Result<TransactionBalance, ModeError<Self::Error>>;
}
```

The selector and the change strategy read both floors from the fee rule of the
strategy. The floor of a transparent input class is the floor of an input of the size
of the class (section 15.1). The number of logical actions of such an input follows
from the byte rates of the rule, so the rule states that floor too: a strategy that
computed it from the rates would again have a formula of its own. The ZIP 317 rule
states its marginal fee at the target height, and that fee times the logical actions
of the input. The rule with a fixed fee states zero for both.

The floor of a transparent input is exact, and it need not be an amount. Take a
ZIP 317 rule with a marginal fee of a fifth of `MAX_MONEY`, which the constructor
accepts, and a post-quantum input of ten logical actions: the floor is twice
`MAX_MONEY`. So the second method returns a natural number in a type that holds the
product of the marginal fee and the number of logical actions, and it multiplies in
that type. The selector and the strategy compare such a floor as a natural number. A
floor that is cut down to the greatest amount would change the comparison at equality;
only the lower bound of a storage query can be cut down. The method takes an input of
a known kind and size. The released `InputSize` also has the case of an unknown size,
for which the ZIP 317 rule returns an error, and an unknown script gives no floor.
The released `fee_required` stays as it is. A wrapper of
a fee rule passes both methods on. The fee function alone does not give the two
floors by subtraction, because its result is an amount.

`SelectionContext` carries the fixed context of section 6.1. `Crossing` says whether the
attempt is the attempt without a crossing (section 10.1). The source value pools of a
mode are the value pools with a positive spend count.

`SourceFacts` holds the three things that a strategy reads about the source classes of a
transaction (section 15.3): the source value pools, whether a source class holds coinbase
outputs, and whether a source class holds post-quantum outputs.

Sections 6 to 10 state their rules for a transaction whose inputs are all notes. The last
two facts are then false, and the source value pools are the only source fact. Section
15 has the general case. There the spend counts and the input totals have one entry for
each input class (section 15.1). `mode_fee` and `balance_in_mode` receive the spend
counts, and the three facts follow from them.

Each variant of `ModeError` names the test that failed (section 6.7):

- `ChangeModeNotPermitted`: rule V3 fails.
- `ValueTooLow { required }`: rule V0 fails. `required` is `P` plus the mode fee for
  these spend counts. With the same spend counts, rule V0 holds exactly for input totals
  that sum to at least `required`. `required` is not a target for more notes: more notes
  change the spend counts, and the mode fee can change with them. `required` is absent when `P` plus
  the mode fee is outside the range of `Zatoshis`. No candidate with those spend counts
  is then admissible in that mode, and the selector goes on to the next change mode.
- `ClosedPoolDeposit { value_pool }`: rule V2 fails. `value_pool` is the first value
  pool, in the pool order, whose rule fails. The error has no amount.
  For a request that passes the preconditions of section 6.1, and a
  candidate whose source value pools are usable (section 6.7), rule V2 does not fail
  in form 1 (section 6.6): `value_pool` is in the first stage of closure and is the
  value pool of the change. Forms 2 and 3 do not depend on the input total of that
  value pool. So with the same spend counts and the same input totals of the other
  input classes, no greater input total of that value pool satisfies the rule. A
  caller of `balance_in_mode` that makes no such check, or that passes another
  candidate, can receive the error in other cases. Among them are form 1, a payment
  in a value pool in the second stage of closure or in a value pool that is not
  active, and a source value pool that is not active. Form 1 admits the input totals
  of its value pool that are greater than the value of the payments in it. Such an
  input total need not make the candidate admissible: rule V2 can then fail for
  another value pool.
- `ChangeBelowThreshold { surplus }`: rule V1 fails.
- `Strategy(E)`: the fee rule returned an error. The selector returns such an error of a
  call of the search or of the reports to its caller (sections 10.5 and 10.8). Section
  10.6 says what the selector does with such an error in a call for a split, a free
  input or a sweep, which are optional. It is not a reason of section 10.8.
- `InputTotalOutOfRange`: the sum of the input totals is outside the range of
  `Zatoshis`. `balance_in_mode` tests this after the fee rule and before rule V0. By the
  test of section 10.1, no candidate of the search gets this error. For a candidate
  with a free input or a note of a sweep, the selector makes the same test itself
  before it calls `balance_in_mode` (section 10.6). If the selector still receives the
  error, it returns the error to its caller, and the error is not a reason of
  section 10.8. The
  variant is needed because each input total is within the range, and their sum need
  not be.

**Requirement of purity.** Each of the four methods, and each of the two floors of
the fee rule, must be a pure function of its arguments. In particular, `mode_fee` gives the same result for the same context, change
mode and spend counts in every call: a fee for some input totals and an error for others
is not allowed. `balance_in_mode` uses the result of `mode_fee` for its arguments, and
no other fee. The one exception is the auxiliary fee of the change mode "no change
output" (section 15.3), which is also a result of `mode_fee`. The methods receive no note. A strategy that satisfies the requirement cannot
make its result depend on how the input totals divide into notes.

### 8.2 What stays, and what goes

- `compute_balance` stays, for an implementation of `InputSelector` outside the repository
  that holds a fixed set of inputs. Its default implementation goes through the change
  modes in the order of preference, and returns the first balance. The paths of
  section 15 do not need it.
- The selection of shielded notes returns no `ChangeError::DustInputs`. Every eligible
  note is worth more than the floor.
- `select_change_pool` and the split count inside `single_pool_output_balance` go. The
  list of change modes replaces them.

### 8.3 Laws that a change strategy must satisfy

The rules of section 6 are built so that the strategies of the repository satisfy these
laws. The tests of section 12 check each law against each strategy.

- **S1. The mode fee depends on the spend counts.** For a fixed change mode and a fixed
  context, the mode fee depends only on the spend counts. It does not depend on the
  input totals or on the dust action. The mode fee does not decrease when a
  spend count grows. For fixed spend counts and a fixed value pool of the change, the
  mode fee does not decrease when the number of change outputs grows.
- **S2. Above the change threshold, more value does no harm.** Take a lower-bound mode,
  with spend counts and input totals for which the candidate is sufficient. Raise the
  input totals of any of the source value pools, and keep the spend counts. Let the sum
  of all input totals after that be within the range of `Zatoshis`, and let the spend
  counts and the input totals agree before and after (section 6.7). Then the candidate is
  still sufficient. The condition on the sum is needed, because a candidate whose input
  totals sum outside the range is not admissible (section 3.1). The test of section 10.1
  gives that property to every candidate of eligible inputs.
- **S3. One more spend costs at most the floor.** In a fixed mode, when one spend count
  grows by one, the mode fee grows by at most the floor. The mode fixes the source value
  pools, so the spend count that grows is already positive. The first spend of a bundle
  that was empty is another case. With the default padding it adds at most two logical
  actions: two for a Sapling
  bundle with padded outputs and for an Orchard or an Ironwood bundle, and one for a
  Sapling bundle of a value pool in the second stage of closure. With a padding of the
  caller it adds as many logical actions as that padding
  gives a bundle with one spend and no real output: four, for a minimum of four. A
  bundle that the padding requires has its actions before the first spend. The formal statement of section 19 has the bound for a padding. For a note worth more
  than the floor and less than twice the floor, the first spend can therefore cost more
  than the note is worth, when the bundle has no real output and the default padding;
  with a minimum of `m` actions the bound is `m` times the floor, and one time the
  floor for a minimum of 0. The first spend of a bundle that the padding requires adds
  no action when the bundle has no real output. An attempt that crosses
  spends such a note all the same, when it is the only eligible note of an earlier source
  value pool: every source of an attempt contributes a note (section 10.1). The rule that the search selects no dust note is about notes worth at most the
  floor.
- The floor of law S3 is the floor that the fee rule states. The fee rule must state
  the exact value: the greatest rise of its fee, as a natural number before the test
  of the range, for one more logical action, and for one more transparent input of a
  known kind and size. Law S3 does not check that by
  itself. A rule with a marginal fee of `MAX_MONEY` and two grace actions has no two
  mode fees that an understated floor contradicts, and an overstated floor keeps the
  inequality while it makes inputs uneconomic that are not. So the tests of
  section 12 compare the two stated values with the fee function directly.
- Laws S1 and S3 are stated for calls in which `mode_fee` returns a fee. More spends can
  raise the fee out of the range of `Zatoshis`, and `mode_fee` then returns an error. The
  search needs more than that from a strategy. Take a candidate that passes rule V0, and
  add one note worth more than the floor in a value pool that is already a source, so
  that the sum of the input totals stays within the range. Then `mode_fee` must return a
  fee for the larger candidate. The two fee rules of the repository do: the fee grows by
  at most the floor, which is less than the value of the note. The condition "already a
  source" matters: the first spend of a bundle can cost twice the floor with the default
  padding, and more with a greater minimum.
- **S4. The listed value pools do not depend on the split plan.** The statements below
  are for a transaction whose inputs are all notes, and for a list of shielded change
  modes. Section 15.3 states the general law, for every set of source classes and for a
  list that has a transparent change mode or "no change output". Every list
  of a payment without a change memo has "no change output" (section 15.3).
  - The value pools of the change modes that `change_modes` lists, and their order, depend
    only on the fixed context, the source value pools and `crossing`. They do not depend
    on the dust action of the strategy.
  - `balance_in_mode` fails with `ChangeModeNotPermitted` exactly when the value pool of
    the change mode is not one of those value pools.
  - Without a split plan, `change_modes` lists one change mode for each of those value
    pools, with one output.
  - With a split plan, the list has the same change modes with one output, in the same
    order. Directly before the change mode with one output in a value pool, the list can
    have change modes with more outputs in that value pool, in strictly decreasing number
    of outputs. The list has no other change mode.
  - Unless the dust action is `AllowDustChange`, each least value of a listed change mode
    with more outputs is at least `T` (section 6.5). Rule V1 tests each output of such a
    change mode against its least value, and not against `T`, so this condition is what
    keeps an output of a split from being worth less than `T`. Under every dust action,
    each least value of such a change mode is at least 1 (section 6.5).

**Two consequences of laws S1 and S3.** Fix a mode. Take a candidate of eligible notes,
and add one more eligible note, in one of the source value pools of the mode. The note
is worth more than the floor. For the second consequence, let the inputs of the request
pass the test of the range of section 10.1.

- If `mode_fee` returns a fee for both candidates, the surplus grows.
- If the mode is a lower-bound mode and the candidate was sufficient, the larger candidate
  is sufficient. `mode_fee` returns a fee for the larger candidate, by the requirement
  above. The reasons: the source value pools are the same, so rule V3 still holds and
  the mode is still a lower-bound mode. The surplus grows, so rules V0 and V1 still
  admit it. In form 1, rule V2 still holds, because no input total falls. In form 2,
  `E_X` stays positive, because the mode fee does not fall (law S1).

The search uses the two consequences for eligible notes only, and an eligible note is
worth more than the floor (section 3.1). The model of section 19 proves the second
consequence also for a note worth exactly the floor, under one condition of its own:
the sum of the input totals of the larger candidate is within the range. For the two fee
rules of the model, `mode_fee` then returns a fee for the larger candidate: that candidate
passes rule V0, so its mode fee is at most the sum of its input totals. The test of section
10.1 does not give the condition for such a note, because the note is not eligible.

**Why the rules give law S3.** One more spend adds at most one logical action to a bundle
that is not empty (section 17.3), and changes no other bundle. The fee rule adds at most
the floor for one more logical action. The selector builds no payment in the form of a ZIP 318 migration transfer, whose fee
is fixed in advance, so law S3 has no exception.

### 8.4 The change modes of the strategies of the repository

The strategies of the repository form the shielded change modes with one output by these
rules. The rules give the shielded change modes that a
transaction can have, before the policy of the strategy: under `ShieldChange` and
`TransparentChangeAllowed` the strategy lists them, and under `RequireTransparentChange`
it lists none of them (section 15.3). For a payment without a change memo, "no change
output" comes before them in every list (section 15.3).

- **In the attempt without a crossing** (section 10.1): the source value pool of the
  attempt, and no other, if the account can receive change in it. That value pool holds
  the payments, so it is open. If the account
  cannot, the list of the next rule for the same source value pool.
- **In every other transaction that spends a note:** the open value pools, most recent
  first, which is the reverse of the pool order. With the consensus states from NU8,
  only Ironwood is open, so the change of a transaction that crosses goes to Ironwood,
  if the account can receive change there.
  If the account can receive change in none of the open value pools, the list has the
  source value pools in the first stage of closure, most recent first (rule V3). The list
  never has a value pool in the second stage of closure.
- **In a transaction that spends no note** (section 15.3): the fallback value pool of the
  strategy (`fallback_change_pool`) first, if that value pool is open, and then the list
  of the second rule. A value pool in the first stage of closure is listed only if it is
  a source (rule V3), and a transaction that spends no note has no source value pool.

A strategy leaves out a value pool in which the account cannot receive change. Each
value pool appears once. The policy of the strategy says what the strategy lists beside these shielded change
modes (the table of section 15.3). Under `ShieldChange` it
lists no transparent change output. Under `TransparentChangeAllowed` it lists one
transparent change output after "no change output" if these rules give no shielded
change mode for the transaction, and all of these hold: the account has a transparent
change receiver of the kind that the transaction needs, with a known input size
(section 15.3); the caller gave no change memo; and no source class holds coinbase
outputs (row 3 of the table of section 15.3). Under
`RequireTransparentChange` it lists that output under the same three conditions, and
no shielded change mode. Whether these rules give a shielded change mode is a fact of
one transaction, and not of the account: a value pool in the first stage of closure
is listed only for a transaction that spends from it. Under `ShieldChange`, and
without a change memo, the list of a transaction without a shielded change mode is
"no change output" alone: a caller who wants the transparent change output chooses
another policy. In a list of "no change output" alone, only a candidate
that pays exactly passes. A candidate that leaves a surplus fails under every dust
action, also for a surplus of 1 under `AddDustToFee`: without a successor, "no change
output" admits no surplus (section 15.3). Another attempt of the same request can have
another list, with a shielded change mode in a source value pool in the first stage of
closure. When the search of a request ends without a result and without an error, and
the selector has a second record and no first record, the report is reason 5 with the
surplus of that record (sections 10.8 and 15.4). With a change memo the list of such a
transaction is empty under every policy (below). This also
applies to the attempt without a crossing. When the account cannot receive change in
the value pool of that attempt, the attempt has the list of the second rule. Its shielded change, if it has
any, then goes to an open value pool in which the account can receive change. Its
change is transparent if the account can receive shielded change for it nowhere and
the policy is `TransparentChangeAllowed`, and in every case under
`RequireTransparentChange`: the change of every transaction is then transparent, also
that of the attempt without a crossing when the account can receive change in its
value pool. The name of the attempt says how the selector forms it, and not where its
change goes. The selector keeps the attempt in that case
because the search could otherwise lose a result: the value pool of the payments need
not be the source set of one of the other attempts (section 10.1). A transparent
change output cannot carry a memo, and the selector never leaves out a change memo that
the caller gave. With a change memo and an empty list, the
strategy lists no change mode for that attempt, and the selector does not make the
attempt. If the strategy then lists no change mode for every potential attempt, the
request fails the fourth precondition of section 6.1. If the same request without the
change memo passes that precondition, the error says that no change output that the
request can have carries the change memo. That is so whenever the request has a potential
attempt: without the memo, the strategy
lists "no change output" for every potential attempt (section 15.3). If the strategy
lists a change mode for another potential attempt, the search goes on with the attempts
that have one, and the change of a result is shielded and carries the memo.
This case is not remote: every value pool in which the account can receive change can be closed.

Today `select_change_pool` first prefers the first value pool, in the order Orchard,
Ironwood, Sapling, that has a spend or an output of positive value and in which the
account can receive change (`fees/common.rs:198-243`). That value pool can be one that
the transaction spends from, and it can be the value pool of a payment. Row D2 of
section 11 has what the function does when no such value pool exists, and the test by
which it then moves change from Orchard to Ironwood.

With a split plan, a strategy lists change modes with several outputs. Let the plan have
the values `v_1 ≥ ... ≥ v_k`. For a value pool of the list, the strategy lists the change
modes with `k`, `k - 1`, ..., 2 outputs before the change mode with one output. The
change mode with `c` outputs names the first `c` values of the plan as its least values.
The strategy leaves out a change mode that section 6.5 does not allow it to list.
The selector therefore realizes the longest listed part of the plan, in the value pool
that it chooses, that passes the limit test and the balance test (section 8.6). A part
of the plan that the strategy does not list is skipped, so the result can be shorter
than the limits alone allow.

Two policies give a split plan:

- **`SplitPolicy`, today.** The plan has `w` equal values `M`. `w` is the target number
  of notes of the policy, minus the number of notes in the wallet metadata, and at
  least 1. `M` is the minimum value of the policy
  (`SplitPolicy::min_split_output_value`). The strategy divides the surplus in equal
  parts, in every listed value pool. A policy without a minimum value gives no split
  plan.
- **A note-management policy, as in #3036.** The plan holds the values that fill the
  deficits of the target distribution. The strategy adds the amount beyond the plan to
  the first output. The strategy lists change modes with several outputs only in the
  managed value pool (section 8.7).

### 8.5 The fee of a proposal

Principle 1 needs three changes outside the change strategy:

- **The builder.** The wallet passes the fee of the proposal to the builder, on both paths
  (`Builder::build` and `Builder::build_for_pczt`). Today both paths compute the fee from
  the fee rule (`zcash_client_backend/src/data_api/wallet.rs:3571,3960`;
  `zcash_primitives/src/transaction/builder.rs:2096,2204`). The recorded fee is the mode fee
  plus any surplus that the strategy assigns to the fee under rule V1 (sections 6.5 and
  15.3). If the wallet gave the builder the mode fee alone in that case, the inputs would be
  worth more than the outputs plus the fee, and the builder would refuse the transaction (row
  D4 of section 11).
- **The forms.** The wallet passes the recorded form of each bundle to the builder
  (section 6.6). The transaction then has the layout for which the selector computed the
  mode fee. The wallet passes no closure state and no state of the caller.
- **The check of a proposal.** The wallet checks each proposal that the selector builds and
  each proposal that the wallet decodes. The wallet tests what the recorded steps show. A proposal is
  valid only if these hold for each step:
  - *The balance.* The inputs are worth the outputs, the ZIP 233 amount and the recorded fee
    together.
  - *The fee.* The wallet computes the fee of the recorded layout under the fee rule, and
    compares the recorded fee with it. The recorded fee is at least that fee, and exceeds it by
    at most `K`. The
    layout follows from the recorded inputs, the
    recorded outputs and the recorded forms (section 6.3). A decoded proposal does not carry
    the dust action, so the wallet cannot tell whether a dust action allowed the excess. In each
    step the excess over the fee for the recorded layout is at most `K`. The comparison gives no
    bound on the cost of a greater padding.
  - *The relay dust threshold.* Every transparent output is worth at least its threshold
    (section 15.1).
  - *The consensus rules of the target height on the recorded outputs.* For a value pool that the
    consensus states put in the first stage of closure, the outputs in the value pool are worth at
    most as much as the spends there. Equal values pass.
  - *The forms and the outputs.* Each recorded form can hold the recorded outputs of its value
    pool. The one case that fails is a payment or a change output in Orchard or in Ironwood with a
    recorded form that has `enableOutputs` 0. Every Sapling padding passes, because it gives
    minimums alone (section 6.6). The wallet needs no state of a caller for this test.

  In this check the wallet does not repeat the tests of the selection: rule V2 on the whole surplus,
  rule V3, the routing, and every test that depends on a state or a policy of the caller. A
  serialized
  proposal is a message from the selector to the code that builds the transactions, for example
  across a foreign function interface. The wallet trusts the selector for what only the selector
  knows. So the wallet does not test a stricter state of a caller, and it does not test the strict
  rule of the first stage (section 6.6). A proposal that no selector of this design returns can
  pass the check.

### 8.6 The policy for change is a preference

The selector chooses the notes first, and the change mode second.

- **The number of change outputs.** A split plan states how many change outputs the
  policy wants. The selector takes the first change mode, in the order of the strategy, that is
  within the limits and in which the candidate is admissible. If four change outputs
  break a limit, the transaction has three only if the change mode with three outputs is
  listed and passes both tests. Otherwise the selector goes on to two outputs, and then
  to one output, which has no least value from the plan.
- **The value pool of the change.** The selector takes the first change mode, in the
  order of the strategy, for which the same two tests pass. With shielded change modes
  only, that is the first value pool of the list that has a change mode for which they pass. A
  change mode of section 15.3 names no value pool.
- **Fewer notes before a preferred change mode.** The selector does not spend one more
  note to reach a more preferred change mode.

### 8.7 Note management

The change strategy must be able to carry note management in the manner of #3036. In #3036 a `NoteManagementPolicy` keeps the notes of the managed
value pool close to a target distribution of values. The policy has one method that reads storage,
once for a proposal. A policy with a target distribution reads a histogram of the note
values of the account. Every other method of the policy is a pure function. The policy has two outputs, and this design has a place for each:

| Output of the policy in #3036 | Its inputs | Place in this design |
|---|---|---|
| `SplitPlan`: the values of the change outputs, largest first. The strategy realizes the longest affordable part of the plan, and adds the rest of the change to the largest output. | The histogram without the spent notes, and an upper bound on the change | The split plan of `change_modes` (sections 8.1 and 8.4). In #3036 the upper bound is the value of the inputs minus the request, before the fee. In this design it is the surplus of the candidate in the change mode with one output of the managed value pool, of the list without a split plan (section 10.6). |
| `ConsolidationPlan`: how many small notes the selector may add, from which buckets of the distribution, and up to which number of actions | What the policy read, without the spent notes; the bundle of the managed value pool; and the floor | The sweep (section 10.6). #3036 sweeps only when the managed value pool is the only source, and not in a ZIP 320 payment. This design keeps the first condition, and drops the second. |

Three properties of this design make that possible:

- A change mode with several outputs names a least value for each output (section 6.5).
  A split plan can therefore have unequal values.
- Of the laws of section 8.3, only law S4 mentions the split plan. The search uses no split. So the lemma and the completeness argument do not depend
  on the policy.
- The selector chooses the change mode after it has chosen the notes (section 8.6). The
  policy can therefore take account of the notes that the transaction spends.

`NoteSelection::PreferFewest` of #3036 asks for the transaction that spends the fewest
notes. Under this design the selector then leaves out the oldest-first candidates of
sections 10.3 and 10.4.

**The managed value pool and closure.** #3036 takes the most recent value pool as the
managed value pool. That value pool can be closed. A
value pool in the second stage of closure can receive no change, so a policy has no
split plan for it. The proposed rule: the policy takes the managed value pool from the
closure states,
as the most recent open value pool in which the account can receive change.

Section 14.1 has the question whether the policy is a part of the change strategy, or a
value beside the change strategy as in #3036.

## 9. Storage

### 9.1 The method

One method replaces `InputSource::select_spendable_notes` for a payment.
`InputSource::select_single_spendable_note` goes without a replacement.
The names are illustrative. One call to the
method carries several queries. Each query asks for one list of notes.

```rust
pub enum NoteOrder { OldestFirst, MostValuableFirst, LeastValuableFirst }

pub enum LockClass { Unlocked, AdmittedLocked }

/// The lock classes of a query: one lock class, or both with the preferred one named.
pub enum LockClasses {
    One(LockClass),
    Both { preferred: LockClass },
}

pub struct NoteListQuery {
    value_pool: ShieldedPool,
    lock_classes: LockClasses,
    order: NoteOrder,
    min_value: Zatoshis,          // exclusive
    max_value: Option<Zatoshis>,  // inclusive
    max_notes: NonZeroUsize,
}

pub struct NoteList<NoteRef> {
    notes: Vec<ReceivedNote<NoteRef, Note>>,
    remainder: Remainder,
}

pub struct Remainder {
    /// The number of qualifying notes that are not in the list.
    count: u64,
    /// Their total value. `None` if the total is outside the range of `Zatoshis`.
    total_value: Option<Zatoshis>,
}

pub struct NoteLists<NoteRef> {
    /// The value pools whose anchor storage cannot compute.
    anchor_unavailable: BTreeSet<ShieldedPool>,
    /// One list for each query, in the order of the queries.
    lists: Vec<NoteList<NoteRef>>,
}

fn spendable_note_lists(
    &self,
    account: Self::AccountId,
    target_height: TargetHeight,
    anchor_height: BlockHeight,
    confirmations_policy: ConfirmationsPolicy,
    admitted_lock_owners: &BTreeSet<LockOwner>,
    exclude: &[Self::NoteRef],
    queries: &[NoteListQuery],
) -> Result<NoteLists<Self::NoteRef>, Self::Error>;
```

### 9.2 Contract

- **Anchors.** `anchor_height` is the anchor height of the request (section 6.1). The
  anchor of a value pool is the root of its tree at that height. For a value pool that
  the consensus rules have put in the second stage of closure at the target height, it
  is the root after the block before the stage started (section 6.6). The confirmations
  rule below is a separate condition, and still reads the anchor height of the request. Storage reports every value pool whose
  anchor it cannot compute, whether or not a query names the value pool. The builder needs the
  anchor of every value pool that the transaction uses, also of a value pool that only
  receives a payment or the change. The list of a query for a value pool without an anchor
  is empty, and its remainder has the count 0 and the total value 0.
- **Qualifying set of a query.** The notes of `value_pool` that the account received and
  that satisfy all of these conditions:
  - The note is unspent. No mined transaction spends it. No unmined transaction of the
    wallet spends it, unless storage treats that transaction as expired. Storage decides
    this as it does today.
  - Storage knows the nullifier and the position of the note.
  - Storage can produce a witness for the note to the anchor of its value pool.
    The note is mined at or below the height of the block whose root is that anchor, and storage has scanned the part of the note commitment tree that
    the witness needs.
  - The note satisfies the confirmations rule of section 9.3.
  - The note is in a lock class of `lock_classes`. For `AdmittedLocked`, the owner of
    the lock is in `admitted_lock_owners`.
  - The value of the note is greater than `min_value`, and at most `max_value` if the
    query has one.
  - The note is not in `exclude`.

  A note is **spendable** in a call if it satisfies the first four conditions. Those
  four do not depend on the query. The lock classes and the bounds on the value belong to
  the query, and `exclude` belongs to the call. A note worth 0 qualifies for no query,
  because `min_value` is exclusive.
- **Result of a query.** The first `max_notes` notes of the qualifying set in `order`.
  `OldestFirst` orders the notes by their position in the note commitment tree of the
  value pool, the least position first. `MostValuableFirst` orders the notes by value
  from the greatest, and orders notes of equal value by position, the least position
  first. `LeastValuableFirst` orders the notes by value from the least, and
  orders notes of equal value by position, the least position first. The sweep of
  section 10.6 uses it. A query for both lock classes adds the lock class to each order.
  `OldestFirst` then has every note of the preferred
  lock class before every note of the other, and orders each lock class by position, as
  SQLite does today. `MostValuableFirst` and `LeastValuableFirst` order by value first;
  among notes of equal value, the notes of the preferred lock class come first; within
  one lock class the order is by position. Each order is total, because no two notes of
  a value pool have the same position. So the qualifying set, the order and `max_notes`
  determine the result. For a query with both lock classes, the order includes which
  lock class is the preferred one, and the lock class of each note.
- **The list for both lock classes as a merge.** Take a query for both lock classes, and
  the two queries that differ from it only in that each names one lock class. The result
  of the query for both is the first `max_notes` notes of this list: for `OldestFirst`,
  the result for the preferred lock class followed by the result for the other; for the
  two orders by value, the stable merge of the two results by value, with the result for
  the preferred lock class first. A stable merge keeps the order of each of the two
  lists, and takes a note of the first list before a note of the second list of the same
  value. The two results are enough: a note that is not among
  the first `max_notes` of its lock class is not among the first `max_notes` of both.
  The remainder of the query for both follows from the two remainders and the notes that
  the bound cuts off. Its count is the sum of the two counts and the number of those
  notes. Its total value is the sum of the two total values and the value of those
  notes; it is absent if one of the two total values is absent, or if the sum is outside
  the range of `Zatoshis`. The sum of the two total values alone is not enough: both can
  be present where the total value for both lock classes is absent. `zcash_client_backend` provides this function. A backend can answer
  a query for both lock classes with it, from two answers for one lock class each, or
  with an order of its own, as SQLite orders by the lock class today
  (`zcash_client_sqlite/src/wallet/common.rs:867-880`). A test compares every backend
  with the function (section 12). The function is the definition of the answer; the
  selector does not call it.
- **Only qualifying notes count.** Storage does not return a note that fails a condition.
  Such a note does not take one of the `max_notes` places, and is not in the remainder.
- **Remainder.** The count and the total value of the qualifying notes that are not in the
  result. If the total value is outside the range of `Zatoshis`, the remainder holds no
  total value. Of the queries for notes, the selector reads the total value of a
  remainder only for the `OldestFirst` queries of a search: in the test of the range of
  section 10.1, which fails when such a total is absent, and for the all-notes calls of
  section 10.8. The remainder of a `MostValuableFirst` query counts dust notes too, and
  the selector does not read its total value. The remainders of the two queries of a
  search need not divide the eligible notes between them. Two queries that differ only in `order` have the same qualifying set, so the
  selector must not add their remainders. Queries for different value pools have disjoint
  qualifying sets. The qualifying set of a query for one lock class is part of the
  qualifying set of the query that differs from it only in that it names both lock
  classes, so the selector does not add those two remainders either.
- **One view.** Storage answers all the queries of one call from one consistent view of
  the wallet. In SQLite this is one read transaction.
- **Exclusions.** `exclude` belongs to the call, and storage applies it to every query
  of the call. A note reference names one note of one value pool, so the exclusion of a
  note of one value pool excludes no note of another value pool.
- **No fee rule.** Storage receives numbers, and for a query with both lock classes the
  name of the preferred one. The selector decides which lock class to prefer.

For a search, the selector makes two queries for each usable permitted value pool with
a cap of at least 1, and each set of lock classes of an attempt: the preferred lock class
alone and, unless the policy is `Exclude`, both lock classes. Each query has `max_notes` equal
to the cap of its value pool, and no `max_value`. The call has an empty `exclude`. The
selector makes no query for a value pool with a cap of 0: no transaction within the
limits spends a note of it, and `max_notes` cannot be 0.

| Order | `min_value` | Qualifying set |
|---|---|---|
| `OldestFirst` | the floor | The eligible notes of the value pool and the lock classes of the query. |
| `MostValuableFirst` | 0 | The eligible notes and the dust notes of the value pool and the lock classes of the query. |

The eligible notes of an attempt are the union of the qualifying sets of the
`OldestFirst` queries for its source value pools, each with the lock classes of the
attempt.

A `MostValuableFirst` list orders by value, so its eligible notes come first and its
dust notes come last. The list holds a dust note only if the value pool has fewer
eligible notes of the lock classes of the query than the cap. A dust note therefore never takes the
place of an eligible note. The selector builds the most-valuable candidates from the
eligible notes of the list, and takes free inputs from its dust notes (section 10.6).
An `OldestFirst` list without the bound could hold old dust notes in place of eligible
notes, so that query keeps the bound.

The two queries of a value pool and a set of lock classes can have different qualifying
sets:
the qualifying set of the `MostValuableFirst` query also holds the dust notes. Its
remainder counts eligible notes and dust notes together. The selector therefore takes
the number and the total value of the eligible notes from the `OldestFirst` query: from
its list and its remainder.

The selector makes one call for a search. If the selector starts again because the two
answers about the anchors differ (section 6.1), it makes a new call and uses no list of
the call before. The call holds at most twelve such queries
(three value pools, two sets of lock classes and two orders).
Under `Exclude` the call holds at most six such queries. `propose_transfer` makes one search
(section 10.7).

For an attempt, the selector reads the two lists of each source value pool for the lock
classes of the attempt. It merges no lists: an attempt with both lock classes reads the
lists of the queries for both lock classes. With `max_notes`
equal to the cap, each of the two lists holds the first eligible notes of the lock
classes of the attempt in the order of its query, up to the cap. The most-valuable list
for both lock classes holds a dust note only if the two lock classes together have fewer
eligible notes than the cap.

After the search, the selector makes further calls for the split plan and for the sweep
(section 10.6). Those calls are outside the view of the first call. A change of the
wallet between the calls can change the split plan or the notes of the sweep. That change
cannot make the balance of the proposal wrong, because the selector applies both tests of
section 10.5 to the final candidate and to the final change mode.

A proposal is not a reservation, and this design does not make it one. After the first
call, another transaction can spend or lock a selected note. A caller that needs a
reservation locks the inputs of the proposal, as today.

### 9.3 Confirmations

Storage receives the whole `ConfirmationsPolicy`, never a single number. For each note,
storage supplies the facts of the note to one function,
`ConfirmationsPolicy::confirmations_until_spendable`
(`zcash_client_backend/src/data_api/wallet.rs:720`). The note satisfies the confirmations
rule when the function returns zero.

Today the function decides in four steps, for a shielded note:

1. If the user has marked the transaction of the note as trusted (`set_tx_trust`), the
   note needs the trusted number of confirmations.
2. Otherwise, if the note was received at an internal-scope receiver, and storage knows a
   height for a transparent input of its transaction, the note takes the greatest such
   height as its own, and the least trust of those inputs.
3. Otherwise, if the note was received at an internal-scope receiver, the note needs the
   trusted number of confirmations.
4. Otherwise the note needs the untrusted number.

The content of that function is the subject of #3716 and of the draft #3728, not of this
design. This design fixes three points of it:

- **Trusted outputs.** An internal-scope output is always trusted. An output that the
  wallet sent to one of its own receivers is trusted. An output that the user has marked
  as trusted is trusted.
- **Shielding.** A shielding transaction can spend a
  transparent output that has no confirmation, whatever the trust of the output.
- **The notes that a shielding transaction creates.** Step 2
  stays. Untrusted transparent funds become spendable no earlier after shielding than
  before. Step 2 applies to such a note although the note is an internal-scope output.
  The mark of step 1 still comes first, as today.

### 9.4 Cost

- The selector receives at most `max_notes` notes for each query.
- The work of storage is not bounded by `max_notes`. To compute the remainder, storage
  must visit every qualifying note. SQLite does comparable work today: its window
  function visits every eligible note of the value pool.
- In SQLite the confirmations rule can run in SQL or in Rust. The contract of section 9.2
  fixes the result, not the order of the steps.

### 9.5 What the method replaces

| Today | With the method |
|---|---|
| `select_spendable_notes(TargetValue::AtLeast(_))` | An `OldestFirst` list. The selector decides how many of its notes to use. |
| `select_single_spendable_note` | Nothing. The selector has no search for a single note (section 10.2). |
| `select_spendable_notes(TargetValue::AllFunds(_))` | The same lists. Send-max takes the most valuable notes within the limits (section 15.5). |
| `value > zip317::marginal_fee` in SQL | `min_value`: the floor for an `OldestFirst` list, and 0 for a `MostValuableFirst` list (section 9.2). |

## 10. The search

The **result of the search** is a candidate together with a change mode with one output.
The candidate is within the limits and admissible in that mode. With the change modes
of section 15.3, the change mode of a result is a change mode that is not a split.

The search goes through the attempts, in the order of section 10.1. For each attempt, the
selector generates the candidates of section 10.3 or of section 10.4. The search ends as
soon as it has a result. Section 10.2 states how the `NoteSelection` of the spend policy
changes the candidates.

### 10.1 Attempts, in order

**The attempt without a crossing.** Suppose that the request has a payment, that every
payout is a payment in one value pool, that this value pool is usable and permitted and
has a cap of at least 1, and that it has an eligible note in the lock classes of the
attempt. By the sixth precondition of section 6.1 that value pool is open.
A payment of the value zero counts as a payment. A ZIP 233 amount is not a
payout (section 3.1), and a request with one can have this attempt. A transparent
payment or the ephemeral output of ZIP 320 is a payout outside the value pools, and a
request with one has no such attempt. One attempt then has that value pool as its only
source. If its transaction has a shielded change output, the change stays there if the account can receive
change in that value pool, and the transaction then does not cross value pools. Under
`RequireTransparentChange` the change of this attempt is transparent (section 8.4). If the
account cannot, the attempt has the change modes of one of the other attempts with the
same source (section 8.4), and its transaction crosses unless it has no change output.
The selector
makes this attempt first among the attempts of its lock classes (see "Lock classes"
below). For a request with transparent sources, section 15.4 has this attempt for an
empty set only. A group then has no legacy set, and its sets with post-quantum outputs
come later, so the attempt is still the first of its group. Without an eligible note the attempt would have no candidate with a source, and
the selector leaves the attempt out.

**The range of the inputs.** Before the search, the selector adds the values of all the
inputs that the request can draw on: the eligible notes of the usable permitted value
pools with a cap of at least 1, in every lock class of the policy, and the eligible
transparent outputs of the source classes of the request (section 15.4). For the notes, the values come from the
`OldestFirst` list and its remainder, for each value pool, of the query for the lock
classes of the policy (section 9.2). The selector makes one such test for each set of
lock classes of its attempts: for each set it adds the `OldestFirst` lists and their
remainders of that set over the value pools with queries, with the same total of the
eligible transparent outputs. The selector computes that total once: from the queries
for all lock classes of the policy that have the floor of each class as the least
value, lists and remainders, over the transparent source classes of the request
(section 15.4). It does not add the totals of the two groups of lock classes, whose
outputs overlap. Under `Exclude` there is one set and one test. The tests
are independent, and the request is an error if one of them fails. By the contract of
section 9.2 the qualifying notes of the query for the preferred lock class alone are
among the qualifying notes of the query for both lock classes, so the test for the
preferred lock class alone cannot fail where the other passes. The selector makes it
all the same. The all-notes candidate of an attempt of the first group comes from the
lists of that set, and the test then bounds every `OldestFirst` list and remainder
from which the selector computes an all-notes candidate, also when a backend breaks
the contract. For the transparent outputs, the values come from the lists and the
remainders of the queries of section 15.7 that have the floor of each input class as
its least value. If one of these remainders holds no total value, or the sum is outside
the range of `Zatoshis`, the selector returns an error to its caller. The test reads
the remainder of no other query. It does not read the remainder of a `MostValuableFirst`
query for notes, nor of the first query of section 15.7 for transparent outputs: those
remainders can also count dust notes or uneconomic outputs, which are not inputs that
the search can draw on. (For a class whose floor is 0 the first query is the query
with the floor as its least value, and its remainder is the one that the test reads.) The error is not a reason of section 10.8. A wallet whose
eligible inputs are worth more than all the money that can exist holds data that is
wrong, and the selector refuses the request (principle 6). The test covers the inputs
that this request can draw on. It covers them whether or not the search has an attempt,
and it does not cover a value pool for which the selector makes no query.

Otherwise, and if storage keeps the contract of section 9.2, the input totals of every
candidate of eligible inputs sum within the range, in every attempt, also in an attempt
with both lock classes. The test reads no `MostValuableFirst` list, so the claim about a
candidate that the selector takes from such a list rests on the contract: storage
answers all queries of the call from one view.
`balance_in_mode` then returns `InputTotalOutOfRange` for no candidate of the search.
Sections 10.3 and 10.4, the lemma of section 6.9 and the selections of section 15 rely
on this test. The test does not cover a free input, and it need not cover a note of a
sweep. Section 10.6 says what the selector does with a candidate that has such a note
and is outside the range.

**The other attempts.** Fix the lock classes of the attempts (see "Lock classes"
below). Take the usable permitted value pools that have an eligible note in those lock
classes and a cap of at least 1 (section 6.3), in the pool order: Sapling, Orchard,
Ironwood. A value pool whose cap is 0 is in no source set, and it is not the source of
the attempt without a crossing either. The source sets of these attempts
are the first of those value pools, then the first two, and so on up to all of them.
With one such value pool there is one of these attempts. Its source set can be the
source of the attempt without a crossing; the two attempts differ in `Crossing`
(section 3.1), and the selector makes each of them for which the strategy lists a
change mode. In an attempt
with several source value pools, the transaction draws on the earlier value pools as
much as the limits allow, and on the last value pool as little as the payouts need
(section 10.4).

**The further attempts.** The attempt without a crossing and the other attempts above are the
**ordinary attempts** of their lock classes. After all the ordinary attempts for the same lock
classes, with every set of transparent inputs for which the selector reaches step 2 of
section 15.4, the selector makes one **further attempt** for each
value pool `X`, in the pool order, for which all of these hold:

1. `X` is in the first stage of closure.
2. `X` is one of the value pools of the source sets above: it is usable and permitted, it has an
   eligible note in those lock classes, and its cap is at least 1.
3. For the notes of `X` as the only source class, the strategy lists a shielded change mode in `X`.
   By sections 8.4 and 15.3 that is so exactly if the account can receive change in `X` and in no
   open value pool, and the policy of the strategy is not `RequireTransparentChange`.
4. No ordinary attempt for the same lock classes has the notes of `X` as its only source class.

The notes of `X` are the only source class of the further attempt: it has no note of another value
pool and no transparent input. Its `Crossing` is that of the other attempts. It cannot be the
attempt without a crossing, whose value pool holds the payments and is open. Its candidates are
those of section 10.3, with the lock classes of the group. The steps of section 10.6 after a result
are those of every attempt.

A request that passes its checks has no payment in `X` (the sixth precondition of section 6.1), so the
attempt without a crossing has another source value pool. For such a request, condition 4 fails only
if `X` is the first of the value pools in the source sets and the selector
makes an attempt with that value pool without a transparent input. If conditions 1 to 3 hold, the
further attempt therefore exists in two cases, which can hold together. In the first case,
an earlier value pool of the pool order is in every source set that
has `X`. In the second case, the last legacy set of section 15.4 is not empty, and every ordinary
attempt with notes has all inputs of that legacy set.

The reason for the attempt: in a call with change in `X`, rule V2 has form 3 at `X` beside another
source class (section 6.6). The value of the other inputs can then raise the change above
what rule V2 admits,
and without change in `X` the surplus can be without a destination. The notes of `X` alone can
still pay. In the call with change in `X`, rule V2 then has form 2 at `X`, which puts no bound on the
input total. In a call without a change output, rule V2 has form 1 at `X`.

The further attempts come last among the attempts for their lock classes. So they change no result
of the attempts before them. Each of the two groups below can have further attempts. Those of the
first group come before every attempt of the second group. So a
proposal of a further attempt of the first group takes the place of a proposal that the second group
would give. The proposal of the first group spends notes of the preferred lock class alone.
An error of the fee rule in a
further attempt ends the search, as in every attempt, also where the second group would give a
proposal. The further attempts need no query of their own, and the test of the range covers their
notes. A group has at most one further attempt for each value pool in the first stage of closure,
with the consensus states from NU8 at most two. Each of them has one source value pool. So each adds
at most twice the cap of `X` to the candidates of the group, and no binary search.

This rule is for a payment. An all-funds request names its input classes and has no attempts
(section 15.5), so it has no further attempt.

**Lock classes.** The attempts form two groups. The first group has the attempts above
for the preferred lock class alone. The second group has the attempts above for both
lock classes. The two groups can have different source sets: a value pool whose
eligible notes all have the other lock class is a source in the second group only. The
selector goes through the first group and then through the second. In each group the
attempt without a crossing comes first, if the group has one, and the further attempts come
last. So each of the other attempts and each further
attempt of the first group comes before the attempt without a crossing of the second
group.

The preference for a lock class is this order of the groups: the attempts with the
preferred lock class alone have the first chance. In an attempt with both lock classes,
the oldest-first order has the notes of the preferred lock class first. The order by
value has the more valuable note first, whatever its lock class, and among notes of
equal value the note of the preferred lock class (section 9.2). A most-valuable candidate of such an attempt need not hold the fewest
notes of the other lock class: a note of the other lock class that is worth more comes
first.
(The documentation of `LockedInputPolicy` says that the selector uses the other lock
class "only as needed".) Under `Exclude` the second group is empty.

The selector makes no attempt for which the strategy lists no change mode. It still
makes the other attempts of the group, also those with more source value pools.

### 10.2 The note selection of the spend policy

The `NoteSelection` of the spend policy decides which candidates the selector generates
in an attempt:

- **`Accumulate`**, the default. In an attempt with one source value pool: the
  oldest-first candidates, and then the most-valuable candidates (section 10.3). In an
  attempt with several: the oldest-first family, and then the most-valuable family
  (section 10.4).
- **`PreferFewest`**, which #3036 adds: the most-valuable candidates or the most-valuable
  family only. The selector leaves out the oldest-first candidates and the oldest-first
  family.

The selector has no search for a single note, and `NoteSelection::PreferSingle` does not
exist. In the released code only the first try for a
canonical crossing sets `PreferSingle`, and this design has no first try (section 10.7).
A caller that wants a transaction with few notes uses `PreferFewest`. In an attempt with
one source value pool, the first candidate is then the most valuable eligible note
alone.

### 10.3 Candidates of an attempt with one source value pool

The selector generates, in this order:

1. the oldest-first candidates with 1, 2, 3, ... notes;
2. the most-valuable candidates with 1, 2, 3, ... notes.

Each sequence ends at the number of eligible notes, or at the cap, or when the spend
count breaks the limits in every listed change mode. By property B2, no greater spend
count is within the limits.

The selector evaluates each candidate (section 10.5). The first candidate that passes is
the result of the search.

The selector goes through every size of a sequence up to its end, and does not use law
S3 here. If a candidate of a sequence is within the limits and admissible in a listed
change mode, for example with the surplus 0, the search returns a result or ends with an
error no later than the evaluation of that candidate. An earlier candidate can pass
first. An error can also come in the evaluation of that candidate itself, from a change
mode that the strategy lists before the one in which it is admissible. The selector
does not find a set of notes with
the surplus 0 that is not the first notes of one of the two orders (section 6.10). A
sequence includes the first size that breaks the limits in every listed change mode;
the evaluation of that candidate makes no call of `balance_in_mode`. If the attempt has no more eligible
notes than the cap, the last candidate of each sequence is the all-notes candidate,
unless the sequence ends before it. A sequence ends before it at a size that breaks the
limits in every listed change mode, which can happen below the cap: the cap comes from
the bounds on one bundle and on the size, and the limit on the sum of the actions can
be less. The stop at such a size relies on property B2 for the size estimate too. The
whole search ends at a candidate that passes, or at an error, also an error in the
evaluation of a candidate that no result needs.

Under `Accumulate` the two sequences can hold the same set of notes. If the number of
eligible notes is at most the cap and no smaller positive count breaks the limits in
every listed change mode, both sequences end with all the notes. The search can stop
before it evaluates either of them. A second evaluation of a set of notes in the same
attempt has the same outcome and sets no new record, so the selector may leave it out.
This holds within one attempt: two attempts of different kinds can have different
lists of change modes.

Under `PreferFewest`, a candidate that the search returns for an attempt has no more
notes than any non-empty set of eligible notes of the attempt that is sufficient and
within the limits in a listed change mode with one output. The returned candidate itself can be
admissible without being sufficient. The search does not find the fewest notes among
all admissible sets: an exact total with one note that is not the most valuable note
is not found.

### 10.4 Candidates of an attempt with several source value pools

The source value pools of the attempt are in the pool order. Call the last of them the
**last value pool**, and the others the **earlier value pools**. The selector makes this
attempt after the attempts of the same group with fewer source value pools
(section 10.1). It makes no attempt for which the strategy lists no change mode, so an
attempt with fewer source value pools can be missing.

**The earlier value pools.** The selector takes the most valuable eligible notes of each
earlier value pool. The count of an earlier value pool ranges from 1 to the number of
its eligible notes, or to its cap if that is less. The selector goes through every
choice of these counts, from the greatest down, until a candidate passes the
evaluation. With one earlier value pool, the selector goes through its counts
downward. With two, it goes through the counts of the first downward, and for each
through the counts of the second downward.

The selector leaves out a choice of counts if the layout with one note of the last value
pool breaks the limits in every listed change mode. By property B2, no candidate with
those earlier counts is then within the limits. The selector leaves out no other
choice: when no candidate of a choice passes, the selector goes on to the next choice.

A smaller earlier count can have a result when a greater one has none. Example: the
limit on the sum of the actions is 6. The wallet has two Sapling notes of 6,000 and
three Ironwood notes of 20,000. The request pays 50,000 to a transparent address, the
fee is fixed at 10,000, the change is one Ironwood output, and the dust action is
`AllowDustChange`. No other limit binds. With both Sapling notes, the
Sapling bundle counts 4, and one, two and three Ironwood notes give the sums 6, 6
and 7. Two Ironwood notes give a total of 52,000, which is too little, and three break
the limit. With one Sapling note the Sapling bundle counts 3. Three Ironwood notes then
give the sum 6 and a total of 66,000, which is enough.

**The last value pool.** Fix the counts of the earlier value pools, and a lower-bound
mode `m` that the strategy lists and that is not a split. During the search the
strategy lists no split, because the selector asks for the change modes without a split
plan (section 10.5). The selector looks at two
families of candidates: the notes of the earlier value pools together with the first
`a` notes of the last value pool, in the oldest-first order, and the same with the `a`
most valuable notes of the last value pool. Under `PreferFewest` the selector leaves
out the oldest-first family (section 10.2). The count `a` ranges from 1 to the number
of eligible notes of the last value pool, or to its cap if that is less. That range
holds at least the count 1, because the last value pool has an eligible note and a cap
of at least 1 (section 10.1). Within a
family, the candidate with `a + 1` notes is the candidate with `a` notes plus one
eligible note.

In both families the notes of the earlier value pools are the most valuable ones. The
order by age applies to the last value pool only. A member of the oldest-first family
is an oldest-first candidate in the sense of section 3.1 exactly when its notes of each
earlier value pool are also the oldest ones of that value pool.

By the second consequence of section 8.3, the counts whose candidate is sufficient in
`m` are all the counts from some least count upward, or there are none. A binary
search finds the least count.

**The least count for "no change output".** That change mode is not a lower-bound mode,
and no candidate is sufficient in it (section 15.3). When the strategy lists it, the
selector also finds, for each family, the least count whose candidate has a surplus of at
least 0 in it. The counts with that property are all the counts from some least count
upward, or there are none: an eligible note is worth more than the floor, and one more
note raises the mode fee by at most the floor (law S3). A binary search finds this least
count too. Without it, the selector would add a note under `AddDustToFee` where the
leftover goes to the fee (section 6.5). Under every dust action it would
also leave unevaluated a member that pays exactly without a change output, unless that
member is the candidate of another least count or the all-notes candidate; and with a
list that has no lower-bound mode it would evaluate the all-notes candidate alone.

**The order of the candidates.** For each choice of the earlier counts, the selector
takes the families in the order of section 10.2: the oldest-first family, and then the
most-valuable family. For a family, the selector finds the least count for "no change output", if the strategy
lists it, also when the strategy lists no lower-bound mode, and the least count for each
listed lower-bound mode, in the order of the strategy. A change mode without a least count has no candidate. Two modes can have different least counts, because their mode fees
differ. The selector evaluates the candidates of the least counts in increasing order of
the count, and each candidate once (section 10.5). An evaluation uses the whole list of
the strategy, in its order, until a change mode passes, an error ends the search, or
the list ends. The selector keeps every listed change mode for the evaluation, also one
that gave no least count or is not a lower-bound mode. The first candidate that passes the
evaluation is the result of the search. "Each candidate once" and "increasing order"
hold within one family. The two families of a choice can hold the same set of notes,
and the selector may leave out a second evaluation of it, as in section 10.3. The
oldest-first family comes first under `Accumulate`, so its candidate can have more
notes than a candidate of the most-valuable family. Leaving out a second evaluation
does not leave out a search for a least count. Within a family, the candidate with the
fewest notes comes
first because the selector does not spend one more note to reach a more preferred
change mode (section 8.6).

The selector finds all least counts of a family, also the one for "no change output",
before it evaluates a candidate of that family. An error of the fee rule in a step for one
mode therefore ends the search, also when the candidate of another mode would have
passed the evaluation.

Example, with the rules of the builder before NU6.3: Sapling and Orchard are open. The
request pays 25,000 to each of two Sapling addresses. The wallet has one Sapling note
of 20,000, an Orchard note of 52,000, and a younger Orchard note of 10,000. The marginal fee is 5,000, and the
dust action is `AllowDustChange`. With change in Orchard the mode fee is 20,000, and
with change in Sapling it is 25,000. The least count of Orchard notes is 1 for change
in Orchard, with a total of 72,000 against 70,000. It is 2 for change in Sapling, with
82,000 against 75,000. The selector evaluates the candidate with one Orchard note
first, and it passes with change in Orchard, whatever the order of the two change
modes in the strategy. The example
shows the arithmetic of two change modes. No request of this design has these closure
states: version 7 is valid from NU8 only (section 15.4), and from NU8 Sapling is in the
first stage of closure and holds no payment (section 6.1).

A step of a binary search for `m` tests whether a candidate is sufficient in `m`. A step
of the binary search for "no change output" tests whether the surplus of a candidate is at
least 0 in that change mode. Neither step tests the limits. If the candidate of the least count of a family is not within the
limits in `m`, no member of that family is both sufficient in `m` and within the
limits, by property B2. For the most-valuable family more holds, by the lemma of
section 6.9: no candidate of eligible notes with those earlier counts is then both
sufficient in `m` and within the limits. The oldest-first family has no such property.
Its least count can break a limit while fewer notes of greater value would fit. The
selector evaluates the oldest-first family first, which is the order of `Accumulate`
(section 10.2). It evaluates the most-valuable family after it, and completeness
(section 7) rests on that second evaluation.

If `balance_in_mode` returns an error of the fee rule in a step of a binary search, the
search ends with that error (section 10.8). The statements of this section about what
a binary search finds assume that no step has such an error, as completeness does
(section 7). For the two fee rules of the repository, no step of a family for `m` has
such an error when some member of the family is sufficient in `m`. This needs the
conditions of the second consequence of section 8.3: `m` is a lower-bound mode, the
notes are worth more than the floor of the fee rule, and the request passes the test of
the range. The fee of a smaller member is no greater than the fee of that member, and
a greater member is sufficient too, so its fee is at most the sum of its input totals.
The statement is about one mode. A sufficient member in one mode says nothing about
the fee of another mode.

Of the change modes with a change output, only that of a lower-bound mode gives counts in
this way. The selector
still evaluates each candidate against the whole list of the strategy (section 10.5).

**Why this is enough.** Take a lower-bound mode `m` that the strategy lists and that is
not a split. Take any vector `n` of spend counts that is positive in exactly the source
value pools of the attempt, and whose most-valuable candidate is sufficient in `m` and
within the limits.

1. No entry of `n` exceeds the number of eligible notes of its value pool, because the
   candidate exists (section 3.1). No entry exceeds its cap, because the candidate is
   within the limits. So the earlier entries of `n` are a choice of the earlier counts,
   and the last entry of `n` is in the range of `a`.
2. The selector does not leave out that choice. The layout with those earlier counts and
   one note of the last value pool is within the limits in `m`, by property B2.
3. The selector goes through every choice of the earlier counts, from the greatest down,
   until it has a result. So it reaches the earlier entries of `n`, or it has a result
   before.
4. For those earlier entries, the member of the most-valuable family with the last entry
   of `n` is the most-valuable candidate for `n`. That member is sufficient in `m`. So
   the binary search finds a least count `a'`, and `a'` is at most the last entry of
   `n`.
5. The candidate with `a'` is sufficient by construction. It is within the limits by
   property B2, because its spend counts are no larger than `n` in any entry.

The argument uses several things that it does not repeat at each step. Step 1 uses the
argument for the cap of section 6.3: the size estimate covers the spends, and a spend
has a positive size. Steps 2 and 5 use property B2, also for the size estimate. Step 4
uses the test of the range, and the conditions on a change strategy, by which `m` is in
the list for the attempt. The whole argument assumes that the request passed its
preconditions and that no error of storage or of the fee rule ends the search; a
balance test that fails, for example with `ValueTooLow`, is not such an error. Step 4
is about the most-valuable family, which the selector reaches only if the oldest-first
family of the same choice gave no result. The argument also needs `m` to be a
lower-bound mode. With several source value pools that does not follow from the other
conditions, as it does with one.

**The all-notes candidate.** If the enabled families of every choice that the selector
did not leave out have ended without a result and without an error, and every source
value pool has no
more eligible notes than its cap, the selector evaluates the all-notes candidate of the
attempt. The selector knows the numbers of eligible notes from its lists. It may leave
out this evaluation if it has already evaluated the same set of notes in this attempt.

With a change memo, this section has no search of its own for a candidate whose surplus
is 0 and below the change threshold, unlike section 10.3. The selector finds such a
candidate only when it generates the candidate for another change mode, or as the
all-notes candidate (principle 6). Without a change memo, take a member of a family whose
surplus is 0 in "no change output". One more note gives a greater surplus, so the count of
that member is the least count for that change mode, and the selector evaluates the
member. The selector does not find an exact total outside its families. It also makes no search for a member whose inputs pay
exactly for the change output of the successor, which is the case `c = 0` of
section 15.3. It evaluates such a member only as the candidate of a least count or as
the all-notes candidate.

**Cost.** Each binary search takes about `log2` of the cap steps. With the default limits
no cap exceeds 300 (section 6.3), so a binary search takes at most 9 steps. Each
step is a few arithmetic operations on sums of note values. The selector keeps the sums
of the first notes of each list.

The selector makes binary searches only for the listed lower-bound modes with one
output and for "no change output". In this list of costs, "such mode" means each of
them. For each such mode and each choice of the earlier counts it makes at most two,
and at most one under `PreferFewest`.

- In the usual case the first choice of the earlier counts has a result: all the notes
  of the earlier value pools fit, and the search is those binary searches for each such
  mode.
- With two source value pools, the selector makes at most twice the cap of the earlier
  value pool in binary searches, for each such mode.
- With three, it makes at most twice the number of choices of the two earlier counts.
  With the default limits, ZIP 218 bounds the sum of the actions by 330, so
  fewer than 55,000 choices are within the limits. The bound is then about a million
  steps for each such mode.
- These bounds count the steps of the binary searches. They do not count the tests that
  leave out a choice of counts, the evaluations, or the all-notes candidate.
- These bounds are for one attempt. They have not been measured.

### 10.5 Evaluation of a candidate

The selector asks the strategy for its change modes for the source facts (section 8.1) and the
`Crossing` of the attempt, without a split plan. By law S4, no listed change mode is a split
(section 15.3).

The selector goes through the list, most preferred first, and applies two tests to each
change mode. The selector **reaches** a change mode when it applies the limit test to
it.

- **The limit test.** The selector computes the layout for the mode and the spend counts,
  and compares it with the limits.
- **The balance test.** The selector calls `balance_in_mode` with the spend counts and the
  input totals.

The selector applies the limit test first, and calls `balance_in_mode` only for a change
mode that passes the limit test. So an error of the fee rule for a change mode that
breaks a limit does not end the search here. A step of a binary search (section 10.4)
and an all-notes call (section 10.8) call `balance_in_mode` without a limit test, so the
same error can end the search there. A step must not have a limit test: "sufficient and
within the limits" is not kept when a count grows, and the binary search needs a
property that is.

The results of `balance_in_mode` fall into three groups (section 8.1):

- A balance: the change mode passes the balance test.
- `ValueTooLow`, with or without `required`, `ClosedPoolDeposit` and
  `ChangeBelowThreshold`: the change mode fails the balance test, and the selector goes
  on to the next change mode. `ChangeModeNotPermitted` is in this group too; it cannot
  occur for a change mode that the strategy lists for the sources of the candidate.
- An error of the fee rule (`Strategy(E)`; this document also says "an error of the
  strategy") and `InputTotalOutOfRange`: the search ends with that error.
  `InputTotalOutOfRange` cannot occur after the test of the range of section 10.1.

The candidate **passes the evaluation** if a change mode that the selector reaches
passes both tests. The first
such change mode is the change mode of the candidate. The selector stops at that change
mode, and makes no call of `balance_in_mode` for a change mode after it.

The selector records the first candidate, in the order of the search, for which some
change mode with a change output that the selector reaches passes the limit test and
fails the balance test with `ChangeBelowThreshold`. This is the **first record**. The
selector does not reach a change mode after the first one that passes both tests.
The record holds the attempt, the candidate, the first such change mode in the order of
the strategy, and the surplus of the candidate in that change mode. The attempt belongs
to the record because the facts of reason 1 of section 10.8 are about the candidate in
that attempt. Two change modes can have
different mode fees, so the surplus belongs to the change mode. Section 10.8 uses the
record. A step of a binary search sets no record. An evaluation can set the record and
then pass in a later change mode; the search then has a result, and nothing reads the
record.

The selector keeps a **second record**, for the change mode "no change output" of
section 15.3. The second record holds the first candidate,
in the order of the search, for which three things hold: the selector reaches that
change mode; the change mode passes the limit test and fails the balance test with
`ChangeBelowThreshold`; and no change mode after it in the list fails its limit test
for the candidate. The selector therefore sets the record
at the end of the evaluation of the candidate. A candidate whose change output a limit
refuses sets no second record: the reason of such a request comes from another record
or from the all-notes calls (section 10.8). The second record also holds the attempt,
and the surplus of the candidate in that change mode. The surplus is positive, because rule V1 admits the surplus 0 in that
change mode. Such a failure does not set the first record. A step of a binary search
does not set the second record. An evaluation that passes in a later change mode can also set the second record, as
for the first record; the search then has a result, and nothing reads the record. Reason 5 of section 10.8 uses the second record.

The change mode of the candidate is the first that passes, in the order of the
strategy. The candidate can be admissible in it without being sufficient, and a later
change mode could have a lower fee. Section 10.6 chooses the change mode of the
proposal.

A candidate that a binary search of section 10.4 tests is not a result of the search
unless the selector then evaluates it as this section describes.

### 10.6 The change mode of the proposal, free inputs and the sweep

After the search has a result, the selector finishes the proposal in three steps.

**1. The selector reads what the policy for change needs.** The selector makes one
storage call, with the notes of the candidate excluded. Today the call returns the wallet
metadata (`fetch_wallet_meta`). Under #3036 the call is `NoteManagementPolicy::fetch`.
A policy that needs nothing from storage makes no call. If storage cannot answer the
call, there is no split plan and no sweep: the unswept proposal has the change mode of
the result. The selector can still add free inputs, which need no further storage call.

**2. The selector chooses the change mode for a candidate.** This step is used for the
candidate of the result, and again for each candidate of a sweep in step 3. A candidate
with free inputs keeps the change mode of the unswept proposal and does not repeat the
step. The selector asks the
strategy for its change modes with the split plan. Under #3036 the policy computes the
split plan from two inputs: what step 1 read, without the notes of the candidate, and
an upper bound on the change. The upper bound is the surplus of the candidate in the
change mode with one output of the managed value pool, of the list without a split plan.
A split of that value pool has a mode fee that is at least as high (law S1), so its
surplus is at most the bound. The selector subtracts only after two tests. If the
strategy lists no such change mode, if the fee rule returns an error for it, or if rule
V0 fails in it, there is no split plan. The search need not
have asked for that fee, because the search stops at the first change mode that passes.
The selector
takes the first change mode of the list that passes the limit test and the balance test
(section 10.5).

A split is optional. If the fee rule returns an error for a change mode with more than
one output, the selector goes on to the next change mode of the list, and the error
does not end the selection. A change mode that the selector goes past in this way
supplies no balance and no fee. This differs from the search of section 10.5, in which
no listed change mode is a split; the rule of section 10.8 for an error of the
fee rule still holds for every call of the search and of the reports. The alternative is
to return the error. Then a search without an error could end without a proposal, and
the promise of reason 1 of section 10.8 would need a further condition.

For the candidate of the result, step 2 always finds a change mode. By law S4, the list
has the change modes with one output of the search, in the same order, and the change
mode in which the candidate passed its evaluation is one of them. A change mode with one
output before it failed a test in the search without an error, and fails the same test
here, because the methods of the strategy are pure. A change mode with more outputs
before it passes, fails, or is passed over because the fee rule returns an error for
it. No other error can occur for it: the candidate passed its evaluation, so its input
totals are within the range. The change
mode of the result passes both tests. The order of law S4 is needed: in a list with the
same change modes in another order, a change mode that the search never reached can end
the selection with an error. Call the outcome the **unswept proposal**.

A strategy that breaks law S4 can make step 2 end without a change mode, or with an
error, for the candidate of the result. The selector then goes on without a split plan.
The unswept proposal has the change mode and the balance of the result, and in step 3
the selector asks the strategy for its change modes without a split plan, for every
further candidate. Every proposal that step 3 can return is then sound, as it is for a
request whose policy has no split plan. The selector does not return an error: it has a
sound proposal. The selector answers one failure in this way, that of the choice for the candidate
of the result. The selector does not detect every breach of law S4, and it does not repair a
strategy whose list without a split plan is wrong.

The change mode of the unswept proposal is the change mode of the result, or a change
mode with more outputs that comes before it in the list. Such a change mode can be in
another value pool than the change of the result. This can happen when the change mode
with one output of that value pool failed rule V2 in the search (form 3 of section 6.6), and
the mode fee of the split is greater by enough for rule V2 to hold. Under a fixed fee the two
mode fees are the same. Under a ZIP 317 rule the padding and the grace actions can also keep
them the same. The proposal is sound in every case. The selector takes the first split that
passes, also in another value pool than the change of the result. If no split before the
change mode of the result passes, the unswept proposal keeps the change mode of the result. A change
mode with more outputs can also break a limit that the
change mode with one output respects; the limit test of step 2 covers that.

**3. The selector adds notes beyond the result.** The selector sweeps if the policy has a
sweep plan, the managed value pool is the only source value pool of the result, and
the change strategy does not have the policy `RequireTransparentChange`.
Otherwise the selector adds free inputs. Under that policy the change
of every transaction is transparent, and a sweep could move value of the notes that it
sweeps out of the managed value pool into the transparent change output: the change
grows by the value of the swept notes less any rise of the fee. In an instance with a fixed fee, the change would grow by the 300 of a swept note. The
selector therefore asks for no sweep plan under that policy. A sweep plan that admits no note is still a
sweep plan: the proposal is then the unswept proposal, and the
selector adds no free inputs. The managed value pool need not be the value pool of the
change of the unswept proposal.

A ZIP 320 payment gets free inputs or a sweep as any other payment does.
#3036 has no sweep in a ZIP 320 payment, and this design drops
that condition. The first transaction of the payment spends the notes, so the added
notes and the change are in the first transaction. The second transaction does not
depend on the selected notes (section 6.1).

**Free inputs.** The selector adds free inputs
by default: the caller does not ask for them, and they need no note-management policy.

Let `m` be the change mode of the unswept proposal, and `F` its mode fee. Both are
those of the unswept proposal and not of the result of the search, whose change mode can
be another. The selector
goes through the value pools that meet all of these conditions, in the pool order:

- The value pool is a source of the result, or it holds a payment or the change. The
  layout of the unswept proposal then has a bundle of the value pool. A bundle that
  only the padding of the caller requires (section 6.3) does not make its value pool
  one of these.
- The spend policy permits the value pool.
- The cap of the value pool is at least 1. The selector has no list for a value pool
  with a cap of 0 (section 9.2), and no transaction within the limits spends a note of
  it.

Such a value pool need not be a source of the result. A bundle whose spends and outputs
share actions, and that has an output and no spend for it, has room for a spend that
costs no fee. An Orchard bundle from NU6.3 has separate actions for spends and outputs.
Such a bundle has room for a spend without a further action only while its spends plus
its outputs are below its actions with padding: with one output, no spend and the
default padding it has two actions, and a spend takes the second. A spend that adds an
action can still cost no fee, within the grace actions of the fee rule (below). By the routing of section 6.1 and the change modes of
section 8.4, an Orchard bundle from NU6.3 has an output only where it also has a spend,
so that case does not arise with the strategies of the repository.

For such a value pool `p`:

- The dust notes of `p` are the notes of its most-valuable list, for the lock classes of
  the attempt of the result, that are worth more than 0 and no more than the floor, in
  the order of the list (section 9.2). The list is at most as long as the cap, so it
  holds dust notes only when the eligible notes of those lock classes are fewer than the
  cap. A dust note that is only in the remainder of the list is not a free input: the
  selector makes no further query.
- `k` is the greatest number of further spends in `p` for which the mode fee in `m` is
  at most `F`, for the candidate that the selector has kept up to this value pool. `k` is
  at most the number of those dust notes, and can be 0. A number of spends for which the
  fee rule returns an error is not among them. By law S1 the mode fee does not fall when
  a spend count grows, so among the numbers for which the fee rule returns a fee, those
  with a mode fee of at most `F` come first. For the two fee rules of the repository a fee
  is available
  for every smaller number when it is available for a greater one, and the numbers with a
  mode fee of at most `F` are then `0, …, k`. Law S1 alone does not give that: another fee
  rule could
  return an error for a smaller number and `F` for a greater one. The selector therefore
  tests each `j` that it goes through. An error of the fee rule for a new candidate is
  local to that candidate: the selector does not keep it, and the error ends nothing.
- The selector goes through `j` from `k` down to 1. The candidate together with the first
  `j` dust notes is a new candidate. The selector keeps the first new candidate for which
  both of these conditions hold:
  - the new candidate passes the limit test and the balance test of section 10.5 in `m`,
    for its spend counts and its input totals;
  - its transaction pays at most the fee of the unswept proposal.

An input total of a new candidate, or the sum of its input totals, can be outside the
range of `Zatoshis`. The selector tests both before it calls `balance_in_mode` for a new
candidate. It does not keep a candidate that fails the test, and returns no error: a
free input is optional. The same holds for a candidate with the notes of a sweep. A new
candidate that the selector does not keep leaves the candidate that it kept before
unchanged.

The selector goes on to the next value pool with the candidate that it kept. The pool
order is part of the rule. The grace actions are shared between the bundles, so the free
inputs of one value pool can leave no room in the next, and another order can give
another total.

A free input does not change the change mode. By law S1 the mode fee of a transaction with
free inputs is at least `F`, because the transaction has every input of the unswept
proposal. The test admits a mode fee of at most `F`. So a transaction with free inputs has
the mode fee `F`, and the value of the free inputs goes to the change. The fee that the
transaction pays does not rise, and it falls only in the case that the paragraph on
`AddDustToFee` below describes.

With the layout of section 6.3, law S1 holds also for the first input of a value pool that is
not a source. The form of each bundle does not depend on the inputs of the transaction,
so one more input takes no output from a bundle. An instance: Sapling is in the first stage
of closure, the marginal fee is 1,000, and there are two grace actions. The unswept proposal
spends a Sapling note of 30,000 for an Ironwood payment of 20,000 with Ironwood change. The
account has three Ironwood dust notes of 500. The table gives the logical actions of each
bundle and of the transaction, and the mode fee:

| Dust notes | Sapling bundle | Ironwood bundle | Transaction | Mode fee |
|---|---|---|---|---|
| 0 | 2: one spend, two dummy outputs | 2 | 4 | 4,000 |
| 1 | 2: one spend, two dummy outputs | 2 | 4 | 4,000 |
| 2 | 2: one spend, two dummy outputs | 2 | 4 | 4,000 |
| 3 | 2: one spend, two dummy outputs | 3 | 5 | 5,000 |

The first two dust notes take the places of the dummy spends of the two Ironwood actions. The
third dust note needs a third Ironwood action. So `k` is 2. If the list of storage holds the
dust notes, the new candidate with two of them is within the limits and the policy dust
threshold is at most 6,000, then the selector adds two dust notes. The change is 7,000 in the
place of 6,000, and the fee stays 4,000.

The number of actions of a bundle can grow. Let `A` be the number of actions of the bundle
with its padding, `s` its spends and `o` its real outputs. In a bundle whose spends and
outputs share actions (Ironwood, and Orchard before NU6.3), a free input adds one action
exactly when `s` equals `A`. In a bundle with separate actions (Orchard from NU6.3), it
adds one exactly when `s + o` equals `A`: with one spend, one change output and the
default padding, a free input makes three actions of two. Otherwise the spend takes the
place of a dummy spend. In a Sapling bundle, each free input adds one spend, which
raises the number that ZIP 218 bounds. It need not raise the logical actions of a bundle
in the default form, and it raises those of a bundle without outputs (the second stage of
closure) by one. Where the
logical actions of the transaction grow, the fee of a ZIP 317 rule with a positive
marginal fee stays the same exactly when the new total is within the grace actions; a
fixed fee does not depend on the number. The limit test of the new candidate covers the
larger layout.

**A free note outside the source value pools of the result.** Such a free note makes
its value pool a source of the proposal. The mode of the proposal then has more source value pools
than the mode of the result, and the same change mode. The balance test applies the
rules of section 6 for the larger set of sources: rule V3 for `m`, and rule V2 in the
form that the larger set gives. For rule V3 the selector asks the strategy for the
change modes of the larger set of sources, as one of the other attempts of section 10.1
and with the same split plan, and keeps the free note only if that list has `m`. Law S4
fixes the listed value pools for one set of sources; it says nothing about a larger
set, so the selector tests this and does not assume it.

**What a free input shows.** This paragraph is about a payment, whose payouts are fixed.
For a request with an output that takes the value of a free input (section 15.5),
the value that crosses into a value pool `p` changes by `D` if `p` receives that
output, less `D_p`, with the letters as below; no fee is saved there.
The value that crosses into a value pool is the value of
the outputs in it less the value of all spends in it. Let `D` be the value of all free
inputs of the proposal, `D_p` the value of those in `p`, and `S` the fee saved: the fee
that the unswept proposal pays less the fee that the proposal pays. In a value pool `p`
other than the value pool of the change, the value that crosses into `p` is lower by
`D_p` than without free inputs. In the value pool of the change it is higher by
`D - D_p + S`: the change takes the value of every free input and the fee saved, and the
free inputs of that value pool themselves cancel. So the value that crosses into the
value pool of the change is unchanged only when every free input is in that value pool
and no fee is saved. When `p` has no other spend and holds no change, an observer sees
the payments in `p` less the free inputs, where without free inputs the observer sees
the value of the payments. Every transaction that crosses value pools shows the value
that crosses (section 10.7). `D` includes the value of the free transparent inputs
(below), and no `D_p` does. Every transparent input is public: the transaction names
the output that it spends, whose value and address anyone can read. The transaction
does not mark an input as free. A free transparent input is at the address of a
transparent input that the transaction has without its free inputs, so the transaction
shows no address of the account that it would not show without them.
With a transparent change output, the change has no
value pool. The value of that output is public and includes the value of the free
inputs, but the transaction does not show which part of the output they are: two
transactions with the same public amounts can have free inputs of different value.

The selector goes through `j` downward because a shorter part can fail where a longer
part passes. Under `Reject`, an exact payment with a change memo can have a surplus below the policy
dust threshold with one free input, and a surplus above it with two free inputs. The second
condition matters under `AddDustToFee`: without it, the value of a free input could go
to the fee.

Under `AddDustToFee` with a change memo, an unswept proposal with a shielded change output
can pay more than its mode fee `F`. With a surplus `r` above 0 and below the policy dust
threshold `T`, and at most the cap `K` of section 6.5, the transaction pays `F + r`, and
its change output has the value 0. The proposal records the fee `F + r`, and the wallet
gives the builder that fee and not `F` (section 8.5). This paragraph is about that case. An
unswept proposal
with "no change output" can pay more than `F` too, and a payment with that change mode gets
no free input (below). Free
inputs worth `D` in all make the surplus `r + D`. If `r + D` is still below `T` and at
most `K`, the transaction would pay `F + r + D`, which is more, and the selector does
not keep the candidate. If `r + D` reaches `T` or exceeds `K`, the surplus is change, the
transaction pays `F`, and the candidate passes this condition; the selector keeps it if
it also passes the first condition, which includes the limit test. The change is then
`r + D`:
the value of the free inputs and the `r` that the unswept proposal paid as fee. So no
value of a free input goes to the fee, and every proposal with a free input pays exactly
its mode fee. The selector looks at one value pool at a time, so it does not combine the
dust notes of two value pools to bring the surplus out of the fee. It also goes through
the value pools once: a value pool whose dust notes did not do that is not tried again
after a later value pool has, so the order of the value pools decides which
dust notes the transaction spends. The single pass is bounded and promises no maximum, and a second pass would spend more notes
for the same fee saved. The bound of the condition is the fee of the unswept
proposal for every value pool. The fee of the candidate that the selector has kept
would give the same outcome as the bound: after a candidate with a free input is kept,
a further candidate pays the mode fee or more than the fee of the unswept proposal. If the condition required the transaction to pay exactly the fee of the unswept
proposal, the selector would add no free input to such a proposal.

**Free transparent inputs.** After the value pools, the
selector goes through the transparent input classes of section 15.1 in the same way. It
takes the legacy classes first and the post-quantum classes second, and within each kind
the class with the smaller serialized input size first. Two classes of one kind with
the same size differ in the coinbase status only (section 15.1): the class of the
outputs that are not coinbase outputs comes first, as in section 15.4. A
transparent input class takes part if it is a source class of the request
(section 15.4): the spend policy permits its receivers and its coinbase status, and it
is no coinbase class in a request with a transparent payout or a TEX payment, or under
the policy `RequireTransparentChange`. The
source classes of a request already follow the rule for coinbase outputs
(section 15.4), and a request that names an ephemeral receiver has the outputs at
that receiver as its only source (section 15.1). A post-quantum input needs version 7, which every transaction has
(section 15.4).

The address of a transparent output is the receiver that the output pays
(section 15.1). The uneconomic outputs of a class are the
outputs of the list of the class that are worth more than 0 and no more than the floor
of the class, most valuable first (section 15.7). The free inputs of the class are its
uneconomic outputs at the address of a transparent input of the unswept proposal.
The transparent inputs of the unswept proposal are the
fixed set of the result (section 15.4). So an uneconomic output is a free input only
if the fixed set holds an output at the same address. The list is that of the lock
classes of the group of the result (section 15.4), so no free input brings an output
of the other lock class into a result of the preferred lock class alone. The selector
takes no output that a fixed set of the result already holds. The selector finds `k`
and goes through `j` as it does for a value pool. The limit test includes the byte
budget of section 15.1.

The rule of the address has three consequences.

- The transaction with its free inputs spends from the same addresses as the
  transaction of the unswept proposal. A free input adds one outpoint at an address
  from which the transaction spends already. Anyone can read the unspent outputs at
  that address. The transaction still shows that the wallet spends that output, and
  when. The rule is about the addresses from which a transaction spends, and claims
  no more.
- A result without a fixed set gets no free transparent input. A transparent payout
  alone permits none, and a transparent change output alone permits none. A change
  output at an address from which the transaction does not spend is such a case: an
  input at that address would show that the output is change. An output of the
  transaction at an address from which the transaction spends changes nothing: an
  uneconomic output at that address is a free input by the rule, as at any other such
  address.
- Two outputs at one address have the same kind and the same input size
  (section 15.1), and can differ in the coinbase status. So a free input has the kind
  and the input size of an input of the fixed set. Its class is the class of that
  input, or the class with the other coinbase status.

The selector makes one pass over the transparent classes, after the value pools, and
goes on to each class with the candidate that it kept. A part of the free inputs of a
class that the selector did not keep is not tried again with the inputs of a later
class. The bound on the fee is the fee that the transaction of the unswept proposal
pays, throughout; it is not the mode fee `F`, which can be less. For each new
candidate the selector computes the layout and the mode fee again, from all transparent
inputs of the candidate together: a ZIP 317 rule adds the weighted bytes of the inputs
before it rounds to logical actions (section 15.1), so the inputs of two classes can
share a logical action. The byte budget counts the input bytes without weights. The
selector forms each new candidate of a class from the candidate that it kept before
the class, and tests every new candidate in full: an error of the fee rule or a failed
test is local to that candidate. Whether the selector keeps outputs of a class is so
a matter of the candidates with `j` outputs, and not of each output alone: under
`AddDustToFee` with a change memo, two outputs can pass together where neither passes alone, because only
together they bring the surplus out of the fee (the paragraph on `AddDustToFee`
above).

**What a free transparent input changes.** A free transparent input adds no source
value pool and no kind of transparent input (above). The strategy reads two facts
about the transparent inputs of a candidate (section 15.3): whether one of them is a
coinbase output, and whether one of them is a post-quantum output. A fact holds for a
new candidate if it holds for the candidate that the selector kept, or for one of the
added inputs. A free input does not change the second fact: when a free input is a
post-quantum output, the fixed set holds a post-quantum output at its address. A free
input changes the first fact exactly when it is the first coinbase input of the
candidate. Such an input is a coinbase output at the address of an input that is no
coinbase output. A free input adds a source class exactly when the candidate that the
selector kept holds no input of its class. That class has the kind and the size of a
class of the fixed set, and the other coinbase status.

A result of the attempt without a crossing gets no free transparent input: that
attempt has no transparent input, so no output is at the address of one. A candidate
with a free transparent input therefore has the kind of the other attempts of
section 10.1, as the candidate that the selector kept has. The list of the new
candidate can still be another list, because the added input can change the first
fact. A first coinbase input gives the list of row 2 of the table of section 15.3,
which has no transparent change output. If that list does not hold `m`, the selector
does not keep the input. The selector therefore takes the list for the new facts in
every case.

For each new candidate the selector takes the list for these three: the source value
pools of the candidate that it kept, the two facts of the new candidate, and the other
attempts as the kind of attempt. The split plan is the same (or none, if step 2 went on
without a split plan). The selector need not ask again when none of the three differs
from those of the list that it has. It keeps the new candidate only if the list holds
`m` itself, and the balance call for the new candidate succeeds; the balance call tests
rules V2 and V3. The list must hold `m` with its split: for a split, rule V3 alone
tests the value pool of the change (section 6.7). For a transparent change output the
list must hold the output itself, with its kind and its size. Rule V2 can fail although the list holds `m` and the
fee is the same. When the change goes to a value pool `X` in the first stage of
closure, rule V2 has its third form (section 6.6): the input totals of the other
sources, the transparent classes among them (section 15.1), must sum to less than
`E_X`. A free transparent input raises that sum, and the selector does not keep it
when the sum then equals `E_X` or exceeds it.

So the selector keeps a first coinbase input only if `m` has no transparent change
output (row 2 of the table of section 15.3). No free input is the first post-quantum
input of a candidate.

**The transparent inputs of the proposal.** They are the fixed set of the result, in
its order, followed by the free transparent inputs in the order in which the selector
added them. No output occurs twice: the selector takes no output that the fixed set
holds, a list of storage holds each output once, and each output has one class
(section 15.1), so no output is in the lists of two classes. The selector reads the
lists of the group of the result only. Each input is of a source class of
the request. So a proposal with a free coinbase input has no transparent output: a
coinbase class is a source class only in a request without a transparent payout, under
a policy other than `RequireTransparentChange`, and `m` then has no transparent change
output. The coinbase status is the status that the
wallet has for the output; that a coinbase output is mature is for storage to make
sure of (section 15.4).
A proposal with a sweep has the fixed set of its result and no free input (step 3
above), also when the sweep keeps no note.

A free input never gives the proposal a transparent output below its relay dust
threshold. The new candidate keeps the change mode `m`, so the proposal gets no new
output. If `m` has a transparent change output, the value of that output only grows, and
rule V1 admits no surplus below its relay dust threshold (section 15.3). If `m` is "no
change output" and no output of the request takes the value of a free input, the
selector adds no free input. A free input would leave a positive surplus. Rule V1 admits
such a surplus only when the transaction pays the surplus as fee (section 15.3). The
transaction would then pay a greater fee, which the second condition above excludes. An all-funds request has an output
that takes the value, the residual output, and gets free inputs also when `m` is
"no change output". For such a request the
selector computes the value of that output again for each candidate with free inputs,
before the tests; section 15.5 says how, and which inputs can be free inputs.

**The sweep.** A sweep follows the sweep plan of the policy.

The selector asks the policy for the sweep plan, for the bundle of the managed value
pool in the layout of the unswept proposal: its spends, its real outputs, and its
logical actions with padding. It reads the notes that the sweep plan
allows from storage, with queries of section 9.1. Each query names the managed value
pool, the lock classes of the attempt of the result, a range of values and
`LeastValuableFirst`, and excludes the notes of the candidate. The `max_notes` of a
query is the number of notes that the sweep plan allows in the range of values of the
query, and at most the number of actions that the sweep plan states. The policy makes no
query for a range in which the sweep plan allows no note. A query names the
lock classes of the attempt together, so the allowance of a range holds across the lock
classes. The ranges of a sweep plan do not overlap, so no
note is returned twice. The policy puts the notes
that it admits into one or more lists, in its order of preference. #3036 has two lists.
A sweep plan can have no list. Each list has distinct notes, none of them a note of the
candidate. Every note of a list is a spendable note of the managed value pool in a lock
class of the attempt, and is worth more than 0, because the least value of a query is
exclusive (section 9.2). The selector does not test these properties of the lists. They
hold when the policy takes every note of a list from the answers of the queries, and
puts no note into one list twice. Two lists can hold the same note, because the selector
keeps notes of one list only.

The selector goes through the lists in that order. For each list, it goes through `j`
from the length of the list down to 1. The candidate together with the first `j` notes
of the list is a new candidate: the notes are added to the candidate of the result, and
never to a new candidate that the selector did not keep. The selector makes step 2 for
the new candidate, with
the notes of the sweep counted as spent: the policy computes the split plan again, from
what step 1 read without the notes of the new candidate, and from the upper bound on the
change of the new candidate. If step 2 found no change mode for the candidate of the
result, the selector makes step 2 without a split plan for every new candidate (above). It keeps the first outcome for which all of
these conditions hold. The first list with such an outcome wins, with the longest part
of that list that has one; a longer part of a later list is not preferred.

- Step 2 finds a change mode for the new candidate.
- That change mode has a change output. In "no change output" the value of the notes of
  a sweep would go to the fee. The condition does not promise that the change grows:
  with a change output, the value of the notes can pay for a rise of the mode fee and
  leave the change as it was, which the last condition below permits.

- In the layout of the outcome, the bundle of the managed value pool has no more actions
  than the sweep plan states. The number is the number of logical actions of the bundle
  with its padding (section 17.3). The limit test of step 2 applies the numbers that
  ZIP 218 bounds separately. The bound is on the layout of the outcome, which can have
  fewer actions than the layout of the unswept proposal: step 2 can find a change mode
  with fewer outputs for the new candidate. So the selector does not refuse a sweep plan
  because its bound is below the number of actions of the unswept proposal.
- Every other bundle has the numbers of spends and of real outputs that it has in the
  unswept proposal. It follows that each other value pool has the same number of change
  outputs, and that every number of each other bundle is the same: its dummy outputs,
  its logical actions and the number that ZIP 218 bounds. The values of those change
  outputs can differ: the value of a swept note can go to a change output in another
  value pool.
- The transparent part of the layout of the outcome is the transparent part of the
  layout of the unswept proposal (section 15.3). The condition holds for every outcome
  while no change mode has a transparent change output, because a sweep adds notes
  only.
- The transaction of the outcome pays no more above its mode fee than the transaction
  of the unswept proposal pays above its own mode fee.
- The fee that the transaction of the outcome pays exceeds the fee that the transaction
  of the unswept proposal pays by at most the value of the notes of the sweep.
  The change of the outcome is then worth at least the
  change of the unswept proposal.

If no outcome meets the conditions, the proposal is the unswept proposal. The transaction
then spends the notes and the fixed transparent inputs of the result and no other
input, and the selector returns no error.
The selector does not add free inputs after a sweep that
found no outcome: a sweep takes the place of the free inputs. The same holds for every failure of a sweep. If storage
cannot answer a query of the sweep, the proposal is the unswept proposal, as it is: the
selector uses no answer of the other queries of the sweep. This failure differs from a failure of the call
of step 1. After that failure there is no split plan and no sweep plan, the unswept
proposal has the change mode of the result, and the selector adds free inputs. If step 2 ends
with an error for a new candidate, the selector tries no further change mode for that
candidate, does not keep it, and goes on to the next `j`. A new candidate has no
evaluation of the search behind it, so one more spend can put its fee outside the range
also in a change mode with one output.

A sweep spends further notes, so its transaction can pay a higher mode fee than the
unswept proposal. By the last condition, the value of the notes of the sweep covers any
rise of the fee that the transaction pays. A fall of the amount paid above the mode fee
can also help to cover a rise of the mode fee. The selector tests the whole part of the
list, and not each note. The sweep plan bounds the number of actions. The condition
before the last is about the amount that a transaction pays above its mode fee. With one
shielded change output and a change memo, under `AddDustToFee`, a surplus below the policy
dust threshold and at most the cap goes to the fee, and the change output is worth zero.
Without a change memo, a surplus goes to the fee only in "no change output". The condition
before the last refuses an outcome that pays more above its mode fee than the unswept
proposal, also when neither has a change value. An instance of the model, with a change memo: the unswept
proposal pays 2,300 with a mode fee of 2,000 and a change output worth zero. One swept
note of 100 leaves the mode fee at 2,000, and the transaction would pay 2,400. The last
condition admits that outcome, because the fee paid rises by the value of the note. The
condition before the last refuses it.
Write `C` for the total value of the change, `F` for the mode fee and `E` for the amount
paid above the mode fee, with `u` for the unswept proposal and `s` for the outcome, and
`D` for the value of the notes of the sweep. Value is conserved, so
`C_s + F_s + E_s = C_u + D + F_u + E_u`. With that condition, `E_s <= E_u`, so
`C_u + D + F_u <= C_s + F_s`: the change and the mode fee of the outcome are together
at least the change and the mode fee of the unswept proposal plus the value of the
notes of the sweep. That condition does not bound the rise of the mode fee. The last
condition says `F_s + E_s <= F_u + E_u + D`, which with the conservation of value is
`C_u <= C_s`: an outcome that the selector keeps never has less change in total than the
unswept proposal. The bound is on the total of the change outputs, with zero for a
transaction without one, and not on each output. The mode fee can rise by as much as
`D + E_u - E_s`. Two instances of the model, each with a change memo and with the unswept proposal above its
mode fee by the amount named: two notes of 500 pay for one further action of 1,000,
with 300 above the mode fee before and after; two notes of 200 raise the mode fee by
1,000, and the amount above the mode fee falls from 800 to 200. In the instance of six
notes worth 1 each, the parts of the lengths 6 to 2 raise the fee paid by more than
their value, and the selector keeps the first note alone, which adds no fee. The
selector goes through `j` downward, so a shorter part of a list can pass where a longer
part fails. The sweep plan
bounds the number of actions. Write `A_u` for the logical actions of the bundle of the managed value pool
in the unswept proposal, and `A` for the number of actions that the sweep plan states.
Every other bundle keeps its numbers, and the transparent part of the layout stays as
it is. An outcome that the selector keeps therefore has
at most `A - A_u` more logical actions than the unswept proposal if `A` is greater than
`A_u`, and no more otherwise, and `F_s` is at most `F_u` plus the floor for each of them
(section 3.1). For a ZIP 317 rule the floor is the marginal fee. If the selector keeps
no outcome, the proposal is the unswept proposal, with its mode fee and its actions,
also when `A` is less than `A_u`.

A free input is never an eligible note, and a note of a sweep need not be one: it can
be worth no more than the floor. A note of a sweep is worth more than 0, as a free input
is: the selector never spends a note worth 0. Law S3 of section 8.3 still bounds the
rise of the mode fee for one more spend in a source value pool, in a fixed mode. No law
says that a candidate with such a note is still sufficient, nor that step 2 finds the
same change mode for it. That is why the selector tests each outcome.  For a given result, neither free inputs
nor a sweep depend on the `NoteSelection` of the spend policy; the `NoteSelection` can
change the result that the three steps start from. #3036 has the same rule for a sweep.

The soundness statement of section 7 still holds, because the selector applies the limit
test and the balance test to every outcome. The completeness statement is unaffected, because
the three steps start from a result.

### 10.7 Migration and the selector

The selector builds no canonical crossing, and `propose_transfer` makes no first try.
`propose_transfer` makes one search, at one anchor, with
one storage call for the lists of section 9.

Privacy for the move of value out of a closed value pool is the task of the ZIP 318
migration. `zcash_pool_migration` plans the migration and builds its transactions. The
selector has two duties toward a migration:

- **The selector prefers a transaction that does not cross value pools** (section 10.1).
- **The selector respects the locks of a migration.** A migration locks the notes that
  each of its proven transactions spends, until an expiry height (`lock_spent_notes` in
  `zcash_pool_migration/src/wallet.rs`). A locked note is eligible only if the
  `LockedInputPolicy` of the caller admits the owner of the lock (section 3.1).
  - Under `Exclude` the selector spends no note of the migration.
  - Under `PreferUnlocked`, with the lock owner of the migration admitted, the selector
    spends such a note only after the attempts with the unlocked notes alone gave no
    result (section 10.1). A user who must spend notes that a migration holds asks for
    this policy.

A transaction of the selector that crosses value pools shows the value that crosses.
The selector does nothing to hide that value.

Today `propose_transfer` first tries to build a canonical crossing, and then makes the
ordinary search (`zcash_client_backend/src/data_api/wallet.rs:862-987`). Without the
first try, these items of `zcash_client_backend` have no use in the selector:

- `Step::is_canonical_crossing` and `fees::canonical_crossing_fee`;
- `ConfirmationsPolicy::bucketed`;
- the Ironwood case of `Step::ironwood_bundle_padding`: the padding is then the padding
  that the caller passed;
- `NoteSelection::PreferSingle` and `InputSource::select_single_spendable_note`, which
  only the first try uses.

A search of the workspace at the current `main` finds no use of these items in
`zcash_pool_migration`. The migration order of section 15.9 decides when each item is
removed.

### 10.8 Outcomes

When the search has a result, the selector builds the proposal and runs the existing
checks on it (`check_transaction_size`, `check_shielded_action_limits`). A failure of
these checks means that the selector and the checks disagree, which is a defect. The
selector returns the error of the check.

**A transaction without an output.** The consensus rules have a condition on the outputs of a
transaction, and the condition depends on the version:

- *Version 5.* The transaction has a transparent output, a Sapling Output description, or an
  Orchard action of a bundle with `enableOutputs` 1 (protocol specification, section
  "Transaction Consensus Rules").
- *Version 6.* The same, or an Ironwood action of a bundle with `enableOutputs` 1.
- *Version 7.* The same as for version 6, or a ZIP 233 amount above zero (ZIP 248). The code is
  `TransactionData::check_v7_consensus_rules` in `zcash_primitives`.

So a transaction of version 7 can have no output at all: a transparent input can pay exactly a
ZIP 233 amount above zero and the fee. The released builder refuses a transaction of version 7
that does not meet the condition, with `Error::V7Consensus`. The builder of this design also
refuses a transaction of version 5 or 6 that does not meet it (section 6.6).

Every transaction of the selector has version 7, and it meets the condition of that version. A
payment request that passes its checks has a payout or a ZIP 233 amount above zero (section
6.1). A payout is an output in an open value pool or a transparent output, and the ephemeral
output of ZIP 320 is transparent. The residual output of an all-funds request is in an open value
pool or is transparent (section 15.5). A payment request that passes its checks and has no payout
has a ZIP 233 amount above zero, and that amount meets the condition also in the change mode "no
change output".

An error of storage or of the strategy ends the search. The selector returns that error.
This holds for every call of `balance_in_mode` of the search: an evaluation, a step of a
binary search and an all-notes call. The one exception is the call of `mode_fee` for
reason 4 below, for a transaction that the selector does not build. An auxiliary fee
that is unavailable (section 15.3) is not an error of a call: `balance_in_mode` does
not return it, and it ends nothing.
An error of the routing and a failed precondition of section 6.1 are errors of the
request. So is a failed test of the range of the inputs (section 10.1).

Otherwise the selector returns a `SelectionFailure`. The failure has one of five reasons,
and names the value pools whose anchor storage could not compute.

```rust
pub struct SelectionFailure {
    reason: SelectionFailureReason,
    /// The value pools whose anchor storage could not compute.
    anchor_unavailable: BTreeSet<ShieldedPool>,
}

pub enum SelectionFailureReason {
    ChangeWouldBeDust { surplus: Zatoshis, change_threshold: Option<Zatoshis> },
        SurplusHasNoDestination { surplus: Zatoshis, change_output_listed: bool },
    LimitExceeded { limit: Limit },
    ClosedValuePool { value_pool: ShieldedPool },
    InsufficientFunds { available: Zatoshis, required: Option<Zatoshis> },
}
```

`InsufficientFunds` takes the place of today's `InputSelectorError::InsufficientFunds`.
The other four are new.

To find the reason, the selector makes the **all-notes calls**: for each attempt and each
listed change mode with one output, one call of `balance_in_mode` with the spend counts
and the input totals of the all-notes candidate. Section 15.4 says how the records, the
all-notes calls and reason 4 read for a request with transparent sources ("The
records", "The report"). The selector takes those numbers from
the lists and their remainders. An all-notes call **covers the payouts** if it succeeds,
or fails with `ChangeBelowThreshold`. An all-notes call has no limit test and sets no
record. The selector makes the calls in the order of the attempts, and for an attempt in
the order of the strategy.

The selector reads the two records of section 10.5 only when the search has no result
and no error. If the selector has a first record, it reports reason 1 and makes no
all-notes call. Otherwise, if the selector has a second record, it reports reason 5 and
makes no all-notes call. Otherwise it
makes the all-notes calls in order, one for every pair of an attempt and a listed change
mode with one output, before it chooses a reason. There can be no such pair: the
selector then makes no call, and reason 4 applies. By law S4 no listed change mode
is a split, so there is no pair exactly when there is no attempt of the report. For a
request with transparent sources, the pairs are the calls of section 15.4: for each group, the
calls for its last set alone, for the ordinary attempts with that set, and for its further
attempts. There is then no pair exactly when that list of calls is empty.

A call that returns an error that ends a search (section 10.5) ends the reporting. The
selector returns that error, makes no later call, and reports no reason. After the test
of the range, only an error of the fee rule can occur. An all-notes call has no limit
test, and the all-notes candidate of an attempt can have more notes than the cap. So the
selector can ask here for a fee that the search never asked for: for spend counts above
the cap, or for a change mode that breaks a limit with every candidate. A request whose
search met no error can therefore end here with an error of the fee rule.

Each reason has a number from 1 to 5. The number is a name, and says nothing about the
order. The selector reports the first reason that applies, in the order of this list:
reason 1, reason 5 from the second record, reason 2, reason 5 from an all-notes call,
reason 3, reason 4. Reason 5 has two forms, because a candidate whose change output a
limit refuses sets no second record.

- **Reason 1: change would be dust.** The selector has a first record (section 10.5). That
   candidate is within the limits and passes rule V0, so its inputs are worth at least
   `P` plus the mode fee, and rule V1 does not admit its surplus. The inputs include a
   fixed set of transparent inputs, if the candidate has one (section 15.4). The surplus
   can be 0 when the change mode of the record is a transparent change mode
   (section 15.3), and when it is a shielded change mode with one output and the caller
   gave no change memo. The selector reports the surplus, and the change threshold
   of the change mode of the record if that change mode has one. For a shielded change
   mode with one output and a positive surplus, section 6.7 gives more. That candidate is admissible in that
   change mode when rule V1 is applied as under `AllowDustChange` and nothing else
   changes, under a condition on the surplus. For a shielded change mode with one
   output, the surplus is positive or the caller gave a change memo. For a transparent
   change mode, the surplus is at least the relay dust threshold of the change
   output: that threshold applies under every dust action.
   For a transparent change mode the condition is exact: the candidate is
   sufficient under `AllowDustChange` exactly when the surplus is at least that
   threshold (the model has it). Without the condition the promise below does not
   hold. An instance: a transparent payment of 20,000, a fixed fee of 1,000, a P2PKH
   change output in the list, no change memo, `Reject` with a policy dust threshold
   of 1,000, and one P2PKH output of 21,010 as the only input that fits. The surplus
   10 is below the relay dust threshold 54 of the change output, and the same request
   with `AllowDustChange` reports "change would be dust" again, with the threshold 54. The report under `Reject` has the policy dust threshold and
   not the relay dust threshold, so a caller compares the surplus with the relay dust
   threshold of its change output to know whether `AllowDustChange` helps. In that
   instance the request with `AddDustToFee` has a proposal with the fee 1,010, and a
   payment of 20,010 has one with the fee 1,000: facts of the instance, which the
   model has as examples and not as a statement about every request.
   Suppose that the condition holds, and that the mode is a lower-bound mode; with one source value pool it
   always is (section 10.3). Suppose that the caller makes
   the same request again, against the same view of the wallet, and changes only the
   dust action, to `AllowDustChange`. The payouts, the closure states, the limits, the
   layout, the eligible notes, the attempts, the change modes of the search and their
   mode fees are then the same. The change modes are the same by law S4, and the mode fee
   does not depend on the dust action. A change of one of them can make the candidate fail another rule: if its value
   pool enters the first stage of closure, rule V2 can refuse the same change. Suppose
   also that the new search has no error of storage or of the fee rule. Then the
   selector returns a proposal, by completeness (section 7). A new search can make calls that the first
   one did not make, so the condition "no error" is about the new search. The
   selector does not promise to report this reason in every case in which that change
   would help.
- **Reason 5: the surplus has no destination.** The selector has no first record, and
   has a second record (section 10.5). The candidate of the
   second record is within the limits in the change mode "no change output", and passes
   rule V0 in it. No change mode after that one in the list failed its limit test for
   the candidate. Each of those change modes failed its
   balance test, and one with a change output failed rule V0 or rule V2: the inputs
   do not pay for the change output, or the change cannot go to its value pool. Its inputs are worth `P`, plus the mode fee of the transaction without
   a change output, plus the surplus of the record. That surplus is positive, and rule
   V1 does not admit it in that change mode under the dust action of the request. The
   selector reports the surplus. The report also says whether the list of change modes
   of the attempt of that candidate has a change mode with a change output.
   The list is that of the attempt of the record: the
   strategy lists change modes for the sources of an attempt, and the list is the same
   for every candidate of the attempt (law S4). If the list is "no change output"
   alone, the transaction of the candidate can have no change output under the policy
   of the strategy, and no dust action admits a surplus. A caller can then send an
   amount that the inputs pay exactly, make an all-funds request, or choose a policy
   under which the strategy lists a change output for that transaction, if there is
   one (section 15.3): if the account has no receiver for a change output of that
   transaction, no policy lists one for that candidate. That is no promise about the
   same request under another policy, which can have other sources and
   another report. The fact is about the transaction of that candidate, and not about
   the request or the account. Another attempt of the same request can have a list
   with a change output. An instance: `PreferUnlocked`, `ShieldChange`, a shielded change
   receiver in Sapling alone, Sapling in the first stage of closure, an admitted-locked
   P2PKH output of 30,000, an unlocked Sapling note of 5,000, a payment of 20,000 to an
   Ironwood recipient outside the account, a fixed fee of 1,000, no change memo and no
   other spendable input. The record is from the evaluation of the P2PKH output alone, whose
   list has no
   change output, and the attempt with the Sapling note alone lists Sapling change. The
   Sapling note alone is
   worth less than the payment and the fee, and fails rule V0. The two inputs together
   would return 14,000 to Sapling from a spend of 5,000 there, which the selector refuses under
   rule V2. The further attempt of the second group has the Sapling note alone again, and fails
   rule V0.
   If the list has a change output, the candidate failed the balance test in
   every change mode with one: the inputs do not pay for the output, or the change breaks
   rule V2 in its value pool. That holds because the strategies of the repository
   list "no change output" first (section 15.3), so every change mode with a change
   output comes after it. The attempt of the record need not be the first attempt of
   the request, and an earlier attempt can have another list. Instance: `PreferUnlocked`,
   `TransparentChangeAllowed`, no shielded
   receiver, a P2PKH change receiver and no post-quantum one, two P2PKH payments of
   25,000, a marginal fee of 1,000 with two grace actions, a byte budget of 7,903, an
   unlocked post-quantum output of 20,000 with an input of 7,903 bytes and an
   admitted-locked P2PKH output of 52,100. The group of the unlocked class has the
   post-quantum output alone, whose list has no change output, and which is short.
   The group of both lock classes has the P2PKH output first, beside which the
   post-quantum input does not fit; its list has P2PKH change, the surplus without a
   change output is 100, and with one the inputs are 900 short. The report is the
   surplus 100, with a change output in the list. The report makes
   no promise about a second request.
   Two changes of the request can help, and the selector checks neither. A payment that
   is greater by the surplus leaves nothing over for the same inputs, if the mode fee
   stays the same. Under `AddDustToFee`, rule V1 admits the surplus when the change mode
   has a successor whose mode fee is available and whose change output would hold less
   than its dust cutoff, and the surplus is at most `K` (section 15.3).

   An instance: one P2PKH output of 52,100, two
   payments of 25,000 each to P2PKH addresses, no change memo, `Reject`, a ZIP 317 rule
   with the standard byte rates, a marginal fee of 1,000 and two grace actions, and a
   strategy that lists "no change output" and then one transparent change output of 34
   bytes. Without a change output the mode fee is 2,000 and the surplus is 100,
   which rule V1 refuses. With a change output the mode fee is 3,000, and the inputs
   are 900 short. No limit breaks, and the transaction uses no closed value pool. The selector reports
   reason 5 with the surplus 100. For these values the released strategy returns
   `ChangeError::InsufficientFunds` with `required` 53,000, under every dust action
   (`fees/common.rs:803-807`).

   **The second form.** The selector has no record, reason 2 does not apply, and some
   all-notes call fails with `ChangeBelowThreshold`. The selector takes the first such
   call, in the order of the attempts and the change modes, and reports its surplus.
   The change mode of that call is "no change output", and its all-notes candidate is
   within the limits in that change mode ("Why one of the reasons applies" below). The
   inputs of the candidate are worth `P`, plus the mode fee of the transaction without
   a change output, plus the surplus, which is positive and which rule V1 does not
   admit. Some later change mode of the list breaks a limit for the candidate, which
   is why the candidate set no second record. The list of this form, which is that of the attempt of the call, therefore
   has a change mode with a change output, and the report says so:
   a change mode after "no change output" is its successor or comes after
   it, and the successor has a change output. No all-notes call covers the payouts and breaks a limit. An instance, with a marginal fee of 1,000: two
   Ironwood payments of 10,000, one Ironwood note of 22,500, no change memo, `Reject`,
   and a limit of two Ironwood actions. Without a change output the fee is 2,000 and
   the surplus 500. A change output needs a third action, and a fee of 3,000, for
   which the note is 500 short. The selector reports reason 5 with the surplus 500.
   With a note of 23,500 the all-notes call for the change output covers the payouts
   and breaks the limit, and the selector reports reason 2.
- **Reason 2: limit exceeded.** Some all-notes call covers the payouts, and the layout of its
   all-notes candidate breaks one of the limits. The selector takes the first call with
   both properties, in the order of the attempts and the change modes. It reports the first limit, in the order
   of section 6.3, that the layout breaks. A smaller payment, or several transactions,
   may succeed; the selector does not check that.
- **Reason 3: closed value pool.** Some all-notes call fails with `ClosedPoolDeposit`. The selector
   reports the value pool of the first such call: the first value pool, in the pool
   order, at which the rule fails. The error holds that value pool (section 8.1). The eligible notes of that attempt
   are worth at least `P` plus the mode fee of the all-notes candidate in that mode, and
   they fail rule V2 together at the reported value pool. That value pool is in the
   first stage of closure: rule V2 fails at no other value pool for a listed change mode
   and a request that passes the preconditions. Such a request has no payment in that
   value pool (the sixth precondition of section 6.1), so the change goes to it, and
   rule V2 has form 2 or form 3 there. In form 2, `P` plus the mode fee is 0, where
   `P` has the ZIP 233 amount, and every candidate of the attempt that passes rule V0 in that
   mode fails rule V2 there. The first such call is never a call of the attempt
   without a crossing, whose value pool is open (section 10.1). In form 3, with another
   source value pool, a candidate with fewer notes can pass rule V2; no candidate that
   the selector evaluated passed. A fixed set of transparent inputs alone does not give
   that: with the value pool of the change as the only source value pool beside the
   set, every selection of notes that passes rule V0 fails rule V2 when all the notes together fail
   rule V2, because the value of the set is constant and the mode fee does not
   rise with fewer notes (section 15.4). The group of the call also has an attempt with the notes of
   the reported value pool alone and without a transparent input, an ordinary attempt or a further
   attempt (section 10.1). That attempt gave no result either.
- **Reason 4: insufficient funds.** Every all-notes call fails with `ValueTooLow`, or
   the selector has neither record and there is no pair of an attempt and a listed change mode
   with one output. The selector reports two values of one all-notes call: the sum of the
   input totals, and `required`. The sum is within the range of `Zatoshis`, by the test
   of the range (section 10.1). A `required` that is present is greater than the sum,
   because rule V0 fails. The selector takes the call for which `required`
   exceeds the sum by the least amount. A call whose `required` is absent comes after
   every call whose `required` is present. Among calls that this comparison does not
   separate, the selector takes the first in the order of the attempts, and then in the
   order of the strategy. If there is no such pair, the selector
   reports zero as the sum. As `required` it then reports the least value of `P` plus
   the mode fee, over the potential attempts of the fourth precondition of section 6.1
   and their listed change modes with one output, for the spend counts with one spend in
   each source value pool. The value needs no note. The fourth
   precondition gives at least one such potential attempt with a change mode; it does
   not give a value within the range. A change
   mode for which `mode_fee` returns an error has no such value. `required` is absent in
   the report if no change mode has a value within the range of `Zatoshis`.

**What a further attempt adds to the reports.** The selector evaluates the candidates of a further
attempt (section 10.1) as those of every attempt, and it can keep one of them as the first record or
as the second record. Without a change memo the list of a further attempt has "no change output" and
then change in its value pool. With a change memo the list has that change alone, and only the first
record is possible. For each record the selector keeps the first candidate of the whole search that
qualifies. The search goes on after a record: the attempts of the second group come after the further
attempts of the first group. For a request without a proposal, a further attempt can change the
report in these ways:

- *Another reason from a record.* If no other candidate of the search qualifies for the first record,
  and a candidate of a further attempt does, the report is reason 1, also where an earlier candidate
  is the second record. An instance: `Exclude`, so that the search has one group; `ShieldChange`;
  `Reject` with a policy dust threshold of 1,000; no change memo and no ZIP 233 amount; a shielded
  change receiver in Sapling alone; Sapling in the first stage of closure; a transparent payment of
  20,000; and a fixed fee of 1,000. The wallet has a P2PKH output of 30,000 and a Sapling note of
  21,500, both unlocked and eligible, and no other spendable input. The spend policy permits both, the
  cap of Sapling is at least 1, the byte budget has room for the P2PKH input, and no layout of the
  instance breaks a limit. The P2PKH output alone is the second record, with the surplus 9,000. Sapling
  change of 30,500 for the two inputs fails rule V2. The Sapling note alone leaves 500, and Sapling
  change of 500 is below the threshold, so the note alone is the first record. The report is "change
  would be dust", with the surplus 500. The same request with `AllowDustChange` has a proposal with
  Sapling change of 500.
- *Another candidate for the same reason.* A candidate of a further attempt of the first group comes
  before every candidate of the second group. If it is the first that qualifies for a record, and a
  candidate of the second group qualifies too, the record has the candidate and the surplus of the
  further attempt.
- *A record and no all-notes call.* If no other candidate of the search qualifies for either record,
  and a candidate of a further attempt does, the report is reason 1 or reason 5, and the selector
  makes no all-notes call.
- *The all-notes calls.* If no candidate of the search qualifies for a record, the selector makes the
  calls of the further attempts too, at the end of the calls of each group. Such a call can be the
  first that gives reason 2 or the second form of reason 5. It can also be the call with the least
  missing amount for reason 4: the first note of another value pool can cost more than the note is
  worth (section 8.3).

The fixed set of transparent inputs of a call of a further attempt is empty (section 15.4). So, in the
call with change in the value pool of the attempt, rule V2 has form 2 at that value pool. That call
gives reason 3 only if `P` plus the mode fee is 0. In a call without a change output, rule V2 has
form 1 at that value pool. Form 1 holds, because the request has no payment in that value pool, so
that call does not give reason 3.

**Why reason 2 is true.** If some source value pool of the attempt has more eligible notes
than its cap, the all-notes candidate breaks a limit, by the argument for the cap
(section 6.3), which uses a valid size estimate.
Otherwise, suppose that the all-notes candidate of the call is within the limits in the
change mode of the call. The selector evaluated a candidate with the same notes.
Section 10.3 generates the all-notes candidate as the last size, because no smaller size
breaks the limits in every listed change mode (property B2). Section 10.4 evaluates the
all-notes candidate explicitly, because the search within the attempt has no result and
no error. If
the call succeeds, the candidate passes the evaluation, and the search has a result. If
the call fails with `ChangeBelowThreshold` in a change mode with a change output, the
selector has a first record. That evaluation set the record, unless an earlier
candidate had set it, and reason 1 applies first. If the call fails with
`ChangeBelowThreshold` in "no change output", either the selector has a second record,
and reason 5 applies first, or some later change mode of the list breaks a limit for
the all-notes candidate (section 10.5). So, for a selector
without a record, an all-notes call that covers the payouts is of one of two kinds.
Either its layout breaks a limit, or it is a call for "no change output" within the
limits whose surplus rule V1 refuses, for a candidate with a later change mode that
breaks a limit.

**Why reason 4 is exact.** Fix an attempt and a mode. Suppose that some candidate of
eligible notes of the attempt passes rule V0 in that mode. A candidate has a note in
each source value pool of the attempt (section 3.1), and the argument needs that: the
first note of a value pool can raise the mode fee by more than the note is worth. Add the remaining eligible
notes of the attempt one at a time. Each note is worth more than the floor and goes to
a value pool that is already a source, and the sum of the input totals stays within the
range (section 10.1). By the requirement of section 8.3, `mode_fee` returns a fee for
each larger candidate. By law S3, each larger candidate passes rule V0. So the
all-notes candidate passes rule V0, and its all-notes call does not fail with
`ValueTooLow`. Therefore, if the all-notes call fails with `ValueTooLow`, no candidate
of eligible notes of the attempt passes rule V0 in that mode. The argument compares no
surplus of a candidate for which `mode_fee` returns an error.

A change mode with more outputs in the same value pool of the change has a mode fee
that is at least as high (law S1), so its surplus is no greater. For another value pool
of the change the mode fee can be lower.

**Why one of the reasons applies.** Suppose that the search has no result and no error,
and that no all-notes call returns an error that ends the reporting. If the selector has
a first record, reason 1 applies. Otherwise, if the selector has a second record,
reason 5 applies. Otherwise, if there is no pair, reason 4 applies. Otherwise
consider an arbitrary all-notes call. Every source value pool of its attempt holds an
eligible note, and its change mode is listed for those source value pools, so the call
does not fail with `ChangeModeNotPermitted`. The call therefore succeeds, or fails with
`ChangeBelowThreshold`, `ClosedPoolDeposit` or `ValueTooLow`. If some call covers the
payouts and the layout of its candidate breaks a limit, reason 2 applies. Otherwise,
if some call covers the payouts, the call is for "no change output" and fails with
`ChangeBelowThreshold`, by the argument for reason 2, and reason 5 applies in its
second form. Otherwise, if some call fails with `ClosedPoolDeposit`, reason 3
applies. Otherwise every call fails with `ValueTooLow`, and reason 4 applies.
`SelectionFailureReason` therefore needs no sixth variant. The argument uses a valid
size estimate and lists that come from one view of the wallet, for the step of
reason 2, and law S4 for the step about `ChangeModeNotPermitted`.

### 10.9 Structure of the code

- The search is a pure function. Its inputs are the fixed context, the note lists and the
  change strategy.
- Storage is a capability that the caller passes in. The selector calls storage once for
  the note lists, or once more if it starts again (section 9.2), and after the search
  for what section 10.6 needs.
- The layout function (section 6.3) and the builder must give each bundle the same counts.
  Both take the form of the bundle as an argument. The selector puts the form together from
  `PoolClosures` and from the padding of the request, and the builder gets the form from the
  proposal. Both count the Sapling spends
  and outputs with `sapling_crypto::builder::BundleType::num_spends` and
  `BundleType::num_outputs` (sections 6.6 and 8.5).

## 11. Differences from the current behaviour

Each row is a change of behaviour that the new rules cause. "Today" in this section is
the released code, at commit `d43baaf3fb`.

The **limited selection** is a path of the released selector. It starts when a balanced
selection breaks the size bound, or a ZIP 218 limit where NU7 is active
(`input_selection.rs:1741-1779`). The selector then reads every spendable note once and
selects again in memory, scope by scope. The limited selection already does part of what
rows D9, D10, D12 and D15 ask.

| # | Today | New rule |
|---|---|--- |
| D1 | The strategy takes the number of change outputs from the wallet metadata, and prices the transaction with that number. It lowers the number until each output is worth the minimum of the split policy, or until the number is one, and prices again if the number fell (`fees/common.rs:644-800`). If the proposal then breaks a limit, the selector does not ask for fewer change outputs. It starts the limited selection (`input_selection.rs:1741-1779,1936-1977`), and fails with the error of the limit if no scope gives a proposal within the limits. | The strategy lists the numbers that the split policy wants, highest first. The selector takes the first that is within the limits and admissible, each at its own mode fee (sections 8.4 and 8.6). In a split, each output is worth at least the greater of the minimum and the policy dust threshold, unless the dust action is `AllowDustChange`. |
| D2 | `select_change_pool` chooses one value pool for the change. It takes the first value pool in which the account can receive change, from this order: the value pools with a spend or an output of positive value, as Orchard, Ironwood, Sapling; then the fallback value pool; then Orchard; then Sapling. If the account can receive change in none, it takes the first value pool with such a flow, or the fallback value pool. It moves Orchard change to Ironwood after a test against an estimate of the change, made with the fee of a transaction without change (`fees/common.rs:188-243,617-628`). | The shielded change of the attempt without a crossing stays in its value pool, if the account can receive change there (section 8.4). The shielded change of every other transaction that spends a note goes to an open value pool in which the account can receive change, which from NU8 is Ironwood. If the account can receive change in no open value pool, the shielded change goes to a source value pool in the first stage of closure in which the account can receive change. Without one, the change goes to a transparent change output, where sections 8.4 and 15.3 list one. Under `RequireTransparentChange` the strategy lists no shielded change mode, and the change is transparent. |
| D3 | For a shielded spend, the strategy prices a transaction without change to test for insufficient funds, and prices it again with change (`fees/common.rs:603-753`). | A mode has one fee (principle 2, section 6.4). |
| D4 | Under `AddDustToFee`, for a surplus below the policy dust threshold and at most `K`: without a change memo the transaction has no change output, and with one it has a change output of value zero. The proposal records the fee with change plus the surplus (`fees/common.rs:878-903`). The builder computes the fee from the fee rule, and returns `ChangeRequired` for a positive difference (`builder.rs:2096,2203-2204`). A test at commit `f50034b452` confirms this, for Sapling and for Orchard notes, with a change memo and without one: the build fails with `ChangeRequired` and the surplus as its value. The build fails in the same way when the change is exactly zero and the strategy drops a change output that would have added a logical action: the recorded fee includes that action. #3422 reports both. | Without a change memo, the transaction has no change output when the change output of the successor would hold less than its dust cutoff and the surplus `r` is at most `K` (section 15.3). It has none under every dust action when that change output would hold exactly 0 and `r` is at most `K`. With a change memo, the transaction has a change output of value zero when `r` is below the policy dust threshold and at most `K` (section 6.5). In both cases the proposal records `F + r`, where `F` is the mode fee of the change mode of the transaction, and the builder uses the recorded fee (section 8.5). For the same notes, a transaction for which both this design and the released strategy turn the leftover into fee pays the same total as today. Two differences concern a request without a change memo. The bound `K` is on the surplus without a change output, and not on the value that the change output would hold. A candidate that cannot pay for the change output can pass, where the released strategy returns `InsufficientFunds`. |
| D5 | At NU8 a proposal can make a net deposit into Sapling. The builder rejects the transaction (`builder.rs:1583-1602`). A test at commit `f50034b452` confirms this: with Sapling notes worth 99,000 zatoshis and Ironwood notes worth 21,000, the selector proposes a payment of 100,000 to a Sapling address, and the build fails with `SaplingPoolDeposit`. #3788 reports the case of a wallet with Ironwood notes alone. | No payment goes to Sapling: a payment to an address without an eligible receiver is an error of the routing, before the search (section 6.1). During selection, a candidate whose change would make the net deposit fails rule V2. |
| D6 | From NU6.3 the change goes to Orchard only if the transaction spends Orchard notes and the estimated change is less than their value. At NU8 the change goes to Sapling wherever `select_change_pool` puts it. | The change goes to a closed value pool in one case only: the account can receive change in no open value pool, and the closed value pool is a source in the first stage of closure (section 8.4). The attempt without a crossing has its payments in an open value pool, so any shielded change of that attempt goes to an open value pool. Rule V2 is stated for the whole surplus (section 6.6). That differs from a test of the actual outputs only under `AddDustToFee` with a change memo, for a positive surplus that the strategy adds to the fee. |
| D7 | SQLite removes notes worth no more than the standard marginal fee. `compute_balance` accepts some such notes and reports others as `DustInputs`. | The search selects no note worth at most the floor of the caller's fee rule. After the search, the selector adds such notes as free inputs, where their spends do not raise the fee and an output of the transaction takes their value (section 10.6). `DustInputs` is not used for shielded notes. |
| D8 | Outside the limited selection, with several value pools, the selector removes whole value pools that it does not need, and spends every selected note of the others (`input_selection.rs:1421-1468`). In the limited selection it spends every note that it selected in the current scope. | A transaction that crosses draws on the value pools in the pool order. It spends the notes of the earlier value pools, as many as the limits allow, and as few notes of the last value pool as the payouts need (section 10.4). |
| D9 | Outside the limited selection, the selector tests whether one value pool covers the running requirement, and otherwise takes value pools in the preference order until they cover it (`input_selection.rs:1443-1460`). In the limited selection it tries scopes in the order of section 10.1, each on its own (`input_selection.rs:2248-2278`). | Within each group of lock classes (row D12), the selector makes the attempt without a crossing, when the request has one, first among the ordinary attempts with an empty set of transparent inputs. The other attempts have the first one, two or three value pools of the pool order as their sources. At the end of the group, a further attempt has the notes of one value pool in the first stage of closure alone. The selector makes it if the strategy lists shielded change in that value pool for those notes, and if no earlier attempt of the group had those notes as its only source (section 10.1). |
| D10 | The selector makes the limited selection only after a limit is broken. In each scope it adds notes, most valuable first, while the transaction stays within the limits, until they cover the requirement, and takes the first selection that does (`input_selection.rs:1741-1779,2405-2646`). | In each attempt, after the oldest-first candidates, the selector goes through the most-valuable candidates. Among those it takes the one with the fewest notes (sections 10.3 and 10.4). |
| D11 | The single-note query returns the oldest note worth at least the required amount, by value pool, then lock class, then age. If no note covers the amount, the selector accumulates notes. | The selector has no search for a single note, and `NoteSelection::PreferSingle` is removed (section 10.2). `InputSource::select_single_spendable_note` goes. A caller that wants few notes uses `NoteSelection::PreferFewest` of #3036. |
| D12 | For a single note, the value pool ranks before the lock class. | The selector has no search for a single note (D11). For attempts, the lock class ranks before the value pool (section 10.1). |
| D13 | A `SplitPolicy` without a minimum value derives one from the change and the wallet metadata (`fees.rs:624-634`). The public constructors build such a policy only with a target of one note, so no caller outside the crate can observe this. | A policy without a minimum value never splits the change (section 8.4). |
| D14 | For a shortfall the failure is `InsufficientFunds`. Change in the dust gap under `Reject` is reported as `InsufficientFunds` too (`fees/common.rs:868-874`). After the limited selection, the failure is `InsufficientFunds` only if all candidate notes and the transparent inputs together are worth less than the requirement. Otherwise it is the error of the limit (`input_selection.rs:2161-2178`). | For a search without a result, the failure is a `SelectionFailure` with one of the reasons of section 10.8. A failed precondition is an error of the request (section 6.1). Other errors stay as they are. |
| D15 | In the query that accumulates notes, the confirmations rule runs after SQLite has truncated the list by the running sum (section 4). A test at commit `f50034b452` reproduces a failure: under the default confirmations policy, a wallet with an older note from outside that has 4 confirmations and a newer change note of 200,000 zatoshis with 3 reports 200,000 as spendable, and a payment of 50,000 fails with `InsufficientFunds`, while a payment of 100,000 succeeds. | Only qualifying notes count (section 9.2). |
| D16 | The ZIP 218 limits apply where NU7 is active, and not before (`zip218.rs:44-46`). The selector checks them after each balanced selection and inside the limited selection (`input_selection.rs:1741-1753,1953-1964`). | The selector applies the ZIP 218 limits at every target height. |
| D17 | The Ironwood bundle is unpadded when the transaction has one Orchard spend, no Ironwood spend, one Ironwood payment of a canonical denomination, at most one Orchard change output and no other change, at an anchor on the anchor grid (`fees/common.rs:513-532`). Sapling spends and other payouts do not matter. When the strategy records the padding, it counts the ephemeral output of ZIP 320 as change. When it prices the transaction, it does not. `Step::is_canonical_crossing` tests the same conditions and the fee. | The selector chooses no unpadded Ironwood bundle. With the default padding, every Ironwood bundle of a proposal has at least two actions (section 6.3). The caller can pass another padding (section 6.3). With the default padding, a payment that is a canonical crossing today has one more action, and pays for it unless the fee is fixed or the grace actions cover it. |
| D18 | The strategy chooses the change mode for whatever notes the selector gives it. | The selector does not spend one more note to reach a more preferred change mode (section 8.6). |
| D19 | The selector reads the wallet metadata in each pass of its loop, before the balance calls of that pass. | The selector reads what the policy for change needs once, after the search (section 10.6). |
| D20 | The first try for a canonical crossing prefers one note and then accumulates notes (`wallet.rs:987-1004`). `propose_transfer` discards a proposal that is not canonical. It makes the ordinary search after that, after a skipped first try, and after `InsufficientFunds`. For any other error of the first try, among them the error of a limit, it returns the error without the ordinary search (`wallet.rs:1014-1049`). | `propose_transfer` makes no first try. It makes one search, at one anchor (section 10.7). Privacy for a migration is the task of `zcash_pool_migration`. The selector respects the locks of a migration through the `LockedInputPolicy`. |
| D21 | Storage returns no notes of a value pool whose note commitment tree has no checkpoint at the anchor height, for a selection that leaves out the notes that the wallet cannot spend (`zcash_client_sqlite/src/wallet/common.rs:452-455`, `:493-502`, `:783`; a query for `MaxSpendMode::Everything` returns the error `IneligibleNotes` for such a note that it reads, `:780-782`). The selector does not test this for the value pools of payments and change. The wallet fails with `AnchorNotFound` when it builds a step that uses such a value pool (`wallet.rs:2724-2731`). This was read in the code and has not been run. | Storage reports the value pools without an anchor. Such a value pool is not usable: it is not a source, holds no payment and receives no change (sections 6.1 and 9.2). A send-max with `Everything` fails with the first reason of section 15.5 when the spend policy permits such a value pool and one of its notes is worth more than the floor of its class. |
| D22 | `Step::from_parts` checks the balance of the values, the Orchard rule and the presence of an anchor height (`proposal.rs:1057-1125`). A proposal is checked against the size bound, and against the ZIP 218 limits where NU7 is active, after selection and again when the wallet builds it (`wallet.rs:1056-1057,2164-2165`). No check compares the fee of a step with its fee rule. | A proposal is also checked for its fee, in each step: at least the fee of the fee rule for the layout of the recorded inputs, outputs and forms, and at most `K` more. For a value pool in the first stage of closure the check applies the consensus rule, for Orchard too: equal values pass. The strict rule is a test of the selection alone (section 8.5). |
| D23 | After each balanced selection, the selector checks the limits for both transactions of a ZIP 320 payment (`input_selection.rs:1741-1746`). If the second transaction breaks a limit, the selector starts the limited selection, which chooses notes for the first transaction only. | The selector checks the limits of the second transaction before the search (section 6.1). |
| D24 | In a selection from several value pools, an exact total can result from the accumulation. In the limited selection the selector also swaps notes to lower the total toward the requirement, for at most 8 rounds (`input_selection.rs:2363,2485-2577`). | In an attempt with several source value pools, the selector finds an exact total only among the candidates that it generates. Without a change memo, these include the member of a family whose surplus is 0 in "no change output" (section 10.4, principle 6). |
| D25 | Outside the limited selection, the selector reads notes from storage for a target value, and reads again as the required value grows (`input_selection.rs:2006-2036`). The limited selection reads every spendable note of the permitted value pools once, and selects in memory (`input_selection.rs:1347-1386`). | The selector reads bounded lists and their remainders once, from one view of the wallet (section 9). |
| D26 | The size bound is a `MaxTransactionSize` argument of the proposal functions, with a default of 320,000 bytes (`wallet.rs:892`, `proposal.rs:54-89`). The action limits are constants in `zcash_protocol::zip218`, and apply where NU7 is active. | The limits are configuration, with the defaults of section 6.3. The selector computes the cap from them. `TransactionLimits` holds the `MaxTransactionSize` of the release together with the other limits. |
| D27 | `zcash_client_backend` has no support for a ZIP 233 amount (#3755). | The request carries a ZIP 233 amount. The amount is part of `P`, and adds no output and no logical action (sections 6.1 and 6.4). A ZIP 233 amount needs transaction version 7, which every transaction of the selector has (row D34). |
| D28 | A `SplitPolicy` asks for equal change outputs, from the wallet metadata. The selector adds no note beyond the notes that fund the payouts. | A change mode with several outputs names a least value for each output, so a split plan can have unequal values. After the search, the selector can add the notes of a sweep (sections 8.7 and 10.6). #3036 supplies the policy. |
| D29 | Three places each hold a part of the rules for closed value pools, each with a network upgrade as a literal: `select_change_pool` (`fees/common.rs:231-243`), the check of a proposal (`proposal.rs:1057-1096`) and the builder (`builder.rs:1583-1602`). The rule for Orchard is strict. The rule for Sapling allows equal values. No code has a rule for the second stage of closure. | The caller supplies a closure state for each value pool: open, first stage, second stage or not active. The selector uses the stricter of that state and the consensus state. In the first stage the outputs in the value pool must be worth zero, or strictly less than the spends there, for every value pool. In the second stage a transaction has no output in the value pool (sections 6.1 and 6.6). The check of a proposal and the builder read no state of the caller. They apply the consensus rules (section 8.5). |
| D30 | SQLite removes notes worth no more than the standard marginal fee from every list of notes for a payment (`value > zip317::marginal_fee`). | The selector states the bound in each query. An oldest-first list holds notes worth more than the floor. A most-valuable list has the bound 0, so it can end in dust notes (section 9.2). |
| D31 | `create_pczt_from_proposal` takes the padding of the Orchard bundle from its caller (`wallet.rs:2828,3913`). Every change strategy computes the fee with the default padding (`fees/zip317.rs:216,377`, `fees/fixed.rs:154`). A caller that passes another padding can change the layout of the transaction. `Builder::build_for_pczt` computes the fee again and tests the balance (`builder.rs:2621-2647`), so the build fails with `InsufficientFunds` or `ChangeRequired` when the fee of the new layout differs from the fee of the proposal. This was read in the code and has not been run. | The caller passes the padding of the Orchard bundle and of the Ironwood bundle with the request. The layout function of section 6.3 uses that padding for the fee and the limits, and the proposal holds it as a part of the form of each bundle (section 6.6). Both build paths take the form from the proposal, and take none from their caller. |
| D32 | The released code treats a bundle that the padding requires, in a value pool that the transaction does not otherwise use, in four ways. Every change strategy computes the fee with the default padding of the Orchard bundle, which requires no bundle (`fees/zip317.rs:216,377`, `fees/fixed.rs:154`). The count for the ZIP 218 limits leaves out an Orchard bundle of a step that does not use Orchard, and counts a required Ironwood bundle where the transaction version has one (`proposal.rs:1556-1589`). The wallet creates the builder of a value pool only when the step uses that value pool (`proposal.rs:1171-1175`, `wallet.rs:2705-2707,2757-2759`). `DeferredPcztBuilder` computes the fee with both builders and then emits a bundle only for requested spends, outputs or change (`builder.rs:898-914,931-935,963-980`), so the fee can count actions of a bundle that the transaction does not have. This was read in the code and has not been run. | One layout function gives the bundle for the fee, for the limits, for the size estimate and for every build path (section 6.3). A required bundle that the transaction does not otherwise use has the minimum of its padding, and at least one action, in all of them. |
| D33 | The released selector routes a payment to a Sapling address to Sapling. It routes a payment to a unified address to Sapling when the address has a supported Sapling receiver and no supported Orchard receiver. Neither path reads a closure state (`input_selection.rs:1173-1212`). | No payment goes to a value pool in the first or the second stage of closure. A receiver is eligible if its value pool is usable and open, or if the receiver is transparent. A payment to an address that has receivers which the wallet supports, of which none is eligible, is an error of the routing, "no usable receiver", which has the payment index and, for each such receiver, the value pool and the reason. Among the eligible receivers the routing takes a shielded receiver before the transparent one. A transparent receiver is eligible also when a shielded receiver of the address is in an open value pool that is not usable (section 6.1). |
| D34 | The caller can name a transaction version, which must be valid at the target height (`input_selection.rs:1091-1103`). Where the caller names none, the selector for a payment takes version 7 if a payment goes to a post-quantum receiver or a selected input is post-quantum, and the suggested version otherwise (`input_selection.rs:1245-1249,1397-1406,1734-1737`). The suggested version at NU8 is 6 (`zcash_primitives/src/transaction/mod.rs:282-301`). Shielding takes version 7 if it selects a post-quantum output (`input_selection.rs:3844-3875`). | Every step of a proposal has version 7, also both transactions of a ZIP 320 payment. A request names no version. A request for a target height at which version 7 is not valid is an error (sections 6.1 and 15.4). |
| D35 | Take an exact payment whose inputs are worth the payments plus the fee without a change output, with a shielded flow, and whose change would be shielded. If the fee with a change output is greater, the strategy returns `InsufficientFunds` (`fees/common.rs:803-807`). If the two fees are the same, the transaction has a change output of value zero. The one exception is `AddDustToFee` without a change memo and with a positive policy dust threshold, under which the transaction has no change output (`fees/common.rs:590-598,856-905`). | Without a change memo, the transaction has no change output, under every dust action (sections 6.2 and 15.3). With a change memo, it has a change output of value zero if its inputs pay the fee with that output. |
| D36 | No fee rule states a floor. Each released strategy has a default of its own for the policy dust threshold: the ZIP 317 strategies have the marginal fee of their rule, whatever the change output is (`fees/zip317.rs:185-196,346-357`), and the strategy with a fixed fee has the fixed fee (`fees/fixed.rs:124-136`). | The fee rule states its floor. The default of the policy dust threshold is the floor of the input class of an input that spends the change output, under every fee rule: zero under a fixed fee (sections 3.1, 6.5 and 8.1). |
| D37 | The strategies and the count for the ZIP 218 limits take the number of Sapling outputs from the default bundle type of `sapling-crypto`. That number is at least two for every bundle with a spend or an output. Neither place reads a closure state for it (`fees/common.rs:464-472`, `proposal.rs:1542-1551`). | The proposal states the minimum number of Sapling outputs, which the selector chooses from the closure state of Sapling: 0 in the second stage, and 2 in every other state. The mode fee, the limits and the built transaction use the number of outputs that follows from it (sections 6.3, 6.6 and 17.3). |

## 12. Laws and tests

**Tests of the layout**

- Property B2 of section 6.3, for every mode and every bundle version.
- The layout function gives the bundles that the builder builds: for random modes and
  spend counts, the builder accepts the transaction, and its bundles have the numbers of
  the layout. The modes include a Sapling note beside each kind of other input, and the
  closure states include each state of each value pool. The builder gets the recorded forms and no
  closure state.
- A proposal has the same forms, the same layout and the same least fee after the wallet
  serializes and decodes it.

**Tests of each change strategy**

- Laws S1 to S4 of section 8.3, as property tests over modes, spend counts and input
  totals. The fee rules include the standard ZIP 317 rule, ZIP 317 with other parameters
  (among them a marginal fee of zero), and the fixed fee rule (among its values zero).
  Law S3 has no exception, so any exception makes its test fail.
- The two floors that each fee rule states, against its fee function as a function
  on natural numbers, before the test of the range: no step of one logical action,
  and no further transparent input of a known kind and size, raises the fee by more
  than the stated value, and some argument attains it.
  The arguments include a marginal fee of zero, counts within the grace actions,
  legacy and post-quantum inputs together, both sides of NU8, other byte rates, and
  a rule whose transparent floor is above the range of `Zatoshis`. For a ZIP 317
  rule the attaining count of section 15.1 is among them. The generator is not
  limited to the layouts of a wallet, or to calls that return an amount.
- The tests generate the closure states of the fixed context. The generated assignments
  include states that no network has today: Ironwood in the first stage of closure, a
  value pool in the second stage, and every value pool closed.
- "A stricter state admits less" (section 6.6). Take two assignments of closure states,
  the second at least as strict as the first. A candidate that passes rule V2 in a mode
  under the second assignment passes rule V2 in that mode under the first.
- `balance_in_mode` succeeds exactly when the candidate is admissible (section 3.1): the
  fee rule gives a mode fee, the sum of the input totals is within the range of
  `Zatoshis`, and rules V0 to V3 of section 6 hold. It reports the first failure in the
  order of section 6.7.
- Rule V1 admits every surplus of at least the value that `change_threshold` returns.
- The sum of the input totals equals `P` plus the fee and the change outputs that
  `balance_in_mode` returns. `P` is the payouts plus the ZIP 233 amount.

**Tests of the selector**

- **Soundness.** Every proposal passes the checks, and the builder accepts it.
- **No change output of value zero without a memo.** In a proposal for a request without a
  change memo, every change output has a positive value. A payment without a change memo
  whose inputs are worth exactly the payouts plus the mode fee has no change output.
- **Completeness.** On small wallets, a brute-force search over all subsets decides
  whether the hypothesis of the completeness statement holds. Whenever it holds, the
  selector returns a proposal. The test uses the real strategies and all three dust
  actions. The hypothesis includes the test of the range of the inputs. A separate test
  covers a wallet that fails that test: the selector returns the error.
- **No loss from a new note.** Take a wallet for which the hypothesis holds in some
  attempt. Add one eligible note in a source value pool of that attempt, so that the
  inputs still pass the test of the range. Then the selector still returns a proposal.
  A note in another value pool can change the attempts (section 10.1), and this test
  does not cover that case.
- **Limits before preferences.** Example, with the default limits: Sapling is in the first
  stage of closure, the account can receive change in Sapling alone, and a split policy
  wants three change outputs. The result of the search spends 298 Sapling notes and no other
  input for a transparent payment, and its surplus covers the least values of three outputs
  at the mode fee with three. With three change outputs the number that ZIP 218 bounds for
  the Sapling bundle is 301, above the limit of 300. With two change outputs it is 300. The
  proposal has two change outputs.
- **Reasons.** For each reason of section 10.8, a wallet for which the selector reports
  it, and a check of what the reason claims. For "change would be dust" with a shielded
  change mode with one output and a positive surplus: the recorded candidate is admissible
  when rule V1 is applied as under `AllowDustChange`. For "insufficient funds": the
  brute-force search finds no subset with a surplus of 0 or more.
- **The ZIP 233 amount.** A proposal with a ZIP 233 amount balances: the input totals equal
  the payouts, the amount, the change and the fee together.
- **The transaction version.** Every step of a proposal has version 7, with a ZIP 233
  amount and without one. A request for a target height before NU8 that passes the
  checks before the fifth precondition is the error of that precondition, with an
  amount and without one.
- **The sweep.** A proposal with a sweep passes the same checks as a proposal without one.
  The proposal has the outcome that section 10.6 keeps: in the first list of which some
  part meets the conditions, the longest such part. If no part of any list meets them,
  the proposal is the unswept proposal.
- **Free inputs.** A proposal with free inputs passes the same checks as the proposal
  without them. The two proposals have the same change mode, and the mode fee of the first
  is at most that of the second. The
  fee that the first pays is never higher, and with any free input it is its mode fee.
  The change of the first is worth more by the value of the free inputs and the fee
  saved. A free input can be
  in a value pool from which the proposal without free inputs spends no note.
- **Added notes in a ZIP 320 payment.** Free inputs and the notes of a sweep are in the
  first transaction. The second transaction is the same with them and without them.
- **The relay dust threshold.** No proposal has a transparent output below its relay
  dust threshold, under each of the three dust actions. A request with a transparent
  payout below the relay dust threshold of its output is an error.
- **Coinbase outputs.** A proposal that spends a coinbase output has no transparent
  output. A proposal can spend coinbase outputs together with other transparent outputs
  and with notes. Such a proposal can have shielded change and a ZIP 233 amount.
- **Free transparent inputs.** A proposal with free transparent inputs has the change
  mode and the mode fee of the proposal without them, pays no more than that proposal
  pays, and has no transparent output below its relay dust threshold. Each free
  transparent input is at the address of a transparent input of the proposal without
  them, so the two proposals spend from the same addresses. A proposal has none if the
  spend policy permits no transparent source, and none if the proposal without them
  has no transparent input. For one view of the wallet the result does not depend on the order in
  which a backend keeps or reads its outputs: section 15.7 fixes the order of each
  list down to the outpoint, so two backends with one view return the same lists. A
  test compares those lists. The order of two outputs of equal value can decide the
  proposal, because the selector applies the rule of the address to the list that
  storage returns (section 15.7).
- **The further attempts.** Take a request for which the conditions of section 10.1 hold for a value
  pool `X`. If some set of eligible notes of `X` alone, for the preferred lock class alone, is
  sufficient with change in `X` and within the limits, and no error ends the search, the selector
  returns a proposal without an input of the other lock class. If an attempt before the
  further attempt has a result, the proposal is the
  one of that attempt. The statement on the other lock class rests on three facts. The attempt of the
  result has the preferred lock class alone. The selector takes the free inputs from lists with the
  lock classes of that attempt alone. And the sweep plan is valid: every note of its lists has
  a lock class of that attempt (section 10.6).
- **The locks of a migration.** Under `Exclude`, no proposal spends a locked note. Under
  `PreferUnlocked`, a proposal spends an admitted locked note only if no attempt with the
  unlocked notes alone has a result (section 10.7).

**Tests of storage**

- The list of a `MostValuableFirst` query of a search (`min_value` 0, no `max_value`)
  holds a dust note only if it holds every eligible note of its value pool and of the
  lock classes of its query.
- Every returned note is in the qualifying set, and no qualifying note that precedes the
  last returned note is missing. The test uses trusted, untrusted and internal-scope
  notes at mixed depths, both lock classes, and spent notes.
- The remainder equals the count and the value of the qualifying notes that storage did
  not return. Its total value is absent exactly when that value is outside the range of
  `Zatoshis`.
- The answer to a query for both lock classes, list and remainder, is the answer that the
  function of section 9.2 gives for the answers to the two queries for one lock class
  each. The test has notes of equal value in both lock classes, and two cases in which
  the total value of the remainder is present for each lock class and absent for both:
  one in which the two total values together are outside the range of `Zatoshis`, and
  one in which they are within it and only the value of a note that the bound cuts off
  puts the total outside.
- For a value pool that the consensus rules have put in the second stage of closure,
  storage computes the root after the block before the stage started, and the witnesses
  to it (section 6.6). The cases: the target height is the
  height at which the stage starts; the target height is further above that block than
  the number of checkpoints that storage otherwise keeps; a block between the start of
  the stage and the anchor height of the request has an action of the value pool; no
  such block has one. For a value pool that only the caller puts in the second stage,
  storage computes the root at the anchor height of the request.

**A reference implementation.** An in-memory `InputSource` implements the contract of
section 9.2 directly. The selector tests run against it. The storage tests compare SQLite
with it.

## 13. Behaviour that the redesign keeps

- **ZIP 320.** The first transaction creates one ephemeral output, and the second
  transaction spends that output. Both steps go into the proposal, and the checks run on
  each step.
- **Routing to Ironwood.** A payment to an Orchard receiver goes to Ironwood. Rows D33
  and D34 of section 11 have what changes in the routing and in the version.
- **An exact payment with a change memo** has a change output of value zero, which carries
  the memo (section 6.2). Row D35 of section 11 has an exact payment without a change memo.
- **The oldest-first order of notes within a value pool** when both lock classes are
  used: the preferred lock class first (section 9.2). The order by value of this design
  has the preferred lock class first only among notes of equal value.

## 14. Open questions

What is not settled in this document is in two lists: the questions without a rule
(section 14.1), and the proposed rules (section 14.2). Two more lists follow: the
consequences of the rules that a reader should
know (section 14.3), and the points where the Lean model differs from this document
(section 14.4). Only known points are in the lists, and the lists can be incomplete.
The parts that have no design are in section 15.9, and the status of the claims is in
section 17.1.

### 14.1 Questions without a settled rule

- **The note-management policy and the change strategy** (section 8.7). The open question is
  whether the policy is a part of the change strategy or a value beside it, as in
  #3036.
- **The managed value pool** (section 8.7). #3036 takes the most recent value pool as the
  managed value pool, and that value pool can be closed. Section 8.7 has a proposed
  rule: the most recent open value pool in which the account can receive change.
- **"Change would be dust" with the surplus 0** (section 10.8, reason 1). Without a change
  memo, a shielded change mode with one output refuses the surplus 0 under every dust
  action. "No change output" also refuses the candidate if its surplus there is above `K`.
  If the layout with the change output is within the limits, and the search has no result
  and no error, the report can be reason 1 with the surplus 0, and no dust action makes
  this candidate pass in either of the two change modes. The report does not say that the
  causes are the fee of the change output and the bound `K`. An instance: an Orchard note
  of 95,000, a transparent payment of 40,000, a marginal fee of 11,000 and `K` = 20,000.
  Without a change output the fee is 33,000, and 22,000 is left. With an Ironwood change
  output the fee is 55,000, and nothing is left for the output. The open question is
  whether the report distinguishes this case.
- **The default of the work limit** (section 15.5). The implementation sets the default of
  `W` from a measurement, and no measurement exists. With the default limits, a `W` of
  31,011 refuses no request for notes alone. In the example of section 15.5, whose size
  estimate is partial, the work of a request with three value pools and one P2PKH class is
  2,728,879.
- **The released function for the post-quantum transfer** (section 15.6).
  `propose_move_to_pq_receiver` can stay, as a function that forms a send-max or a
  payment, or it can go. The implementer chooses.
- **A report for a missing change destination** (sections 10.8 and 15.4). The report "the
  surplus has no destination" says whether the list of the reported candidate has a change
  mode with a change output. Where the list has none, the report names no receiver that
  the account lacks. With a change memo, the report can be "insufficient funds" with the
  sum 0 where the cause is a missing change destination (section 14.3), and that report
  does not tell the case from a shortfall. The open question is whether to add these two
  diagnostics.

### 14.2 Proposed rules

Each entry below is a proposed rule. Where an entry has a fixed part, the fixed part is a
requirement of this design, and the proposed part is the rest. An entry names the alternative,
or what the rule costs.

**Section 6**

- **A payment with a memo at a transparent receiver** (section 6.1). A payment that has a
  memo, and that the routing places at a transparent receiver, makes the request an error.
  The selector makes this test after it has routed every payment and before the
  preconditions. Both the test and its place are open. The case is not rare: while Sapling
  is closing, a payment to a unified address with a Sapling receiver and a transparent
  receiver goes to the transparent receiver.
- **One error of the routing for one payment** (section 6.1). The routing returns the
  error of the first payment that it cannot route, in increasing order of the payment
  indices. A caller learns of a second such payment only from a later request.
- **The reasons in "no usable receiver"** (section 6.1). The reason is "closing" for a
  value pool in the first or the second stage of closure, and "not usable" otherwise. A
  value pool without an anchor and a value pool that the protocol has retired then have
  the same reason, although waiting helps only for the first. The alternative is an error
  that also has the closure state of each value pool.
- **The errors for a recipient and for the change of a shielding** (sections 6.1 and
  15.5). The recipient of a send-max and of a coinbase shielding gets the errors of the
  routing without a payment index. For a coinbase shielding, the routing reads the
  shielded receivers of the address alone. The errors of the first and the sixth
  precondition remain for the value pool of the change of a shielding.
- **A second run routes again** (section 6.1). If the two answers of storage about the
  anchors differ, the selector starts again from the request of the caller and routes
  every payment again. The second run can choose another receiver of an address than the
  first run, or return an error of the routing.
- **The place of three checks of a request** (section 6.1). The three checks are the relay
  dust threshold of a transparent payout, the request with no source left beside coinbase
  outputs, and the ephemeral receiver with another transparent receiver. The selector
  makes them in this order, after the seventh precondition and before the second. The
  place determines which error a request with several faults gets.
- **No split with a least value of 0** (section 6.5). A strategy lists a split only if
  each least value is at least 1. A policy whose least value for an output is 0 then gives
  no split, also under `AllowDustChange`.
- **The source of the bound `K`** (section 6.5). `K` is ten times the least fee of the
  standard ZIP 317 rule, whatever the fee rule of the strategy is. A strategy with a
  greater marginal fee, or with a fixed fee, has the same `K`.
- **Rule V2 with the whole surplus** (section 6.6). The selector tests rule V2 as if the
  whole surplus were change, also where the change output holds 0. Under `AddDustToFee`
  with a change memo, the selector therefore refuses some transactions that satisfy the
  consensus rules. The alternative is a test of the actual outputs, which makes rule V2
  depend on the dust action.

**Section 8**

- **The error for input totals out of range** (section 8.1). `balance_in_mode` returns
  `InputTotalOutOfRange`, a variant of its own, if the sum of the input totals is outside
  the range of `Zatoshis`. No candidate of the search gets this error, because the
  selector tests the range before the search (section 10.1). The variant remains visible
  to every caller of `balance_in_mode`.

**Section 9**

- **The answer of a query for both lock classes** (sections 9.2 and 10.6). Three details
  are proposals. For `OldestFirst`, the list for both lock classes is the first
  `max_notes` notes of this sequence: the notes of the preferred lock class, oldest first,
  and then the notes of the other lock class, oldest first. The list is not a merge by
  position. For `LeastValuableFirst`, the preferred lock class comes first among notes of
  equal value. The most-valuable list for both lock classes has dust notes only when both
  lock classes together have fewer eligible notes than the cap.

**Section 10**

- **The test of the range for the preferred lock class alone** (section 10.1). Under
  `PreferLocked` and `PreferUnlocked`, the selector tests the range for the notes of the
  preferred lock class alone, and also for both lock classes. Under `Exclude` there is one
  test. If storage keeps the contract of section 9.2, the first test cannot fail where the
  second passes. The alternative is the test for both lock classes alone.
- **No search for a candidate that pays exactly for a change output** (section 10.4). In
  an attempt with several source value pools and without a change memo, the selector makes
  no search for a member of a family whose inputs pay exactly for the change output of the
  successor. Such a member satisfies rule V1 of "no change output" if its surplus there is
  at most `K` and the auxiliary fee is available. The selector can miss it, and the
  request can then fail. The alternative is one more binary search in each family.
- **A split whose fee has an error** (section 10.6). If the fee rule returns an error for
  a split, the selector goes on to the next change mode of the list. The alternative is to
  return the error. A search without an error could then end without a proposal.
- **A strategy that breaks law S4** (section 10.6). The list with the split plan can have
  no change mode that passes for the candidate of the result, or the choice can end with
  an error. The unswept proposal then keeps the change mode and the balance of the result,
  and the selector returns no error. The caller does not learn that the strategy breaks
  the law.
- **A free note in a value pool that is not a source** (section 10.6). The selector asks
  the strategy for the change modes of the larger set of sources, and keeps the note only
  if that list has the change mode of the unswept proposal.
- **A bundle that only the padding requires** (section 10.6). Such a bundle does not make
  its value pool one from which the selector takes free inputs. A dust note there stays
  unspent, also where its spend would take the place of a dummy spend at no fee.
- **The order of the transparent classes for free inputs** (section 10.6). The legacy
  classes come before the post-quantum classes. Within a kind, the class with the smaller
  input size comes first, and of two classes of one size, the class of the outputs that
  are not coinbase outputs. The order determines which free inputs a transaction has when
  there is no room for all of them (section 14.3).
- **How the selector adds free transparent inputs** (section 10.6). The selector makes one
  pass over the transparent classes, after the value pools, and tries no class twice. For
  each new candidate it computes the layout and the mode fee again, tests that the new
  transaction pays at most the fee that the unswept proposal pays, and takes the list of
  change modes again. It puts the free inputs after the fixed set. One pass does not
  promise the greatest change.
- **A sweep plan takes the place of the free inputs** (section 10.6). If the selector asks
  the policy for a sweep (section 10.6), and the policy has a sweep plan for the result,
  the selector adds no free input, also when the plan admits no note or the selector keeps
  no outcome of the sweep. The alternative is to add free inputs when nothing is swept.
- **A sweep needs a change output** (section 10.6). The selector keeps an outcome of a
  sweep only if its change mode has a change output. Without this condition, a transaction
  could pay the value of the swept notes as fee.

**Section 11**


- **The actions of a bundle that only the padding requires** (row D32 of section 11;
  section 6.3). Such a bundle has the minimum of its padding, and at least one action, in
  the fee, in the limits, in the size estimate and in every build path. The transaction
  pays for these actions.
- **No request names a transaction version** (row D34 of section 11; section 15.4). That
  every transaction has version 7 is the fixed part. The proposed part has two points: a request
  can name no version, and a request for a target height at which version 7 is not valid is an
  error.

**Section 15.1**

- **The mode of a transaction with transparent inputs** (section 15.1). The mode is the
  set of source classes together with the change mode, and not the set of source value
  pools together with the change mode. A difference in the kind, the input size or the
  coinbase status of the transparent inputs changes the mode if it changes the set of
  source classes.
- **An output at an ephemeral receiver under `Everything`** (section 15.1). A request with
  `Everything` that names all receivers of the account fails with the first reason of
  section 15.5 if storage reports an output at an ephemeral receiver that is worth more
  than the floor of its class, in a class that the spend policy permits. Section 15.1 says
  which outputs storage reports. The rule for a send-max is the fixed part. The proposed part is
  the same rule for the other requests.
- **The value of the byte budget** (section 15.1). The selector uses the lesser of the
  configured byte budget and the size bound that it applies. A greater configured budget
  has no effect, and the selector does not report that.
- **The size estimate of a transparent output** (section 15.1). The estimate counts each
  transparent output with its serialized size, so a payment and a transparent change
  output of one size count alike. The check of a proposal uses the same estimate. The
  released estimate depends on the role of the output, and it is 8 bytes greater for a
  payment of 34 bytes.
- **The place of the byte budget among the limits** (section 15.1). The byte budget comes
  after the action limits and the size bound. If the reported candidate passes the action
  limits and breaks both the size bound and the byte budget, the selector reports the size
  bound.
- **The cap of a transparent input class** (section 15.1). The cap is the lesser of the
  byte budget and the size bound, each divided by the size of the class and rounded down.
  The cap takes no account of the other parts of a transaction, so a list can hold more
  outputs than any transaction can spend.

**Section 15.3**

- **The bound `K` on the whole surplus** (section 15.3). Rule V1 of "no change output"
  admits a positive surplus only if the whole surplus is at most `K`. The check of a
  proposal in section 8.5 has the same bound. With a policy dust threshold above `K`, both
  "no change output" and its shielded successor can refuse a candidate. An instance under
  `AddDustToFee`: `T` = 50,000, `K` = 20,000, a mode fee of 2,000 without a change output
  and of 4,000 with one. A surplus of 21,000 is above `K`, and the successor refuses the
  19,000 that its output would hold. The alternative is a bound on the value that the
  change output would hold, and a check in section 8.5 that allows for the fee of one
  change output.
- **"No change output" without a successor** (section 15.3). This change mode then admits
  only the surplus 0. A surplus of 1 fails, also under `AddDustToFee`. The alternative is
  to let the transaction pay a small surplus as fee.
- **An unavailable auxiliary fee** (section 15.3). If the fee rule returns an error for
  the auxiliary fee, rule V1 refuses a positive surplus, and the error does not end the
  search. The alternative is to return the error.
- **Only the successor counts** (section 15.3). The strategy tests a surplus against the
  change output of the successor alone. A later change mode of the list can have a lower
  mode fee, and could return a value that the transaction then pays as fee. A list can
  have two change modes with a change output if the account can receive change in two open
  value pools. It can also have two if the account can receive change in no open value
  pool, and the transaction spends notes of two value pools in the first stage of closure
  in which the account can receive change.
- **The kind of a transparent change output** (section 15.3). Beside a post-quantum input,
  a transparent change output is a post-quantum output. An account without a post-quantum
  change receiver then has no transparent change output for that transaction, also if it
  has a P2PKH change receiver.
- **A transparent change output of unknown input size** (section 15.3). A strategy lists
  no transparent change mode if the wallet does not know the size of an input that spends
  the change output. The list can then be "no change output" alone, which admits an exact
  payment only.
- **The transparent part of a transaction with a sweep** (section 15.3). The selector
  keeps an outcome of a sweep only if the transparent part of its layout is that of the
  unswept proposal. A sweep can therefore not add a transparent change output.
- **Free inputs under `RequireTransparentChange`** (section 15.3). That a request under
  this policy has no sweep is the fixed part. The proposed part is that such a request gets free
  inputs. The value of a free dust note then goes into the transparent change output,
  where it is public.
- **The name `TransparentChangeAllowed`** (section 15.3). The released name stays, and its
  meaning changes. The compiler reports nothing to a caller of the released value, so only
  the release notes tell that caller. The alternative is a new name.

**Section 15.4**

- **No attempt without a crossing beside transparent inputs** (section 15.4). With a
  non-empty set of transparent inputs, the selector leaves out the attempt without a
  crossing, because a transaction that spends a transparent output and pays into a value
  pool crosses.
- **The order of transparent outputs of equal value** (section 15.4). Of two outputs of
  one kind and of equal value, the output of the class with the smaller input size comes
  first. Of two classes of one kind and size, the class of the outputs that are not
  coinbase outputs comes first. Within a class, the outputs have the order of the list of
  storage (section 15.7). The order determines which of two such outputs a payment spends.
- **Zero in the report of "insufficient funds"** (section 15.4). If a search fails without
  an error and without a record, and no group has an all-notes call, the report is
  "insufficient funds" with zero as the sum. That zero does not say what the wallet holds.
  The alternative is an amount that can be absent.
- **The fourth precondition and the caps of transparent classes** (section 15.4). The
  selector reads no cap of a transparent class for this precondition, and none for the
  value `required` of a report without an all-notes call. With a byte budget below the
  size of a P2PKH input, P2PKH sources alone, and a strategy that lists a change mode for
  them, a request can pass the precondition. The search then has no attempt, and the
  report can have the `required` of a transaction that the byte budget excludes. With the
  alternative, the selector reads the caps, and it needs the input sizes before it reads
  storage.

**Section 15.5**

- **The change of a shielding in a closed value pool** (section 15.5). A request whose
  residual output is in a value pool in the first or the second stage of closure is an
  error. The rule for a send-max is the fixed part. The proposed part is that the rule also
  covers the change of a shielding, also in a value pool that the caller names.
- **The reasons of a failed request with `MaxSpendable`** (section 15.5). The entry is
  about a request that passes its checks and the test of the range, and that neither the
  work limit nor an error of the fee rule ends. If no choice is within the limits, the
  selector reports the first that applies of "insufficient funds", the bound of the path,
  and "limit exceeded". If a choice is within the limits and none is admissible, the
  selector reports the value that is missing, also where a larger selection would cover
  the payouts and break a limit. The reasons and their order are open.
- **Which inputs count for `Everything`** (section 15.5). The reports of inputs that do
  not qualify count unconfirmed inputs, immature coinbase outputs and inputs that another
  owner has locked. One reported input that does not qualify, and that is worth more than
  the floor of its class, makes the request fail. The proposed part is that an input counts
  whatever its confirmations, its maturity and its lock. The fixed part is about the report of
  the outputs at ephemeral receivers: an output of that report counts whatever its
  confirmations and its maturity are.
- **Free inputs of an all-funds request** (section 15.5). That the selector adds free
  inputs to the proposal of an all-funds request, and that their value goes to the
  residual output, is the fixed part. The proposed part is that the selector takes free inputs only
  from the classes that the request names. The rule for `Everything` compares each input
  with the floor of its class, so an uneconomic input that the selector does not add does
  not make the request fail. A proposal with `Everything` can therefore leave uneconomic
  inputs in the wallet without a report.
- **No sweep in an all-funds request** (section 15.5). An all-funds request has no sweep,
  also when the note-management policy has a sweep plan. A shielding gets a split plan of
  the policy where one applies.

**Section 15.7**

- **The query for free transparent inputs** (section 15.7). The list of a class holds
  uneconomic outputs at every address, up to the cap of the class. An uneconomic output at
  another address can therefore take the place of an output that could be a free input. Of
  two uneconomic outputs of equal value and of one lock class, the list can hold only the
  one whose outpoint comes first. The alternative is a query that names the addresses.

### 14.3 Consequences of the rules that a reader should know

- **A report that does not name a missing change receiver** (sections 8.4 and 10.8). If
  the account can receive no change for a transaction, and the caller gave no change memo,
  the list is "no change output" alone. If a search then ends without a result and without
  an error, with no first record and with a second record from an attempt with that list,
  the report is "the surplus has no destination". The report says that the list has no
  change mode with a change output. It does not say which receiver the account lacks.
- **A payment in "no change output" gets no free input** (section 10.6). A payment with
  "no change output" has no output that could take the value of a free input. Its dust
  notes stay unspent, also where their spends would cost no fee.
- **A larger input that would cost no fee is not added** (sections 3.1 and 10.6). Only an
  uneconomic input is a free input. An instance: a marginal fee of 1,000, five grace
  actions, P2PKH outputs of 40,000, 5,000 and 500 at one address, a transparent payment of
  20,000 and P2PKH change. The fee is 5,000 with one, two or three inputs. The proposal
  spends 40,000 and 500, and not 5,000.
- **The order of the classes can give less change than another choice** (section 10.6). An
  instance: the standard byte rates, a marginal fee of 1,000, six grace actions, an
  Ironwood payment of 20,000 with Ironwood change, and two fixed legacy inputs of 15,000
  with 151 and 179 bytes. At the address of the first is an uneconomic output of 400, and
  at the address of the second one of 600. Either costs no fee, and both together raise
  the fee by 1,000. The selector adds the 400, whose class comes first, for change of
  4,400. The 600 alone would give 4,600.
- **A surplus is reported where the released code reports insufficient funds** (section
  10.8, reason 5). The inputs of a payment can be worth more than the payouts and the fee
  without a change output, and less than the payouts and the fee with one. Under `Reject`
  and `AllowDustChange`, "no change output" refuses such a surplus. The report can then be
  "the surplus has no destination", with that surplus. The released strategy returns
  `InsufficientFunds`.
- **Legacy outputs are spent although notes alone would pay** (section 15.4). If no set of
  legacy outputs of a group pays alone, every later candidate of the group spends the
  whole last legacy set, apart from those of a further attempt, which comes last (section
  10.1). That is so also when the notes alone would pay. A transaction that
  spends the last legacy set shows the values and the addresses of the legacy outputs that it
  spends.
- **A second source class can rule out the shielded change** (sections 6.6, 8.4, 10.1 and
  15.4). Take an account that can receive change in no open value pool, and a transaction whose
  change goes to a source value pool `X` in the first stage of closure. Beside another source
  class, rule V2 has form 3 at `X`: the input totals of the other classes must sum to less
  than `E_X`. A greater input of another class can break that condition. In each group of lock
  classes for which the first three conditions of section 10.1 hold for `X`, the selector also makes
  an attempt with the notes of `X` alone, an ordinary attempt or a further attempt. That
  attempt helps only if the notes of `X` alone pay, within the limits.
  Otherwise the request can fail although the inputs together are worth more than the payouts and
  the fee. An instance: `ShieldChange`,
  no change memo, no ZIP 233 amount, a shielded change receiver in Sapling alone, Sapling in the
  first stage of closure, a fixed fee of 1,000 and a transparent payment of 20,000. The
  wallet has a Sapling note of 5,000 and a P2PKH output of 30,000, both unlocked, and no
  other spendable input. The spend policy permits both. The cap of Sapling is at least 1,
  the byte budget has room for the P2PKH input, no layout of the instance breaks a limit,
  and the policy dust threshold is at most 9,000. The P2PKH output alone leaves 9,000, and its
  list has no change output. The note and the P2PKH output together leave 14,000. Change of
  14,000 in Sapling is worth more than the Sapling note, and the candidate fails rule V2. The
  Sapling note alone is 16,000 short. The report is "the surplus has no
  destination", with the surplus 9,000. Under
  `TransparentChangeAllowed` and with a P2PKH change receiver, the request has a proposal
  with P2PKH change of 9,000.

  With a Sapling note of 50,000 in the place of the note of 5,000, the request under `ShieldChange`
  has a proposal. The two inputs together leave 59,000, which fails rule V2 as Sapling change. The
  further attempt spends the note alone, with Sapling change of 29,000.
- **"Insufficient funds" with the sum 0 for a wallet that has funds** (section 15.4). With
  a change memo, the strategy can list no change mode for the last set of transparent
  inputs and its attempts, although it lists one for another potential source set. If the
  search then fails without an error and without a record, and no group has an all-notes
  call, the report has the sum 0, whatever the outputs are worth, and does not say that a
  change destination is missing.
- **Coinbase outputs that the selector leaves out of a payment** (section 15.4). A request
  with a transparent payout, or under `RequireTransparentChange`, has no coinbase class as
  a source. If its spend policy also permits a value pool, the account holds coinbase
  outputs alone, and the request passes its checks, the report is "insufficient funds"
  with the sum 0. The report does not name the coinbase outputs. A send-max with
  `Everything` to a transparent recipient does report such outputs of a permitted class,
  when one of them is worth more than the floor of its class (section 15.5).

### 14.4 Where the Lean model differs from this document

- **The value pools of the change for an attempt without a crossing** (section 8.4). The
  first rule of section 8.4 is for an open value pool, because the value pool of the payments
  is open. The model defines the value pools of the shielded change for this kind of attempt
  (`paymentPool`) for a closed value pool too (`ChangeStrategy.changePools`). If a request
  passes its checks, the source value pool of this attempt is open, and the strategy of the
  model (`ChangeStrategy`) gives the value pools of section 8.4. The theorems about a fixed
  context are also about lists that no such strategy gives.
- **The forms in a proposal** (sections 6.6 and 8.5). A proposal of the model (`Proposal`) has an
  attempt, the notes, a change mode and a balance. It states no form of a bundle. The layout
  function of the model takes the closure states and the paddings of the fixed context
  (`BundleLayout.ofCounts`), from which the selector of this document puts the forms together. The
  model has no check of a decoded proposal.
- **A Sapling bundle of a value pool that is not active** (sections 6.3 and 6.6). The layout
  function of the model is defined for a transaction with Sapling spends or real Sapling outputs
  while Sapling is not active. It pads the outputs of such a bundle to two
  (`BundleStyle.padsOutputs`), and the cap of the model from the action limit is then that limit
  minus 2 (`Limits.bundleCap`). In this document the transaction has no such bundle. No candidate
  for which rule V2 holds has a spend or a real output in a value pool that is not active, in the
  model and in this document (`Closure.Rule`). So the difference changes no candidate that the
  rules admit.
- **Two input sizes for each kind of transparent output** (section 15.1). The model has at
  most two input sizes for legacy outputs and two for post-quantum outputs. The class of a
  transparent change output takes one of the two, also when the wallet has no output of
  that class. This document has no such bound. A request with three input sizes of one
  kind is outside the model.
- **The claim for one legacy class** (section 15.4, "Sizes"). This document claims that
  the selector finds a result whenever some set of the eligible legacy outputs is
  sufficient in a lower-bound mode and within the limits, if all of them are in one input
  class and the conditions of section 7 hold. The model has no proof of this claim
  (section 19).

## 15. Transparent inputs, shielding, send-max and the post-quantum transfer

The statements of this section about the released code are for commit `d43baaf3fb`.
They were read in that code and were not run.

In this document a **legacy output** is always a transparent output: one that pays a
P2PKH or P2SH address (`TransparentReceiver::Legacy`). A **post-quantum output** is a
transparent output that pays a post-quantum P2SH receiver of ZIP 273
(`TransparentReceiver::PqP2sh`). The released code also uses "legacy" for the Orchard
value pool (`input_selection.rs:628`). This document does not.

### 15.1 Input classes

Sections 6 to 10 describe a source as a value pool. This section generalizes a source to
an **input class**. An input class is a set of inputs. The layout of a transaction
depends on its inputs only through the number of inputs in each input class. The input
classes are:

- the notes of one value pool;
- the legacy outputs with one serialized input size and one coinbase status;
- the post-quantum outputs with one serialized input size and one coinbase status.

The notes of one value pool are one class: the layout depends on how many notes of the
value pool the transaction spends, and not on which notes.

A **source class** of a transaction is an input class from which the transaction spends
at least one input. For a candidate, the source classes are the input classes with a
positive spend count. The source value pools of section 3.1 are the value pools whose
notes are a source class.

The **coinbase status** of a transparent output says whether a coinbase transaction
created the output. Take two outputs of one kind and one size, at one transaction
version. As inputs, they add the same number of bytes and of logical actions to a
transaction, whatever their coinbase status. The coinbase status is part of the input
class all the same: a consensus rule depends on it (section 15.4), and the change modes
that the strategy lists can depend on it (section 15.3). Two such outputs with different
coinbase statuses are therefore in two classes, and each class has its own spend count.

The serialized size of a transparent input depends on the transaction version. Every
transaction that the selector proposes has version 7 (section 15.4), so each output of known, positive input size has one class, with its
size at version 7. All outputs
of one kind, one size and one coinbase status are in one class, so two outputs of the
same kind, size and status never count as inputs of two classes. An account usually has
one size of legacy input and at most one size of post-quantum input. Each size has one
class for the coinbase outputs and one for the other outputs. The coinbase status of a
class is the status that storage has: an output of unknown coinbase status is in the
class of the outputs that are not coinbase outputs (section 15.4).

The size of a class is the size that the fee rule receives for its inputs
(`InputView::serialized_size`, `zcash_primitives/src/transaction/fees/transparent.rs`).
For a P2PKH input it is the standard size of the version, whatever the input measures:
150 bytes up to version 6, and 151 bytes in version 7. For another legacy input it is
the size that the wallet recorded, plus the sighash information of a version 7 input.
For a post-quantum input it is the recorded size.

**An output of unknown size is not spendable.** The wallet knows the input size of a
transparent output exactly when it can build the input that spends the output:

- A P2PKH output has the standard size.
- For a P2SH output, storage computes the size from the redeem script
  (`p2sh_input_serialized_len`, `zcash_primitives/src/transaction/fees/transparent.rs`;
  `with_transparent_input_size`, `zcash_client_sqlite/src/wallet/transparent.rs`). The
  size is unknown when the wallet does not know the redeem script, or when the redeem
  script is not of a kind that the library can spend, which today is a multisignature
  script only.
- For a post-quantum output, the wallet sets the size when it has the spending key of
  the receiver (`WalletTransparentOutput::with_pq_spending_key`,
  `zcash_client_backend/src/wallet.rs`).

So an output of unknown size is an output that the wallet cannot spend. It is not a
spendable output: storage returns it in no list (section 15.7), it is in no input
class, and no kind of request sees it, also not a request with `Everything`. The
released code returns such an output among the spendable outputs, and the ZIP 317 rule
then returns an error for a transaction that spends one
(`FeeError::UnknownInputSizes`), which fails the request. The fixed rule of
`fees/fixed.rs` does not read the sizes. The released code uses the largest legacy size
of the version for such an input in its estimate of the transaction size and where it
filters inputs by their bytes (`estimated_transparent_input_bytes`, `proposal.rs`).

**Outputs at one address.** The **address** of a transparent output is the receiver
that the output pays: a legacy address or a post-quantum receiver
(`WalletTransparentOutput::recipient`, `zcash_client_backend/src/wallet.rs`). Two
spendable outputs at one address have the same kind and the same input size. The
address is of one kind. A P2PKH input has the standard size. For another legacy input,
the size that the wallet recorded is the size that storage computes from the redeem
script of the address, so every output at the address has it. The wallet sets the size
of a post-quantum input from the spending key of the receiver. These are the sizes at
one transaction version (above). Two outputs at one address
can differ in their coinbase status and in their lock class, so they can be in two
input classes, which then differ in the coinbase status alone. Storage must make sure
of the fact: it returns one address for a receiver in every list, for both coinbase
statuses and both lock classes, and one input size for all outputs at an address. The
type of an output does not hold the fact, because a caller can set the input size of
one output (`WalletTransparentOutput::with_known_input_size`). Section 10.6 uses the
address in its rule for free transparent inputs.

With "input class" in the place of "value pool", these parts of the model carry over:

- **Spend counts and input totals** have one entry for each input class. Some
  statements of sections 6 to 10 are about every entry of such a vector: a comparison
  of two vectors entry by entry, a sum over the entries, or a property of every entry.
  Each of them is then about every input class. Examples are the agreement of spend
  counts and input totals (section 6.7), the surplus and the test of the range
  (section 6.4), and property B2. Other statements relate an entry to a property of a
  value pool: a closure state, the payments in the value pool, a bundle, the usable
  value pools, a cap. Each of them stays a statement about value pools, and its entry is
  the entry of the notes of that value pool.
- **The counts of a search.** The oldest-first candidate and the most-valuable candidate
  of section 3.1 are defined for counts of notes, one for each value pool. In the search
  of section 10 the selector varies the notes only: for a payment, it fixes a set of
  transparent inputs before it searches the notes (step 2 of section 15.4). The spend
  counts of such a candidate are those counts at the notes of each value pool, together
  with the counts of the fixed transparent inputs at their classes. The selector varies
  transparent inputs in three other places: among the fixed sets of section 15.4, among
  the free transparent inputs of section 10.6, and in the selection of an all-funds
  request (section 15.5).
- **The layout** is a function of the fixed context, the mode and the spend counts
  (property B1). The layout holds the number of transparent inputs of each class. The fee
  rule needs the size and the kind of each transparent input, so the total size alone
  would not be enough.
- **The floor** is a value of each input class: the greatest amount by which one more
  input of the class can raise the mode fee, in a mode in which the class is already a
  source. The fee rule states the floor of each class, and the change strategy asks
  the rule for it. For an
  input of known size under a ZIP 317 rule, `standalone_transparent_input_fee`
  (`fees/common.rs:1078`) computes that number today when it returns a value. It can
  fail where the floor exists: it prices the input above the grace actions, and that
  intermediate fee can leave the range. For a note the floor is
  the floor of section 3.1: the greatest increase of the fee for one more logical action. An eligible input is worth more than the floor of its
  class. An input worth more than 0 and no more than the floor of its class is
  uneconomic. The search never selects an uneconomic input. The selector can add one as
  a free input (section 10.6).
- **Property B2, laws S1 to S3, and the dominance lemma.** The lemma compares vectors of
  input totals entry by entry, with one entry for each input class. Law S2 and the lemma
  need input totals that sum within the range of `Zatoshis`. The test of section 10.1
  covers the eligible inputs of every input class that the request can draw on, also in
  an all-funds request.
- **Law S2 and the lower-bound modes.** A search varies the inputs of some classes and
  fixes the inputs of the others. Law S2 compares two candidates with the same spend
  counts. Their input totals are equal at each fixed class, and those of the second are
  at least as great at each class that the search varies. A mode is a lower-bound mode
  for a search unless one of these holds:
  - the mode has no change output (section 15.3);
  - the change goes to a value pool `Y` in the first stage of closure, and the search
    varies a source class other than the notes of `Y`.

  For the search of the notes with a fixed set `X` (section 15.4), the second case is
  the case of another source value pool, as in section 6.8. If the change goes to a
  value pool `Y` in the first stage of closure, a fixed transparent source class still
  puts rule V2 in form 3. Its input total is a constant on the left side of the
  inequality: the two candidates of law S2 have the same sum of the input totals other
  than that of `Y`, and for one more eligible note in `Y` the right side does not fall
  (law S1). The restriction to the classes that the search varies is necessary.
  An instance: one note worth 10,000 in a value pool `Y` in
  the first stage of closure, the change in `Y`, one transparent input worth 4,000, one
  payment of 4,000 outside `Y`, and a fee of 1,000. Then `E_Y` is 5,000, and rule V2
  holds, with a change of 9,000. With a transparent input of the same class worth 5,000
  in the place of the first, the spend counts are the same and no input total is less,
  and rule V2 fails: the change would be 10,000, which is not less than the input total
  of `Y`.
- **Rule V2.** The value that enters the transaction is the sum of the input totals of
  every input class, so the balance equation behind forms 2 and 3 (section 6.6) has the
  entries of the transparent classes too. Form 2 applies when the notes of `X` are the
  only source class. In form 3, a transparent input class is another source: its input
  total counts toward the sum that must be less than `E_X`. A candidate with a
  transparent source class and the change in a value pool `X` in the first stage of
  closure is therefore in form 3, never in form 2.
- **The mode.** With transparent inputs, the sources of a mode are source classes: the
  mode is the set of source classes together with the change mode. The strategy lists
  change modes by the source classes (section 15.3). The
  row "Mode" of section 3.1 states the case without transparent inputs.

Law S3 is about a class that is already a source. The first note of a value pool can
add a whole bundle to the layout, and can cost more than the floor. The transparent part
has no padding, so the bound below holds for the first input of a transparent class too.

A post-quantum input needs transaction version 7.

**The logical actions of the transparent part.** The ZIP 317 rule of this repository
counts the transparent part as follows (`FeeRule::fee_required`,
`zcash_primitives/src/transaction/fees/zip317.rs:342`, read at commit `7b21cca6f2`).
Write `T` for the total size of the legacy inputs in bytes, `P` for the total size of
the post-quantum inputs, and `O` for the total size of the transparent outputs. The
sizes of the inputs are the sizes of their classes, as above. The size of a legacy
output is the size of its value and its serialized script; a post-quantum output has
one fixed size. An ephemeral input of ZIP 320 counts with the standard P2PKH input size,
and an ephemeral output with 34 bytes.

At one target height the rule has five numbers. Four are parameters of the rule:

- the marginal fee;
- the number of grace actions;
- `D`, the number of legacy input bytes for one logical action
  (`legacy_input_bytes_per_action`);
- `U`, the number of output bytes for one logical action (`p2pkh_standard_output_size`).

The fifth is the weight `w` below. `FeeRule::non_standard` refuses a `D` or a `U` of 0,
so both are positive.

For the standard rule, `D` is 160 from NU8 (`REVISION_3_INPUT_BYTES_PER_ACTION`) and 150
before, and `U` is 34 (`P2PKH_STANDARD_OUTPUT_SIZE`). A rule from `FeeRule::non_standard`
has its own `D` and `U`, which do not depend on the height. The rule also has a weight
`w`, which depends on the target height alone and not on the transaction version: `w`
is 5 from NU8 and 1 before (`PQ_INPUT_BYTES_PER_LEGACY_INPUT_BYTE`).

- **Input actions.** The input actions are `ceil((w T + P) / (w D))`. From NU8, five
  post-quantum bytes count as one legacy byte. Before NU8 the two kinds count alike:
  `ceil((T + P) / D)`. The rule rounds once, after it has added the two kinds.
- **Output actions.** The output actions are `ceil(O / U)`.
- **The sum.** The transparent part adds the greater of the input actions and the output
  actions to the logical actions of the shielded bundles (section 17.3). The fee is the
  marginal fee times the logical actions, or times the grace actions if the grace
  actions are more.
- **An input of unknown size.** The rule returns an error for it
  (`FeeError::UnknownInputSizes`). No input class holds such an output, as above.

The rule of the released code computes in bounded integers and returns an error when a
sum or the fee leaves their range. Section 6.4 treats the fee as a natural number before
any test of the range, and the same holds here.

So the rule needs the number of inputs of each class, with the size and the kind of the
class, and the size of each transparent output. The layout holds them.

This ZIP 317 rule with fixed parameters is not the fixed rule of `fees/fixed.rs`, whose
fee is one constant.

**The floor of a transparent class** follows from the input actions. Write `H` for
`w D`, and `N` for `w T + P`. One more input of a class with the size `s` adds `a` to
`N`, where `a` is `w s` for a legacy class and `s` for a post-quantum class. The input
actions then rise by at most `ceil(a / H)`:

    ceil((N + a) / H) - ceil(N / H) <= ceil(a / H)

For a legacy class the bound is `ceil(s / D)`, before NU8 and from NU8, because `w` is
at least 1. For a post-quantum class it is `ceil(s / (5 D))` from NU8, and `ceil(s / D)`
before. The bound also holds for `N = 0`, the first transparent input.

The fee rises by at most the marginal fee times that bound, in a comparison that keeps
the transparent outputs and the shielded bundles as they are: the greater of the input
actions and the fixed output actions rises by no more than the input actions do, the
shielded logical actions are a fixed summand, and the grace actions can only hide a
rise. If the first input of a class makes the strategy list another change mode, or
another kind of change, the two fees are not fees of one mode, and law S3 does not
compare them.

For a ZIP 317 rule, the floor of a transparent class is therefore the marginal fee times
`ceil(a / H)`. Over all spend counts the bound is attained. Take inputs of that class
alone, with a positive size. Let their number be a multiple of `H`, so that `N` is a
multiple of `H`, and let it be large enough that the input actions are more than the
output actions, and that the logical actions are more than the grace actions. One more
input then adds exactly `ceil(a / H)`. For a class of size 0 the bound is 0, and every
count attains it. The bound need not be attained among the candidates of a wallet, which
the limits and the eligible inputs restrict. Examples for the standard rule from NU8: a
P2PKH input of version 7 (151 bytes, `V7_P2PKH_STANDARD_INPUT_SIZE`) has a floor of one
marginal fee, and a post-quantum input of 7,903 bytes has a floor of ten. Before NU8
the same post-quantum input had 53 input actions. From NU8, with one or two P2PKH inputs
of version 7, no shielded action and one standard output, the fee is two marginal fees
for both counts, so the second input costs nothing; the third input costs one marginal
fee.
For the fixed rule of `fees/fixed.rs` the floor of every class is 0.

**Outputs at an ephemeral receiver.** The released code refuses a transaction that spends
an output at an ephemeral receiver together with an output at another receiver, or with
a note (`check_ephemeral_input_linkability`, `input_selection.rs:3943`). It makes that
test in shielding and in the post-quantum transfer (`input_selection.rs:3879`,
`pq_transfer.rs:789`), and not in an ordinary payment (row T11 of section 15.8). The
released code makes the test on the inputs that it selected. This design keeps the rule
in this form: a request that names an ephemeral receiver spends from that receiver
alone. The rule has two parts.

- *The other receivers.* A request that names an ephemeral receiver and also names
  another transparent receiver, or a second ephemeral receiver, is an error of the
  request: the caller named both. The selector makes this check on what the request
  names, before it reads the lists of storage. Whether a named receiver is an
  ephemeral receiver is the wallet's own record of its addresses. The selector counts
  the transparent receivers that the request names, each receiver once.
- *The value pools.* No value pool is a source of a request that names an ephemeral
  receiver, whatever the spend policy permits. A spend policy that permits a value pool
  is no error: a permission is no instruction to spend. The selector reads such a
  request as the same request with a spend policy that permits no value pool. So the
  selector makes no query for the notes of a value pool and forms no attempt with
  one, it adds no note as a free input, and no report of section 15.5 counts a note.
  Storage need not compute the report of the notes in value pools that are not usable
  for such a request. The selector can still need the answer about the anchor of a
  value pool (section 6.1): for the routing, for shielded change, and for a bundle
  that the padding requires. The rule is about the sources: the request can still have a payment in a
  value pool, and shielded change. A permitted value pool does not count in the check
  for coinbase sources either (section 15.4). When the checks of the request pass, and
  the search ends without a result and without an error, the report is a reason of
  section 10.8 or of section 15.5. Its numbers about inputs are those of the outputs
  at the receiver: no note is in them. The report does not say that the selector
  left the value pools out.

The ephemeral output of a ZIP 320 payment is a payout and names no receiver as a
source. A request that names all
receivers of the account does not name the ephemeral receivers:
it goes on without an output at an ephemeral receiver, and the wallet spends
such an output in a request that names that receiver alone. A request with
`Everything` that names all receivers is an error when the wallet holds a spendable
output at an ephemeral receiver, of a class that the spend policy permits, that is
worth more than the floor of its class: the
caller asked for every input, and the wallet cannot put this output into the same
transaction (section 15.5). An output worth exactly the floor is no cause of the error.
Storage reports such outputs apart from its lists (section 15.7). Storage treats an output
at an ephemeral receiver as spendable when the transaction that created it has no input
of the wallet, or when storage has seen the output unspent at a height above the
expiry height of that transaction (`excluding_wallet_internal_ephemeral_outputs`,
`zcash_client_sqlite/src/wallet/transparent.rs`). In the released query this
condition stands beside the tests of the confirmations and of the coinbase maturity,
and does not replace them.

**A third limit.** The transparent inputs of a transaction have a byte budget `B`: the
sizes of the transparent inputs of a transaction sum to at most `B`. The size of an
input is the size of its class, without the weight of the fee rule. The budget is one of
the configured limits of section 6.3. The consensus rules have no value for it. Write
`M` for the size bound that the selector applies. The selector uses
`B = min(configured byte budget, M)` everywhere: in the queries of storage, when it
forms sets of transparent inputs, and when it tests a layout. The released formula gives
a budget of at most the size bound, and a greater budget could never be filled.

The released code computes the budget as the lesser of two numbers
(`transparent_input_bytes`, `input_selection.rs:1048`): a share of a block, 10 percent
of `MAX_BLOCK_BYTES` by default (`with_shielding_block_space_percent`), and an allowance
(`shielding_input_allowance`, `proposal.rs`). The allowance is the size bound `M` less
`H`, or 0 if `H` is more, where `H` is the largest estimate of the frame and the two
outputs of a shielding transaction over the value pools and the transaction versions.
The budget is therefore at most `M`. It can be more than the bytes that the size bound
leaves for transparent inputs in a transaction whose other parts are larger than `H`: a
candidate can be within the byte budget and break the size bound.

The released code does not apply one test of the bytes. Its paths differ:

- An ordinary transfer gathers legacy inputs by asking storage for at most `K` of them,
  where `K` is the budget divided by the standard P2PKH input size of the version,
  rounded down (`shielding_max_inputs`). That gather limits the count to `K` and does
  not test the sum of the input sizes against the budget. With inputs larger than the
  standard size, the inputs can hold more bytes than the budget.
- When such a transfer adds post-quantum inputs, the selector gives them the budget less
  the estimated bytes of the legacy inputs at version 7, or 0 if those are more; with 0
  it makes no query. The SQLite query for post-quantum inputs stops at the first one
  that does not fit.
- Shielding takes the lesser of `K` and the limit that the caller names. It filters by
  the estimated bytes only when it tries post-quantum inputs.
- The transfer to a post-quantum receiver applies `K` from the default share of a block,
  and also filters the legacy inputs by the bytes that its own layout leaves
  (`pq_transfer.rs`).
- Where a path filters by bytes (`fits_byte_budget`), it passes over an input that does
  not fit and goes on to the next one.

This design replaces `K` and those filters by one test: the sum of the sizes of the
transparent inputs of a candidate is at most `B`. A limit on the number of inputs that
the caller names stays a separate limit (section 15.5). The design has no count limit
of its own: a candidate can have more than `K` inputs if their sizes sum to at most
`B`.

In the order of the limit test the byte budget is the third: the action limits, then
the size bound, then the byte budget. That order decides which limit the selector
reports (section 10.8), and it matters only for a candidate that passes the action
limits and breaks both of the others. With `M` = 320,000 and `B` = 200,000: transparent
input bytes of 180,000 beside 150,000 other estimated bytes break the size bound alone;
210,000 beside 10,000 break the budget alone; 210,000 beside 150,000 break both, and
the first broken limit is the size bound. Whether the selector reports a limit at all
depends on the outcome of the search (section 10.8).

**The size estimate** of section 6.3 has the bytes of the transparent part too. For each
transparent input class it is at least the size of the class times the number of inputs
of the class, and it does not fall when a class gains an input or the transaction gains
a transparent output. By the second of these two properties, property B2 holds for the
size estimate over all input classes. Property B2 also holds for the bytes that the
budget bounds: they are a sum over the classes of a count times a size, and they do not
depend on the change mode. The first property is what the cap below needs. The estimate
of the released code has the size that the fee rule receives for each input of known
size, and sums the sizes without a weight. For the outputs it does not use their own
sizes (`proposal.rs`): a transparent payment counts with 42 bytes, the larger of the
P2PKH and the post-quantum output size; a transparent change output counts with 42
bytes only beside a post-quantum input when the change is not ephemeral, and with 34
bytes otherwise. The estimate has an overhead of the transparent bundle once, and more
framing at version 7. So the released estimate depends on the role of an output, and
not on its size alone: a payment of 34 bytes and an ephemeral output of 34 bytes differ
by 8 estimated bytes. With the roles of the outputs fixed, the estimate does not fall
when the transaction gains an input or an output. The layout of this design holds the
sizes of the transparent outputs and not their roles. In this design the estimate counts
each transparent output with its serialized size, whatever its role: a payment and a
transparent change output of one size count alike. The check of a proposal uses the same
estimate (section 6.3). For each output, the estimate differs
from the released estimate by the serialized size of the output less the size that the
released estimate has for the role of the output: 8 bytes less for a payment of 34
bytes, for example, and 2 bytes less for a P2SH change output of 32 bytes.

**When the selector reports the byte budget.** In a payment the selector never reports
the byte budget as the limit of "limit exceeded". A candidate of notes has no
transparent input. A fixed set of section 15.4 is within the budget when the selector
forms it, and the notes of a candidate add no transparent bytes. A free transparent
input (section 10.6) adds bytes, but the selector does not keep a candidate that breaks
the budget, and that candidate gives no report. Outside a payment the budget can be
the reported limit, in an all-funds request (section 15.5: the second reason of a
request with `Everything`, and the third reason of a request with `MaxSpendable` whose
selector takes no choice).

**The cap of a transparent input class.** Section 3.1 defines the cap of a value pool.
A transparent input class has a cap too: an upper bound on the number of inputs of the
class in any transaction within the limits. For a class with the size `s`, the cap is
the lesser of two numbers:

- the byte budget divided by `s`, rounded down;
- the size bound divided by `s`, rounded down.

A transaction with more inputs of the class breaks the byte budget or the size bound.
With a budget that is at most the size bound, the first number is the lesser or the two
are equal. The second number uses the whole size bound, as the cap of a value pool
does: a cap that subtracted the other parts of one candidate could exclude a candidate
in another mode. As with a value pool, the cap need not be reached, and the selector
tests the layout of every candidate against the limits whatever the cap. The cap does
not depend on the change mode or on the other inputs. A class whose cap is 0 is the
source of no transaction within the limits. It can still be a source class of the
request: the fourth precondition and the total of the test of the range count it
(sections 10.1 and 15.4).

**The size of a class is positive.** A serialized transparent input has an outpoint and
a sequence number, so its size is positive. The wallet can still hold a recorded size
of 0 (`WalletTransparentOutput::with_known_input_size` accepts it), and the released
code then gives the fee rule a size of 0 for a post-quantum input, and for a legacy
input other than P2PKH before version 7. A size of 0 bounds no count. Storage computes
a size from a redeem script or from a spending key, and such a size is positive. In this
design an output whose recorded size is 0 counts as an output of unknown size, which is
not spendable.

The cap of a class is the greatest length of its list in a query of section 15.7.

**The relay dust threshold.** Nodes do not relay a transaction that has a transparent
output below a value that depends on the size of the output. The value is
`3 × floor(100 × (s + 148) / 1000)` zatoshis, where `s` is the serialized size of the
output in bytes:

| Output | Size in bytes | Relay dust threshold in zatoshis |
|---|---|---|
| P2PKH | 34 | 54 |
| P2SH | 32 | 54 |
| Post-quantum | 42 | 57 |

The relay dust threshold is relay policy, not a consensus rule: a block can hold a
transparent output below it. ZIP 273 gives the value for a post-quantum output, "by the
existing formula". No ZIP and no section of the protocol specification states the
formula. Zebra implements the formula (`Output::is_dust`,
`zebra-chain/src/transparent.rs`) and names `zcashd` as the source. Zakura has the
constant of that formula under the same name (`ONE_THIRD_DUST_THRESHOLD_RATE`), and its
mempool refuses a transaction with such an output. In this repository only the value for
a post-quantum output exists (`PQ_OUTPUT_DUST_THRESHOLD`,
`zcash_primitives/src/transaction/fees/transparent.rs:31`). Section 17.1 gives the source
of each of these facts.

The relay dust threshold is not the floor. Under ZIP 317 with the standard byte rates,
one more P2PKH input raises the fee by at most the marginal fee. The marginal fee depends on the target height
(`zip317::marginal_fee`): it is 1,000 zatoshis from the fee reduction of ZIP 2009, and
5,000 zatoshis before it. Nodes therefore relay a
transparent output worth between 54 zatoshis and the marginal fee, and the wallet then
holds an uneconomic input. The two values have not converged, in the node software or in
a specification.

A proposal has no transparent output below its relay dust threshold:

- A request with a transparent payout below the relay dust threshold of its output is an
  error before the selection, under every dust action. The released code tests a
  post-quantum payout only (`check_pq_payment_dust`, `input_selection.rs:87`; row T14
  of section 15.8). For a ZIP 320 payment the selector tests the ephemeral output of
  the first transaction, which is a payout, and it tests each payment of the second
  transaction on its own. The first test does not give the second: with a fee of 2,000
  for the second transaction, a recipient of 53 gives an ephemeral output of 2,053,
  which passes, while the payment of 53 to a P2PKH address is below its threshold
  of 54. The payments of the second transaction are no payouts of the first
  transaction and are not in its layout.
- Section 15.3 gives the rule for a transparent change output.
- The check of a proposal (section 8.5) tests every transparent output of every step:
  the payouts, the ephemeral output of ZIP 320, the output of the second transaction of
  a ZIP 320 payment, and transparent change. The check covers every path that builds or
  decodes a proposal.

One function of the size of an output gives the relay dust threshold. The function is
in `zcash_primitives`, beside `PQ_OUTPUT_DUST_THRESHOLD`: its result is an amount, and
`zcash_transparent` does not depend on the crate that defines amounts.

### 15.2 Two kinds of request

| Kind of request | The request fixes | What the selector does | Paths today |
|---|---|---|---|
| Payment | the payouts | It looks for inputs that cover the payouts, and prefers few of them (sections 10 and 15.4). | `propose_transfer` |
| All-funds request | the input classes, the change mode, and one output that receives what is left | With `MaxSpendable` it takes the inputs of those classes that give that output the greatest value within the limits; with `Everything` it takes all of them, or fails. Free inputs and the split plan of shielding come after that selection (section 15.5). | send-max, shielding, coinbase shielding |

A transfer to the post-quantum receiver of the account is a send-max or a payment to
that receiver (section 15.6).

Only a payment comes from a ZIP 321 request. The released API has no ZIP 233 amount for either
kind of request (row D27 of section 11). In the API of this design a payment request carries the
amount (section 6.1). Section 15.5 subtracts the amount of an all-funds request too, and the
amount is zero for a request that carries none.

### 15.3 Change modes without a shielded change output

Section 6.2 defines a change mode with `c` change outputs in a value pool, for `c` at
least 1. This section calls it a **shielded change mode**. It adds two change modes: a
**transparent change mode**, which has one transparent change output, and the change
mode **"no change output"**.

Sections 6 to 10 state their rules for shielded change modes. For the two change modes
of this section, the rules are those of this section. A rule that this section does not
restate applies to a mode with either change mode as sections 6 to 10 state it.

A change mode is a **split** if it is a shielded change mode with two or more outputs.
Every other change mode is **not a split**: a shielded change mode with one output, a
transparent change mode, and "no change output". The **base list** of a strategy, for a
set of sources and a `crossing`, is the list that `change_modes` returns without a split
plan.

**What a change mode holds.**

- A shielded change mode holds its value pool and its outputs (section 6.2).
- A transparent change mode holds its change output: the serialized size `z` of the
  output, and the input class of an input that spends the output (section 15.1). A
  change output is not a coinbase output, so that class has the coinbase status "not a
  coinbase output". The
  output is a post-quantum output if a post-quantum class is a source. Otherwise it is
  the kind of change output that the account has (today `fees/common.rs:434-449`). The
  account needs a transparent change receiver of that kind. A strategy lists a
  transparent change mode only if the wallet knows the size of an input that spends the
  change output. Without that size the change output would be an output of unknown
  size, which the selector never spends (section 15.1). The change mode holds the input
  class also when the wallet has no output of that class. The size of the input is its
  size at version 7.
- "No change output" holds its **successor**: the change mode that follows it in the
  base list, or nothing when the base list ends with it. The successor is not a split,
  because a base list has no split. The successor is not "no change output", because a
  base list has that change mode at most once. The strategy sets the successor when it
  lists the change mode, as a split holds its least values (section 6.2). Two change
  modes "no change output" with different successors are different change modes.

**Thresholds.** `T` is the policy dust threshold of section 6.5, with its default for
the change output of the change mode. For a transparent change mode, `D` is the relay
dust threshold of its output (section 15.1), and `T_t` is the greater of `D` and `T`.
The **dust cutoff** of a change mode that is not a split and has a change output is `T`
for a shielded change mode, and `T_t` for a transparent change mode. A change output
that would hold less than the dust cutoff is not worth creating.
The dust cutoff is not the change threshold. Under
`AddDustToFee`, the change threshold of a shielded change mode with one output is 0 with a
change memo, and without one it is the greater of 1 and the lesser of `T` and `K + 1`
(section 6.5). The dust cutoff is `T` in both cases.

`T`, `D`, `T_t` and a dust cutoff are natural numbers. The default of `T` can be above
`MAX_MONEY` (section 15.7 has an instance of such a floor). The strategy compares with
these values as natural numbers, and never puts `MAX_MONEY` in the place of one of them.

**Rule V1 of a transparent change mode.** Write `r` for the surplus and `F` for the mode
fee.

| Dust action | Admits | Value of the change output | Fee that the transaction pays |
|---|---|---|---|
| `Reject` | `r ≥ T_t` | `r` | `F` |
| `AllowDustChange` | `r ≥ D` | `r` | `F` |
| `AddDustToFee` | `r ≥ T_t` | `r` | `F` |

No dust action admits a surplus below `D`. `D` is positive,
so the change output never has the value 0, and rule V1 does not admit the surplus 0. An
output of the value 0 would be useless, and to omit it reveals nothing, because the
values of a transparent transaction are public (today `fees/common.rs:816-822`). The
transaction never pays more than `F`: under `AddDustToFee` a surplus below `T_t` is
refused here, also when it is above `K`, and "no change output" is the change mode that
turns a surplus into fee. The table of section 6.5 for one change output is the table of
a shielded change mode.

The change threshold of a transparent change mode is the least surplus that rule V1
admits: `D` under `AllowDustChange`, and `T_t` otherwise. If that value is outside the
range of `Zatoshis`, no surplus reaches it. The change mode then has no change
threshold, as section 6.5 says of a shielded change mode: rule V1 admits no surplus in
it, the selector makes no binary search for it, and a report of reason 1 holds no change
threshold. Where the change mode has a change threshold, every admissible candidate is
sufficient. A mode with a transparent change mode is a lower-bound mode, if section 6.8
allows. No change of the mode goes to a value pool, so rule V2 is about the payments
alone.

**Rule V1 of "no change output".** Write `r` for the surplus in this change mode, `F`
for its mode fee, `I` for the value of the inputs, and `M` for the successor.

- Rule V1 admits the surplus 0, under every dust action. The transaction pays `F`.
- Without a successor, rule V1 admits no other surplus, under every dust action: there is
  no change output whose value the strategy could compute. In particular, a request whose
  base list is "no change output" alone is an exact payment, or it fails.
- With a successor, write `F_M` for the mode fee of the mode with `M` in place of this
  change mode, for the same fixed context, sources and spend counts. Write `Q` for the
  dust cutoff of `M`, and `c = I - P - F_M` for the value that the change output of `M`
  would hold. The value `c` can be negative: the inputs then cannot pay for the change
  output. Rule V1 admits a positive `r` exactly when `r` is at most `K` and one of these
  conditions holds:
  - `c = 0`, under every dust action. The change output of `M` would hold nothing.
  - `c < Q`, under `AddDustToFee`. The change output of `M`
    is not worth creating.

  The transaction then has no change output and pays `F + r`. When `c = 0`, that fee is
  `F_M`. The strategy compares natural numbers: it tests `I = P + F_M` and
  `I < P + F_M + Q`, so the tests also cover a sum outside the range of `Zatoshis`.

The released code omits a transparent change output of the
value 0 and pays `F_M` (`fees/common.rs:816-822`). For a shielded change output of the
value 0 its simple case creates the output and pays `F_M`
(`fees/common.rs:590-598,864-869`), with the exception that row D35 of section 11 names.

`F_M` is the **auxiliary fee**. The strategy asks `mode_fee` for it only in rule V1 of
this change mode, only with a successor, and only for a positive `r` that is at
most `K`. It does so under every dust action. The surplus, rules V0 and V2, and the fee that the transaction pays use `F`
alone. If `mode_fee` returns an error for the mode with `M`, the auxiliary fee is
unavailable: rule V1 refuses the positive surplus, and `balance_in_mode` fails with
`ChangeBelowThreshold`. It does not return the error of the fee rule. A call of
`balance_in_mode` for `M` itself returns that error, as section 10.5 and section 10.8
state for every call. The requirement of purity of section 8.1 holds: `mode_fee` is
pure, and `balance_in_mode` for this change mode uses the results of `mode_fee` for its
own mode and for the mode with `M`, and no other fee.

For a positive surplus of at most `K`, the strategy reads the mode fee with `M` and, under
`AddDustToFee`, the dust cutoff of `M`. It reads nothing else of `M`: not the
limits of its layout, and not rule V2 or rule V3 for it. Two consequences for such a
surplus, stated for `AddDustToFee`:

- `c` can be above 0 and reach `Q` while `M` cannot take the candidate, because its
  layout breaks a limit or rule V2 fails. "No change output" then refuses the candidate, and so does
  `M`. The selector goes on to the later change modes of the list and then to the next
  candidate. A change mode that fails gives no permission to pay the surplus as fee.
- Only the successor counts. A later change mode of the base list can have a lower
  mode fee than the successor, and its change output could hold its dust cutoff where
  the change output of `M` would not. "No change output" then takes the candidate, and
  the transaction pays as fee a value that the later change mode could have returned.
  The order of the base list is the preference of the strategy (section 8.6), and the
  test is about the preferred change output. One instance has two open value pools, which the consensus states from NU8 do not
  have (section 8.4).

This change mode has no change threshold, and no candidate is sufficient in it, also
not an admissible one. "No change threshold" never means a change threshold of 0. A
mode with this change mode is not a lower-bound mode: rule V1 puts an upper bound on
the surplus. Rule V1 of this change mode is not a function of the surplus alone, and it
is not monotone in the input totals. No law of section 8.3 needs either property for
this change mode. In an attempt with several source value pools, the selector makes a
binary search for the least count with a surplus of at least 0 in this change mode
(section 10.4). That search tests the surplus alone, and not rule V1. The selector tests
rule V1 of this change mode in the evaluation of every candidate for which it reaches the
change mode (section 10.5). A failure of rule V1 in such an evaluation,
for a layout within the limits, sets the second record of section 10.5 if that record
is empty and no later change mode of the list fails its limit test for the candidate,
and never the first. An all-notes call sets no
record.

**Layout and mode fee.** The layout of a mode with a transparent change mode has the
transparent outputs of the payouts and one more transparent output of the size `z`. The
layout of a mode with "no change output" has the outputs of the payouts and no change
output. It holds nothing for the successor. Properties B1 and B2 and laws S1 and S3
compare candidates in one mode, or change modes with one value pool of the change. They
hold for a mode with either change mode of this section, with "the same change mode" in
place of "the same value pool of the change". No property or law compares "no change
output" with its successor, and this section needs none. For the two fee rules of the
repository the mode fee with "no change output" is at most the mode fee with the
successor, so `c` is at most `r`.

**Law S4 and rule V3, for a list with these change modes.** Law S4 of section 8.3 is
stated for value pools. For a list that can have the change modes of this section, the
law is:

- The base list depends only on the fixed context, the source facts (section 8.1) and
  `crossing`: its
  change modes, with what each holds, and their order. It does not depend on the dust
  action of the strategy, or on the value of an input.
- The base list has no split. It has each value pool at most once, at most one
  transparent change mode, and "no change output" at most once.
- With a split plan, the list has the change modes of the base list, each as it is in
  the base list, and in the same order. Directly before the shielded change mode with
  one output in a value pool, the list can have splits in that value pool, in strictly
  decreasing number of outputs. The list has no other change mode. "No change output"
  keeps its successor: the successor is a change mode of the base list, and a split
  that stands between the two in the list with a split plan does not replace it.
- `balance_in_mode` fails with `ChangeModeNotPermitted` exactly when rule V3 fails. For
  a split, rule V3 is the test of section 6.7: the value pool of the split is the value
  pool of a shielded change mode of the base list. For a change mode that is not a
  split, rule V3 asks for the change mode itself: the base list has that change mode,
  with what it holds. A transparent change mode with another output, or "no change
  output" with another successor, fails rule V3.
- The condition of law S4 on the least values of a split stands.

**The search and the reports.** Sections 7, 8.3, 8.7 and 10 say "a change mode with one
output" in two senses, and this section separates them.

- Where the text is about a base list, a result of the search, an evaluation, the
  choice of step 2 of section 10.6, or a pair of an all-notes call, it means a change
  mode that is not a split.
- Where the text is about a change output of the value 0, the retry under
  `AllowDustChange`, the managed value pool, or the fee that falls with a free input,
  it means a shielded change mode with one output. A change output of the value 0, and a
  fee that falls with a free input, also need a change memo.

In particular:

- **The result of the search** is a candidate with a change mode that is not a split.
- **Binary searches.** The selector makes a binary search for a sufficient candidate only
  for a lower-bound mode whose change mode has a change threshold. It makes one more, for
  a surplus of at least 0, for "no change output" (section 10.4). "With one source value
  pool the mode is a lower-bound mode" (sections 7 and 10.4) holds for a change mode with a
  change output.
- **Completeness.** The statement of section 7 is about a candidate that is sufficient
  in a lower-bound mode. No candidate is sufficient in "no change output". In an attempt
  with one source value pool, the selector evaluates the candidates of every size against
  the whole list (section 10.3). In an attempt with several, it evaluates for each family
  the candidate of the least count with a surplus of at least 0 in "no change output"
  (section 10.4). It finds any other candidate that is admissible only in that change mode
  when it evaluates that candidate for another reason, and not otherwise. Section 10.4 has
  the same loss for a request with a change memo, a shielded change mode with one output
  and the surplus 0.
- **The all-notes calls.** The selector makes one for every pair of an attempt and a
  change mode of its base list. A call for "no change output" can ask for the auxiliary
  fee.
- **Reason 1.** For a transparent change mode the report holds the surplus, which can
  be 0, and the change threshold. The promise of a second request under
  `AllowDustChange` is for a shielded change mode with one output and a positive surplus. For a transparent
  change mode, `AllowDustChange` admits the candidate only if its surplus is at least
  `D`. With such a surplus, and in a lower-bound mode, the same argument gives the
  promise for a transparent change mode too; the report does not say which case
  holds.
- **Reason 4.** `required` is `P` plus a mode fee. A transparent change mode admits a
  candidate only from its change threshold above that value. "No change output" often
  has the least mode fee of a base list, so `required` often comes from its call.
  Inputs worth exactly that `required` pass in it, and inputs worth more can fail again.
- **Step 2 of section 10.6.** The list with the split plan has the change modes of the
  base list as they are, by the law above. A change mode that is not a split and comes
  before the change mode of the result failed a test in the search, and fails the same
  test here. So the unswept proposal has the change mode of the result, or a split that
  comes before it. An error of the fee rule for the mode fee of a change mode that is
  not a split ends the choice; an unavailable auxiliary fee is not such an error.
- **Free inputs.** Section 10.6 has the rules for both change modes.
- **The sweep.** A sweep has one more condition: the transparent part of the layout of
  the outcome is the transparent part of the layout of the unswept proposal. Without a
  change memo, the base list of a request with a sweep has "no change output". Step 2 of
  section 10.6 goes through that list for each new candidate, and the selector keeps an
  outcome only if its change mode has a change output (section 10.6). So the outcome of a
  sweep can have a change output where the unswept proposal has none, and no sweep pays
  the value of its notes as fee in "no change output". The other conditions of section
  10.6 limit the first case to a shielded change output in the managed value pool: a
  transparent change output would change the transparent part of the layout, and a
  change output in another value pool would change another bundle.

**A candidate between the two.** Take a base list of "no change output" and then a
transparent change mode, and a candidate as in row T15 of section 15.8: both mode fees
are available, both layouts are within the limits, and the test of the range and rule
V2 pass. Write `r`, `c`, `Q` and `D` as in that row. If `c` is 0 and `r` is at most `K`, the candidate passes in "no change output", under every
dust action. Apart from that case, a positive `r` passes in neither change mode in these
cases:

- under `Reject`, when `c` is below `Q`;
- under `AllowDustChange`, when `c` is below `D`;
- under `AddDustToFee`, when `c` is below `Q` and `r` is above `K`.

With a shielded successor in place of the transparent change mode, the cases are the same
with the change threshold of the successor (section 6.5) in place of `Q` and of `D`.

The strategy compares `c` with `Q` also when `Q` is outside the range of `Zatoshis` and
the transparent change mode has no change threshold. With `D` = 54, `Q` = 500 and
`c` = 200, `Reject` refuses the candidate and `AllowDustChange` admits it. If the
candidate passes, the selector stops. Otherwise it goes on with the search. If the
search ends without a result and the selector has a record of such a refusal, it
reports reason 1 or reason 5 of section 10.8. The selector never adds an input only to
give a candidate that passes a change output.

**Which change modes a strategy lists.** The list depends on the kind of the request, the
`TransparentChangePolicy` of the strategy, the change memo and the source classes. Of
the source classes the strategy reads three things: which value pools are sources,
whether a source class holds coinbase outputs, and whether a source class holds
post-quantum outputs. The first gives the shielded change modes of section 8.4, and
the last the kind of a transparent change output ("What a change mode holds"). These three
things are the source facts of section 8.1. None of
these depends on the value of an input or of a payout. That gives one part of law S4: the
base list does not depend on a value. The other parts follow from how the strategy forms
its lists. The strategy does not read its dust action for the base list. With a split plan
it puts each split directly before the change mode with one output in the same value pool,
in decreasing number of outputs, and it changes neither the order of the base list nor the
successor of "no change output" (section 8.4 and the law above). The policy has
three values: with `ShieldChange` the change is shielded,
or the transaction has no change output; with `TransparentChangeAllowed` the change
is shielded when the transaction has a shielded change mode, and transparent
otherwise; with `RequireTransparentChange` the change is transparent, or the
transaction has no change output. The strategy takes the first row of this table
whose condition holds. In rows 2 to 5 it lists "no change output" only if the caller
gave no change memo:

| # | Condition | Listed change modes, in order |
|---|---|---|
| 1 | The request is an all-funds request | the change mode that the request fixes; in shielding, the shielded change modes of the value pool of the change, with the split plan |
| 2 | A source class holds coinbase outputs | "no change output"; then the shielded change modes of section 8.4, unless the policy is `RequireTransparentChange` |
| 3 | The policy is `TransparentChangeAllowed` | "no change output"; then the shielded change modes of section 8.4; if section 8.4 lists none and the caller gave no change memo, one transparent change output |
| 4 | The policy is `RequireTransparentChange` | "no change output"; then one transparent change output, if the caller gave no change memo |
| 5 | The policy is `ShieldChange` | "no change output"; then the shielded change modes of section 8.4 |

With a change memo, no row lists a transparent change output.
Section 8.4 says when the request is then an error.

The strategy forms the base list before it sets a successor. It leaves out a change
mode that it cannot list: a value pool in which the account cannot receive change
(section 8.4), and a transparent change mode for which the account has no receiver or
the wallet knows no input size. The successor of "no change output" is the change mode
that follows it in the list that remains. Without a change memo, each of the rows 2 to 5 can then give "no change
output" alone, which admits an exact payment only: row 4 without a transparent change
output that the strategy can list; row 2 under `RequireTransparentChange`; rows 2 and
5 where section 8.4 gives no shielded change mode; and row 3 where both are missing.
With a change memo, each of the rows 2 to 5 can give an empty list, and row 4 always
does: a transparent change output cannot carry a memo. The formal statement of section 19
has the rows of the table. It takes a list with splits as given (section 19).

The three policies are ordered: never transparent, transparent only when no shielded
change mode exists, always transparent. Each says where the change goes if the
transaction has change. A wallet seldom lets its user choose the policy: the choice is
fixed in the wallet, or depends on the height. So
each value must give a usable answer for an account with
shielded keys, for an account without them, such as a ZIP 48 multisig account, and
for an account whose value pools have closed. Row 3 does: the change of a transaction is shielded if section 8.4 lists a shielded
change mode for that transaction, and transparent if it lists none. The test is of one
transaction, and not of the account or of the request. Instance: an account whose only shielded change receiver is in Sapling and which
has a P2PKH change receiver, Sapling in the first stage of closure, a Sapling note of
50,000, a P2PKH output of 50,000, a transparent payment of 20,000 and a fixed fee of 1,000. There
is no change memo and no other spendable input. The note and the output are both unlocked,
and the spend policy permits both. Sapling is usable and has a cap of at least 1, the byte
budget has room for the P2PKH input, no layout of the instance breaks a limit, and the
policy dust threshold is at most 29,000. The selector takes the P2PKH output first. A
transaction that spends no Sapling note has no shielded change mode, so the proposal
has P2PKH change of 29,000, although the note alone could pay with Sapling change.
Under `ShieldChange` the P2PKH output alone leaves a surplus of 29,000 without a destination, and
the two inputs together leave 79,000, which fails rule V2 as Sapling change. The further attempt of
section 10.1 then spends the note alone, and the proposal has Sapling change of 29,000. The group of
lock classes matters under `TransparentChangeAllowed`: with `PreferUnlocked` and the P2PKH
output admitted-locked, the first
group has the Sapling note alone, and the proposal has Sapling change of 29,000 under both
policies. The proposal names the value pool of each change output, so an
application can show that the change of a transaction is transparent. Row 5 is for a
caller who wants no transparent change, also if the request then fails, and row 4 for a
caller who holds transparent
funds only, such as an exchange. Under row 4 the change of a transaction that spends
notes is transparent too. A request under that policy has no sweep (section 10.6), and gets free inputs as a request without a sweep plan
does. The value of a free dust note then goes into the transparent change output,
where it is public, as the rest of the change of that transaction is. Row 2 follows from the consensus rule of section 15.4 for coinbase
outputs: a transaction that spends one has no transparent output. Under
`RequireTransparentChange` the row lists "no change output" alone, and no payment
reaches it: no coinbase class is a source of a payment under that policy
(section 15.4). Instance: an Ironwood payment of 20,000, a
fee of 1,000, a P2PKH coinbase output of 30,000 and an Ironwood note of 25,000. The
selector does not read the coinbase output, and the note pays with P2PKH change of
4,000. With the coinbase output as a source, its set would leave a surplus of 9,000
without a destination, and the request would fail. For every list of "no change output" alone, the report of a request
that ends without a result is that of section 8.4: reason 5 with the surplus of the
second record, when the selector has that record and no first record. Without a
change memo, every row from 2 to 5 lists "no change output" first, also for a
transaction that spends a note.

The released type has the value of row 5, a value with the name of row 3 and
another meaning, and a third value that this design drops. With
`TransparentChangeAllowed` the released strategy returns transparent change when the
flows of the transaction without the change are fully transparent, and shielded change
otherwise. With `TransparentChangeFromTransparentInputs` it returns transparent change
when the transaction has no shielded input of a positive value
(`fees/common.rs:69-80,409-425`). It returns no transparent change for a transaction
with a shielded input of a positive value under any policy, and the documentation of
the type promises that for a transaction with shielded inputs (`fees.rs:81-82`). The
released tests read the value of the shielded inputs and of the shielded payouts, and
apply only without a change memo. This design drops both tests of a value, and that
promise. The name `TransparentChangeAllowed` stays, with the meaning of row 3, and the
compiler reports nothing to a caller of the released value. The release notes must say
what changes for such a caller. Take one transaction, with its inputs and payouts
fixed, without a change memo and without a coinbase input. Let P say that a shielded
input or a shielded payout has a positive value, and H that section 8.4 lists a
shielded change mode for the transaction. The released strategy chooses shielded
change exactly when P holds, and the strategy of this design exactly when H holds:

| P | H | Change, released | Change, this design |
|---|---|---|---|
| no | no | transparent | transparent |
| no | yes | transparent | shielded |
| yes | no | shielded | transparent |
| yes | yes | shielded | shielded |

The second row is a transaction of transparent inputs alone, with no shielded payout
of a positive value, of an account that can receive shielded change for it. The third
row is a transaction that spends notes, or that pays a shielded recipient a positive
value from transparent inputs, where the account can receive no shielded change for
it; its change is public in this design. The table is about the destination of the
change, and not about whether the request succeeds. Transparent change needs a change
receiver of the account with a known input size; without one the list of this design
is "no change output" alone. A row with the same destination does not promise the
same outcome or the same amounts.

A caller who wants no transparent change in any case chooses `ShieldChange`. A caller
of the removed value has no value with the same meaning. For an account without
shielded keys, `TransparentChangeAllowed` gives transparent change as the removed
value did, where the account has the transparent change output.
`RequireTransparentChange` gives transparent change in every case, also from notes,
without coinbase sources and without a change memo.

### 15.4 A payment with transparent inputs

The spend policy names the transparent sources: legacy receivers, post-quantum receivers,
both or none. It also names the coinbase status of the transparent sources: coinbase
outputs, other outputs, or both. `CoinbasePolicy` has the first two values today, and
gains the third.

**The transaction version.** Every transaction that the selector proposes has version 7.
A request names no transaction version, and no search
compares two versions. Version 7 must be valid at the target height, which it is from
NU8; a request for an earlier target height is an error. Post-quantum outputs are
sources whenever the spend policy permits them.

The released selector for a payment takes the version that the caller names, if that
version is valid at the target height (`input_selection.rs:1091-1103`). With a named
version other than 7, a payment to a post-quantum receiver is an error, and
post-quantum outputs are no sources (`input_selection.rs:1221-1227,1262`). Where the
caller names no version, the selector takes version 7 if a payment goes to a
post-quantum receiver or a selected input is post-quantum, and the suggested version
otherwise (`input_selection.rs:1245-1249,1397-1406,1734-1737`). The suggested version
at NU8 is 6 (`zcash_primitives/src/transaction/mod.rs:282-301`). So a payment with
shielded payouts only, funded in part by a post-quantum input, has version 7 today. The
released code has no ZIP 233 amount (row D27 of section 11).

**Coinbase outputs.** The selector enforces the two consensus rules for a transparent
coinbase output, and no rule beyond them:

- **No transparent output.** "A transaction with one or more transparent inputs from
  coinbase transactions MUST have no transparent outputs (i.e. `tx_out_count` MUST
  be 0)" (protocol specification, transaction consensus rules). Zebra counts a
  post-quantum output as a transparent output for this rule
  (`Transaction::has_transparent_outputs`), and so does this design.
- **Maturity.** "A transaction MUST NOT spend a transparent output of a coinbase
  transaction from a block less than 100 blocks prior to the spend" (ZIP 213). Storage
  returns a coinbase output only if this rule allows its spend at the target height
  (section 15.7).
- **An output whose coinbase status storage does not know.** Storage treats it as an
  output that is not a coinbase output.
  `zcash_client_sqlite` does so today for an output with an unknown `tx_index`
  (`wallet/transparent.rs`, at `excluding_immature_coinbase_outputs`;
  zcash/lightwallet-protocol#17). The other choice would keep most wallets from
  spending funds that are not coinbase funds. The cost: if such an output is a coinbase
  output, a transaction that spends it can break one of the two rules, and the network
  then refuses the transaction. A shielding transaction has no transparent output, so
  it satisfies the first rule also then; it can still break the rule of maturity. The
  selection reads the status that storage has, and not the true status: such an output
  is in the classes of the outputs that are not coinbase outputs, it is in no result
  for coinbase outputs only, and its presence alone is no error under `Everything`.

A transaction that spends a coinbase output can therefore also spend other transparent
outputs and notes, pay several shielded outputs, and have shielded change.

Such a transaction can also have a ZIP 233 amount. The first rule is about
`tx_out_count`, and by ZIP 233 the amount "does not result in an output being produced
in any chain value pool". Neither text names the combination. Zebra applies the rule to
the transparent outputs alone (`Transaction::coinbase_spend_restriction`).

For a request that names an ephemeral receiver, no value pool is a source
(section 15.1). In the cases below, "permits a value pool"
is false for such a request, whatever its spend policy permits.

The selector applies the first rule in three cases:

- **The strategy has the policy `RequireTransparentChange`.** No coinbase class is a
  source of a payment. Under this policy the change of a
  transaction is transparent, and a transaction that spends a coinbase output has no
  transparent output, so such a transaction could have no change output at all. The
  selector takes sets of transparent inputs before notes, and a request would fail
  with a surplus of a coinbase output although its other inputs pay. A caller shields
  coinbase outputs with a coinbase shielding (section 15.5). The check of the next
  case, for a request with no source left, applies here in the same way, and comes
  before the check of the change memo. If the request also permits a value pool, this
  check passes. If the other checks pass too, and the search ends without an error, a
  request whose only funds are coinbase outputs then fails with "insufficient funds"
  and the sum 0, whatever the outputs are worth: the report does not say that the
  selector left coinbase outputs out. That is so for a request with a transparent
  payout too.
- **The request has a transparent payout or a TEX payment.** No coinbase class is a
  source. The request is an error before the selection if no source is then left: the
  spend policy permits a transparent class, permits no transparent class other than
  coinbase classes, and permits no value pool. A request that also permits a value pool
  goes on with its notes. The selector makes this check on the spend policy alone,
  before it reads storage: a class that the policy permits need not hold a spendable
  output, and a permitted value pool counts also when it is not usable. If a request
  that names an ephemeral receiver also names another transparent receiver, and both
  this check and the check of the receivers fail, the request has the error of this
  check, which comes first. A request whose
  spend policy permits no transparent class has no such error. Whatever else the policy
  permits, no coinbase class is a source of a transaction with a transparent payout or
  a TEX payment.
- **Neither holds.** The coinbase classes that the spend policy permits are
  sources. For a set of inputs that holds a coinbase output, the strategy lists no
  transparent change output (row 2 of the table of section 15.3).

**Fixed transparent inputs.** The selector goes through a short list of sets of
transparent inputs, in the order below. For each set `X` it does two things:

1. It evaluates `X` alone, as a candidate without notes (section 10.5), unless `X` is
   empty.
2. It makes the ordinary attempts of section 10.1 for the lock classes of the current group, with
   `X` fixed. The value of `X`
   counts toward the input totals, and its inputs are part of every layout. Step 2 has no further
   attempt of section 10.1, also for an empty `X`. The selector makes the further attempts in a
   step of their own, once, at the end of the group ("The order of the sets" below).

Every output of a set `X` is of a source class of the request: the selector asks
storage for the outputs of the source classes only. Storage cannot know which classes a
later set will hold, so the query names all source classes. A transparent class is a source class
if the spend policy permits it, and it is no coinbase class when the request has a
transparent payout or a TEX payment, or the strategy has the policy
`RequireTransparentChange` (above). So a set with a coinbase output occurs only in a
request whose transaction has no transparent payout and whose change is not
transparent by that policy.

The strategy lists the change modes of a candidate for its source classes
(section 15.3): the source value pools of the attempt, and whether `X` holds a coinbase
output and whether it holds a post-quantum output. The list is that of the first row
of the table of section 15.3 that applies, among rows 2 to 5, for `X` alone, for an
attempt with `X` fixed, for a potential source set and in the report alike. Row 2
applies when `X` holds a coinbase output, and the row of the policy otherwise. With a
change memo no row lists "no change output". Under `ShieldChange` and
`TransparentChangeAllowed` the row then lists the shielded change modes, if there are
any, whose change output carries the memo, and under `RequireTransparentChange` it
lists none. Two sets
with the same value pools as sources can therefore have different lists. When the selector later adds a free input,
what the strategy reads can change: the first note of a value pool makes that value
pool a source, and a free transparent input can be the first coinbase input, which
makes the first of the two facts true (section 10.6). A free transparent input changes
neither the second fact nor the kind of the attempt: it is at the address of a
transparent input that the candidate has without it. The
selector takes the list
for the larger candidate, and keeps the free input only if that list holds the change
mode of the proposal itself, with the same split plan. A sweep computes its split plan again, and can change the change mode
(section 10.6).

The candidate of `X` alone has no source value pool, the `Crossing` of the other
attempts, and the lock classes of its group. A result keeps its group and its set: the
selector passes the same inputs of `X` to every fee call and limit test, to the steps
of section 10.6, and to the report. A candidate with free transparent inputs
(section 10.6) has the inputs of `X` and those free inputs after them. A result of a
set alone has no source value pool,
so it has no sweep (section 10.6), and it can get free inputs. A sweep of a result
with a fixed set leaves the inputs of the set as they are.

With a non-empty `X`, step 2 has no attempt without a crossing
(section 10.1): a transaction that spends a transparent output and pays into a value
pool crosses. The attempts are the other attempts of section 10.1, and a candidate of
an attempt holds a note of each source value pool of the attempt, and `X`. With an
empty `X`, step 2 has the attempt without a crossing too, if section 10.1 gives one.

**Lock classes.** The attempts of section 10.1 form two groups: the attempts for the
preferred lock class alone, and the attempts for both lock classes. The selector forms
the sets of transparent inputs for each group, from the lists of storage for the lock
classes of that group (section 15.7). It goes through all sets of the first group, with
the ordinary attempts of the first group in step 2, and then makes the further attempts of
the first group
(section 10.1). After that it goes through the second group in the same way. So an input of
the other lock class,
transparent or shielded, is used only after every set and every attempt of the
preferred lock class alone has failed. Under `Exclude` there is one group. The groups come before the sets. This is the reading of "only as
needed" in the documentation of `LockedInputPolicy` that keeps the order of section 10.1
for a request without transparent sources. A request that permits no transparent source has
the empty set alone in each group, and its search is that of section 10.

The order of the sources is: legacy outputs, notes, post-quantum outputs, and then the notes of one
value pool alone in a further attempt. With the groups first, that order holds within a group. Under
`PreferUnlocked`, an unlocked note is then spent before a locked legacy output, and an
unlocked post-quantum output before a locked legacy output or a locked note; under
`PreferLocked` the same with the two lock classes exchanged. The released code keeps
the order of the sources first, and prefers the lock class within the legacy outputs
(row T17 of section 15.8).

With `X` fixed, the value of `X` is a constant of the search. In form 3, rule V2 bounds
the value of `X` together with the input totals of the other value pools. For the search
of the notes with `X` fixed, a mode with a change output is a lower-bound mode unless
form 3 bounds the input total of the notes of a value pool that the search varies. That
is the definition of section 6.8 with `X` as a constant. A mode without a change output
is never a lower-bound mode (section 15.3). Section 15.1 states law S2 for a search
that fixes the inputs of some classes.

**The order of the sets.** The selector uses legacy outputs first, then
notes, then post-quantum outputs, as the released code does.

- **Legacy outputs alone.** If the spend policy permits legacy outputs, the selector
  goes through the eligible legacy outputs of the lists of storage (section 15.7) in one
  order over all legacy classes: most valuable first. Of two outputs of equal value, the
  output of the class with the smaller input size comes first; of two classes with the
  same input size, which differ in the coinbase status only (section 15.1), the class
  of the outputs that are not coinbase outputs comes first; and within a class the
  order of the list of storage decides (section 15.7). The same comparison orders the post-quantum outputs of the
  third part. In a group with both lock classes, the list of storage for a class has,
  among outputs of equal value, the output of the preferred lock class first. That
  preference applies within a class only: of two outputs of equal value and equal input
  size in two classes, the order of the classes decides, whatever their lock classes. The selector keeps a set, which starts empty. It
  adds an output to the set if the input bytes of the set with that output are at most
  the byte budget, and passes over the output otherwise.
  Each set after an added output is a set of this part. The lists of storage are at most
  as long as the caps of their classes, so no set has more outputs of a class than its
  cap. Whether a set is within the limits is a test of its evaluation. For these sets
  the selector makes step 1 only. The first set that passes is the result. An instance:
  a byte budget of 300, and by value an output of 150 bytes, one of 200 bytes and one of
  150 bytes. The selector adds the first, passes over the second, and adds the third.
- **Legacy outputs with notes.** The set is the last of those sets: every output that
  the selector added. It is the empty set if the spend policy permits no legacy output,
  if no legacy output is eligible, or if none fits the byte budget. The selector makes
  step 2.
- **Post-quantum outputs.** This part applies if the spend policy permits post-quantum
  outputs and the search has no result so far. For `k = 1, 2, ...`, the set is the legacy set together with the first `k`
  post-quantum outputs that the selector adds by the same rule: it goes through the
  eligible post-quantum outputs, most valuable first, and passes over an output that
  does not fit the byte budget beside the legacy set and the post-quantum outputs
  before it. For each
  `k`, the selector makes steps 1 and 2. The first `k` with a result ends the search.
  "As few post-quantum outputs as give a result" means the first such
  prefix of that order, within the group. The selector does not compare other subsets.
- **The further attempts.** If the search has no result so far, the selector makes the further
  attempts of the group (section 10.1). Each of them has no transparent input, whatever the sets of
  the group are.

**Sizes.** If all eligible legacy outputs are in one input class, each set of the first
part is a most-valuable candidate, and the lemma of section 6.9 applies: the selector
finds a result whenever some set of those outputs is sufficient in a lower-bound mode
and within the limits, under the conditions of section 7 (the test of the range, a
valid size estimate, no error). The claim is about one input class, and does not carry
over to sets over several classes. One size is not enough for it: a coinbase output and
another output of the same size are in two classes, and the strategy can list other
change modes for one than for the other (section 15.3, row 2). In one instance the more valuable output is a coinbase output and
has no result, and the less valuable one has. With several classes, the order by value
is a preference, not an optimum. To
choose the most valuable inputs of several sizes within a byte budget is an instance of
KNAPSACK, which is NP-hard. The selector does not solve it.

**What the contract of section 7 covers.** Soundness holds for every proposal, because the
selector evaluates each candidate. Completeness holds for the notes, for each group and
each set for which the selector makes step 2, in the ordinary attempts of that group, and
for each further
attempt of the group, under the
conditions of section 7. For a set of the first part the selector makes step 1 only: it
evaluates that set alone, and searches no notes beside it. The last set of the first
part is also the set of the second part, and has both steps. The selector makes no
claim about other sets of transparent inputs, and none about notes beside a legacy set
of the first part other than the last. An instance: two
P2PKH outputs of 20,000 and 19,000 in one group of lock classes, one note of 25,000, a
payment of 40,000, a fixed fee of 1,000, a byte budget of at least 302, change that
rule V1 admits, and a size bound that holds the note and one transparent input but not
two. Neither set of legacy outputs pays alone; the first output with the note would
pay; both outputs with the note break the size bound; and the search has no result.

**Errors.** A call of `balance_in_mode` that returns an error of the fee rule in the
evaluation of a set alone ends the search, as it does in every evaluation (sections
10.5 and 10.8), also when a later set or the notes would pay. An auxiliary fee that is
unavailable is no such error: rule V1 then refuses the surplus (section 15.3).

**The records.** The two records of section 10.5 are
records of the whole search. The selector can keep as a record the candidate of a set `X` alone, a
candidate of an attempt of step 2 with any set of any group, and a candidate of a further attempt of
any group. The
selector discards no record when it
goes on to another set or to the next group: the first record is the first candidate, in
the order of the search over all sets and all groups, that qualifies for it, and the same holds
for the second record. A record holds its candidate with the set of transparent inputs
of that candidate, which need not be the last set of its group, and which is empty for a further
attempt. For a request without
transparent sources the records are those of section 10.5. The selector keeps the records of a set when
it goes on to another set of the same group. A report about the last set of each group
alone would give "limit exceeded" for the last set where an earlier set would pay with
another dust action, and would not say so.

**The report.** The reasons of section 10.8 apply. The selector reads the records as
section 10.8 says: a first record gives reason 1, and otherwise a second record gives
reason 5, for the candidate of the record with its set. The promise of reason 1 stands
for a record of an earlier set, with its conditions (section 10.8): the candidate is
sufficient under `AllowDustChange`, and with two or more source value pools the change
mode is a lower-bound mode. The same request with `AllowDustChange` then has
the same ordered list of attempts, because the sets do not depend on the dust action,
and it has a proposal in the attempt of the record or in an earlier one, if it ends
without an error that ends a search. The proposal need not have the candidate of the
record.

The first record need not be the most useful one. An instance: a transparent payment
of 20,000, a fixed fee of 1,000, a P2PKH change output in the list, no change memo,
`Reject` with a policy dust threshold of 1,000, and P2PKH outputs of 21,010 and 490
that both fit, as the only inputs. The first set leaves 10, and the two outputs
together leave 500. The report has the 10, which no change of the dust action to
`AllowDustChange` turns into change. The same
request with `AllowDustChange` has a proposal with both outputs all the same. The
selector keeps the first record and compares no two records. A rule that prefers
the first record whose candidate meets the conditions of the promise, and keeps the
first record otherwise, would report better here; it needs the change mode and the
relay dust threshold when the record is set. This design does not take that rule.

A report from a record takes the place of what the last set would have reported: its
limit, its surplus, or an error of the fee rule of an all-notes call, which the
selector then does not make. No error of the search itself is lost.

If the selector has neither record, it makes the all-notes calls for each group in order. Each call
has a fixed set of transparent inputs. Let `X` be the last set of the group. The calls of a group
are, in this order:

- for `X` alone, if `X` is not empty, one call for each change mode that the strategy lists for `X`
  alone;
- for the ordinary attempts of the group with notes beside the set `X`, in their order. The fixed set
  of these calls is `X`;
- for the further attempts of the group, in their order. The fixed set of these calls is empty,
  whatever `X` is.

The all-notes candidate of a call holds all eligible notes of the source value pools of its attempt,
and the fixed set of the call. Where section 10.8 speaks of the eligible notes of an attempt, it means
those notes together with the fixed set of the call. The sum of the input totals that the selector
reports for reason 4 includes the value of the fixed set of its call, beside the totals of the
notes. The selector makes no call for an empty set alone.

The arguments of section 10.8 hold with these calls, for a search that ends without a
result and without an error that ends it. Such a search has gone through the last set
of each group: it evaluated that set alone, if the set is not empty and the strategy
lists a change mode for it alone, it made the ordinary attempts of the group with that set, and it
made the further attempts of the group with no transparent input. So the selector evaluated
the candidate of every
all-notes call that is within the limits. If such a call covers the payouts, that
evaluation passed or left a record, or the call is for "no change output" and a later
change mode of the list breaks a limit for the candidate (section 10.5). The order of
section 10.8 then decides, over all calls. A call that returns an error of the fee rule ends the reporting; a call for a
candidate outside the limits can do so also when the search met no error. Without a
record, a call that covers the payouts and whose candidate breaks a limit gives
reason 2. Otherwise a call that covers the payouts gives reason 5 in its second form.
Otherwise a call that fails with `ClosedPoolDeposit` gives reason 3.
Otherwise every call fails with `ValueTooLow`, or there is no call, and reason 4
applies. An instance: the calls for the set alone fail
with `ValueTooLow`, and the call for the set with a note covers the payouts and breaks
the size bound; the report is reason 2. "Why reason 4 is
exact" holds with the fixed set of the call: add the remaining eligible notes of the attempt, while
the fixed set of the call stays unchanged. The fixed set is empty for a further attempt. For `X`
alone there is nothing to add. It says nothing about a set that the
selector tried earlier, nor about other sets of transparent inputs.

"No pair" is about a search without a record: a record gives its reason and the
selector makes no call, whatever pairs there are. Without a record, "no pair" means
that the selector makes no call: for each group, the last set is empty
or the strategy lists no change mode for it alone, and the group has no ordinary attempt with
that set and no further attempt. An ordinary attempt with an earlier set does not count, and an empty
set alone has no
call, also when the strategy would list a change mode for a candidate without an
input. Reason 4 then reports zero as the sum. Zero stands for "no candidate to report",
as in section 10.8. It is not the value that the wallet holds: the last set can be
worth more, and a candidate with an earlier set can have had a change mode. As
`required` the selector reports the least value of `P` plus the mode fee over the
potential source sets of the fourth precondition (below) and their listed change modes,
with the attempt without a crossing among them, for the spend counts with one input in
each source class of the set. The selector takes the input size of a transparent class
from two places only: a P2PKH class that the spend policy permits has the fixed size of
a P2PKH input; and a class with an output in a list that storage returned, an
uneconomic output included, has the size of that list. The lists that count are those
of the query with the least value 0 (section 15.7), for either group of lock classes. A remainder gives no size. A
potential source set with a class of neither kind has no such value. The rule of
section 10.8 for an absent `required` stays. An amount that can be absent would say the same more plainly.

**The fourth precondition with transparent sources.** The potential attempts of
section 6.1 become potential source sets. A potential source set is a set of value
pools with queries together with a set of transparent source classes of the request,
not both empty. The precondition holds if the strategy lists a change mode for the
source classes of some potential source set, or for the attempt without a crossing,
which has no transparent class. The selector makes the test before it reads storage: a
potential source set need not hold a spendable input. Of the transparent sources the
test reads the permissions of the spend policy and the payouts, which give the source
classes. It needs no size of a transparent input for the two facts, so a class counts
also when no output of it fits the byte budget. The rest is as before: the value pools
with queries, the `Crossing`, the change memo, and the strategy with the receivers of
the account. The test is wider than the search: every candidate with an input that the
search forms, a non-empty set alone or a set with the notes of an attempt, has the
source classes of some potential source set, and a potential source set need not occur
in a search. A set of post-quantum classes alone is a potential source set; a search
has it only when no legacy output is in the set and the search reaches the third part
with a post-quantum output that fits. A request that permits no value pool can pass the
precondition, with a set of transparent classes alone.

**Cost.** Each `k` of the third part evaluates its set alone and, where step 2 follows, repeats the
other attempts of the group (section 10.1). Its set is not empty, so it has no attempt without a
crossing. The byte budget bounds `k`. The further attempts come once in each group (section 10.1), and not once for each set.

### 15.5 All-funds requests

An all-funds request names input classes, a change mode, and one **residual output**. The
residual output receives the input totals, minus the other payouts, minus the ZIP 233
amount of the request, minus the mode fee.

No path of the table below has another payout. The transaction of a send-max has one
output, the payment to the recipient, and no change output. The proposal states the form of each
bundle, as for a payment (section 6.6). A send-max takes its recipient as
an argument, and no payment request. The recipient is an address, and the routing of
section 6.1 chooses its receiver as for a payment. The definition above keeps the other payouts as
a term, and the statements of this section hold for all of them. An instance of this
section with another payout is an instance of the definition, and no request that a
path forms.

**The residual output is not in a closed value pool.** A request whose residual output
is in a value pool in the first or the second stage of closure is an error of the
request. A send-max to a recipient that the routing
cannot place is an error of the request too: the routing of section 6.1 returns its
error for the recipient, without a payment index. A
send-max to a Sapling address while Sapling is closing gets the error "no usable
receiver", also when the request names the notes of that value pool only. The
two shielding paths spend transparent outputs only, so no candidate of such a request
passed the rules: under rule V2 the selector refuses a payment of positive value in such a value
pool that no input comes from, and by rule V3 no strategy lists change there
(section 6.7). The precondition gives the error before the selection, for a residual
output of every value.
The
precondition has the place of the sixth precondition of section 6.1. In a shielding the
selector tests there the value pool of the change, which is the fallback value pool
or the value pool that the caller names, and the first precondition tests the same
value pool for "usable". A send-max and a coinbase shielding take their recipient as
an address, and the routing chooses its receiver. After the routing the two
preconditions hold for the residual output of those two paths, and a recipient that
the routing cannot place gets an error of the routing. A coinbase
shielding accepts shielded receivers alone: the path pays a shielded address (the
table below), and a transaction that spends a coinbase output has no transparent
output (section 15.4). Take a unified address with a Sapling receiver and a P2PKH
receiver while Sapling is closing. A payment to it goes to the P2PKH receiver. A
coinbase shielding to it gets the error "no usable receiver", with the Sapling
receiver alone. A unified address without a shielded receiver that the wallet
supports gets the error for an address without a receiver to read, as the released
code has it for this path (`GreedyInputSelectorError::UnsupportedAddress`, in
`resolve_shielded_destination`). A transparent address or a TEX address as the
recipient of a coinbase shielding keeps the released error
(`ProposalError::ShieldingRequiresShieldedRecipient`). The routing
places no payment in a value pool in the first or the second stage of closure, also
none of the value zero (section 6.1): a payment whose
receivers are all in such value pools is an error of the routing.

A candidate is admissible if all of these conditions hold:

- The layout is within the limits.
- The residual output is worth at least its least value. The least value is positive.
  For a transparent residual output, the least value is at least the relay dust
  threshold of the output (section 15.1). A path can raise the least value (the table
  below).
- Rule V2 holds, with the residual output as an output of its value pool. For an
  all-funds request rule V2 holds for every candidate, because no output of the
  transaction is in a closed value pool. The residual output is in an open value pool,
  or transparent, by the precondition above and by the routing. No other payment is in
  a closed value pool, by the sixth precondition of section 6.1. And an all-funds request has no change
  output other than its residual output (the table below).
- The whole residual goes to the residual output, and the transaction pays exactly the
  mode fee. The least value above does not give this by itself when the residual output
  is one shielded change output, as in shielding: take a residual `r` above 0
  that is below the policy dust threshold `T` and at most the cap `K`. Rule V1 refuses
  such an `r` under `Reject`, and under `AddDustToFee` without a change memo. Under
  `AddDustToFee` with a change memo, rule V1 turns it into fee. So the residual of
  such a candidate must be at least `T` under `Reject`; at least `T`, or more than
  `K`, under `AddDustToFee`; and above 0 under `AllowDustChange`. An instance without this condition: a shielding with one input of 2,500, a mode fee
  of 2,000, a least value of 100 and `T` at 1,000 meets the first three conditions and
  cannot deliver its residual of 500.

The selector applies these conditions in the selection, in the choice of a split, and to
every candidate with free inputs. The selector skips a split whose outputs together
fall below the least value of the residual output, and goes on to the next change
mode of the list; the proposal of the selection stays if no split before its change
mode passes (below).

**The request and its checks.** The named classes of a send-max are the usable value
pools that the spend policy permits, and the transparent classes that it permits and
that can be sources (the table below). A value pool that is not usable is not named,
and its notes are no inputs of the request. A send-max that names an ephemeral
receiver names no value pool, and the spend policy of the request then permits none
in the sense of this section (section 15.1). A request with `MaxSpendable` reports
nothing of them: if the only funds of the account are such notes, it fails with
"insufficient funds" and the sum 0, as it does for an account without funds. For a
request with `Everything`, such a value pool that the spend policy permits is a cause
of the first reason below when one of its unspent notes is worth more than the floor
of its class.

The first check of section 6.1, for a request that pays nothing, is for a payment alone. The
preconditions of section 6.1 apply to an all-funds request as follows; the order
is that of section 6.1, and all of them come before the range test.

- The sixth precondition tests the value pool of the residual output, also when the
  residual output is the change of a shielding (above). Its error has
  that value pool and no payment index, and so has the error of the first
  precondition. The two errors can occur for a
  shielding alone. The routing chooses the receiver of the recipient of a send-max
  and of a coinbase shielding, and a recipient that the routing cannot place gets an
  error of the routing. The error "no usable receiver" has no payment index on these
  paths: no path of the table below has a payment request. A transparent
  residual output is in no value pool, and fails neither precondition.
- The fourth precondition, which is about potential attempts, does not apply: an
  all-funds request has no attempts. So no check of this list refuses a send-max for the reason that it names no
  class, as a send-max does whose spend policy permits only value pools that are not
  usable and no transparent class. If the other checks pass, such a request with
  `MaxSpendable` fails with "insufficient funds" and the sum 0. With `Everything` it
  has the first reason below if a note of one of those value pools is worth more
  than its floor, and "insufficient funds" otherwise. Another check can still refuse
  the request: the routing when the recipient has no eligible receiver, or the
  seventh precondition when the padding requires the bundle of such a value pool. The fourth
  precondition would refuse the request, so an implementation that makes the checks
  of a payment for an all-funds request returns another error for it.
- The test of the relay dust threshold applies to the other payouts, whose amounts the
  request gives. The selector does not know the amount of the residual output before
  the selection, so it tests that amount through the least residual `L'`, which is at
  least the relay dust threshold of a transparent residual output.
- A transparent residual output counts as a transparent output of the transaction
  from the start: no coinbase class is a source of a request that has one
  (section 15.4). A request whose spend policy then permits coinbase outputs alone has
  the error of the check for coinbase outputs, and not "insufficient funds". A
  permitted value pool that is not usable counts for that check as for a payment
  (section 15.4), although it is not named. No value pool counts for a send-max that
  names an ephemeral receiver.

The least value of the residual output is at least 1 on every path. For a send-max to
a shielded recipient it is 1. For a shielding and for a coinbase shielding it is the
greater of 1 and the shielding threshold of the caller. For a transparent recipient
it is at least the relay dust threshold of the output. For a TEX recipient the
residual output is the ephemeral output: the layout has an output of its size
(section 15.1), and not an output to the recipient. The second transaction has a
fixed shape, one input that spends the ephemeral output and one output to the
recipient (section 6.1), so the selector computes its fee before the selection. The
least value of the ephemeral output is the greater of its relay dust threshold and
the sum of that fee and the least value that the recipient must receive, which is at
least the relay dust threshold of the output to the recipient. With a fee of 2,000
for the second transaction and P2PKH outputs, whose relay dust threshold is 54, the
least value is 2,054, and a residual of 2,053 misses 1. The change mode "no change
output" of a send-max and of a coinbase shielding has no successor: the list of the
request has that one change mode.

**The inputs of the selection.** An all-funds request has no attempts and no groups of
lock classes. It reads, for each named class, the eligible inputs in the lock classes of
the policy together (section 3.1): the unlocked inputs under `Exclude`, and the unlocked
and the admitted-locked inputs under `PreferUnlocked` and `PreferLocked`. The released
send-max reads the notes in the same way (`propose_send_max`, `input_selection.rs`: one
query with `LockFilter::Policy`). The preference of the policy has one effect. In the
list of a class, of two inputs of equal value the input of the preferred lock class
comes first (sections 9.2 and 15.7), so the preference decides which of two such inputs
a candidate holds when the limits leave room for one. In a payment the selector spends an
input of the other lock class only when it must. A request for all funds asks for the
inputs of every lock class that the policy admits.

The selector makes the range test of section 10.1 once, before every other step of
the selection and for both modes: it
takes, from one view of the wallet, the total value of the eligible inputs of each
named class in the lock classes of the policy, and returns an error of the request if a
total is missing, or if a total or the sum of the totals is outside the range of
`Zatoshis` (section 15.1). The request has no groups to go through, so this is one
test. After it, every selection of eligible inputs of the named classes has input
totals in the range. The claim of the greatest value below is about a view that passes
this test. A selector that tested the range of each choice alone, and passed over a
choice out of the range, would go on as if the other choices covered every selection;
they do not, because a choice of the most valuable inputs can be out of the range
while a selection with a less valuable input is within it. The test covers
every named class. The range test of a payment leaves out a value pool whose cap is
0, for which the selector makes no query (section 10.1); an all-funds request includes
every named value pool, also with the cap 0. A transparent source class is in both
tests whatever its cap.

The list of a class holds its eligible inputs, most valuable first, and at most as many
as the cap of the class (sections 9.2 and 15.7). No transaction within the limits
spends more inputs of the class than the cap, so a choice of counts within the limits
needs no input beyond the list. A class whose cap is 0 has an empty list, also when it
has eligible inputs; storage gives the number of eligible inputs of each named class
with the totals above. For a value pool with a query, the number and the total follow
from the oldest-first list and its remainder (section 9.2). Section 9.2 has no query
for a value pool whose cap is 0, and an all-funds request needs the two numbers for
such a named value pool too (section 15.9).

A path can bound the number of inputs. The **bound of the path** is a condition on the
spend counts of all classes together that still holds when a count falls. The bound of
a coinbase shielding is that the counts of the coinbase classes sum to at most the
count that the caller gives: an account can have coinbase outputs in two classes, with
two sizes of input, and the bound is on their number in all. Send-max and shielding
have no such bound. The spend counts within the limits and the bound are closed
downward, as property B2 states for the limits. The bound is part of "within the
limits" below, of the conditions of an admissible candidate, of the candidate of a
request with `Everything` where the path has one, and of every candidate with free
inputs.

**The selection.** A **choice of counts** has, for each named class, a number from 0 to
the length of its list, and not 0 for all. Its candidate has the first inputs of each
list, as many as the choice says: the most valuable ones. Its sources are the classes
with a positive number. The layout of the candidate has the residual output, with the
size that the output has for its recipient or its change mode, whatever its value; the
selector fixes that layout before it computes the mode fee. The **residual** of the
choice is the sum of the input totals, minus the other payouts, minus the ZIP 233
amount, minus the mode fee, in the change mode of the request (the table below). It is an integer, and can be below
0. A choice is **within the limits** if the layout is within the limits and the spend
counts are within the bound of the path. The test needs no fee. For each choice that
it takes, the selector computes the mode fee first and then tests the range of the
input totals of the choice, as a second line of defence. A failure of either ends the
request with an error. By the range test above and the agreement of the lists with
the view, the second does not fail.

Fix a non-empty set of classes with a non-empty list as the sources. Within that
set, by law S3, one more eligible input gives the residual a greater value: an
eligible input is worth more than its floor, and the mode fee rises by at most the
floor. Law S3 does not hold for the first note of a value pool, which can add a
bundle with its padding, so a selection with fewer sources can have the greater
residual, and the selector treats each set of sources apart. With the default
padding, a marginal fee of 1,000 and two grace actions, a send-max of one Ironwood
note of 30,000 to an Ironwood recipient has a residual of 28,000; with the only
Orchard note, worth 1,001, in a bundle of its own the residual is 27,001. A first
transparent input does not do this, because the bound of law S3 holds for it too
(section 15.1); the selector goes through all sets all the same, by one rule. By
property B2, the spend counts within the limits are closed downward. The selector goes
through the non-empty sets of the classes with a non-empty list. The classes have a
fixed order: the value pools in the pool order, then the transparent classes in the
order of section 10.6. Of two sets, the set that holds the first class in which they
differ comes first; so a set comes before each of its subsets that lacks one of its
classes. For each set:

- The selector first tests the choice with every input of each list of the set. If
  that choice is within the limits, the selector takes it, and takes no other choice
  of the set: every other choice with these sources has a smaller residual. This is the
  usual case.
- Otherwise it goes through the choices of positive counts of all classes of the set
  but the last, each count from the length of its list down to 1, with the count of
  the first class changing last. For each such choice it finds the greatest count of
  the last class, from 1 to the length of its list, with which the choice is within
  the limits, by a binary search, and takes the choice with that count if there is
  one.

For each choice that it takes, the selector computes the mode fee and the residual, and
tests whether the candidate is admissible. The selector calls the fee rule only for
these choices: the steps of a binary search and a first choice that is not within the
limits need no fee. The selector keeps the choice with the greatest residual, and of
two with the same residual the one that it took first. The order of the sets and of
the counts above makes that choice the same in every implementation, for a selection
that ends without an error.

The same order, as a relation of two different choices of counts, for an
implementation that does not go through the choices as above. Look first at the
sources of both, over all classes in the fixed order: the value pools in the pool
order, then the transparent classes. If the sources differ, the choice that has an
input of the first class in which they differ comes first, whatever the counts. If the
sources are the same, the choice with the greater count of the first class in which
the counts differ comes first. The kept choice of a selection that ends without an
error is the first, in this order, of all choices within the limits that have the
greatest residual, whether the selector takes them or not. A selection ends without an error and
keeps no choice exactly when no choice is within the limits. The Lean model proves both (`AllFundsFirstGreatest.lean` and `AllFundsSelection.lean`). Every choice with the greatest residual is one that the
selector takes: a choice that it does not take has the sources of a taken choice with
more inputs, and one more input of a source gives a strictly greater residual. A loop
over the counts of the notes with a loop over the transparent inputs inside it does
not go through the choices in this order: one note with an output of each of two
classes comes before two notes with an output of the first class. Such an
implementation compares two choices with the same residual by the relation.

The result is
the kept choice, if its candidate is admissible. Admissible candidates are those whose
residual is at least a bound that does not depend on the choice (the least residual
`L'` below), so if the kept choice is not admissible, no choice is.

An error of the fee rule for a choice that the selector takes ends the request with
that error, also when the selector has kept a choice before, as in the search of a
payment (section 10.3). The selector returns the error, and does not pass over a
choice whose fee it could not compute: the claim of the greatest value applies to a
run that ends without an error of the fee rule. With `Everything`, an error of the fee rule for the one
candidate ends the request in the same way, after the checks for inputs that do not
qualify and for the limits.

If the kept choice is not admissible, the request fails with the reason "the value":
the error has the value that is missing for the kept choice, `L'` minus its residual,
as a natural number, which can exceed the range of `Zatoshis`,
with `L'` as for a request with `Everything` (below). The kept choice has the greatest
residual of all choices within the limits, so the value that the error names is the
least that is missing for a selection with at least one input that is within the
limits and the bound of the path, at its own mode fee. A transaction without an input
is no selection: it can miss less, because it has no bundle to pay for. It is the deficit of one selection. It promises nothing
about a further input: with two inputs of 600 each, a fixed fee of 1,000, a least
value of 100 and room for one input, 500 are missing, and the two inputs together
would pay.

A request with `MaxSpendable` whose selector takes no choice has no choice within the
limits: for each set of sources, the selector tests the choice with every input, or
finds by the binary searches every greatest count, so it takes a choice whenever one
is within the limits. Such a request fails with one of these reasons, the first that
applies:

1. No named class has an eligible input: "insufficient funds", with the sum 0 and no
   required value. The selector calls no fee rule for a transaction without an input.
2. For no named class with an eligible input, the choice with one input of the class
   and none of the others is within the bound of the path: an error of the request
   that names the bound. A count of 0 from the caller of a coinbase shielding gives
   this error.
3. Otherwise "limit exceeded". Take the first class, in the order of the classes, with
   an eligible input whose choice with one input is within the bound of the path. The
   error has the first limit, in the order of section 6.3, that the layout of that
   choice breaks. The layout breaks one: if it were within the limits, the cap of the
   class would be at least 1, its list would hold an input, and the selector would
   have taken a choice. That no choice at all is within the limits follows from the
   search, and not from this one choice. The choice need not cover the other payouts.

These reasons and their order differ from the order of a request
with `Everything`, which has one candidate: a request with
`MaxSpendable` reports the value that is missing for its best choice within the
limits, also when a larger selection would cover the payouts and break a limit.

By the comparison of values in the proof of the lemma of section 6.9, which needs no
lower-bound mode, the most-valuable candidate has the greatest input totals
for its spend counts, and the layout and the mode fee depend on the inputs through the
spend counts alone (section 15.1). So the result gives the residual output the greatest value of all
selections of eligible inputs of the named classes, in the lock classes of the policy,
that are admissible. Four things bound this claim. It is about the size
estimate, as property B2 is. It is about a view of the wallet that passes the range
test above. It is about a search without an error of the fee rule. And it is about the
change mode without a split: if the residual output is the change, the selector chooses a
split afterwards (below), and more outputs can lower the value by the increase of
the mode fee. The
change outputs together must still be worth the least value of the residual output.
The claim is about the selection: the free inputs that follow (below) add value, and
they come in a fixed order that claims no maximum (section 10.6).

**The cost of the selection.** A run without an error of the fee rule makes one first
test of the limits for each set of sources, so the number of those tests is two to
the power of the number of classes with a non-empty list, less one. That is small
while a request names few classes: at most three value pools, and the transparent
classes of the account, which are two for each kind and size of input (with and
without coinbase outputs). Each binary search makes further tests of the limits. When the inputs of a set do
not all fit, the selector makes one binary search for each choice of counts of the
classes of the set but the last. Over all sets, with the classes in order and `n_j` the
length of the list of class `j`, that is at most the sum, over the classes `i`, of the
product of `1 + n_j` over the classes `j` before `i`. For the three value pools that
sum is at most 31,004 with the default caps (section 6.3). ZIP 218 does not bound the
transparent classes: two legacy classes with 600 eligible inputs each, and a
post-quantum class after them, give 360,000 binary searches for the set of the three,
when its inputs do not all fit. These numbers are for the selection as this paragraph
has it, with the lengths of the lists; the next paragraph has the useful lengths. The selection contains the
knapsack problem as a special case: with one transparent class for each item, a fixed
fee and one byte budget, the selections within the budget are the feasible sets of a
knapsack instance, when each class has one input, the sizes are distinct and no other
limit binds. So the problem is NP-hard for classes, sizes, values and budgets that are
part of the input. That is a statement about the general problem, and not about a
wallet with its few classes and the budget of 200,000 bytes. The mode fee of a ZIP 317
rule is not a sum over the classes either: the rounding, the maximum over inputs and
outputs and the grace actions are shared. The selector solves the problem exactly, by
enumeration, and does not start an enumeration that is too long (the next paragraph).

**The work limit.** The *work limit* `W` is a setting of
the selector, with a default that the implementation sets from a measurement. The rule:

1. The range test of the request comes first, as before every step of the selection:
   a request that fails it has the error of the range.
2. The selector makes the first test of each set of sources, the choice with every
   input, as above. The number of the sets is two to the power of the number of the
   classes with a non-empty list, less one. If that number is above `W`, the request
   fails before these tests, with the error of point 5, which then has the number of
   the sets.
3. For a set whose first test fails, the *useful length* of a class of the set is the
   greatest count of the class, at most the length of its list, with which the choice
   that has that count and one input of each other class of the set is within the
   limits. It is 0 if no count is. The useful lengths of a set are all 0 or all
   positive: each is positive exactly when the choice with one input of every class
   of the set is within the limits. By property B2 no choice of the set within the
   limits has more inputs of a class than its useful length. The selector finds each
   useful length by a binary search. For the classes of the set before the last, it
   goes through the counts from the useful length down to 1, in the place of the
   length of the list, and looks for the last count as above. It takes the same
   choices in the same order as the selection above (proved in the model of section 19, under property B2). It does not make the first test again for the choice with
   every useful length: that would be another selection.
4. The *work* of such a set is the product of the useful lengths of all classes of
   the set but the last: the number of the choices of counts for which the selector
   looks for a last count. For a set of one class it is 1. The work of the request
   is the number of the sets, plus the sum of the works of the sets whose first test
   fails. The selector takes at most as many choices as the work. So an implementation
   that computes the mode fee once for each choice that it takes computes at most
   that many mode fees. The work does not count the searches for the useful lengths,
   which are at most one for each class of each set, or the tests within a binary
   search: it bounds a number of steps of the selection, and no time.
5. If the work of the request is above `W`, the request fails with the error
   "selection too large", before the selector looks for a last count and before it
   computes the mode fee of any choice. The error has `W` and a number that is above
   `W` and at most the work: the work, or the number of the sets in the case of
   point 2. An implementation with numbers of a fixed size computes the number of the
   sets without making the sets, and the work with sums and products that stop at the
   greatest number of that size; it accepts as `W` only a number below that greatest
   number, so that a work that it cannot represent is above `W`, and the error then
   has the greatest number. A caller who raises `W` to the number of the error can
   get the error again, with a greater number. The
   error does not say whether the request has a selection: without the limit the
   request can have a proposal, or fail for a missing value, a limit, the bound of
   the path or the fee rule. A request without a choice within the limits has as its
   work the number of its sets plus the number of its classes with a non-empty list,
   and has this error in the place of its own reason when `W` is below that. Its caller can make requests with fewer
   sources: the spend policy says which value pools and which transparent outputs,
   by receiver and by coinbase status, a request may spend.
6. If the work is at most `W`, the selection is the one above.

A request whose sets all pass the first test has the number of its sets as its work,
however long its lists are. Such a request fails for the limit only when the number of
its sets is above `W`: with a `W` of 31,011 or more, that needs 15 classes with a
non-empty list. A longer list can raise the work in two ways: it can make a first test
fail, and it can raise a useful length. A request with `Everything` makes no selection,
and has no work limit. A request whose classes all have an empty list has no set, and
its work is 0. The error comes before the selection, so before the reason "the value"
and before the three reasons of a request whose selector takes no choice (above).

The work, for a send-max to an Ironwood recipient with the default limits of section
6.3 (at most 300 for the Sapling spends plus outputs, 330 Orchard actions, 330
Ironwood actions, 330 for their sum, a size bound of 320,000 bytes, a byte budget of
200,000 bytes, the default padding), with Sapling and Orchard in the first stage of
closure, and with lists as long as their caps: 298, 101
and 101 notes, and 1,324, 1,117 and 25 transparent inputs of 151, 179 and 7,903
bytes. A list of the selection is never longer than its cap (section 15.1), so the
first test of a set of one transparent class passes. The first test of the set of Sapling
alone passes too: 298 Sapling notes have a bundle with two dummy outputs, and the number is
300. The numbers below were computed from the layout of section
6.3, with the partial size estimate of the example fixtures of the model of section 19:

| Set of sources | Useful lengths | Work of the set |
|---|---|---|
| Sapling; Orchard; Ironwood | 298; 95; 95 | 28,310 |
| one P2PKH class | 1,324 | 0: all 1,324 fit |
| two P2PKH classes (with and without coinbase outputs) | 1,323; 1,323 | 1,323 |
| two P2PKH classes; a class of 179 bytes | 1,322; 1,322; 1,115 | 1,747,684 |
| two P2PKH classes; two classes of 179 bytes | 1,321; 1,321; 1,114; 1,114 | 1,943,975,674 |
| Ironwood; two P2PKH classes | 98; 1,323; 1,323 | 129,654 |
| Sapling; Orchard; Ironwood; a P2PKH class | 298; 94; 94; 1,324 | 2,633,128 |
| Sapling; Orchard; Ironwood; two P2PKH classes | 298; 94; 94; 1,323; 1,323 | 3,483,628,344 |

`W` is compared with the work of the request, which has all its sets:

| Request | Work of the request |
|---|---|
| the notes of the three value pools | 29,010 |
| these, and a P2PKH class | 2,728,879 |
| Ironwood notes, two P2PKH classes and a class of 179 bytes | 173,413,957 |
| two P2PKH classes and two classes of 179 bytes | 1,950,426,848 |

The numbers are for the size estimate of the example fixtures of the model, which is
partial. The estimate of the wallet is greater. A greater estimate can lower a useful
length, and it can also make a first test fail that passes here, so these numbers are
no bound for a wallet.

The value pools come before the transparent classes, so in a set with a transparent
class the useful lengths of all its value pools are factors of the work. Long lists of
notes in all three value pools beside one transparent class whose inputs do not fit
have about the work of three transparent classes; a caller who leaves out the Orchard
or the Ironwood notes lowers it by a factor of about 90. The product also counts
choices of notes that the limits exclude together, because each useful length is
taken beside one note of the other value pools: of the 28,310 choices of the set of
the three value pools, 22,244 can pass. The selector does not count those alone: to
find them it would go through the choices, which the limit is there to prevent. The
work of a request for notes alone is at most 31,011 with these limits: the bound
31,004 of the paragraph on the cost, which is one plus 301 plus 301 times 102, a
product of list lengths with the caps 300 and 101, and the 7 sets. The cap 300 is that of
Sapling in the second stage of closure (section 6.3). So a `W` of 31,011
refuses no request for notes alone with the default limits. The implementation sets
the default from measurements on the slowest devices that it supports, of the time
and of the memory, with the search for the useful lengths measured apart: with `n`
classes that search alone can take `n` times two to the power of `n - 1` binary
searches. The text of the setting says that `W` bounds a number of steps and no time.

**`MaxSpendMode`.** `MaxSpendable` asks for the inputs that are spendable now, and the
selection above applies. `Everything` asks for every unspent input of the named classes
that is worth more than its floor. With `Everything` the selector does not look for the
greatest value: the candidate is every eligible input of the named classes, in the lock
classes of the policy, and the selector makes no choice of counts. A locked input that
the policy does not admit is an input that does not qualify (below). If no named class
has an eligible input and the first reason below does not apply, the request
fails as a request with `MaxSpendable` does: "insufficient funds", with the sum 0 and
no required value, and no call of the fee rule. The selector makes this test after the
first reason and before the second. An input that does not qualify and is worth no
more than its floor does not change this. The request
is an error if that candidate is not admissible. Storage also reports the unspent inputs
of the named classes that do not qualify, for example a locked input or an immature
coinbase output. Section 15.7 has that report for transparent outputs. The method of
section 9.1 has none for notes yet, and section 15.9 lists it; this paragraph depends
on that report for a named shielded class. The request is an error if one of the
reported inputs is worth more than the floor of its class.
Storage reports as well the unspent notes of each value pool that the spend policy
permits and that is not usable. The request is an error if one of these notes is worth
more than the floor of its class.

**What a failed request with `Everything` reports.** The
selector reports one reason: the first of these that applies.

1. **Inputs do not qualify.** Storage gives four reports, from the same view, and each
   unspent note or output is in at most one of them. The selector fails with this reason if
   one of them has a cause.
   - *The inputs of the named classes that do not qualify*: for each
     named class, the count, the total value and the greatest value of its unspent
     inputs at the receivers of the request that qualify in no lock class of the
     policy. A class has a cause if the greatest value is more than the floor of the
     class. Storage has no floor, so the count and the total can include an input
     worth at most the floor. A request can name one ephemeral receiver alone
     (section 15.1). The selector then treats that receiver as it treats every named
     receiver, and the second report is empty.
   - *The outputs at ephemeral receivers*, for a request that names all
     receivers of the account: for each transparent class that the spend policy
     permits, also a class that the recipient excludes (below), the same three numbers
     for the unspent outputs at the ephemeral receivers of the account that storage
     treats as spendable (section 15.1), in a lock class of the policy or in none.
     The confirmations and the maturity of an output do not matter for this report
     either: every unspent output that meets the condition of section 15.1 is in it.
     For a request that names all receivers of the account, an unspent output at an
     ephemeral receiver that does not meet the condition is in no report, and such a
     request does not ask for it. The output of the first transaction of a ZIP 320
     payment is one, until its second transaction spends it. So a proposal of such a
     request with `Everything` does not say that no output is left at an ephemeral
     receiver. A request that names one ephemeral receiver alone is another matter:
     the eligible outputs at that receiver are in its lists, and the request spends
     them (section 15.1). A
     class has a cause if the greatest value is more than its floor. The request cannot hold such
     an output beside the other inputs. An output of a class that the spend policy
     does not permit is no cause: the spend policy gives the caller the choice of the
     classes. For a request that names no such scope the report is empty. The error
     has the numbers of this report apart from the others, because the caller acts on
     them in another way (below).
   - *The outputs of a class that the transaction excludes.* A transaction that spends
     a coinbase output has no transparent output (section 15.4). So a request whose
     transaction has a transparent payout, a transparent or TEX residual output among
     them, has no coinbase class as a source, also when the spend policy permits one.
     The report has, for each such class, the number and the total value of its
     unspent outputs at the receivers of the request that are worth more than the
     floor of the class, locked and immature outputs included, and without the outputs
     of the second report. For a request that names all receivers of the account,
     the ephemeral receivers are no receivers of the request, so
     neither this report nor the first has an output at one of them. An output of a
     coinbase class at an ephemeral receiver always meets the condition of
     section 15.1, because a coinbase transaction has no input, so it is in the
     second report. A class has a cause if the number is positive. Storage has
     no floor, so the selector gives the lesser of the floor and the greatest amount
     as the exclusive least value of the query, as it does for a list (section 9.2).
     A count, a total and a greatest value over all outputs of the class would not do:
     with a floor of 1,000, outputs of 3,000, 1,500 and 500 and outputs of 3,000,
     1,000 and 1,000 have the same three numbers, and two and one outputs above the
     floor. Section 15.7 does not have this query (section 15.9).
   - *The notes of a permitted value pool that is not usable*: for
     each value pool that the spend policy permits and that is not usable, the count,
     the total value and the greatest value of the unspent notes of the account in
     it, whatever their lock class and their confirmations. A value pool has a cause
     if the greatest value is more than the floor of its class. That the value pool
     holds notes is not enough, and neither is a total above the floor. Such a value
     pool is no named class, so the first report has none of its notes. The error
     has each value pool with a cause, in the pool order, with the three numbers of
     all its unspent notes, apart from the numbers of the other reports, because the
     caller acts on them in another way (below). It has no identifier of a note.
     Storage has no floor, so the count and the total can include a note worth at
     most the floor, as in the first report. Storage can give the numbers of every
     value pool: the selector reads those of the permitted value pools that are not
     usable, and no others. The method of section 9.1 has no such report
     (section 15.9).

   The outputs of the second and the third report and the notes of the fourth are in
   no candidate and not in the range test. Instances, for a send-max with `Everything` to an Ironwood recipient
   that names all receivers, a fixed fee of 1,000, an ordinary P2PKH output of 9,000
   and a mature coinbase output of 2,000 at an ephemeral receiver: if the spend policy
   permits P2PKH outputs that are not coinbase outputs alone, the request has a
   proposal for 8,000; if it permits coinbase outputs too, the request fails with
   this reason and names the 2,000.

   An instance of the fourth report: a send-max to an Ironwood recipient, a fixed fee
   of 1,000, an Ironwood note of 30,000, and an Orchard note of 50,000 while the
   wallet has no anchor for Orchard. If the spend policy permits both value pools,
   the request with `Everything` fails with this reason and names the 50,000, and the
   request with `MaxSpendable` has a proposal for 29,000. If the spend policy permits
   Ironwood alone, the request with `Everything` has a proposal for 29,000. The floor
   of a note is 0 under a fixed fee. Under a fee rule with which the floor of a note
   is 1,000, Orchard notes of 1,000 and 400 are no cause, and the request with
   `Everything` has its proposal; Orchard notes of 1,001 and 400 are a cause, and the
   error has the count 2, the total 1,401 and the greatest value 1,001.
2. **Limit exceeded.** The layout of the candidate of every eligible input breaks a
   limit, or its spend counts break the bound of the path. The error names the bound of
   the path if the spend counts break it, and otherwise the first limit that the
   layout breaks, in the order of section 6.3: the bound first, as for a request with
   `MaxSpendable`. The selector computes that layout from the numbers
   of eligible inputs of the named classes that storage gives (above), and not from
   the lengths of lists that can hold uneconomic inputs.
3. **The value.** The candidate is within the limits, and its residual is below the
   least residual `L'` that the request can deliver. `L'` is the least value of the
   residual output. For a residual output that is one shielded change output, `L'` is
   the greater of that least value and the bound of the fourth condition above: `T`
   under `Reject`, and the lesser of `T` and `K + 1` under `AddDustToFee`; under
   `AllowDustChange` `L'` is the least value itself. The error
   has the value that is missing: `L'` minus the residual of the candidate, as for
   a request with `MaxSpendable`. The selector subtracts in the integers and then
   takes the natural number. Written out, the value is the other payouts, plus the
   ZIP 233 amount, plus the mode fee, plus `L'`, minus the input totals. With one
   input of 1,100, a ZIP 233 amount of 500, a fixed fee of 1,000 and a least value of
   1, the residual is 400 below 0, and 401 are missing in both modes. In the instance of the fourth condition
   `L'` is 1,000 under `Reject`, and 500 are missing. For a TEX recipient, the least
   value of the ephemeral output is the fee of the second transaction plus the least
   value that the recipient must receive, and at least the relay dust threshold of the
   ephemeral output. No candidate fails rule V2 (the third condition above), so the
   error names no value pool.

The first reason is about the state of the wallet. Take the same view of the wallet,
the same usable value pools, the same target height and sources, the same kind of recipient, the same spend policy
and confirmations policy, and the same floors. Then no change of the limits or of the
least value removes the first reason. A change of the recipient can: a send-max to a
shielded recipient can spend the coinbase outputs that a transparent recipient
excludes. A caller who meets it can wait, can admit the lock class of a locked
input, or can use `MaxSpendable`. For the notes of a value pool that is not usable, the
caller can wait until the wallet can spend from the value pool, can make the request
with a spend policy that does not permit the value pool, or can use
`MaxSpendable`. Waiting helps only while the cause can pass: a value pool that the
protocol has retired stays not usable, and the other two ways leave its notes where
they are. To admit a lock class removes no cause of this report, which has the notes
of every lock class. For an output at an ephemeral receiver, the caller
can name that receiver alone in a separate request (section 15.1). The usual tests of
eligibility, of the value and of the limits apply to that request. The second is
about one transaction: the caller needs several, or, when only the bound of the path
is broken, a greater bound. Several transactions help only when each input fits in a
transaction by itself: a bound that admits no input, or one input whose bytes exceed
the byte budget, is no matter of several transactions. When both reasons hold, the caller learns
of the broken limit or bound only after every input qualifies. The inputs that do not qualify
now can add to the layout later, so a report "inputs do not qualify" is no promise that one
transaction can hold all the inputs.

**After the selection.** The selection, with `MaxSpendable` or with `Everything`, gives
a candidate and the change mode of the request without a split. Call its proposal the
**proposal of the selection**. Two steps follow, in this order, as steps 2 and 3 of
section 10.6 follow the search of a payment. An all-funds request has no sweep.

**The split of the change of a shielding.** Only a shielding has a change output, so
only a shielding has this step. The selector reads what the policy for change needs,
once, as in step 1 of section 10.6; if that read fails there is no split plan, and the
selector goes on to the free inputs with the proposal of the selection. The selector
asks the strategy for its change modes
with the split plan, for the candidate of the selection, as in step 2 of section 10.6.
The upper bound on the change that the policy receives is the residual of the proposal
of the selection: the input totals, minus the other payouts and the ZIP 233 amount,
minus the mode fee with one change output. Under #3036 the policy manages one value
pool; if the change of the shielding goes to another value pool, the list has no
change mode with one output in the managed value pool, and there is no split plan. A
strategy with a fixed number of outputs, as the released `propose_shielding_to_pool`
has with one, lists what it lists whatever the policy. By law S4 the splits of the
list come before the change mode with one output, in the same value pool, with fewer
outputs later; the selector takes no split in another value pool. The selector goes through the list in order, up to the change mode of the request,
which has one output and is the change mode of the proposal of the selection. Of the
change modes before it, it takes the first with more than one output in the value
pool of the change for which all of these hold:

- the layout of the candidate in that change mode is within the limits and the bound of
  the path;
- the fee rule returns a mode fee for it;
- the candidate is admissible in it: the residual, computed with that mode fee, is at
  least the least value of the residual output, each change output is worth at least
  its least value (section 6.5), and the whole residual goes to the change outputs.

For a change mode with several outputs, the least residual `L'` is so the greater of
the least value of the request and the sum of the least values of the change outputs.
The policy dust threshold does not enter here: the least value of each output of a
split is the strategy's, as for a payment (law S4).

A change mode for which the fee rule returns an error is passed over, and the error
does not end the request: a split is optional (section 10.6). A split that fails
another of the tests is skipped in the same way, and the selector goes on to the next
change mode of the list: with inputs of 13,000, a least value of 10,000 and a list of
three outputs, two outputs and one, with fees of 4,000, 3,000 and 3,000, the split
into three delivers 9,000 and is skipped, and the split into two delivers 10,000 and
is taken. If the selector takes no
such change mode, the proposal of the selection stays as it is. The selector does not
try a split again after the free inputs: a split that misses the least value of the
request by less than the value of the free inputs is not taken. Call the outcome the
**unswept proposal**, as for a payment. The free inputs keep its change mode `m`, and its
mode fee `F` is the greatest mode fee that they may give. The split plan stays the same:
the selector does not ask
for a plan again when free inputs raise the residual. A split never raises the
residual, and lowers it by the increase of the mode fee, which can be 0: by law S1 a
change mode with more outputs has a mode fee that is at least as high. The selector
tests the least value of the request against the new residual, and the least value
of each change output against its value: with inputs of 13,000, a least value of
10,000 and fees of 3,000 without a split and 4,000 with it, a split with three
outputs of at least 2,000 each passes the tests of a payment and delivers 9,000,
which is too little. For a send-max and a
coinbase shielding the unswept proposal is the proposal of the selection.

**Free inputs.** The selector adds free inputs to the unswept proposal as section 10.6
states. The value of a free input goes to the
residual output. An uneconomic input that the selector does not add does not count as
left out, also with `Everything`. These points differ from a payment.

- *Which classes take part.* A class takes part if the request names it and the rule of
  section 10.6 admits it. For a value pool that rule asks for a bundle of the value
  pool in the layout of the unswept proposal: the value pool is a source, or it
  receives the residual output or another payout. For a transparent class it asks that
  the class is a source class of the request, and it admits an uneconomic output only
  at the address of a transparent input of the unswept proposal.
  Those inputs are the transparent inputs of the selection. So when the
  selection spends notes alone, the selector adds no transparent input, also when the
  request names a transparent class and the transaction has a transparent output.
  Instance: an Ironwood note of 30,000, an Ironwood residual output, another payment
  of 1,000 to a P2PKH address, a marginal fee of 1,000 with two grace actions, and an
  uneconomic P2PKH output of 500 in a named class. The selection spends the note,
  with a fee of 3,000 and a residual of 26,000. The input of 500 would cost no fee:
  the transparent output already counts for one logical action. The selector does
  not add it, because the selection spends no output at its address, and the final
  residual is 26,000. A named value pool that the selection left out, because its
  first input costs more than it brings, takes part only under the rule for a value
  pool. A named transparent class that the selection left out has a free input only
  at the address of an input of the selection. Such an output is in the class with
  the kind and the size of that input and the other coinbase status (section 10.6). A value pool that only receives the residual
  output and is not named is no place to look for free inputs: shielding names
  transparent outputs only, so a dust note of the value pool of the change is no free
  input of a shielding.
- *Which inputs.* The free inputs of a class are its inputs worth more than 0 and no
  more than the floor, from the most-valuable list of the class with its uneconomic
  inputs (sections 9.2 and 15.7), for the lock classes of the policy together, at
  the receivers of the request, in the order of the list. For a transparent class
  they are those of these inputs at the address of a transparent input of the
  selection. They are not in the lists
  of eligible inputs that the selection reads. An input that one of the four reports
  of `Everything` has is in no list, so it is no free input. The order of the classes
  is that of section 10.6: the value pools first, then the transparent classes.
- *The residual is computed again.* For each new candidate the selector computes the
  residual from the input totals of the candidate, the other payouts, the ZIP 233
  amount and the mode fee of the candidate in `m`. A test with the old value would
  leave the value of the free inputs as a surplus, which is not what the transaction
  has. For send-max the payment changes; for shielding the total value of the change
  does. For a TEX recipient the ephemeral output grows; the fee of the second
  transaction stays as the request has it, and the recipient receives the rest.
- *The tests of a new candidate.* The input totals with the free inputs, and their
  sum, are in the range of `Zatoshis` (the range test of the request covers the
  eligible inputs alone); the mode fee in `m` is at most `F`; the layout is within the
  limits and the bound of the path, with the free inputs counted (the number of
  coinbase outputs of a coinbase shielding holds for all inputs together); and the
  candidate is admissible in `m` with the new residual. For a split, the strategy
  divides the whole new residual again among the change outputs, so the value of one
  output need not grow. A new candidate that fails a test is not kept, and the
  proposal stays as it was; no error ends the request. For a new candidate whose
  mode fee is available and at most `F`, the test of the value cannot fail: the
  unswept proposal is admissible and a free input is worth more than 0, so the new
  residual is above the least residual under every dust action. Such a candidate
  fails by the range, by a limit or by the bound of the path. With a fee rule that
  has no fee for some count and the fee `F` for a greater one, which law S1 permits
  and the two fee rules of the repository do not do, a candidate can also be passed
  over for its fee alone. So the two remarks of section 10.6 on a shorter part that
  fails by its value where a longer part passes, and on the fee under `AddDustToFee`,
  are about a payment. An
  all-funds proposal pays exactly its mode fee, so the bound "at most the fee that
  the unswept transaction pays" of section 10.6 holds for every
  candidate that passes the test of the mode fee and is admissible. The selector reads the list of
  change modes once, for the candidate of the selection, and keeps it for the free
  inputs: it does not ask the strategy again when a free input changes the sources,
  so the test of the list of section 10.6 has no part here. Rule V2 holds for every
  candidate (above).
- *No sweep.* An all-funds request has no sweep. It has its own selection and its own
  rule for free inputs.

**What holds for the final proposal.** The claims of the selection are about the
proposal of the selection: for `MaxSpendable` the greatest residual of the selections
with at least one input that are within the limits and the bound, and for
`Everything` every eligible input. The final proposal has the inputs of the selection, and after
them the free inputs. So with `Everything` it still has every eligible input, and its
other inputs are worth no more than their floors. Its residual is at least that of the
unswept proposal, which is at most that of the proposal of the selection: free inputs
raise the residual by their value, and a split lowers it by the increase of the mode
fee. The final residual is not
claimed to be the greatest: the free inputs come in a fixed order that claims no
maximum (section 10.6). The final proposal is admissible, pays exactly its mode fee,
and delivers its whole residual.

Two consequences. Both instances have a shielding with one
Ironwood change output, a ZIP 317 rule with a marginal fee of 1,000 and ten grace
actions, and ample limits apart from the one named, so the fee is 10,000 throughout.

- The two steps follow a proposal, and no failure: a request can fail for a value
  that its uneconomic inputs would supply. Under `Reject` with a policy dust
  threshold of 1,000 and a least value of at most 1,000, a P2PKH output of 10,900
  and an uneconomic P2PKH output of 600 at the same address (the floor is 1,000): the
  selection has a
  residual of 900 and the request fails with 100 missing. With both outputs the
  residual would be 1,500 at the same fee.
- With `MaxSpendable` an eligible input can stay unspent beside a free input of
  another class. An eligible P2PKH output of 39,000 with an input of 151 bytes, an
  uneconomic P2PKH output of 500 at the same address, an eligible output of 38,000
  with an input of 179 bytes, and a byte budget of 320: the two eligible inputs take
  330 bytes, so the selection spends 39,000, with a residual of 29,000. The free
  input makes 302 bytes, fits in the budget and costs no fee, and the final residual
  is 29,500.

The three paths differ in their input classes and in their residual output:

| Path | Input classes | Residual output and change mode | Further conditions, kept from today |
|---|---|---|---|
| Send-max (`propose_send_max_transfer`) | the notes of the usable value pools that the spend policy permits, and the transparent outputs that the spend policy permits | the payment to the recipient; "no change output" | For a TEX recipient, the residual output is the ephemeral output, and the recipient receives its value minus the fee of the second transaction. The recipient must receive a positive value. A transparent payment must be worth the relay dust threshold of its output (section 15.1). A memo for a transparent recipient is an error. |
| Shielding (`propose_shielding`, `propose_shielding_to_pool`) | the transparent outputs at the given receivers that qualify for the purpose "shielding" | the change, in a shielded change mode in the fallback value pool, or in the value pool that the caller names | The residual output must be worth at least the shielding threshold of the caller. Every input must belong to the account. |
| Coinbase shielding (`propose_shielding_coinbase`) | the coinbase outputs at the given addresses, up to the count that the caller gives | the payment to the given shielded address; "no change output" | The payment must be worth at least the shielding threshold of the caller. |

In shielding, the residual output is the change. The split plan of the note-management
policy therefore applies to the notes that shielding creates (section 8.7).

**The version in shielding and in send-max.** The selector makes one selection, at
version 7, with the legacy and the post-quantum outputs that the request names.
The released code makes the selection for shielding at the
suggested version when it selects no post-quantum output: if no post-quantum output
passes the bound on the bytes and the bound on the count, the released code selects
again, among the legacy outputs, at the suggested version
(`input_selection.rs:3844-3875`).

**Transparent inputs in send-max.** Send-max follows the
spend policy, as a payment does (section 15.4): its input classes are the notes of the
usable value pools that the spend policy permits, and the transparent outputs that the
spend policy permits, by receiver and by coinbase status. The consensus rule for coinbase outputs applies as in
section 15.4: a transaction that spends a coinbase output has no transparent output, so
a send-max to a transparent recipient or to a TEX recipient has no coinbase class as a
source. The released `propose_send_max_transfer` spends notes only, and #3740 adds a
send-max with legacy and post-quantum outputs that refuses coinbase outputs.

**Checks that stay.** The released code makes further checks on the inputs and on the
destination of these paths: who owns each input, also of an output that the selection
leaves out; whether the value pool of the destination is open and the account has a
receiver in it; whether a coinbase output is mature. This section does not restate them.
They stay, as preconditions or as conditions on what storage returns.

### 15.6 The post-quantum transfer

**A transfer to the post-quantum receiver is a send-max or a payment.** The released
function `propose_move_to_pq_receiver`
(`zcash_client_backend/src/data_api/wallet/pq_transfer.rs`) moves funds of an account to
the post-quantum receiver of that account. Its caller says, for each of four sources,
nothing, all of the source, or an exact amount; an exact amount of the legacy outputs
is an error. This design has no request of its own for it. The two requests of sections 10 and 15.5 do the same:

| The caller wants | Request of this design |
|---|---|
| all of some sources | a send-max whose recipient is the post-quantum receiver of the account, with a spend policy that permits those sources (section 15.5) |
| an amount from a source | a payment to that receiver, with a spend policy that permits that source (sections 10 and 15.4) |

The caller names the receiver by an address with that receiver alone.
Every transaction has version 7. The output is transparent, so no
coinbase class is a source (section 15.4). The change of the payment goes where the
change strategy sends it (sections 8.4 and 15.3). Under `ShieldChange` and
`TransparentChangeAllowed` it goes to an open value pool, or to a source value pool in
the first stage of closure if the account can receive change in no open one. If the
account can receive shielded change for the transaction nowhere, the list has no
change output under `ShieldChange`, and the transparent change output of the account
under `TransparentChangeAllowed`. Under `RequireTransparentChange` it is always that
output. That output is post-quantum beside a post-quantum input, and otherwise the
output that the account has for its transparent change, of whatever kind. So a
transfer from notes to the post-quantum receiver can leave its change at a legacy
receiver, if that is the transparent change receiver of the account. Five things
that the released function can do have no single request here:

- an exact amount from one source together with all of another, in one transaction:
  the caller makes two requests, and pays the fee of two transactions. The two
  transactions are not one proposal, and the second request must not spend the change
  of the first;
- exact amounts from several sources at once: a payment names one amount that
  arrives, and the sources that it may draw on, and does not say how much each source
  gives;
- a mode for each source: a send-max has one mode;
- an exact amount as the amount that leaves the source, with the fee taken from the
  output: a payment names the amount that arrives, and its fee comes on top. A payment
  of the amount less the fee can be the same transaction. It need not be: the
  selector chooses its inputs, the dust action applies to the change (the released
  function returns every excess as change), and free inputs or a sweep can come in;
- a quote of the fee without a proposal (`quote_move_to_pq_receiver`), which also
  returns a fee when the output would be worth nothing: a caller of this design has
  the fee from a proposal alone.

A function that forms one of the two requests for a caller of the released function
must refuse the combinations that have no request, and must look up the receiver
itself: the selector does not test that the recipient is a receiver of the account.

A send-max with `MaxSpendable` leaves out a permitted value pool that is not usable
(section 15.5), so its caller does not learn of the notes there. A send-max that names
an ephemeral receiver has no permitted value pool in this sense (section 15.1). A send-max with
`Everything` fails with the first reason when one of those notes is worth more than
the floor of its class. The error then has the value pool, with the count, the total
value and the greatest value of its unspent notes. The released function has no error for such a value pool
as such: what it returns depends on whether the wallet has a common height, on the
checkpoint of the value pool, and on the notes that the query returns.

The released function can stay as a function that forms one of the two requests, or
go; that is for the implementation. The two mobile SDKs hold no call of it at the revisions that were searched
(`zcash-android-wallet-sdk` at `9ecea8f9`, `zcash-swift-wallet-sdk` at `1e632565`; both
pin `zcash_client_backend` 0.25.0).

### 15.7 Storage for transparent outputs

One method returns bounded lists of transparent outputs, as the method of section 9.1
does for notes. The call names the purpose of the spend: a payment or shielding. The
sizes of the inputs are those of version 7. Storage passes the purpose to the confirmations function of
section 9.3. A query names:

- the kind of output: legacy or post-quantum;
- the receivers, or all receivers of the account;
- whether the outputs are coinbase outputs, other outputs, or both;
- the lock classes: the preferred lock class alone, or both, as for notes
  (section 9.2);
- for each input class, the least value, which is exclusive, and the greatest number of
  outputs of its list. The selector names the cap of the class (section 15.1). Two
  classes can have different caps: with a byte budget of 300 and classes of the sizes
  100 and 150, the caps are 3 and 2. A length of 0 is a valid length here; the method
  for notes takes a positive length (section 9.1). With a length of 0 the list of the
  class is empty, and its remainder has the count of all qualifying outputs and their
  total value, which is absent if it is more than `MAX_MONEY`.

The result of a query has one list for each input class (section 15.1), with the most
valuable outputs first, and a remainder for each list. Among outputs of equal value in
a query for both lock classes, the output of the preferred lock class comes first.
Among outputs that these two rules do not separate, the transaction identifier decides,
by its serialized bytes in ascending order, and then the index of the output,
ascending: a transparent output has no position in a note commitment tree. One call
answers the queries for the preferred lock class and for both lock classes from one
view of the wallet. The contract of section 9.2 for a bounded list and its remainder
applies to each list. A class whose cap is 0 has an empty list, and its remainder can
still count outputs. A coinbase output qualifies only
if the consensus rule for coinbase maturity allows its spend at the target height
(section 15.4). An output whose coinbase status storage does not know counts as an
output that is not a coinbase output. A list for each size is needed
because many valuable outputs of a large size would otherwise hide the outputs of a
smaller size. The contract of section 9.2 applies: only qualifying outputs count, and
one call has one view of the wallet.

The selector names 0 as the least value. The uneconomic outputs of an input class then
come at the end of the list of the class. The list holds an uneconomic output only if it
holds every eligible output of the class. Section 9.2 gives the same rule for the
most-valuable lists of notes. The selector takes free inputs from these outputs,
and only those at the address of a transparent input that the transaction has without
its free inputs (section 10.6). Each output of a list comes with its address. The
query does not name addresses for the uneconomic outputs. An uneconomic output at
another address can therefore take a place of the list that the cap of the class
bounds, and the list then lacks an output that could be a free input. Instance: a
payment of 20,000 in Ironwood with shielded change, a ZIP 317 rule with a marginal fee
of 1,000 and five grace actions, ample limits apart from the byte budget, a P2PKH
output of 40,000, an output of 500 at its address, an output of 600 at another
address, and a byte budget of 302, so a cap of 2. The list has the outputs of 40,000
and 600. In this instance the selector adds no free input, and the change is 15,000,
although the inputs of 40,000 and 500 fit the budget and cost no more. With a byte
budget of 453 the list has all three, and the selector adds the output of 500, for
change of 15,500. With an output of 500 in the place of the output of 600, the two
uneconomic outputs have one value, and among outputs of one lock class the outpoint
decides which of them the list holds: the change is 15,500 if the output at the address of the input comes first,
and 15,000 if the other does. The order of a list is fixed down to the outpoint for
this reason too (above). A free input is optional, so the query stays as it is.

The list and the remainder of such a query count the uneconomic outputs too. For the
number and the total value of the eligible outputs of each input class, which the test
of section 10.1 needs, the selector makes a second query in the same call. Its least
value for each input class is the floor of that class, and its other conditions are
those of the first query. Section 9.2 does the same for notes. Two input classes can
have different floors, which is why a query names a least value for each. Where the
floor of an input class is 0, the first query already has those numbers for the class.

The floor of a transparent class is a natural number, and it can be more than
`MAX_MONEY` while the marginal fee is an amount. An instance: a rule from
`FeeRule::non_standard` from NU8 with `D` = 160 and the marginal fee `MAX_MONEY / 5`.
A post-quantum input of 7,903 bytes has the floor of ten marginal fees, which is twice
`MAX_MONEY`. A query names its least value as an amount. Where the floor of a class is
at least `MAX_MONEY`, the selector names `MAX_MONEY`. The least value is exclusive, and
no output is worth more than `MAX_MONEY`, so the query has the same qualifying outputs
as the floor would give: none. The selector keeps the floor itself for every
comparison of fees.

For `Everything`, the result also has, for each named input class, the count, the total value
and the greatest value of the unspent outputs that qualify in no lock class of the
policy. An input class has an
eligible output that does not qualify exactly when that greatest value is more than the
floor of the class (section 15.5). Storage needs no floor for this report.

For `Everything` with all receivers of the account, the result has a second report, from
the same view of the wallet. It has the same three numbers
for each transparent input class that the spend policy permits, also a class that the
transaction excludes (section 15.5), for the unspent outputs at the ephemeral receivers of the account
that storage treats as spendable (section 15.1), in a lock class of the policy or in
none, and whatever their confirmations and their maturity. The query does not name
those receivers. So such an output is in no list and in
no remainder, it is no free input, and the first report does not count it. The selector
reads the second report only for the error of section 15.5: an input class has a cause
of that error exactly when the greatest value of the class is more than its floor.

The method takes the place of `select_spendable_transparent_outputs` and
`select_spendable_pq_outputs`. Both receive a target value today, and the first also
receives a fee rule (`data_api.rs:2380,2424`), against principle 5.

### 15.8 Differences from the released code

"Today" in this table is the code at commit `d43baaf3fb`.

| # | Today | New rule |
|---|---|---|
| T1 | The selector gathers legacy outputs once, for the sum of all payments, and again when the required value grows. It bounds them by a count at the P2PKH size (`input_selection.rs:950-1030,1852-1895`). | The first two parts of section 15.4. The byte budget bounds the legacy inputs by their real sizes. |
| T2 | The selector gathers post-quantum outputs when a pass makes no progress, for the value that is missing (`input_selection.rs:2107-2158`). | The third part of section 15.4: as few post-quantum outputs as give a result. |
| T3 | The strategy tests "fully transparent" by the value of the shielded inputs and of the shielded outputs, and by the absence of a change memo (`fees/common.rs:68-80,408`). It prices a transparent change output as a post-quantum output whenever an input is post-quantum, and otherwise by the kind of the transparent receiver of the account; it does not ask whether the wallet could spend the change output (`fees/common.rs:434-449`). It prices one destination of the change, and does not go on to another when that one fails. | The strategy lists change modes by its policy and the source classes (section 15.3): by the value pools that are sources, and by whether a source class holds coinbase outputs or post-quantum outputs. It reads no value of an input or of a payout. It lists a transparent change output only if the wallet knows the size of an input that spends it. The selector tries the listed change modes in order. |
| T4 | Which uneconomic transparent inputs the strategy keeps depends on the order of the inputs (`fees/common.rs:1438-1444`). | The search selects no uneconomic input. After the search, the selector adds uneconomic outputs as free inputs where they add no fee: class by class in the order of the classes of section 10.6, and within a class most valuable first, and only at the address of a transparent input that the transaction has without its free inputs. A smaller legacy output can so come before a larger post-quantum output. Section 15.7 fixes the order of the list of a class down to the outpoint, so the choice does not depend on an order that a backend happens to use. |
| T5 | Send-max spends every note that storage returns. If the transaction breaks a limit, the caller gets an error (`wallet.rs:1313-1314`). | Send-max takes the selection of the greatest value within the limits, when the work of the request is within the work limit (section 15.5). With `Everything` the candidate is every eligible input, and the request is an error if storage reports an input above its floor that does not qualify, or a note above its floor in a permitted value pool that is not usable, or if that candidate breaks a limit or delivers too little (section 15.5). The released SQLite backend applies the lock filter before its check under `UnspentOrError`, so a locked note that the policy does not admit does not by itself give the error today (`zcash_client_sqlite/src/wallet/common.rs`). |
| T6 | Send-max computes the fee from a fee rule that the caller passes, without a change strategy. | Send-max uses the layout and the mode fee of section 6. |
| T7 | Shielding takes every candidate within a count or a byte budget, and selects again without the inputs that the strategy rejects. If the transaction breaks the size bound, the caller gets an error. The threshold of the caller is compared with the total of the balance, which includes the fee. A strategy with several outputs can split the change of a shielding; `propose_shielding_to_pool` has a strategy with one output. No released path adds free inputs after a selection. (`input_selection.rs:3306-3387`, `fees/zip317.rs:286-363`, `wallet.rs:1516-1578`.) | Shielding takes the selection of the greatest value within the limits (section 15.5), and of two inputs of equal value in one class the input of the preferred lock class; between two classes the order of the choices decides, whatever the lock classes. The threshold of the caller is a least value of the change that the shielding delivers, after the fee: inputs of 11,000 with a fee of 3,000 and a threshold of 10,000 pass today and fail here. The selector fixes the inputs with one change output, then takes a split from the list of the strategy, and then adds free inputs. The released selector orders the outputs by value and then by outpoint, whatever their lock classes, and under `Everything` the wallet checks separately that no economic output is left behind (`input_selection.rs:3710-3738`, `wallet.rs:1463-1485,1581-1589`). |
| T8 | Coinbase shielding does not check the shielded action limits (`wallet.rs:1962`). | Every path applies the action limits, the size bound and the byte budget. The bound of the caller on the number of coinbase outputs is on the outputs of all coinbase classes together, as in the released code, which takes the first outputs of one list for all addresses (`input_selection.rs:3486-3530`). |
| T9 | The post-quantum transfer makes one further selection for a pool with an exact amount if a limit is exceeded. It bounds the legacy inputs with the default share of a block. An exact amount needs no Ironwood receiver when the notes are worth exactly the amount, and the transaction then has no change output. | This design has no request of its own for the transfer. Its caller makes a send-max or a payment to the post-quantum receiver, with the selection, the limits and the errors of that request; the byte budget is the configured one. Section 15.6 names what the released function can do and no single request does. |
| T10 | Storage receives a target value and a fee rule for transparent outputs. | Storage returns bounded lists for each size (section 15.7). |
| T11 | The selector checks the rule for ephemeral receivers on the selected inputs, and `propose_transaction` does not check it. | A request that names an ephemeral receiver spends from that receiver alone, on every path. A request that also names another transparent receiver is an error before the selection. A value pool that the spend policy permits is no source of such a request and no error (section 15.1). |
| T12 | `CoinbasePolicy` permits coinbase outputs or other outputs, and never both. Its documentation gives as a consensus rule one that the protocol specification does not have: one shielded output, no change, and no other inputs (`input_selection.rs:736-740`). `propose_transaction` does not check the consensus rule for coinbase outputs. | The spend policy can permit both. The selector enforces the two consensus rules of section 15.4 and no rule beyond them. |
| T13 | The strategy tests a transparent change output against the policy dust threshold alone. Under `AllowDustChange` it creates a transparent change output of any positive value (`fees/common.rs:851-877`). | A transparent change output is worth at least its relay dust threshold under every dust action (section 15.3). |
| T14 | The selector tests a post-quantum payout against its relay dust threshold (`check_pq_payment_dust`, `input_selection.rs:87`): for a payment under `Reject` only (`input_selection.rs:1227-1228`), and without a condition for a send-max, which has no dust policy (`input_selection.rs:3040`), and for the post-quantum transfer (`pq_transfer.rs:161`). No such test was found for a payout to a P2PKH or P2SH address. | A request with any transparent payout below its relay dust threshold is an error, under every dust action (section 15.1). |
| T15 | This cell assumes that the fee calls and the checked arithmetic of the released strategy succeed, including the addition of `K` to the fee where the strategy makes that check (`fees/common.rs:881-886`), and that the check for uneconomic inputs passes (`fees/common.rs:672-715`). The released strategy first prices the transaction without a change output. For a transaction whose flows are all transparent without a change memo, or whose change would be transparent, inputs worth exactly the payments plus that fee give no change output and that fee (`fees/common.rs:727-733`). Inputs worth less are `InsufficientFunds`, with that sum as `required`. For inputs worth more, the strategy computes the change `c` from the fee of a transaction with a change output. A negative `c` is `InsufficientFunds`, with the payments plus the fee with a change output as `required`, under every dust action (`fees/common.rs:803-807`). The rest of this cell is for a change that would be transparent, with a transparent change receiver. If `c` is zero, the strategy omits the change output and proposes the fee of a transaction that has the output (`fees/common.rs:812-826`). Under `AddDustToFee` without a change memo, a `c` below the policy dust threshold and at most `K` goes to the fee, and the strategy omits the output and proposes that fee plus `c`; a `c` below the threshold and above `K` becomes a change output (`fees/common.rs:878-903`). The released builder computes the fee from the fee rule for the layout that it builds, and fails with `ChangeRequired` when the inputs exceed the outputs plus that fee (`zcash_primitives/src/transaction/builder.rs:2095-2096,2197-2206`). So a proposal of the released strategy that pays more than the fee of its own layout is not a built transaction. | A transaction without a change output pays the mode fee of its own layout, plus a surplus that rule V1 of "no change output" admits (section 15.3), and the builder receives the fee of the proposal (section 8.5). Take a base list of "no change output" and then a transparent change mode, and a candidate for which both mode fees are available, both layouts are within the limits, and the test of the range and rule V2 pass. Write `r` for the surplus without a change output, `c` for the value that the transparent change output would hold, `Q` for its dust cutoff and `D` for its relay dust threshold. If `r` is negative, the candidate fails rule V0 in both change modes. If `r` is 0, the transaction has no change output, under every dust action. For a positive `r` with `c = 0` and `r ≤ K`, the candidate passes under every dust action: the transaction has no change output and pays `r` above the mode fee of its own layout, which gives the fee of a transaction with the output. For every other positive `r`: under `Reject` the candidate passes exactly when `c ≥ Q`, with a transparent change output; under `AllowDustChange` exactly when `c ≥ D`, with a transparent change output; under `AddDustToFee` it has a transparent change output if `c ≥ Q`, it has no change output and pays `r` above the mode fee of its own layout if `c < Q` and `r ≤ K`, and it fails otherwise. Two differences from the released strategy, under the assumption of the left cell and each for a positive `r`: with `c = 0`, the candidate fails here if `r > K`, and otherwise both propose the same fee, which the released builder refuses and the builder of this design takes from the proposal; with a negative `c`, the released strategy fails, and the candidate passes here under `AddDustToFee` if `r ≤ K`. The default of `T` can also differ (section 6.5). |
| T16 | No policy gives a transparent change output to a transaction with a shielded input of a positive value, "so that shielded value never flows to the transparent pool as change", and `ShieldChange` gives none to any transaction (`fees/common.rs:409-425`). The strategy does not read the coinbase status of an input (`fees/common.rs` has no test of it). So for a transaction that spends a coinbase output and no note: with `TransparentChangeFromTransparentInputs` it can propose a transparent change output, which the consensus rule of section 15.4 forbids; that needs no change memo, a transparent change receiver and a surplus that can hold the change. With `ShieldChange`, a shielded payment of a positive value, no change memo, a shielded destination for the change and inputs that cover the payment at exactly the fee without change, it prices a shielded change output. If the fee with that output is higher, it reports insufficient funds. If the fee is the same, it returns a change output worth zero under `Reject` and under `AllowDustChange`, and no change output under `AddDustToFee` with a positive threshold (`fees/common.rs:851-903`). Row 2 takes that exact payment without a change output under every dust action. An instance: a P2PKH coinbase input of 43,000, an Ironwood payment of 40,000, change in Ironwood, 1,000 for each logical action; the fee is 3,000 with one Ironwood output and with two. (With no shielded flow of a positive value and no change memo, the released strategy also returns no change for an exact payment, under every policy.) Both comparisons are of the calls of the strategy. They assume, as row T15 does, that the fee calls, the checked arithmetic and the test for uneconomic inputs succeed. They were not run, and they say nothing of which inputs the released selector passes to the strategy. | Rows 3 and 4 of the table of section 15.3: for a transaction that spends no coinbase output, without a change memo, the strategy lists "no change output" and then one transparent change output under `TransparentChangeAllowed` if its list of shielded change modes is empty, and under `RequireTransparentChange` in every case, also for a transaction that spends a note. Under `ShieldChange` it lists none. The output has the kind that the transaction needs, post-quantum beside a post-quantum source class. The strategy lists it only if the account has a transparent change receiver of that kind and the wallet knows the size of an input that spends the output; otherwise the list is "no change output" alone. Row 2: a transaction that spends a coinbase output has no transparent change output, and has "no change output" before its shielded change modes when the caller gave no change memo. |
| T17 | Under a policy that admits locked outputs, storage orders the transparent outputs by lock class first and by value second (`zcash_client_sqlite/src/wallet/locking.rs:358-377`), and the selector gathers legacy outputs in that order toward its target, within its bound on the count and with what the wallet holds, before it selects a note. It gathers again, and gathers post-quantum outputs, with the same policy (`input_selection.rs:996-1029,1267-1296,1846-1895,2106-2144`; `zcash_client_sqlite/src/wallet/transparent.rs:2942-2967`). So a legacy output of the other lock class can be spent before a note of the preferred lock class, and the selector does not try the whole payment with the preferred lock class first. | The groups of lock classes come first: the selector goes through every set of transparent inputs and every attempt with the inputs of the preferred lock class alone, and then through both lock classes (section 15.4, "Lock classes"). The order legacy outputs, notes, post-quantum outputs holds within a group. |

### 15.9 Still not designed

- **The migration:** the order of the pull requests, and what each one removes. The
  design ships in a breaking release of its own.
- **The ZIP 321 parameter for a ZIP 233 amount.** ZIP 321 has no such parameter today. The
  parameter, the `zip321` type that carries it, and a storage column for the amount
  belong to #3755.
- **The note-management policy itself:** the target distribution, the planner and the
  histogram query are the subject of #3036.
- **The eligible notes of a named value pool, for an all-funds request.** Section 15.5
  needs, for each named value pool, the number and the total value of the eligible
  notes in the lock classes of the policy. For a value pool with a query they follow
  from the oldest-first list and its remainder. What is missing is a way to get them
  for a value pool whose cap is 0, for which the selector makes no query.
- **The outputs of a class that the recipient excludes, for `Everything`.** For a
  request with `Everything` whose transaction has a transparent payout (a transparent
  or TEX residual output among them), section 15.5 needs the number and the total
  value of the outputs worth more than the floor in each coinbase class that the spend
  policy permits, at the receivers of the request, locked and immature outputs
  included, and without the outputs at ephemeral receivers that the second report
  has. Section 15.7 has no such query.
- **The notes that do not qualify, for `Everything`.** Section 15.5 needs to know
  whether a named shielded class has an unspent note worth more than the floor that
  does not qualify, for example a note that another owner has locked. Section 15.7 has
  that report for transparent outputs. The method of section 9.1 has none for notes, and
  the selector makes no query at all for a value pool with a cap of 0. The report must
  cover such a value pool too.
- **The notes of a permitted value pool that is not usable, for `Everything`.** For a
  request with `Everything`, section 15.5 needs the count, the total value and the
  greatest value of the unspent notes of the account in each value pool that the
  spend policy permits and that is not usable. A request
  that names an ephemeral receiver needs no such report (section 15.1). The
  selector makes no selection query for such a value pool (section 9.1), so the
  report is an aggregate of its own. The released SQLite backend has none. Under
  `MaxSpendMode::Everything` its selection query fails with `IneligibleNotes` on a
  note that the query returns and that the wallet cannot spend at the anchor, and
  the error has neither the note nor the value pool. The query returns the notes of
  the account that pass its conditions on the value, the keys, the transaction, the
  spent state and the lock filter, so a note that the lock filter leaves out gives
  no error there, and gives one here. The query compares the value of a note with
  the ZIP 317 marginal fee at the target height, whatever the fee rule of the
  caller is; the floor of this design is that of the caller's rule, and it is 0
  under a fixed fee. The wallet must also have an anchor height at all, or both
  modes fail before the query (in the tree of this branch:
  `zcash_client_sqlite/src/wallet/common.rs:690`, `:697`, `:731`, `:779-786`).
- **The forms of the bundles in a proposal** (sections 6.6 and 8.5). The design needs three
  things that no release has:
  - *The forms in the proposal and in its serialized format.* Today a proposal can record the
    number of dummy outputs of each shielded bundle (`DummyOutputs` in `proposal.proto`). It
    records no minimum of a padding and no `enableOutputs` flag.
  - *The builder.* The design needs a builder of `zcash_primitives` that applies the consensus
    rules alone and builds the forms that its caller states, among them a Sapling bundle
    without outputs and an Orchard or an Ironwood bundle with `enableOutputs` 0. The released
    builder takes the padding of the Orchard bundle and of the Ironwood bundle from its caller
    (`BuildConfig::Standard`). `Builder` uses the default padding of `sapling-crypto` for the Sapling
    bundle, and the released builder always uses the default flags. `orchard` 0.17.0 can build a
    bundle with `enableOutputs` 0. zcash/librustzcash#3912 has this builder (section 6.6).
  - *The counts of the forms in the fee code of the wallet.* The fee code counts at least two
    Sapling
    outputs for every bundle with a spend (row D37 of section 11), and it assumes the
    default flags (`fees/orchard.rs:22`). No pull request has this part.

  The wallet must move to all three in one change: as long as the builder
  computes the fee from the fee rule (section 8.5), it refuses a transaction whose fee
  differs from the fee of the layout that it builds.

  The form of the second stage needs one thing more. `sapling-crypto` 0.10.1 pads the
  outputs of every bundle that has a spend to two. zcash/sapling-crypto#261 makes the
  padding a field of `sapling_crypto::builder::BundleType::Transactional`. A padding
  whose minimum number of outputs is zero then gives a bundle without outputs for a transaction
  with at least one requested spend and no requested real output, and
  `BundleType::num_spends` and `BundleType::num_outputs` return the counts of the bundle
  that a builder builds. The wallet needs that form when a value pool reaches the second stage, or
  when a caller puts a value pool there. zcash/zips#1582 is a draft, and the consensus states of
  today put no value pool in the second stage.

## 16. Rationale

**Why the rules fix the mode first.** A model without modes treats `compute_balance` as a
function of the spend counts and the sum of the input values. It makes two claims on that
assumption. The first claim: the most valuable notes decide whether a payment is
possible. The second claim: once a candidate breaks one of the limits, no larger
candidate needs a test. Both claims have counterexamples. `compute_balance` chooses the mode (section 4), so
neither claim holds for it. Once the mode is fixed, the first claim holds for sufficient
candidates (section 6.9), and the second claim is property B2. That is why the new rules
fix the mode first.

**Why the rules are new.** The current rules for change do not give the properties that a
complete search needs (section 4), and one current rule gives a transaction that the
builder rejects. This document therefore states rules that are
chosen for the laws of section 8.3, and lists the differences (section 11).

**Why a transaction has exactly the change outputs of its mode.** If the strategy could
omit the change output under `AddDustToFee` within one mode, the layout would depend on
the input totals, and property B1 would fail. A change output in every transaction that
spends notes, with the value zero where nothing is left, would keep property B1. This
design does not take that form: a change output has the value zero only with a change
memo. Property B1 still holds, because "no change output" is a change mode of its own, with its own
layout and its own mode fee. A candidate is admissible in it only for a narrow range of
surplus, so the mode is not a lower-bound mode. The selector therefore evaluates that
change mode for the candidates that it generates, and section 10.4 has a search of its own
for the least count with a surplus of at least 0. The reason is that the padding of
the builder, and not a change output of the value zero, hides whether the sender receives
change. Section 6.2 says how far the default padding does that.

**Why rule V2 is stated for the whole surplus.** A rule for the change alone has a counterexample to
law S2 at a fee of zero. Under `AddDustToFee`, a candidate of low value passes the
Orchard rule because the strategy adds its surplus to the fee. A candidate of higher
value fails the rule, because its surplus goes back to Orchard. With the whole surplus,
rule V2 does not depend on the dust action, and the counterexample fails rule V2 at every
value.

**Why closure is a state that the caller supplies.** The protocol closes a value pool to move value to a newer value pool, and will do so
again. The arguments of sections 6.8 and 6.9 never use which value pool is closed. They
use only the form that rule V2 takes. So the lemma holds for every assignment of closure
states, with the same proof. The four states form a chain. An assignment of states to
the value pools is ordered value pool by value pool. The selector takes the join of two
assignments: the assignment of the caller, and the assignment of the consensus rules.
"A stricter state admits less" (section 6.6) says that the set of transactions that the
rules admit is antitone in that order.

**Why the selector builds no canonical crossing.** Privacy for a migration is the task of `zcash_pool_migration`, and locks make
the selector respect a migration in progress. The first try of the released code would
be the only reason for four parts of a design: an
unpadded Ironwood bundle in the layout, a flag for an exact fee, an exception to law S3,
and a second search with its own anchor. Without the first try, law S3 holds for every mode and for all spend
counts in which each source value pool of the mode has a spend. The two consequences of section 8.3 therefore hold without a distinction of
cases, and so does the argument for reason 4 of section 10.8. The search for a single
note serves only the first try, so this design removes that search, and
`NoteSelection::PreferSingle` with it.

**Why the most-valuable list has no bound at the floor.** The cap bounds the list, and
the list orders by value. A dust note therefore appears only where the list has room
after the eligible notes, and the list costs the selector nothing more. No search selects a note that is worth no more than the floor, so the search leaves
the dust of a closed value pool behind. Free inputs can spend such notes, also without a
sweep. A sweep can spend one too, if its policy admits the note (section 10.6).

**Why the search has no second pass for dust.** A second search under the rules of `AllowDustChange`, to find exact totals and to
report dust, generates other candidates than the first search, so its report could be
wrong. The selector reports dust from the candidates that it evaluated.

**Why the selector adds no input to obtain change.** The rule rests on a
model in which each output has an **effective value**: its value less a price for its
spend. A change output has an effective value too, because the wallet pays to spend it
later. Bitcoin Core's coin selection has the same two quantities: the effective value of
an input, and a cost of change, which is the fee to create the change output plus the
fee to spend it, each at its own fee rate. The model is a convention for prices, and not
a statement about the fees that ZIP 317 gives.

Take a candidate whose change output would hold `c`, and a larger candidate that has
that change output. Give the creation of the change output one price in both, and give
the spend of each further input one price, whether the wallet spends it now or later.
In the model, the larger candidate then differs from the transaction without a change
output by the price of the spend of the change output, less `c`. It pays more exactly
when that price is above `c`. With a price of 1,000 and `c` = 200, the larger candidate
pays 800 more. The model does not say that a change output below its dust cutoff always
loses. With a price of 1,000, a threshold of 2,000 that the caller set and `c` = 1,500,
the model favours the change output by 500, and the policy still declines it.

The fees of ZIP 317 differ from the model in both directions. An input or an output
need not raise the fee: the fee counts the greater of the input actions and the output
actions, and the grace actions set a least number of actions, which can hide an
increase. The first spend of a bundle can cost more than the floor (section 8.3). This design treats the difference as a discount that is applied last, so it
does not decide which inputs the search takes. The selector computes the mode fee of the
layout of each candidate, and a transaction pays that fee plus an excess that rule V1
permits. What the search gives up is not bounded by `c`. An instance: one P2PKH output of 53,200, two payments of 25,000 to P2PKH
addresses, the standard byte rates, a marginal fee of 1,000 and two grace actions. Two
further P2PKH inputs cost no fee in the transaction with three outputs, which saves the
200. Suppose that a later transaction has two other P2PKH inputs and at most two
outputs. With the two inputs it has four actions, and with the one change output it has
three, which saves 1,000 more. Section 10.6 uses free slots only for inputs that are
worth no more than their floor (section 14.3 has an instance).

The same model gives the default of the policy dust threshold for a ZIP 317 rule
(section 6.5): the price of the spend of a change output is the floor of its input
class.

**Why three terms for dust.** The released code and the node software use "dust" for two
values. The first is a value of the wallet: an output worth less than the fee of the
action that spends it. The second is a value of the nodes: a transparent output that
nodes do not relay. In the released ZIP 317 strategies the first is the marginal fee by
default, which is 1,000 zatoshis from the fee reduction of ZIP 2009; section 6.5 gives
the default of this design. The second is 54 or 57 zatoshis. A transparent change output
must meet both, and under `AllowDustChange` only the second. A note can meet only
the first, because a node cannot see the value of a note. This document therefore names
each value (section 3.1).

**Why the selector adds no rule for coinbase outputs.** The documentation of
`CoinbasePolicy` gives as consensus a rule that the protocol specification does not
have. A rule of the selector beyond the two consensus rules would refuse transactions
that the network accepts, for no gain.

**Why no law is about fewer change outputs.** A law that a candidate
that is admissible with `c` change outputs is admissible with `c - 1` can be false
when rule V2 has form 3: fewer change outputs can mean a lower mode fee and more change,
which can exceed the bound. The completeness argument does not need the law, because the
search itself uses the change modes of the base list (section 15.3), which has no split.

**Why storage does not select.** Today the selector gives storage a target value and
repeats the query as the fee grows. A storage query that selects notes for a payment in
one step would have to apply the fee rule. The fee rule is not affine: it has grace
actions and padding. Each implementation of storage would have to copy the fee rule.

**Why the search goes through vectors of spend counts.** An alternative is to order all
the notes of several value pools by value, and to take the first notes of that order.
That alternative is exact only if every spend has the same cost under the fee rule and
under each of the limits. The costs differ: a Sapling spend in a bundle with at least as
many outputs adds no logical action to the fee, and it adds one to the number that
ZIP 218 bounds.

## 17. Status of the claims, and the rules of the builder

### 17.1 Status of the claims

| Claim | Status |
|---|---|
| The four decisions of `compute_balance` (section 4) | Read in the code |
| The builder computes the fee from the fee rule and rejects a surplus (D4) | Run on 2026-12-30 at commit `f50034b452`: the build fails with `ChangeRequired`. #3422 reports the defect. |
| The builder rejects a net Sapling deposit at NU8 (D5) | Run on 2026-12-30 at commit `f50034b452`: the selector returns the proposal, and the build fails with `SaplingPoolDeposit`. |
| The strict rule for the value of the outputs in every value pool in the first stage of closure (section 6.6) | A rule of this design. The wallet applies it to Orchard today. For Sapling the builder applies ZIP 219, which allows equal values. |
| The requirement of ZIP 219 on a wallet transaction with Sapling outputs and an input from outside Sapling (section 6.6) | Read on 2026-12-31 in ZIP 219 (section "Requirements for wallets and node software"). This design does not apply it. None of the three places of row D29 implements it (read in the code on 2026-12-30). |
| The default form of every bundle in the first stage of closure (section 6.6) | A rule of this design. The released builder gives each bundle this form (sections 15.9 and 17.3). |
| The proposal states the form of each bundle, and a builder that applies the consensus rules alone builds it (sections 6.6 and 8.5) | A rule of this design. No release implements it. zcash/librustzcash#3912 has the builder: its code and its description were read on 2027-01-01, and its builder tests were run on that day (`cargo test -p zcash_primitives --all-features -- transaction::builder`, 155 passed). No pull request has the forms in a proposal. The serialized format of a proposal was read in `proposal.proto` on 2026-12-31, in the tree of this branch: it has the numbers of dummy outputs and no form. |
| The rule of the second stage of closure (section 6.6) | A rule of this design. No consensus rule has it, and no release implements it. zcash/zips#1582 is a draft; its description and its consensus rules were read on 2026-12-21. zcash/librustzcash#3912, as published on 2026-12-31, builds the bundles of this stage from the closure states of its caller. |
| A transaction without an output (section 10.8) | The rules for version 5 and from version 6 were read in the source of the protocol specification (section "Transaction Consensus Rules"), on 2026-12-31. That a positive ZIP 233 amount is enough in version 7 was read on the same day in the code of `TransactionData::check_v7_consensus_rules` and in ZIP 248, which lists it. That every transaction of a proposal meets the condition of version 7 is argued in section 10.8. |
| The strategy counts the ephemeral output as change when it records the padding (D17) | Read in the code (`fees/common.rs:513-532,912-959`). Not run. |
| The current condition for an unpadded Ironwood bundle, and `Step::is_canonical_crossing` | Read in the code |
| The number of Sapling outputs that the released strategies and the count for the ZIP 218 limits use (D37) | Read in the code of the published version 0.26.0 of `zcash_client_backend`. Not run. |
| The builder needs the anchor of every value pool that the transaction uses (D21) | Not verified. |
| The consensus rule for Orchard allows equality (section 6.6) | Read on 2026-12-30 in the source of the protocol specification (section "Transaction Consensus Rules": from NU6.3 the Orchard value balance must be nonnegative) and in ZIP 2006. |
| The rules of section 17.3, on which the cap of section 6.3 relies | Read on 2026-12-21 in `orchard` 0.17.0, `sapling-crypto` 0.10.0 and this repository at commit `efa723621b`. The four rows for the default forms are confirmed. The row for a Sapling bundle with the minimums 0 and 0 was read on 2026-12-31 in zcash/sapling-crypto#261 (`BundleType::num_spends`, `BundleType::num_outputs`). Nothing was run. |
| Property B2 (section 6.3) | It follows from the rules of section 17.3, for the size estimate. The Lean model proves it for the numbers of actions of its layout function, and assumes it for the size estimate (section 19). To be tested against the builder (section 12). |
| The rules of section 6 give laws S1 to S3 | Argued in sections 6.8 and 8.3, also at a fee of zero. The Lean model proves law S2 for these rules, for input totals that are equal in the transparent classes. It proves laws S1 and S3 for the ZIP 317 rule and for the fixed rule (section 19). To be tested (section 12). |
| Law S4 | To be tested (section 12). |
| The lemma (section 6.9), the least-count search (section 10.4) and the completeness argument (section 7) | Proved in this document from properties B1 and B2 and laws S1 to S4. The Lean model proves them for its definition of the search, for the notes beside a fixed set of transparent inputs, under the hypotheses that section 19 names. |
| The reasons of section 10.8 | Argued in section 10.8. For a request that reports a reason, the Lean model proves what section 10.8 says of the reported candidate and values, under the hypotheses that section 19 names. |
| The number of further attempts of a group with the consensus states from NU8, and the number of candidates that a further attempt adds (section 10.1) | Argued in section 10.1. The Lean model states neither bound. |
| The ways in which a further attempt can change a report (section 10.8) | Argued in section 10.8. The Lean model has examples, and no general theorem. |
| Among the numbers of free inputs of a class for which the fee rule returns a fee, those with a mode fee of at most `F` come first. For the two fee rules of the repository they are all the numbers from 0 to a greatest number (section 10.6) | Argued in section 10.6, from law S1. The Lean model proves the second statement for its two fee rules: every number below a number that passes the test passes it too (section 19). |
| The storage contract can be implemented in SQLite | Assessed, not shown. The method of section 9.1 is new, and section 15.9 lists the queries that have no design. |
| The cost bounds of section 10.4 | Computed. Not measured. |
| The statements of section 15 about the released code | Read in the code at commit `d43baaf3fb`. Not run. |
| The rule for transactions that spend coinbase outputs (section 15.4) | Read on 2026-12-21 in the source of the protocol specification (`protocol/protocol.tex`, lines 14109 to 14111, `main` branch of zcash/zips). The maturity rule was read in ZIP 213, and the text on the ZIP 233 amount in ZIP 233. Zebra's `Transaction::coinbase_spend_restriction` and `has_transparent_outputs` were read at its `main` branch. Zakura's check was not read. |
| The relay dust threshold (section 15.1) | Zebra's `Output::is_dust` and the relay policy of ZIP 273 were read on 2026-12-21. The values for P2PKH and P2SH outputs are computed from that formula and the sizes of the outputs. `zcashd` was not read; Zebra names it as the source. Zebra's mempool is reported to refuse a transaction with such an output; that code was not read. Zakura's code was not read either. Its rule is reported to have the constant `ONE_THIRD_DUST_THRESHOLD_RATE` with the value 100, an `IsDust` error of its mempool, and tests that refuse a post-quantum output of 56 zatoshis and accept one of 57. No statement of the formula was found in the ZIPs or in the protocol specification. |
| The default of the policy dust threshold, and what the strategy tests for transparent change (rows T13 and T14) | Read in the code (`fees/zip317.rs:185-195`, `fees/common.rs:851-877`). The search for a test of a P2PKH or P2SH payout covered `zcash_client_backend/src/fees`, `zcash_client_backend/src/data_api/wallet`, `zcash_primitives`, `zcash_transparent` and `zcash_keys`. |
| The interface of the note-management policy of #3036 (section 8.7) | Read at commit `984303b1a8`: the description of #3036, and the types of its `note_management` module. The sweep code of its selector was not read. |

### 17.2 Claims about the released code that were run

Three claims of this document about the released code were run as tests, on 2026-12-30
at commit `f50034b452`. Each test passes, so each claim holds there:

1. A proposal under `AddDustToFee` with a positive surplus below the policy dust
   threshold does not build: the builder returns `ChangeRequired` (row D4 of section 11).
2. At NU8, with Sapling notes worth 99,000 zatoshis and Ironwood notes worth 21,000, the
   selector returns a proposal for a payment of 100,000 to a Sapling address, and the
   builder rejects it (row D5).
3. In the query that accumulates notes up to a target, a note that fails the
   confirmations rule counts toward the target, and a payment can fail although the
   wallet holds enough spendable notes (section 4 and row D15). The note that fails the
   rule must come before a spendable note in the order of the query. That needs a
   policy whose number of confirmations for untrusted notes is greater than its number
   for trusted notes, as the default policy has.

Two claims were not run. They concern the canonical crossing of the released code,
which this design does not have, and matter only for a fix of the released code:

- A ZIP 320 payment together with one Ironwood payment of a canonical denomination,
  funded by one Orchard note at an anchor on the anchor grid: do the recorded padding
  and the fee disagree?
- A first try for a canonical crossing when storage can compute the Orchard anchor and
  not the Ironwood anchor: does the build fail with `AnchorNotFound`?

### 17.3 The rules by which the builder counts

For a non-empty bundle with `s` spends and `o` real outputs (payments and change):

| Bundle | Logical actions for the fee | Number that ZIP 218 bounds |
|---|---|---|
| Sapling, in the default form (the minimums are 0 spends and 2 outputs) | `max(s, o, 2)` | `s + max(o, 2)` |
| Sapling, with the minimums 0 spends and 0 outputs | `max(s, o)` | `s + o` |
| Orchard, before NU6.3 | `max(s, o, 2)` | the same as for the fee |
| Orchard, from NU6.3 | `max(s + o, 2)` | the same as for the fee |
| Ironwood | `max(s, o, 2)` | the same as for the fee |

An empty bundle adds nothing to either number, unless the padding of the caller requires
the bundle (section 6.3). The grace actions apply once, to the sum of
the logical actions of the transaction. A padding with a minimum below two can leave a
transaction with fewer logical actions than the grace actions; the fee is then the fee
for the grace actions.

The counts follow from the recorded spends, the recorded real outputs and the recorded form. For a
Sapling padding with the minimums `m_s` and `m_o`, a non-empty bundle has `max(s, m_s)` spends and
`max(o, m_o)` Output descriptions. Its logical actions are the greater of the two numbers, and
their sum is the number that ZIP 218 bounds. ZIP 317 counts the greater of the Sapling spends and
the Sapling outputs. With the minimums 0 and 0:

- one spend and one real output give one Output description, one logical action and the ZIP 218
  number 2;
- `s` spends and no real output give no Output description, `s` logical actions and the ZIP 218
  number `s`.

In a step that a selector of this design made, the minimum of zero outputs shows that Sapling is in
the second stage of closure, by a state of the caller or by the consensus states, and the bundle has
no real output. The draft zcash/zips#1582 has no Output description in that stage. In every other
step of such a selector the Sapling bundle has the default form. The form of another step shows no
closure state.

A bundle of a value pool in the second stage of closure has `o = 0`. The rows for
Orchard and for Ironwood apply with `o = 0`: the bundle keeps the minimum of its
padding, its `enableOutputs` flag is 0, and the output of each action is a dummy note. The
counts do not depend on the flag.

The fee code and the builder of this design compute these counts from the recorded form of the
bundle (section 6.6). For a Sapling bundle they use
`sapling_crypto::builder::BundleType::num_spends` and `BundleType::num_outputs`, with the
padding of the form. No
release builds a Sapling bundle with a spend and no Output description: `sapling-crypto`
0.10.1 pads the outputs of every bundle
that has a spend to two. Section 15.9 lists what the forms need from the proposal, from the
builder and from the fee code.

Four facts belong with the table:

- The minimum of two is the default padding of the builder (`BundlePadding`), and a
  caller can pass another for the Orchard bundle and for the Ironwood bundle. The layout
  of this design uses the padding that the caller passes.
  The table gives the counts for the default padding.
- The row "Orchard, from NU6.3" follows the consensus branch at the target height, not
  the transaction version. From NU6.3 an Orchard bundle takes no payment output, so its
  real outputs are change outputs. The routing of section 6.1 gives that: a payment to
  an Orchard receiver goes to Ironwood.
- The transparent part adds one more number to the logical actions: the larger of its
  input actions and its output actions (section 15.1).
- The size estimate of section 6.3 does not use these counts. It is an upper bound. For
  a bundle that only the padding requires, the estimate is an upper bound only if it
  counts every dummy action that the recorded form gives that bundle.

The builder can also build an Ironwood bundle with a minimum of one action, which a
ZIP 318 migration transfer needs. The selector chooses no such bundle.
A layout of the selector has one only if the caller passes that padding.
For a padding with the minimum `m`, read `m` for 2 in the
rows for Orchard and for Ironwood; a minimum of 0 counts as 1.

## 18. Related issues and pull requests

- #3778: the tracking issue for this design. Its concrete tasks are filed as issues that
  block it.
- #3699, #3715: ZIP 218 shielded action limits. The checks of #3715 stay. This design
  replaces the selector of #3715.
- #3716, #3728: confirmations for transparent coins in payments, and the trust rule.
- #3702, #3706, #3718: shielding of post-quantum coins.
- #3733, #3749: a bound on the size of a proposed transaction, by default the relay bound.
  This design takes that bound as one of its configured limits.
- #3755: ZIP 233 amounts in the transfer API.
- #3036, #3402, #2961: note management.
- #1316: selection of notes worth no more than the marginal fee.
- #3422: a proposal under `AddDustToFee` whose recorded fee the builder refuses (row D4
  of section 11).
- #3788, #3789: a Sapling output that notes of another value pool fund from NU8 (row D5).
- #3911, #3912: the form of each shielded bundle in the transaction builder, by the closure
  state of its value pool. This design needs a builder that gets the forms from its caller
  (section 6.6).
- zcash/sapling-crypto#260, zcash/sapling-crypto#261: a Sapling bundle with spends and no
  outputs, and the public function for its counts.
- zcash/sapling-crypto#262, zcash/sapling-crypto#263: the value balance of the Sapling
  bundle builder. #3912 depends on them.
- zcash/zips#1582: a draft ZIP that closes Sapling and Orchard to the creation of notes.

## 19. A formal statement in Lean

The rules and the search core of this document are stated formally in Lean, with the
differences that section 14.4 lists. The Lean files
are in the directory of this document. Their `README.md` describes the model and says
how to navigate it, `modules.md` describes each Lean file, and `glossary.md` defines the
terms. This section says what the formal statement contains.

**The structure behind the lemma.** Let the inputs of the request pass the test of the
range (section 10.1). Fix an attempt, a mode, the transparent inputs of the candidates, and the note counts
`n` of the value pools. The argument is about the notes of a candidate. Let `n` be positive
in exactly the source value pools of the attempt, and let no entry of `n` exceed the
number of eligible notes of its value pool. Each candidate of eligible
notes with the note counts `n` has a vector of the input totals of its value pools, with
one entry for each value pool. The input totals of the transparent classes are fixed. Order these vectors entry by entry.

- The set of these vectors has a greatest element: the vector of a most-valuable
  candidate. The notes of different value pools are chosen independently. In one value
  pool, the `k` most valuable notes have the greatest sum among all sets of `k` distinct
  notes, for `k` at most the number of eligible notes of the value pool.
- In a lower-bound mode, the vectors of the sufficient candidates are the vectors of the
  set that lie in an upper set of the order (law S2). Law S2 applies to every vector of
  the set. The spend counts and the input totals of a candidate of eligible notes agree,
  because an eligible note is worth more than 0. The input totals sum within the range,
  by the test of section 10.1.
- A set with a greatest element meets an upper set exactly when the greatest element lies
  in the upper set. This is the dominance lemma of section 6.9.

The search for the least count is a second fact. Fix a lower-bound mode. Take a chain of
candidates in which each candidate is the one before plus one eligible note, in a value
pool that is already a source. Along that chain "sufficient" is monotone (the second
consequence of section 8.3), so a binary search finds the first sufficient candidate.
Along the same chain "within the limits" is monotone in the other direction (property
B2). Both conditions on the chain are needed: in a mode that is not a lower-bound mode,
one more note in another source value pool can break form 3 of rule V2. The model defines a
lower-bound mode as section 6.8 does (`LowerBoundMode`).

**Definitions.**

- The value pools, as a finite type.
- A note, with a value and a position in the note commitment tree of its value pool.
  Within one value pool and one view of the wallet, the position determines the note.
- Spend counts and input totals, as functions on the input classes (section 15.1).
- A change mode and a mode.
- The layout function of section 6.3, with a size estimate that is an argument. It has the
  counts of section 17.3, with the closure state of each value pool as an argument
  (`BundleLayout.ofCounts`). The values of the layout function have the order that
  the limits use.
- The mode fee, as a function of the mode and the spend counts. The marginal fee and the
  number of grace actions are parameters of the ZIP 317 fee rule, because the marginal
  fee depends on the height.
- The closure state of each value pool, as a part of the fixed context. Each theorem that
  needs closure states has the assignment of them as a parameter.
- Rules V0 to V3 as predicates, and "admissible" and "sufficient" from them.
- For the search: input classes, eligible inputs, attempts, lock classes, caps, and the
  lists of section 9.2 with their remainders.
- The change modes without a shielded change output of section 15.3.

**What the model proves, and what it assumes.** The model constructs the layout function,
and proves property B2 for the numbers of actions of that function. Two theorems compare two
spend counts, of which the second is at least the first in every entry. One is for a fixed
change mode of any kind (`LayoutContext.layout_numbersLe_of_counts_le`). The other is for
shielded change in one
value pool, where the second layout can also have more change outputs
(`LayoutContext.layout_numbersLe`). Both cover the first input of a class too. The size
estimate is
an argument: where a statement needs the bytes of property B2, the statement has the
hypothesis that the estimate is monotone in the numbers of the layout. For any two layouts,
if no number of the first is above that of the second, in each bundle and in the transparent
part, then the estimate of the first is at most that of the second
(`LayoutContext.EstimateMonotone`). For example, the estimate does
not fall when a bundle gains a spend or a real output. The model
proves laws S1 and S3 for the ZIP 317 rule and for the fixed rule. Law S1 for the spend
counts has no condition on the source classes
(`LayoutContext.modeFeeUnder_le_of_counts_le`). Law S1 for the number of change outputs is
for shielded change in one value pool and fixed spend counts
(`LayoutContext.modeFeeUnder_le_of_count_le`). Law S3 is for one more note of a value pool
that is already a source, and for one more input of any transparent class
(`LayoutContext.modeFeeUnder_addOne_le_classFloor`). In the place of law
S4 and of the guarantees of section 8.4, the model has conditions on the list of change
modes of a strategy and on the context. The condition of the model for a value pool in the
first stage of closure is that of rule V3: a strategy lists the value pool only if it is a
source value pool (`RuleContext.ListedFirstStageSource`). The list of a
strategy with a split plan is an
input: the model does not prove that an implementation of a policy produces a correct
list. What the model proves about free inputs is for its two fee rules. A number of further
inputs of a class passes the test of section 10.6 if the fee rule returns a mode fee for that number
and the fee is at most `F` (`SearchContext.passesFeeTest`, `AdmitsFee`). The model finds the
greatest number that passes, up to the number of inputs that the wallet can add in the step
(`SearchContext.freeCount`), and goes down from it to 1 (`SearchContext.keptSearch`). It makes
the test only to find the greatest number, because every smaller number passes too
(`SearchContext.passesFeeTest_of_le`). Three more theorems are these:

- Let `n` be the number of inputs of a class that the wallet can add in one step. Then, for a
  number `j` from 1 to `n`, `j` further inputs pass the test exactly when `j` is at most the
  greatest number up to `n` that passes. The same holds for `j = 0` if 0 further inputs pass
  (`SearchContext.passesFeeTest_iff_le_freeCount`).
- Let `F` be at most the mode fee for the spend counts of the proposal that the wallet has kept.
  Then a number of further inputs passes the test exactly when the mode fee with them is equal to
  `F` and `F` is at most `MAX_MONEY` (`SearchContext.passesFeeTest_iff_modeFeeUnder_eq`). In every
  step of the model the kept proposal has the mode fee `F`
  (`SearchContext.KeepsModeAndFee.modeFee_eq`), so the hypothesis holds there. The theorem is about
  one number in one step. The model has no theorem that compares the result of the whole search
  with the result of a search that tests for equality.
- Let the unswept proposal be sound (`SearchContext.ProposalSound`), with the mode fee `F`.
  Let the notes of a second proposal in each value pool be the notes of the unswept proposal
  there, in the same order, followed by the first notes of a given list, possibly none. Let
  the transparent inputs of the second proposal start with those of the unswept proposal, in
  the same order. The further inputs are the inputs after those of the unswept proposal. Let
  the mode fee for the spend counts of the second proposal, in the change mode of the
  unswept proposal, be `F` too. Then the surplus of the second proposal in
  that change mode is the surplus of the unswept proposal, plus the value of the further
  inputs (`SearchContext.surplus_of_furtherInputs`).

The model has eight checks of a payment request (`SearchContext.PassesChecks`). Its function for
a request returns the error of the first check that fails, before the test of the range and the
search (`SearchContext.checkError?`, `SearchContext.runRequest`). The first check is that of
a request that
pays nothing. The seven others are, in this order: the sixth, the first and the seventh precondition
of section 6.1, the three checks of section 15 that section 6.1 names, and the fourth precondition.
The model has no check for the second, the third and the fifth precondition.
The model proves that the function of the checks returns the error `RequestError.paysNothing` exactly
when the request has no payment in a value pool, no transparent payment and no ephemeral output, and
its ZIP 233 amount is 0 (`SearchContext.checkError?_eq_paysNothing_iff`,
`Payouts.paysNothing_eq_true_iff`). The theorem has no hypothesis on the rest of the fixed context.
The model has no routing and no storage. So it does not state that the wallet makes this check
before the routing and before it reads the heights (section 6.1).

Law S2 is not a hypothesis, because theorem 1 proves it. The requirement of purity
needs no statement, because a Lean function is pure.

**Theorems.** The theorems are about the rules as the model has them, with the differences
that section 14.4 lists. "Rule V2" and "lower-bound mode" have the meaning of sections 6.6
and 6.8.

1. The rules of section 6 satisfy law S2 (`sufficient_of_totals_le`), for input totals that
   are equal in the transparent classes. Let two candidates have the same spend counts. Let
   each input total of the notes of a value pool be at least as great for the second as for the
   first, and let the input totals of the transparent classes be equal. Let the spend
   counts and the input totals of each candidate agree, and let the input totals of the second
   sum within the range. Let the mode be a lower-bound mode for the first candidate. If the
   first candidate is sufficient in the mode, then the second is sufficient in it. The theorem
   has no hypothesis on the list of change modes beyond rule V3, which is a part of
   "sufficient". The proof follows section 6.8.
2. The dominance lemma of section 6.9 (`MostValuableArrangement.dominance`), for candidates
   that consist of eligible notes of an attempt beside the fixed transparent inputs, in a
   lower-bound mode. The
   hypothesis on the range is that all these notes and the fixed transparent inputs together
   are worth at most `MAX_MONEY`. The test of the range gives that (section 10.1). The
   conclusion has both parts of the lemma: the most-valuable candidate is sufficient, and the
   two candidates are within the limits together.
3. The least count of section 10.4, for the most-valuable candidates of a listed
   lower-bound mode with one change output, under the same condition on the range. The
   search can also find that no count is sufficient. For a count that it returns: the binary search returns the least sufficient
   count, and that count is within the limits whenever a sufficient candidate of the
   same attempt, within the limits in the same mode, has the same earlier counts and a
   count of the last value pool from 1 to the greatest count of the search. This statement on
   the limits (`MostValuableArrangement.leastCount_family`) has three more hypotheses: the
   size estimate does not fall when the numbers of the layout grow, the mode fees are those
   of the fee rule, and the notes are eligible for the floor of that fee rule. For the range
   of the wallet, which ends at the cap, the size estimate must be valid in the sense of
   theorem 4 (`MostValuableArrangement.leastCount_family_cap`). The theorem is about the
   search without an error of the fee rule. Theorem 4 treats the search that ends with
   such an error. The least count that covers the payouts in "no change output" (section
   10.4) is a second definition, with statements of its own.
4. Soundness and completeness of the selector, for an executable definition of the search
   of section 10. Both need that the lists agree with one view of the wallet. Soundness:
   every result is within the limits and admissible. Completeness has further hypotheses.
   The context has the guarantees that the model requires of it
   (`SearchContext.Guarantees`). The size estimate is valid: it is
   monotone in the numbers
   of the layout, it covers the spends of each value pool, and it counts a positive number
   of bytes for each spend. The request passes its checks and the test of the range. Some
   selection of notes of an attempt, with a note of each source value pool of the attempt,
   is sufficient in a listed lower-bound mode with one change output and within the
   limits. Then the search does not end
   without a result and without an error. If no call of the fee rule in the searched
   attempts returns an error, the search has a result. The theorem is about the notes
   beside each set of transparent inputs that the selector searches. It does not say
   that the search over the sets of transparent outputs is complete (section 15.4). Both parts of
   the theorem cover the ordinary attempts and the further attempts (section 10.1).
5. The claims of section 10.8 about the reasons. For a request that reports a reason,
   the model proves what section 10.8 says of the reported candidate and of the reported
   values. For reason 3 and a context with the guarantees (`SearchContext.Guarantees`), the
   model proves these facts about the reported call (`SearchContext.ClosedEntryFacts`). `P`
   plus the mode fee is at most the sum of the input totals of the input classes other than the
   notes of the reported value pool. If that value pool is the only source value pool of the
   attempt, rule V2 fails at it for every selection of notes of the attempt that has a note and
   passes rule V0. A further theorem is about a call for the notes of one value pool alone, without a
   transparent input. Let the context have the guarantees, let the lists agree with one view of the
   wallet and pass the test of the range, and let no all-notes call end the report with an error of
   the fee rule. Then such a call fails with `ClosedPoolDeposit` only if `P` plus the mode fee is 0
   (`SearchContext.total_add_modeFee_eq_zero_of_closedPoolDeposit`).
   The proofs for all reasons need that the lists agree with one view of the wallet. They use
   the guarantees of the context and a valid size estimate where a claim requires them.
   They do not need a selection that is sufficient. The model also proves the promise
   of reason 1 under the conditions of section 10.8. It promises no retry without those
   conditions, and it does not say that a backend keeps the contract of storage.
6. A stricter assignment of closure states admits less (section 6.6), for a fixed
   transaction and for rule V2 alone.
7. The further attempts of section 10.1 (`SearchContext.furtherAttempts`). In the model, the
   ordinary attempts of a group of lock classes include those with a set of transparent outputs
   alone. Below, `X` is a value pool.
   - *The ordinary attempts come first.* Take the search over all attempts of the groups before a
     group, and then over the ordinary attempts of that group. If this search has a result or ends
     with an error, the search of the request has the same outcome and the same records
     (`SearchContext.search_eq_searchFrom_ordinaryAttempts`). The theorem has no other hypothesis.
   - *Condition 3.* Let `X` be in the first stage of closure. For the notes of `X` alone, the
     strategy of the model lists a change mode with change in `X` exactly if three facts hold. The
     policy is not `RequireTransparentChange`, the account can receive change in `X`, and the account
     can receive change in no open value pool
     (`SearchContext.exists_mem_listedModes_withStrategy_iff`).
   - *Condition 4.* Let the request have no payment in `X`, and let the strategy list a change mode
     for the notes of `X` alone. Then condition 4 fails for a group exactly if two facts hold: `X`
     is the first of the value pools in the source sets of the group, and the last legacy set of
     the group is empty (`SearchContext.exists_ordinaryAttempt_single_iff`).
   - *Rule V2.* Let the context have the guarantees, let `X` be in the first stage of closure, and
     let the search have the attempt with the notes of `X` alone. Take a selection of the eligible
     notes of that attempt and a change mode with change in `X`, for which rules V0 and V3 hold. Then
     rule V2 holds exactly if `P` plus the mode fee is more than 0
     (`SearchContext.ruleV2Holds_further_iff`).
   - *Completeness.* Let the context, the lists, the size estimate and the request meet the
     hypotheses of theorem 4. Let `X` be in the first stage of closure, usable and permitted, with a
     cap of at least 1. Let some selection of the eligible notes of `X` alone, in the lock classes of
     a group, be sufficient and within the limits in a change mode that has change in `X` and is not a
     split. Then the search does not end without a result and without an error
     (`SearchContext.runRequest_ne_noResult_of_further`). The model proves that the search has the
     attempt with the notes of `X` alone, as an ordinary or a further attempt
     (`SearchContext.further_mem_attempts_of_sufficient`). The result can be that of an earlier
     attempt.
   - *The lock classes of a result.* Let the hypotheses of the completeness statement hold, where the
     one on the checks of the request is not needed. Let the notes of the selection have the preferred
     lock class alone. If the search has a result, the attempt of the result has the preferred lock
     class alone (`SearchContext.both_eq_false_of_further`). The theorem is about the attempt, and not
     about the inputs that the selector adds after the result (section 10.6).

**Outside the formal statement.**

- Whether the builder builds the bundles that the layout function gives.
- Storage. The formal statement takes the lists of section 9.2 as given.
- The cost bounds of section 10.4.

**The approach.** The Lean development is the specification
of the search core: the rules of section 6, the layout function, and the search of
section 10 as an executable definition. The Rust code is written after the specification
and must agree with it, except where section 14.4 lists a difference. There the Rust code
follows this document.

**What the specification covers.** The search core is a pure function (section 10.9). Its
inputs are the fixed context, the lists of notes of section 9.2, the lists of
transparent outputs of section 15.7, the numbers that storage reports, the change
strategy, and what a note-management policy returns for a split and for a sweep.
Storage, the builder and the encoding of a proposal are outside.

**Amounts.** The rules are predicates over natural numbers, so that a rule compares sums
exactly. A definition that the wallet calls and that returns a value, such as
`balance_in_mode`, takes and returns amounts with the range of `Zatoshis`. Every sum
that can leave the range is then a case that such a definition must handle. Lemmas connect the two. If the sum of the
input totals is within the range and equals `P` plus the mode fee plus the surplus, then
`P` plus the mode fee, each `E_X`, and the outputs that rule V2 tests in each value pool
are within the range. The model has these lemmas. It computes rule V1 over natural
numbers, with a lemma that the fee paid and each change value are within the range when
the mode fee plus the surplus is. The executable definition of `balance_in_mode` has
checked sums. That definition compares the surplus with `K` directly, because the sum of the
mode fee and `K` can leave the range when the mode fee plus the surplus does not. When
`P` plus the mode fee is outside the range, no candidate is
admissible (section 8.1).

**What the model leaves out.** The README of the model states its boundaries in full. In
summary:

- The model has no routing of payments, no error of the routing and no payment index
  (section 6.1). It takes the payouts as given.
- The model has no storage. It takes as given the lists of notes and of transparent
  outputs, the numbers and total values that storage reports, and the four reports of a
  request with `Everything` (section 15.5). It has no theorem that a report is complete,
  nor that no output is in two reports.
- The model takes the list of change modes with splits as given, and the inputs of a
  sweep as a policy returns them. It does not say how a strategy or a policy makes them.
- For an all-funds request, the wallet makes the checks of the request before it calls
  the model. The model has a part of those checks as a hypothesis of its theorems, and
  no function that returns their errors. It has no sweep for an all-funds request.
- The model has the first transaction of a ZIP 320 payment, and not the second.
- The model has an error of a fee rule without the value of the error.
- The model has at most two input sizes for each kind of transparent output, and no
  proof of the claim of section 15.4 for one legacy class (section 14.4).
- The model has no bound on the number of candidates of a further attempt, and no statement on
  the number of further attempts of a group with the consensus states from NU8 (section 10.1).
  It has examples in which a further attempt changes a report, and no general theorem on the ways of
  section 10.8.

**From Lean to Rust.** The Lean toolchain has no Rust backend. Three routes tie the Rust
code to the specification, and they can be combined:

- **Translation by a person, with differential tests.** A person writes the Rust code
  from the Lean definitions. The compiled Lean search and the Rust search get the same
  random wallets, and must return the same result, except for requests that a difference
  of section 14.4 affects. The exception covers the whole search of a request: a
  difference can change the outcome of an earlier attempt, also when both programs would
  give the final candidate the same change mode and the same fee. The layout is no such
  difference. The Rust layout function takes the form of a bundle from sections 6.6 and
  17.3, with the counts of `sapling_crypto::builder::BundleType::num_spends` and
  `BundleType::num_outputs`. The selector records the forms in the proposal, and the builder
  builds them. The layout function of the model has the same
  counts for every candidate that the rules admit, so a test can compare the counts of each bundle
  in the two layouts. For the free inputs, the person writes the test of section 10.6, a mode fee of
  at most `F`, which the model has too. The search of the model does not repeat the test for a number
  below the greatest one. The Rust code repeats it, because it can have a fee rule that returns an
  error for a smaller number (section 10.6). Under the two fee rules of the model the two searches
  try the same numbers. For the checks of a request, a test can compare the first error of the two
  programs for the eight checks of the model, with payments that the routing has placed and a request
  that meets the second, the third and the fifth precondition. The Rust
  tests alone cover the place of the first check before the routing. Such tests give
  evidence, not a
  proof. This design assumes this route. The definitions of the model compile to a
  native program without a change (Lean 4.35.0). A program beside the model reads
  cases in JSON, and writes the result of a Lean definition for each case. The Rust
  tests read a file of cases with those results, so a run of the Rust tests needs no
  Lean toolchain. A contributor who has the toolchain can also send new random cases
  to the program and to the Rust code.
- **A Lean-to-Rust translator.** Experimental translators exist, for example `leanfran`.
  None is part of the Lean toolchain. None was evaluated here.
- **A proof of refinement.** Aeneas translates Rust to Lean, so that one can prove the
  Rust code equal to the specification. Aeneas is reported to handle safe Rust
  with traits, with limits on closures, on nested loops and on borrowing, and to have
  Lean among its mature backends. The Rust
  search core would have to stay within what Aeneas handles.

The statements about the translators and about Aeneas are not verified.
