# Lean model of input selection

This directory holds a Lean 4 model of the rules that wallet input selection in
`zcash_client_backend` follows. The design of these rules is in `input-selection-design.md` in this
directory. The model states each of its rules in full, so a reader can read the model without that
document. No Lean file refers to the document. Where a sentence of this README differs from the
statement of a declaration in a Lean file, the statement of the declaration is right.

The Lean files cover the closure states of the value pools, rule V2, the
shielded change outputs or the transparent change output of a change mode, a change mode without a
change output, rule V1, candidates and change modes, rules V3 and V0, and the conditions under which
a candidate is admissible or sufficient in a change mode. They also cover the function
`balanceInMode`, by which the wallet applies the rules to amounts of type `Zatoshis`. The result of
the function is the values of the change outputs and the fee that the transaction pays, or the first
test that fails. The files also cover the layout of the shielded bundles of a transaction, with the
padding that the caller passes for each action bundle, the limits that the wallet applies to the
layout, among them the byte budget of the transparent inputs, the cap of a value pool and of a
transparent input class, and the facts that the layout is a function of the change mode and the
spend counts and that its numbers do not fall when the counts grow. With the default padding of a
builder for every value pool, the layout is the layout of a builder with that padding
(`BundleLayout.ofCounts_default`). The files then cover the ZIP 317 rule and the fixed rule of the
fee, the floor, the mode fee under a fee rule for the layout of a transaction, the mode fee as an
amount of type `Zatoshis`, the function `balanceInModeUnder` with that amount as the fee argument of
`balanceInMode`, and the laws of the mode fee: the mode fee does not fall when the counts grow, and
one more spend in a source value pool costs at most the floor. For a caller that sets no policy dust
threshold, the wallet uses as the policy dust threshold of a change output the floor of the input
class of an
input that spends the output, under every fee rule. The fee rule states the floor, which is 0 under
a fixed rule. The theorems of this overview that compare the limits for different spend counts, or
that use a cap, are for a valid size estimate (`LayoutContext.ValidEstimate`). The files then cover
lower-bound modes, and three theorems about a sufficient candidate in a lower-bound mode. First, a
sufficient candidate stays sufficient with more value and the same spend counts, under three
conditions. The spend counts and the input totals agree for both candidates
(`Candidate.CountsAgree`). The input totals of the input classes without a value pool stay the same.
The greater input totals are at most `MAX_MONEY` in all. Second, candidates with the same
spend counts are within the limits together. Third, under a fee rule, a sufficient candidate whose
spend counts and input totals agree stays sufficient with one more note in a source value pool, when
the note is worth at least the floor and the input totals are then at most `MAX_MONEY` in all. The
files then cover notes, the eligible notes of an attempt, selections of eligible notes and the
candidate of a selection, and the most valuable notes for given spend counts. The candidate of the
most valuable notes has the spend counts of the candidate of a selection and input totals at least
as great. Last, the files cover the dominance of the most valuable notes. Let the eligible notes and
the transparent outputs that every candidate of the attempt spends be worth at most `MAX_MONEY` in
all. Then the candidate of the most valuable notes is sufficient in a
lower-bound mode whenever the candidate of a selection with the same spend counts is sufficient
there. Last, the files cover a binary search for the least count of a range that satisfies a
predicate, and the families of candidates of an attempt with several source value pools. A member of
a family holds fixed notes of the earlier value pools and the first notes of a list of distinct
eligible notes of the last value pool. The next claims have the same bound on the total value. In a
lower-bound mode, under a fee rule, a sufficient member with at least one note of the last value
pool stays sufficient with a greater count. A member within the limits stays within the limits with
a smaller count. So the binary search returns the least sufficient count of a family. For the family
of the most valuable notes, the member with that count is within the limits whenever a witness
exists: a selection of the same eligible notes, sufficient in the same change mode and within the
limits there, with the earlier counts of the family, a count of the last value pool in the range of
the search, and the count 0 elsewhere. The files then cover the note lists that storage returns for
one value pool: the lock classes, the spendable notes of a value pool in one view of the wallet,
queries with their qualifying sets, the three orders of a note list, and the result of a query with
its remainder. A query names one lock class, or both with the preferred one named. The result for
both lock classes is defined as a function of the results for each lock class: the first notes, up
to the bound, of the merge of the two results. In the merge for oldest first, every note of the
preferred lock class comes before every note of the other lock class. In the merge for an order by
value, the preferred lock class comes first among notes of equal value. For one lock class, the
qualifying set and the order determine the sorted qualifying set. For both lock classes, the sorted
qualifying set depends also on the lock class of each note and on the preferred lock class. The
sorted qualifying set and the bound `maxNotes` determine the result. The total value of a remainder
is an amount, and is
absent when it exceeds `MAX_MONEY`. A query and the same query in another order have the same
qualifying set, and queries for disjoint lock classes have qualifying sets with no common position.
Storage answers each query of a call from the spendable notes without the excluded positions of the
call. Last, the files cover the two queries of a search for the lock classes of an attempt. The
qualifying set of the oldest-first query is the list of the eligible notes. In the result of the
most-valuable query, every eligible note comes before every dust note, and the result holds a dust
note only when the lock classes have fewer eligible notes than the cap. Last, the files cover
several value pools and the attempts of a search. The view of the wallet holds the spendable notes
of each value pool and the spendable transparent outputs. An attempt has the preferred lock class
alone, or both lock classes with the preferred lock class first, and its eligible notes are built
from the view. After the call of a search, the wallet holds, for each value pool with queries and
the lock classes of each attempt of its policy, the oldest-first list and the most-valuable list. It
also holds, for each transparent source class, the list of the most valuable outputs for the lock
classes of each attempt, and the total value of the eligible outputs. From the lists of notes and
the parameters of the search alone, the wallet reads the lists of the queries for the lock classes
of an attempt, counts the eligible notes and adds their values, and tests the range of the notes.
With the transparent outputs that every candidate of the attempt spends, it builds the numbers of
the all-notes candidate and computes the members of its families. For the probes and the least
sufficient counts of the families, it also reads the rule context, the layout context and the fee
rule. Each note list of the attempt is the first notes, up to the cap, of the eligible notes of
the attempt in the order of the list. The test for the notes passes exactly when the eligible notes
of the value pools with queries, in the lock classes of the policy, are worth at most `MAX_MONEY` in
all. The families that the wallet builds from the note lists of the attempt have the members, the
least sufficient counts and the evaluations of the families of all eligible notes, up to the cap.
When the caps of the lists are the caps of the limits, a member of a family of all eligible notes
that is within the limits holds no note beyond the lists. With its other arguments fixed, every
function of the note lists depends only on the lists of the value pools and the lock classes that it
covers, so the theorems hold for every value of the lists that agrees with the view where the wallet
made queries. Last, the files cover the fixed context of a search and its attempts. The fixed
context holds what every attempt of a search shares. The value
pools with queries, the parameters of the call, and the context of rules V0 to V3 for each kind of
attempt are functions of the fixed context. The two kinds are the attempt in the value pool of the
payments, and every other attempt. The list of change modes of a change strategy of the wallet for a
payment is a function of its settings, whether the caller gave a change memo, the closure states,
the value pools in which the account can receive change, the kind of the attempt and the source
summary. A fixed context can have these lists or any other lists. With these lists, it has the
guarantees for every change strategy, under the four guarantees that are not about a list. From the
lists of the search and the fixed context alone,
the wallet computes the attempts of a search in their order. The groups of lock classes of the
policy come in order. In each group, the wallet goes through its sets of transparent outputs, which
grow: first the sets of legacy outputs, and then the sets that also have post-quantum outputs. A
round is one group with one set, and has at most two steps. In the first step, the wallet evaluates
the set alone. A round with the empty set does not have this step. In the second step, the wallet
makes the attempts with notes. A round with a set of legacy outputs before the last such set does
not have this step. In a round with the empty set, the attempt in the value pool of the payments
comes first among the attempts with notes. The attempts whose source value pools are the first one,
the first two, and so on up to all, of the value pools of the group come after it, in the pool
order. The value pools of the group are the value pools with queries that have an eligible note
in its lock classes. The wallet makes no attempt for which the change strategy lists no change mode,
and makes the other attempts of the group. The list has no two equal attempts. For lists that agree
with the view, an attempt is in the list exactly when it satisfies the conditions for an attempt in
the view. Let the lists agree with the view and pass the test of the range. Then the eligible notes
of each attempt of the list, and the transparent outputs that every candidate of the attempt spends,
are worth at most `MAX_MONEY` in all. With a valid size estimate, the spend count of a value pool in
a layout within the limits is also at most the cap of the value pool. The theorem about the least
count for an attempt still has further hypotheses, among them that the change mode is a lower-bound
mode, and that a selection is sufficient in it and within the limits. Last, the files cover the
evaluation of a candidate of an attempt, and the binary search with the errors that end a search.
The wallet ends a search when a call of the balance function returns the
error of the fee rule, and when an input total or the sum of the input totals exceeds `MAX_MONEY`.
Every other error of the balance function is a failed test, and the wallet goes on. In the
evaluation of a candidate, the wallet goes through the change modes that the change strategy lists
for the attempt, and applies the limit test and then the balance test to each. The wallet stops at
the first change mode that passes both tests, and at the first call of the balance function that
ends the search. The wallet has one record for the change modes with a change output, and one for
the change modes without a change output. Each is a record of the first candidate for which the
wallet reaches such a change mode, the change mode passes the limit test, and the call of the
balance function returns the error `changeBelowThreshold`. The record of a change mode without a
change output has one more condition: every change mode after it in the list passes the limit test
for the candidate. A passing evaluation returns the first listed change mode in which the candidate
is within the limits and admissible, with the result of the balance function. A change mode that
breaks a limit never ends the evaluation with an error. A step of a binary search calls the balance
function without a limit test. The step returns an error that ends the search, or a truth value. For
a change mode with a change output, the truth value is whether the candidate is sufficient. For a
change mode without one, it is whether rule V0 holds, also for a candidate that fails another rule.
The binary search with errors evaluates the step at the counts of the binary search without errors,
up to the first error, and returns that error. Without an error, the result is the least count of
the binary search without errors. Let the lists agree with the view and pass the test of the range.
Take a family of an attempt of the list that varies the notes of one source value pool of the
attempt. Let a member with at least one of these notes be sufficient in a lower-bound mode. Then no
step along the family for that change mode returns an error. Last, the
files cover the search within an attempt with
one source value pool. The wallet runs over a list of candidates in order. It stops at the first
candidate that passes the evaluation and at the first error, and for each kind of record it keeps
the first record that an evaluation sets. In an attempt with one source value pool, the candidates
hold the first notes of the list by age, and then the first notes of the list by value. Under the
note selection `preferFewest`, the wallet takes only the second kind. In every attempt with notes,
each candidate also spends the set of transparent outputs of its round. An attempt without a source
value pool has one candidate, the set alone. Each sequence ends at a bound: the first count at which
every listed change mode breaks the limits, or the length of the note list of the attempt. Each
candidate is a selection of eligible notes of the attempt, and a result is within the limits and
admissible in a listed change mode. The claims that a search within an attempt returns a result or
an error are for lists that agree with the view and pass the test of the range. The claims are also
for a fixed context with the guarantees and a valid size estimate. Suppose that a selection with a
note in the source value pool is sufficient and within the limits in a change mode that is not a
split. Then the search returns a result or an error. A change mode with a change output is a
lower-bound mode for an attempt unless
its change goes to a value pool in the first stage of closure and another value pool is a source
value pool of the attempt. Last, the files cover the search within an attempt with several source
value pools, and the search within any attempt. The last source value pool of an attempt in the pool
order is its last value pool, and the others are its earlier value pools. The wallet goes through
every choice of the counts of the earlier value pools, from the greatest down, and leaves out a
choice when every listed change mode breaks the limits with one note of the last value pool. For
each other choice, it takes the family by age and then the family by value, or the family by value
alone under `preferFewest`. For a family, it runs the binary search with errors for each searched
change mode: each listed change mode without a change output, and each listed lower-bound mode whose
change threshold is an amount. It then evaluates the members with the counts found, in increasing
order and each once. For a change mode without a change output, the count is the least covering
count: the least whose member covers the payouts and the mode fee. A member that covers in some
change mode covers in every change mode without a change output. The next two claims are for lists
that agree with the view and pass the test of the range. Let the change strategy list a change mode
without a change output for the attempt, let some member cover in it, and let every binary search of
the family end without an error. Then the wallet evaluates the member with the least covering count
first. When that change mode is also the first listed one, and the member is admissible in it and
within the limits, the member is the result of the family, and the wallet spends no further note.
The wallet can also refuse a member that covers, and it then goes on to the next count. An error of
one of these binary searches ends the search within the attempt. After the choices, the wallet
evaluates the all-notes candidate when every source value pool has at most as
many eligible notes as its cap. Each candidate is a selection of eligible notes of the attempt, and
a result is sound. Suppose that a selection with a note in each source value pool is sufficient and
within the limits in a lower-bound mode that is not a split. Then the search returns a result or an
error. When the search starts without a record, the wallet has after the search the first record
that an evaluated candidate sets. Last, the files cover the function that the wallet runs for a
request, up to the end of the search over the attempts. A potential attempt is a kind of attempt
with a set of source value pools and a set of transparent source classes, not both empty, without
lock classes and without regard to eligible notes and outputs. Before the search, the wallet checks
the request in order: no value pool in the first or the second stage of closure holds a payment,
every value pool that holds a payment is usable, every value pool whose bundle the padding of the
caller requires is usable, each transparent output among the payouts is worth at least its relay
dust threshold, coinbase outputs are not the only sources of a request with a transparent output
among its payouts or of a payment for which the change strategy has the policy
`requireTransparentChange`, a request that names an ephemeral receiver names no other transparent
receiver, and the change strategy lists a change mode for some potential attempt. The error of the
request is the error of the first check that fails. A request that names an ephemeral receiver
spends from that receiver alone: it has no value pool as a source, and the lists of storage hold
only outputs at the receiver. The model takes the lists as given. The spend policy can permit a
value pool, and that is no error. Such a request can still have a payment in a value pool, and
shielded change. The wallet routes each payment to a receiver of the address of the payment before
it checks the request, and the first two checks pass for the payments that it routed. The model has
no routing and takes the payouts as given.
After the seven checks, the wallet applies the test of the range, to the notes and
the transparent outputs of the source classes together. A failed check is an error of the request,
and so is a failed test of the range. The wallet then searches the attempts in their order, and
stops at the first attempt whose search returns a result or ends with an error. After a search
without a result, the wallet has the first record of each kind of the whole search, with the attempt
whose search set it. That attempt can be of any group of lock classes and have any of its sets of
transparent outputs, alone or beside notes. A result is sound for its attempt, and under the
guarantees the rule of the closure state of every value pool holds for the transaction of the
result. For lists that agree with the view, after the checks and the test of the range, only the
error of the fee rule can end the search, and a call that the wallet made returns that error. Let
the lists agree with the view, let the fixed context have the guarantees, and let the size estimate
be valid. Suppose that some attempt
that the wallet makes has a selection with a note in each source value pool, sufficient and within
the limits in a change mode that is not a split. Suppose also that the change mode is a lower-bound
mode when the attempt has two or more source value pools. Then the function returns a result or an
error. When the request also passes the checks and the test of the range, and the checked mode fee
is present at the caps, the function returns a result. A result comes from the first attempt whose
search does not return "no result". So the search within every attempt with the
preferred lock class alone returns no result when the result comes from an attempt with both lock
classes. Last, the files cover the report of a search without a result. With a record of a change
mode with a change output, the wallet reports that the change would be dust, with the surplus of the
record and the change threshold of its change mode. Otherwise, with a record of a change mode
without a change output, the wallet reports that the surplus has no destination, with the surplus of
the record, and with whether the change strategy lists a change mode with a change output for the
attempt of the record. Without a record, the wallet makes the all-notes calls. The attempts of the
report are the attempts with the last set of transparent outputs of each group: the set alone, and
the attempts with notes beside it. For each attempt of the report and each listed change mode that
is not a split, it calls the balance function for the all-notes candidate of the attempt, without a
limit test. The first call that ends the search ends the report with its error. Otherwise the wallet
chooses the first reason that applies to the calls. Four reasons come from the calls. For the first
of the four, the wallet takes the first call that covers the payouts and whose all-notes candidate
has a layout that breaks a limit, and reports the first limit that this layout breaks. The second is
that the surplus has no destination, with the surplus of the first call that returns the error
`changeBelowThreshold`. The report then says that the change strategy lists a change mode with a
change output for the attempt of that call. This is so for lists that agree with the view, under the
guarantees and with a valid size estimate. The third is the value pool of the first call that fails
rule V2. The fourth is insufficient funds, when every call fails rule V0, or when the wallet makes
no call. For insufficient funds with calls, the wallet reports the sum of the input totals and the
required amount of the call with the least excess of the required amount over the sum. A call
without a required amount comes after every call with one, and among equals the wallet takes the
first call. Without a call, the sum is 0, and the required amount is the least value of the payouts
plus the mode fee over the potential attempts of whose transparent classes the wallet knows the
input size, which can be 0. The amount is absent when there is no such value, and when the least
value exceeds `MAX_MONEY`. For an error of the request, a result and an error that ends the search,
the value of the function for a request with its report is that error or result, unchanged. For a
search without a result, the function returns a failure with its reason, a failure with no reason,
or the error of a call. Last, the files cover the claims about the report of a search without a
result. For lists that agree with the view and pass
the test of the range, the candidate of each entry of the all-notes calls is the all-notes candidate
of its attempt. The result of each entry is a balance, or one of the errors `changeBelowThreshold`,
`closedPoolDeposit` and `valueTooLow`. Let the size estimate also be valid
(`LayoutContext.ValidEstimate`). When the search has no result and no record, every entry with a
change output that covers the payouts then breaks a limit. An entry without a change output can
cover the payouts within the limits: the wallet does not admit its surplus, the list has a change
mode without a change output, and a change mode after it breaks a limit for the candidate. The entry
of the reason "limit exceeded" is the first entry that covers the payouts and breaks a limit. The
transparent outputs of every attempt are within the byte budget, so the reported limit is never the
byte budget. For lists that agree with the view and a valid size estimate, the function for a
request with its report never returns a failure with no reason. After the checks and the test of the
range, its only error is the error of the fee rule. For the reason "closed value pool", under the
guarantees, the change of the entry that the wallet reads goes to the reported value pool. Let that
value pool be the only source value pool. Then rule V2 fails there for every selection with a note
in each source value pool that passes rule V0. For the reason "insufficient funds", the claim is
about every attempt of the report, with its transparent outputs fixed: no selection with a note in
each source value pool passes rule V0 in a listed change mode that is not a split. The same holds
for every split in the value pool of such a change mode. A report of insufficient funds says nothing
of an earlier set of a group. For the reason "change
would be dust", the facts are about the record of a change mode with a change output: its attempt,
its change mode, and its candidate, which the wallet evaluated. The candidate of the record is
sufficient with the dust action `allowDustChange` when its change mode has one shielded change
output, and the surplus is positive or the caller gave a change memo. It is also sufficient with
that dust action when its change is transparent and the surplus is at least the relay dust
threshold. Then, with only that dust action changed (`SearchContext.withDustAction`), the function
for a request returns a result or an error that ends the search. For an attempt with two or more
source value pools, this claim has the hypothesis that the change mode of the record is a
lower-bound mode. With transparent change and a surplus below the relay dust threshold, the same
candidate fails again with that dust action. So does a candidate with one shielded change output,
the surplus 0 and no change memo. The report holds the surplus and the change threshold, and not
which of these cases holds. For the reason "the surplus has no destination", the candidate is that
of the record, or the all-notes candidate of the first entry whose surplus the wallet does not
admit. Its change mode has no change output, it is within the limits there, and the surplus is
positive. The inputs of the candidate are worth the payouts, plus the mode fee, plus that surplus.
When the report comes from a record, every later change mode of the list is within the limits for
the candidate, and rule V0 or rule V2 fails in each one with a change output. When the report comes
from an entry, no entry covers the payouts and breaks a limit. The report has whether the change
strategy lists a change mode with a change output for the attempt of the candidate. If it does not,
its list is the change mode without a change output alone. For another attempt of the same request,
it can list one. With a change strategy whose policy is `shieldChange`, the list has no change
output when the account can receive no shielded change for any attempt of the request. The report
makes no claim about another request. Last, the files cover the change mode of the proposal after
the search has a result. A list with splits is a list of change modes whose change modes that are
not splits are the list of the attempt, in the same order. A split is a change mode with two or more
change outputs. Directly before one change output in a value pool, the list can have splits in that
value pool, in decreasing number of change outputs. The change strategy lists such a list when it is
asked for splits. A list with splits has no further condition on the least values of a split: each
is positive by the type of a split. The condition for listing a split is a separate one. The wallet
chooses the change mode for the candidate of the result over that list. It goes through the list in
order, applies the limit test and the balance test to each change mode, and takes the first change
mode that passes both, with its balance. The wallet skips a split whose fee the fee rule does not
give. Without a list from storage, the wallet keeps the change mode and the balance of the result.
The outcome is the unswept proposal: the proposal before the wallet adds further inputs to it. Over
the list of the attempt, the choice of the change mode has the value of the evaluation of the
search. For every list with splits, the choice for the candidate of a result returns a change mode:
the change mode of the result with its balance, or a split before it. The change mode with one
change output in the same value pool comes after such a split. The change of the split can go to
another value pool than the change of the result. The unswept proposal is a sound proposal: its
notes are a selection of eligible notes with a note in each source value pool, and its candidate is
within the limits and admissible in its change mode. The value is conserved, and the change values
and the fee of the balance are the values of rule V1. Without a change memo, no change output of a
proposal is worth 0. Each change output of a split is worth at least its least value, and at least
the policy dust threshold when the change strategy lists only splits that satisfy the condition for
listing and the dust action is not `allowDustChange`. The rule of the closure state of every value
pool holds for the unswept proposal, its layout has no bundle in a value pool that is not usable,
and its fee is at least the mode fee. The fee exceeds the mode fee only in two cases, by at most
`maxSurplusToFee`: with one shielded change output, a change memo and the dust action
`addDustToFee`, or without a change output. For the reason "change would be dust", let the candidate
of the record be sufficient with the dust action `allowDustChange`, and let the change mode of the
record be a lower-bound mode when the attempt has two or more source value pools. Then the request
with that dust action has a result whose unswept proposal has a change mode, when no call of its
search returns the error of the fee rule. The files then cover the free inputs of a proposal. A dust
note is a spendable note worth more than 0 and at most the floor. An uneconomic output is a
spendable transparent output worth more than 0 and at most the floor of its class. A free input is a
dust note or an uneconomic output that the wallet spends in addition to the inputs of the result,
where the mode fee with the spend is the mode fee without it. The wallet takes the dust notes of a
value pool from its most-valuable list for the lock classes of the attempt of the result, in the
order of the list. The wallet looks for free inputs in a value pool when the value pool is a source
value pool of the result, holds a payment or is the value pool of the change, when it is a value
pool of the request, and when its cap is at least 1. The wallet goes through these value pools in
the pool order. The wallet then goes through the transparent input classes that are source classes
of the request: the classes of the kinds that it spends before notes first, and within each part the
class with the smaller input first, and for equal sizes the class without coinbase outputs. The free
outputs of a class are its uneconomic outputs at the address of a transparent input of the unswept
proposal, from the list of the class for the lock classes of the attempt of the result, in the order
of the list. So the wallet adds no free transparent input to an unswept proposal without a
transparent input, also beside a transparent payout and with transparent change. For each value pool
and each class, the wallet finds the greatest number of further spends in it for which the mode fee
with that many further spends is the mode fee of the unswept proposal. It then goes through the
counts from that number down to 1. Each candidate has the inputs of the proposal that the wallet
kept from the steps before, and the first inputs of this step. It keeps the first candidate with
that many first dust notes, or first free outputs, that passes the tests of a candidate with further
inputs (the test of the range, the test of the list of change modes for its source value pools and
its transparent inputs, the limit test and the balance call) and whose transaction pays at most the
fee of the unswept proposal. The wallet uses that fee as the bound in every step; with the fee that
the kept proposal pays as the bound, the searches are the same. With a free note in a value pool
that is no source, and with a free transparent input, the attempt of the proposal has the kind
`general`. The procedure has no error, and its value is the unswept proposal or a proposal with free
inputs. The next facts, and those on the proposal of a request, are for a fixed context with the
guarantees and for lists that agree with the view. The proposal with free inputs of a result is
sound with free inputs: a sound proposal with further inputs, with the change mode and the mode fee
of the unswept proposal, and a fee at most the fee of the unswept proposal. Its notes in each value
pool are the notes of the result followed by distinct dust notes. Its transparent inputs are those
of the result followed by first free outputs of each class, in the order of the classes. Its
candidate is within the limits and admissible in the
change mode of the unswept proposal, with the mode fee of the unswept proposal. The change mode is
that of the unswept proposal, which can differ from the change mode of the result. The transaction
of the proposal with free inputs pays the fee of the unswept proposal when it has no free input, and
exactly the mode fee when it has one. The fee falls only when the unswept proposal adds its surplus
to the fee under `addDustToFee` and the surplus with the free inputs is at least the policy dust
threshold or above the cap; the fee saved then goes to the change. Its change values sum to those of
the unswept proposal plus the total value of the free inputs and the fee saved. The rule of the
closure state of every value pool holds for it, and its layout has no bundle in a value pool that is
not usable. Write `D` for the total value of the free inputs, `D_x` for the value of the free notes
in a value pool `x`, and `S` for the fee saved. The net value of a value pool `x` other than that of
the change is lower by `D_x`, and the net value of the value pool of the change is higher by
`D - D_x + S`. So the net value of the value pool of the change stays the same only when all free
inputs are in that value pool and `S` is 0. When the wallet passes over the inputs of a step, it
does not try them again together with those of a later step, also when both together would
reach the policy dust threshold. Last, the files cover the sweep and the proposal of a request. A
note-management policy keeps the notes of one value pool, the managed value pool, close to a target
distribution of values. Its sweep plan has a greatest number of logical actions of the bundle of the
managed value pool, and lists of notes of the managed value pool that the policy admits, in its
order of preference. In the model, the sweep plan and the lists with splits of each candidate are
inputs. The theorems on a sweep have a hypothesis on the lists of the plan (`SweepPlan.ListsValid`).
Each note of a list is a spendable note of the managed value pool in a lock class of the attempt of
the result. Each note is worth more than 0 and is no note of the result. No list has a note twice.
When storage gives no answer to the request to storage before the choice of the change mode,
the lists with splits are `none` and the wallet has no sweep plan; when storage gives no answer to a
query of a sweep, the sweep plan has no list. The wallet sweeps exactly when it has a sweep plan,
the managed value pool is the only source value pool of the result, and the policy of the change
strategy is not `requireTransparentChange`; otherwise it adds free inputs. The result can have
transparent inputs beside its one source value pool, and the proposal of a sweep then has the same
transparent inputs. When the result has transparent inputs and no note, it has no source value pool,
and the wallet does not sweep. In a sweep, the wallet goes through the lists in order, and through
the counts `j` of each list from its length down to 1. For the candidate of the result with the
first `j` notes of the list, it tests the range, chooses the change mode again over the lists with
splits of the candidate, tests that this change mode has a change output, tests the conditions of
the plan on the layout, and tests two conditions on the fee. The bundle of the managed value pool
has at most the logical actions of the plan, every other bundle has the spends and the real outputs
of the unswept proposal, and the transparent part is that of the unswept proposal; every other value
pool then has the same number of change outputs as in the unswept proposal, and every other bundle
all its numbers. The amount that a transaction pays above its mode fee is the fee that it pays less
the mode fee of its change mode for its spend counts. By the first condition on the fee, the
transaction of the candidate pays at most as much above its mode fee as the transaction of the
unswept proposal. By the second, the transaction of the candidate pays at most the fee that the
transaction of the unswept proposal pays plus the total value of the notes of the sweep. Neither
condition implies the other. A candidate passes when it passes these six tests. The wallet keeps the
first candidate that passes, and the wallet keeps the first list with such a candidate. Without one,
the proposal is the unswept proposal, and the wallet adds no free input. A proposal of a sweep with
further notes has a change output, also when the unswept proposal has none. Every proposal of a
sweep is a sound proposal with further inputs: within the limits, admissible, with conservation,
rules V1, V2 and V3, the facts of the fee and of the closure states. The total value of the change
outputs of the proposal of a sweep is at least that of the unswept proposal. The bound is on the
total value, and not on the value of each change output. The change and the mode fee of the proposal
of a sweep are together at least the change and the mode fee of the unswept proposal plus the value
of the notes of the sweep. The mode fee can rise by more than that value, when the amount above the
mode fee falls. The rise of the mode fee has a bound of its own. When the wallet keeps a part of a
list, the bundle of the managed value pool has at most the logical actions of the plan, so the mode
fee rises by at most the floor of the fee rule for each logical action of the plan beyond those of
that bundle in the unswept proposal, and does not rise when that bundle already has at least the
logical actions of the plan. When the wallet keeps no part, the proposal is the unswept proposal,
whose bundle can have more logical actions than the plan. The proposal of a request has the outcome
type of the function for a request with its report, with the proposal of the result in place of the
result. For a result, the function returns a proposal and never an error: the unswept proposal, then
the sweep or the free inputs. When the choice of the change mode for the candidate of the result
returns no change mode or an error, which does not happen for lists with splits, the wallet keeps
the change mode and the balance of the result, and finishes the proposal as it does without lists
with splits; that proposal is sound too. When a proposal of a payment has no change output, the
transaction pays the mode fee plus the whole surplus, and the proposal of the payment has no further
input: no free input without a sweep, and no further note of a sweep. For every change mode, the
transaction pays at most `maxSurplusToFee` above its mode fee. When a proposal has transparent
change, the change output is worth at least its relay dust threshold, and the transaction pays
exactly the mode fee. No transparent output of a proposal is worth less than its relay dust
threshold, neither a payout nor transparent change. With the change modes of a change strategy of
the wallet, a proposal that spends a coinbase output has no transparent output, and transparent
change of a proposal that spends a post-quantum output is a post-quantum output. With the policy
`shieldChange`, no proposal has transparent change. With the policy `requireTransparentChange`, no
proposal has shielded change, and none spends a coinbase output. With the policy
`transparentChangeAllowed`, a proposal has transparent change only when the change strategy has no
shielded change for it. The transparent inputs of every proposal of a request are spendable outputs
of the view in source classes of the request, and no two of them have the same outpoint. A proposal
spends from the addresses of the transparent inputs of the result, and from no other address. So
each free transparent input has the kind and the input size of a transparent input of the result,
and none is the first post-quantum input. For the reason "change would be dust" with transparent
change, the request with the dust action `allowDustChange` has a result when the surplus is at least
the relay dust threshold and no call of its search returns the error of the fee rule.

Last, the files cover all-funds requests. With an all-funds request, a caller asks the wallet to
spend all funds in the input classes that the request names. The request has one residual output:
the output that has the input totals less the other payouts, the ZIP 233 amount and the mode fee.
There are three paths. In a send-max, the residual output is the payment to the recipient, and for a
recipient of ZIP 320 the ephemeral output of the first transaction. The payment can be a transparent
output of any size, for example of the size of a post-quantum output. In a shielding, the wallet
spends transparent outputs alone, and the residual output is shielded change: first one change
output, which the wallet can then split. In a coinbase shielding, the wallet spends coinbase outputs
alone, at most as many as the count of the caller, and the residual output is a shielded payment to
a given address. The wallet can answer the request with a candidate that is within the limits and
whose residual is at least the least residual of the request. The least residual depends on no
input. It is the greatest of the numbers that apply: the least value of the path, the relay dust
threshold of a transparent residual output, and the cutoff from which one shielded change output has
a positive surplus whole under rule V1. The residual output can also be a split into two or more
shielded change outputs. The sum of the least values of these outputs then applies in the place of
that cutoff.

A caller can ask for the inputs that one transaction can spend. The wallet then goes through the
non-empty sets of the named input classes with a non-empty list. The list of a class is the eligible
inputs at the front of the list that storage returns for it. For each set, it takes the choice with
every input of the lists, when that choice is within the limits. Otherwise it goes through the
choices of positive counts of all classes of the set but the last, and takes the greatest positive
count of the last class within the limits, if there is one. It keeps the taken choice with the
greatest residual, and of the choices with the same residual the first in the order of the choices
(`CountChoices.Precedes`). When the selection keeps a choice, no choice within the limits has a
greater residual, and every other one with the same residual comes later in this order
(`AllFundsRequest.IsFirstGreatest`). This includes the choices that the wallet does not take. The
selection ends without an error and keeps no choice exactly when no choice is within the limits
(`AllFundsRequest.select_eq_none_iff_forall_not_choiceWithinLimits`). A caller can also ask for
everything. The wallet then makes no selection, and the one candidate has every eligible input. The
two functions make the same test of the range first, and a failed test is an error of the request.
Before the selection of a request for the inputs that one transaction can spend, the wallet compares
the work of the selection with its work limit, and returns an error of the request when the work is
more (`AllFundsRequest.withWorkLimit`). A request for everything has no selection and no work limit.
The outcome that a wallet returns for the inputs that one transaction can spend is the outcome with
the limit: that of `AllFundsRequest.maxSpendable` with the limit for the first proposal, and that of
`AllFundsRequest.maxSpendableFinal` with the limit for the whole request. An outcome with the limit
that is `.ok` is the outcome without it (`AllFundsRequest.withWorkLimit_eq_ok_iff`). A request can
have a proposal without the limit, and the error with it. The next sentences are about the functions
without the limit. After the test of the range, under assumptions that the model states
(`AllFundsRequest.Assumptions`), each function returns a proposal, a failure with one reason, or the
error of the fee rule. For the inputs that one transaction can spend, the first proposal has the
greatest residual of all non-empty selections of eligible inputs of the view with which the wallet
can answer the request. When a value is missing, it is the least that is missing for a non-empty
selection of eligible inputs within the limits. For everything, there is a proposal exactly when
three conditions hold. No report of storage has an input worth more than the floor of its class.
There is an eligible input. The candidate of all eligible inputs is admissible. The reports are
about inputs that the request cannot spend. One of them is about the notes in a value pool that the
spend policy permits and that is not usable. The notes of such a value pool are no named input
class. A request that names an ephemeral receiver asks for no note, and the wallet does not read
that report for it. For the inputs that one transaction can spend, the wallet leaves these notes out
and does not read that report.

The proposal of either function is the first proposal of the request. The wallet then makes two
steps. When the residual output is change, the wallet can split it. It goes through a list of change
modes up to the change mode of the request, and takes the first split with which the inputs of the
first proposal are admissible (`AllFundsRequest.unswept`). A split has a mode fee that is at least
as high, so the residual does not rise. When the wallet takes no split, the first proposal stays as
it is. The result is the unswept proposal. In the second step, the wallet adds free inputs, by the
procedure of a payment (`AllFundsRequest.withFreeInputs`). It takes them from the named input
classes alone, and a free transparent input is at the address of a transparent input of the unswept
proposal. The mode fee stays the same, and the value of the free inputs goes to the residual output.
For a split, the wallet divides the whole new residual among the change outputs, so the value of one
output can fall, and never below its least value. The result is the final proposal, which the two
functions for a whole request return (`AllFundsRequest.maxSpendableFinal`,
`AllFundsRequest.everythingFinal`). The final proposal spends from the addresses of the first
proposal. A failure and an error stay as they are: uneconomic inputs do not supply a missing value.
The final proposal is not claimed to have the greatest residual.

The fee rules of the model correspond to the released fee rules of `zcash_primitives`
within limits. In the model, the fee is a function of a number of logical actions. Under the ZIP
317 rule, the logical actions of the transparent part are a function of the sizes of the inputs and
outputs of the layout and of the rates of the rule, as under the released rule. The model computes
the sizes, the actions and the fee in natural numbers. The released rule computes in bounded
integers: `fee_required` returns an error for an input of unknown size, and when a sum of sizes or
the fee leaves the range of its integer type. In the model, a rule can have any natural numbers as
its parameters, also numbers with which the released code cannot construct a rule.
`FeeRule::non_standard` refuses a zero `D` or `U`. The model admits them: with `D = 0` or `w = 0`
the transparent part has no input action, and with `U = 0` no output action. For every rule, the
checked mode fee is absent exactly when the mode fee as a natural number exceeds `MAX_MONEY`.

The byte budget of the model is one test: the transparent input bytes of a layout, the sum over the
transparent input classes of the number of inputs times the size of an input of the class, are at
most the budget. The limits of the model (`Limits`) have none on the number of transparent inputs.
Only a coinbase shielding has a limit on that number: the count of the caller
(`PathBound.coinbaseInputs`). The released wallet of `zcash_client_backend` computes the budget as
the lesser of a share of a block, 10 percent of `MAX_BLOCK_BYTES` by default, and the bytes that the
size bound leaves beside the frame and the outputs of a shielding transaction
(`transparent_input_bytes`). From the budget it computes a count:
the budget divided by the standard size of a P2PKH input (`shielding_max_inputs`). For an ordinary
transfer, the wallet limits the number of legacy inputs that it gathers to that count, and does not
test the sum of their sizes against the budget. When the wallet adds post-quantum inputs to such a
transfer, their byte limit is the budget less the estimated bytes of the legacy inputs at version 7,
and 0 if those are more. For shielding, the wallet takes the lesser of the count and the limit that
the caller names, and tests the bytes only when it tries post-quantum inputs (`fits_byte_budget`).
For the transfer to a post-quantum receiver, the wallet takes the count from the default share of a
block, and the byte limit of the legacy inputs from the bytes that the layout of that transfer
leaves. In the model, a candidate can have more inputs than that count when the sizes of its inputs
sum to at most the budget.

The model takes these facts about transparent outputs as given. The view of the wallet holds the
spendable transparent outputs of each lock class, and no two of them have the same outpoint. Each
output has an address and a coinbase status, and all outputs at one address have one kind and one
input size (`OutputAddress`). A P2PKH input has the standard size, storage computes the size of a
P2SH input from the redeem script of the address, and the wallet sets the size of a post-quantum
input from the spending key of the receiver. The wallet must make sure of two facts when it forms a
view. One receiver has one address value, in every list, in every lock class and for both coinbase
statuses, and two receivers have two. So the wallet has one input size for all outputs at a
receiver. The kind and the size slot of the address, with the coinbase status, are the transparent
input class of the output (`SpendableOutput.cls`). The class and the coinbase status are those that
the wallet has for the output, and the model has no test of them against the chain. The size of an
input of each class is a value of the layout context. The field `TransparentSources.sizeKnown` holds
the classes whose input size the wallet knows without an output. The wallet must set it to `true`
for both classes of the P2PKH size slot, one for each coinbase status, and for no other class.

The model does not have these parts of a payment with transparent outputs. It has no storage: it
does not say how storage finds the outputs of the view. A list of outputs has no remainder, and the
wallet has the total value and the number of the eligible outputs of a class instead. The model has
the first transaction of a ZIP 320 payment, and not the second.

The model takes these facts about an all-funds request as given. The lists from storage, and the
number and the total value of the eligible inputs of each named input class, come from one view of
the wallet. The wallet has the number and the total value also for a class with the cap 0. The lists
from storage have the uneconomic inputs of a class behind its eligible inputs, when the cap leaves
room. The list of change modes with splits is given too, or no list when storage gives no answer to
the wallet. The wallet reads the list once, for the choice of the split. In the step with free
inputs, the wallet keeps the split that it took, and does not read the list. For a request for
everything, storage reports the inputs that the request cannot spend from the same view
(`EverythingReports`). For a request that names all receivers of the account, some unspent outputs
at ephemeral receivers are in no report. Such a request does not ask for them, and can have a
proposal without them. Storage must keep each unspent note or output in at most one of the four
reports. The model does not say how storage finds the inputs, and has no theorem that a report is
complete or that the reports have no common output. For a recipient of ZIP 320, the fee of the
second transaction and the size of its output are given. The wallet makes the checks of the request
before it calls a function of the model. The model has a part of them as a proposition, on which the
theorems depend (`AllFundsRequest.MeetsPreconditions`), and has no function that returns their
errors. Take a request that names no ephemeral receiver, and whose spend policy permits only value
pools that are not usable. The request can satisfy the proposition, and names no input class. For
everything, its reason is that inputs do not qualify when a reported note of such a value pool is
worth more than the floor of its class, and otherwise that there is no eligible input.

The model does not have these parts of an all-funds request. It does not say how a change strategy
makes the list of change modes with splits, or which upper bound on the change a policy for the
notes of the wallet receives. It has no sweep for an all-funds request. It has no second transaction
for a recipient of ZIP 320. It has no bound on the number of the tests of the limits in the
selection. For `m` named classes with a non-empty list, there are `2^m - 1` non-empty sets. For a
valid size estimate, the number of the choices that the wallet takes is at most the work of the
selection (`AllFundsRequest.length_takenChoices_le_selectionWork`). The wallet compares that work
with its work limit.

The model consists of executable definitions and theorems about them. The example modules hold
examples that Lean checks during the build. The fixture modules `InputSelection.Examples.Fixtures`,
`InputSelection.Examples.AllFundsFailureFixtures`, `InputSelection.Examples.AllFundsFixtures`,
`InputSelection.Examples.AttemptFixtures`, `InputSelection.Examples.AttemptListFixtures`,
`InputSelection.Examples.BoundaryFixtures`, `InputSelection.Examples.ChangeStrategyFixtures`,
`InputSelection.Examples.ExactPaymentFixtures`, `InputSelection.Examples.FreeOutputFixtures`,
`InputSelection.Examples.NoChangeFixtures`, `InputSelection.Examples.NoteListFixtures`,
`InputSelection.Examples.OneSourceFixtures`, `InputSelection.Examples.OutputPaymentFixtures`,
`InputSelection.Examples.OutputSetFixtures`, `InputSelection.Examples.PaddingFixtures`,
`InputSelection.Examples.PoolSetFixtures`, `InputSelection.Examples.RequestFixtures`,
`InputSelection.Examples.RoundFixtures`, `InputSelection.Examples.SettingsFixtures`,
`InputSelection.Examples.SplitFixtures`, `InputSelection.Examples.SweepFixtures` and
`InputSelection.Examples.TransparentFixtures` hold the values that several example modules use. The
only example modules that another example module imports are fixture modules. The example modules
`Amounts`, `ChoiceWorkCases` and `TakenChoicesCases` import no fixture module. Every other example
module that is no fixture module imports at least one. The root module `InputSelection` and the
model modules import no example module. `lake build` checks every example module, because the glob
`InputSelection.*` of `lakefile.toml` includes every module under `InputSelection/`.

## Build

Run `lake build --wfail` in this directory. The model needs Lean 4.35.0 (see
`lean-toolchain`) and has no dependencies. `lakefile.toml` sets `autoImplicit` and
`relaxedAutoImplicit` to `false` and `linter.missingDocs` to `true`.

## Files

A row of the table names the declarations of a Lean file, and says what each is about. The Lean file
has the full statement of each theorem, with every hypothesis. A row can leave out these hypotheses,
which many theorems have:

- the lists agree with the view (`SearchLists.AgreesWith`, `SearchLists.AgreesFor`);
- the lists pass the test of the range (`SearchContext.passesRange`);
- the size estimate is valid (`LayoutContext.ValidEstimate`);
- the context of the rules has the mode fee under the fee rule (`RuleContext.HasModeFee`);
- the fixed context has the guarantees (`SearchContext.Guarantees`);
- for an all-funds request, the assumptions of `AllFundsRequest.Assumptions` hold.

| Lean file | What it defines |
|---|---|
| `InputSelection.lean` | The root module, which imports the model modules `Basic`, `InputClass`, `TransparentChange`, `CeilDiv`, `TransparentLayout`, `Amounts`, `Sums`, `SpendableOutput`, `GrowingSets`, `Closure`, `Payouts`, `PayoutsRange`, `RuleV2`, `ListNat`, `ListSum`, `ListPrefix`, `ListExcept`, `ListMinOn`, `ListPerm`, `ListSublists`, `InsertionSort`, `FunctionUpdate`, `CountChoices`, `ChangeOutputs`, `RuleV1`, `RuleV1Facts`, `TransparentRuleV1`, `ChangeThreshold`, `Candidate`, `SourceSummary`, `Records`, `Mode`, `BaseList`, `NoChangeRuleV1`, `ModeRuleV1`, `RuleContext`, `Surplus`, `Admissible`, `AdmissibleFacts`, `Balance`, `BalanceTheorems`, `BalanceErrors`, `BundlePadding`, `BundleStyle`, `BundleLayout`, `BundleGrowth`, `Layout`, `LayoutClosure`, `LayoutSpend`, `PaddingFacts`, `SizeEstimate`, `Limits`, `Cap`, `FeeRule`, `ModeFee`, `ClassFloor`, `DefaultThresholds`, `ModeFeeContext`, `ModeFeeBalance`, `LowerBound`, `NoChangeFacts`, `LowerBoundFacts`, `Notes`, `Selection`, `MostValuable`, `LeastCount`, `Family`, `FamilyLeastCount`, `NoteOrder`, `LockClasses`, `NoteListRemainder`, `NoteLists`, `NoteListAnswerFacts`, `NoteListRelations`, `SearchLists`, `MostValuableQuery`, `AttemptNotes`, `AttemptLists`, `AttemptListNotes`, `ListTotals`, `RangeTest`, `ListMembers`, `ListFamilies`, `ListFamilyFacts`, `AgreeingLists`, `TransparentSources`, `SearchContext`, `ClassOrder`, `OutputSets`, `OutputRange`, `ChangeStrategy`, `ChangeStrategyFacts`, `Attempts`, `Rounds`, `RoundOrder`, `AttemptFacts`, `FreeOutputs`, `AttemptOutputs`, `LeastCountErr`, `BalanceCall`, `BalanceCallFacts`, `SearchStep`, `ListLeastCountErr`, `SurplusRecord`, `Evaluation`, `EvaluationTheorems`, `EvaluationRecord`, `CandidateRun`, `CandidateOutcomes`, `RunResults`, `ProposalFacts`, `AttemptLowerBound`, `OneSourceAttempt`, `OneSourceSound`, `OneSourceComplete`, `EarlierChoices`, `AttemptSequence`, `AttemptSteps`, `FamilySearch`, `CoveringCount`, `SeveralSourceAttempt`, `SeveralSourceSound`, `SeveralSourceComplete`, `PotentialAttempts`, `TransparentChecks`, `RequestChecks`, `RequestCheckOrder`, `AttemptsSearch`, `RequestSearch`, `SearchRecord`, `Request`, `RequestSound`, `RequestErrors`, `RequestComplete`, `ReportPairs`, `ReportCalls`, `FailureReasons`, `FailureValues`, `ReasonChoice`, `Proposal`, `ProposalOutcome`, `FailureReport`, `ReportEntries`, `ReportLimit`, `ReportReasons`, `ReportFunds`, `ReportClosed`, `RecordFacts`, `ReportDust`, `ListWithSplits`, `ChangeChoice`, `UnsweptProposal`, `ProposalSound`, `DownwardSearch`, `DustNotes`, `FurtherInputs`, `ClassInputs`, `FurtherTests`, `FurtherSound`, `FreeInputStep`, `FreeInputs`, `FreeInputSound`, `FreeInputFee`, `FreeInputValue`, `SweepPlan`, `SweepStep`, `SweepSound`, `SweepFacts`, `RequestProposal`, `StrategyRequest`, `ProposalTests`, `TransparentProposal`, `TransparentOutputs`, `NoChangeProposal`, `StrategyReport`, `WholeSurplus`, `ResidualOutput`, `AllFundsRequest`, `AllFundsPaths`, `AllFundsAdmissible`, `AllFundsDelivery`, `TakenChoices`, `ChoiceOrder`, `ChoiceWork`, `AllFundsLists`, `AllFundsSelection`, `AllFundsFirstGreatest`, `AllFundsView`, `AllFundsRange`, `AllFundsProposal`, `AllFundsGreatest`, `AllFundsNumbers`, `EverythingReports`, `AllFundsReasons`, `AllFundsMaxSpendable`, `AllFundsEverything`, `AllFundsEverythingFacts`, `AllFundsSplit`, `AllFundsFreeInputs`, `AllFundsFinal`, `EphemeralRequest` and `AllFundsWork`. |
| `InputSelection/Basic.lean` | The value pools (`Pool`), the position of a value pool in the pool order (`Pool.index`), the first value pool that satisfies a predicate (`Pool.first?`), the first value pool at which a proposition does not hold (`Pool.firstFailing?`), the decidable equality of functions on the value pools (`Pool.decEqFun`), sets of value pools (`PoolSet`) with their enumeration (`PoolSet.ofBools`, `PoolSet.forall_iff`) and the list of the eight sets of value pools (`PoolSet.all`, `PoolSet.mem_all`), the set of the value pools of a list (`PoolSet.ofList`, `PoolSet.single`, with `PoolSet.single_eq_false_iff`), the value pools of a set in the pool order and their number (`PoolSet.members`, `PoolSet.card`), each once (`PoolSet.nodup_members`), with the set whose only value pool in the pool order is `x` (`PoolSet.eq_single_of_members_eq`), and the first value pools of a set in the pool order (`PoolSet.firstPools`, with `PoolSet.members_firstPools`, `PoolSet.card_firstPools` and `PoolSet.eq_true_of_firstPools`). No other model module names a particular value pool in code. |
| `InputSelection/InputClass.lean` | The kinds of transparent output (`TransparentKind`), whether the wallet spends the outputs of a kind before notes (`TransparentKind.beforeNotes`), the size of a P2PKH output (`p2pkhOutputSize`), the size slots (`sizeSlotCount`, `SizeSlot`), the transparent input classes (`TransparentClass`) with their list (`TransparentClass.all`, `TransparentClass.mem_all`, `TransparentClass.all_nodup`) and the weight of an input byte of a class (`TransparentClass.byteWeight`, with the weight 1 in `TransparentClass.byteWeight_one`), the transparent input class of an input class (`InputClass.transparent?`, `InputClass.pool?_eq_none_iff`, `InputClass.pool?_eq_none_of_any_transparent?`, `InputClass.exists_any_transparent?_iff`, `InputClass.notes_ne_transparent`, `InputClass.transparent_ne_transparent`), whether an input class holds coinbase outputs or post-quantum outputs (`InputClass.isCoinbase`, `InputClass.isPostQuantum`), the input classes (`InputClass`, `InputClass.notes`, `InputClass.transparent`) with the value pool of an input class (`InputClass.pool?`, `InputClass.eq_notes_of_pool?_eq_some`), a predicate that holds for every input class when it holds for the notes of every value pool and for every input class without a value pool (`InputClass.of_notes_of_pool?_eq_none`), or for the notes of every value pool and for every transparent input class (`InputClass.of_notes_of_transparent`), an input class without a value pool is not the notes of a value pool (`InputClass.ne_notes_of_pool?_eq_none`), the notes of two different value pools as different input classes (`InputClass.notes_ne_notes`), the list of all input classes (`InputClass.all`, `InputClass.mem_all`, `InputClass.all_nodup`) with the decidability of a predicate for every and for some input class and the decidable equality of functions on the input classes (`InputClass.decForall`, `InputClass.decExists`, `InputClass.decEqFun`), the function on the input classes from a function on the value pools and one on the transparent input classes (`InputClass.ofParts`, with `InputClass.ofParts_eq_of_ne`, `InputClass.ofParts_eq_of_ne_transparent`, `InputClass.ofParts_eq_of_pool?_eq_none`, `InputClass.ofParts_le`, `InputClass.ofParts_le_ofParts` and `InputClass.sum_map_all_ofParts`), and the function on the input classes from a function on the value pools alone (`InputClass.ofPools`, with `InputClass.ofPools_of_pool?_eq_none`). No other model module names a particular input class, a kind of transparent output or a size slot in code, or does case analysis on an input class, with one exception: `TransparentChange.lean` names the kind `postQuantum`. |
| `InputSelection/TransparentChange.lean` | A transparent change output (`TransparentChange`) with the input class of an input that spends it (`TransparentChange.inputClass`), and the relay dust threshold of a transparent output (`relayDustThreshold`, `relayDustThreshold_pos`). The size and the size slot of a post-quantum change output (`PostQuantumChange`), the transparent change output of the kind `postQuantum` from them (`PostQuantumChange.toTransparentChange`), and the property of a transparent change output that its kind is `postQuantum` (`TransparentChange.IsPostQuantum`, `PostQuantumChange.isPostQuantum_toTransparentChange`). |
| `InputSelection/Sums.lean` | Sums over the value pools (`sumPools`, `sumExcept`), with the sum of a sum of two functions over the value pools (`sumPools_add`); sums over the input classes (`sumClasses`, `sumClassesExcept`) with their lemmas (`sumClasses_eq_add_sumClassesExcept`, `le_sumClasses`, `sumClasses_le_sumClasses`, `sumClassesExcept_congr`, `sumClassesExcept_eq_zero`, `sumClasses_eq_add_of_eq_add`); spend counts with one value for each input class (`SpendCounts`), with more spends in one input class (`SpendCounts.addMany`, `SpendCounts.addMany_self`, `SpendCounts.addMany_of_ne`, `SpendCounts.addMany_zero`, `SpendCounts.addMany_le_addMany`) and with one more (`SpendCounts.addOne`, `SpendCounts.addOne_le_of_lt`), the same spend counts or less in some input class (`SpendCounts.eq_or_exists_lt_of_le`), the spend counts in one input class alone (`SpendCounts.single`, with `SpendCounts.single_self` and `SpendCounts.single_of_ne`); input totals with one value for each input class (`InputTotals`); note counts (`NoteCounts`); and the bound on each value of a function whose sum over the input classes is at most `MAX_MONEY` (`le_maxMoney_of_sumClasses_le`). |
| `InputSelection/SpendableOutput.lean` | The address of a transparent output (`OutputAddress`): its kind, its size slot and a number. A transparent output that the wallet can spend (`SpendableOutput`): its address, its coinbase status, its value and its place in the order of the outpoints; and its transparent input class (`SpendableOutput.cls`), which differs for two outputs at one address at most in the coinbase status (`SpendableOutput.cls_eq_of_address_eq`). Two lists of outputs with the same addresses (`SpendableOutput.SameAddresses`): one is empty exactly when the other is (`SpendableOutput.SameAddresses.eq_nil_iff`), and one has a post-quantum output exactly when the other has one (`SpendableOutput.SameAddresses.any_isPostQuantum`). For a list of such outputs, the number of outputs of a class (`SpendableOutput.countIn`), their total value (`SpendableOutput.valueIn`), and the total value of the list (`SpendableOutput.valueSum`), with the number 0 exactly for the total value 0 (`SpendableOutput.countIn_eq_zero_iff`), a positive number exactly for a list with an output of the class (`SpendableOutput.countIn_pos_iff`), the outputs of a class among lists in sequence with one list for each class (`SpendableOutput.filter_flatMap_of_cls`) and the sum over the classes (`SpendableOutput.sum_valueIn`); and the total value of lists in sequence, of a permutation and of a part of a list (`SpendableOutput.valueSum_append`, `SpendableOutput.valueSum_flatMap`, `SpendableOutput.valueSum_eq_of_perm`, `SpendableOutput.valueSum_le_of_sublist`). |
| `InputSelection/GrowingSets.lean` | The input bytes of a list of transparent outputs (`SpendableOutput.inputBytes`); the sets that the wallet forms from a list of outputs within a byte budget (`SpendableOutput.growingSets`), each as the set at the start with some outputs of the list (`SpendableOutput.of_mem_growingSets`), each later set as an earlier one with more outputs (`SpendableOutput.growingSets_pairwise`); the input bytes by class (`SpendableOutput.sum_countIn_mul`); and the bound on the number of outputs of a class from the budget (`SpendableOutput.countIn_le_of_inputBytes_le`). |
| `InputSelection/Amounts.lean` | Amounts in zatoshis with checked construction and checked sums (`Zatoshis`, `MAX_MONEY`). |
| `InputSelection/Closure.lean` | The closure states and their order (`Closure`), what a transaction does in one value pool (`PoolUsage`), the rule of each closure state (`Closure.Rule`), assignments of closure states (`PoolClosures`), and the value pools of a set in one closure state, in the reverse of the pool order (`PoolClosures.poolsIn`, `PoolClosures.mem_poolsIn_iff`). |
| `InputSelection/Payouts.lean` | A transparent output with its value and its size (`TransparentOutput`), the transparent outputs that a request fixes (`Payouts.transparentOutputs`), the size of the ephemeral output of ZIP 320 (`Payouts.ephemeralOutputSize`) and the sizes of the transparent outputs of the payouts (`Payouts.transparentOutputSizes`), payouts (`Payouts`) with the total value outside the payments in the value pools (`Payouts.outsideValuePools`), payouts that are all payments in one value pool (`Payouts.InOnePool`, `Payouts.onePool?`, with `Payouts.InOnePool.eq` and `Payouts.onePool?_eq_some_iff`), the shielded change and the change destination (`ShieldedChange`, `ChangeDestination`, `changePool`), the outputs in a value pool (`Payouts.outputCountIn`, `Payouts.outputValueIn`) with the value of the outputs with more change (`Payouts.outputValueIn_add_change`), the number of shielded change outputs in a value pool (`changeCountIn`, `changeCountIn_of_eq`, `changeCountIn_of_ne`, `changeCountIn_pos_iff`), and the outputs in a value pool as the payments plus the change outputs there (`Payouts.outputCountIn_eq_add_changeCountIn`). |
| `InputSelection/PayoutsRange.lean` | The range lemmas for the values in rule V2: each value is at most `MAX_MONEY` when the sum of the input totals is at most `MAX_MONEY` and the balance equation holds. |
| `InputSelection/RuleV2.lean` | Rule V2 (`RuleV2.usageIn`, `RuleV2At`, `RuleV2`), the forms of rule V2 (`RuleV2Forms`), and the theorems about rule V2. |
| `InputSelection/ListNat.lean` | Lemmas and functions for lists of natural numbers (namespace `InputSelection.ListNat`): sums, also of a part of a list (`ListNat.sum_le_sum_of_sublist`), `addToFirst`, and the comparison at each position `PointwiseLe`. |
| `InputSelection/ListSum.lean` | Lemmas about the sum of a function over a list (namespace `InputSelection.ListSum`), and the sum of optional numbers over a list (`ListSum.sumOption?`, `ListSum.sumOption?_eq_some_iff`, `ListSum.sumOption?_isSome_iff`): the sum of a sum of two functions, the sum of a function that is 0 everywhere, the sum of a smaller function (`ListSum.sum_map_add`, `ListSum.sum_map_eq_zero`, `ListSum.sum_map_le_sum_map`, `ListSum.sum_map_le_sum_map_of_mem`), the sum over a list without duplicates that holds an element, as the value there plus the sum with the value 0 there (`ListSum.sum_map_eq_add_sum_map_ite`), and that sum with the value 0 there for two functions that agree elsewhere and for a function that is 0 elsewhere (`ListSum.sum_map_ite_congr`, `ListSum.sum_map_ite_eq_zero`), and the sum of a function that exceeds another function by a value at one element of such a list and agrees with it elsewhere (`ListSum.sum_map_eq_add_of_eq_add`); the sum over a list without duplicates is at most the sum over a list that holds its elements, the first elements of a list ordered by the function from the greatest value have the greatest sum among as many distinct elements of the list, and two such lists that are permutations of each other have the same values in the same order; and the sum of a function over a list without duplicates is at most the sum of a greater function over a list that holds the elements with a positive value (`ListSum.sum_map_le_of_nodup_of_pos`), with the first elements up to a bound against fewer elements of a list (`ListSum.length_le_and_sum_map_le_take`). |
| `InputSelection/ListPrefix.lean` | Lemmas about the first elements of a list: a lemma about `List.find?` (namespace `InputSelection.ListFind`): the elements before its result do not satisfy the predicate; and lemmas about the first elements of a list (namespaces `InputSelection.ListTake`, `InputSelection.ListMerge`, `InputSelection.ListFilter`): the first elements of the first elements of a list, of a merge of first elements, and of a filtered list whose elements before an element that passes the filter also pass it; and the elements of a list without duplicates that are elements of a sublist, in the order of the list (`ListFilter.filter_mem_eq_of_sublist`); and the elements of a list but the last (namespace `InputSelection.ListLast`, `ListLast.dropLast_append_of_getLast?`, `ListLast.nodup_dropLast_and_not_mem`). |
| `InputSelection/ListExcept.lean` | Lemmas about a function with errors mapped over a list with `List.mapM` (namespace `InputSelection.ListExcept`): the result for a first element with a result or an error, every element with a result among the results, every result as the result of an element, and the first element with an error (`ListExcept.mapM_cons_of_ok`, `ListExcept.mapM_cons_of_error`, `ListExcept.exists_of_mapM_cons_eq_ok`, `ListExcept.exists_mem_of_mapM_eq_ok`, `ListExcept.exists_mem_of_mem_of_mapM_eq_ok`, `ListExcept.exists_of_mapM_eq_error`), and its converse (`ListExcept.mapM_append_cons_of_error`); and the results of a function whose result determines its argument (`ListExcept.mapM_eq_ok_iff`). |
| `InputSelection/ListMinOn.lean` | The first element of a list with the least value of a function and the first with the greatest value, each as a decomposition of the list (namespace `InputSelection.ListMinOn`, `ListMinOn.minOn?_eq_some_iff`, `ListMinOn.maxOn?_eq_some_iff`). |
| `InputSelection/ListPerm.lean` | A list without duplicates whose elements are elements of a larger list without duplicates (namespace `InputSelection.ListPerm`): followed by the rest of the larger list, a permutation of it (`ListPerm.append_filter_not_mem_perm`), and with the length of the larger list, a permutation of it (`ListPerm.perm_of_subset_of_length_eq`). |
| `InputSelection/ListSublists.lean` | The list of all sublists of a list (`ListSublists.sublists`, `ListSublists.mem_sublists_iff`), and their number (`ListSublists.length_sublists`). |
| `InputSelection/InsertionSort.lean` | The sort of a list by a comparison, for elements of every type (`InsertionSort.insertSorted`, `InsertionSort.sort`): a permutation of the list (`InsertionSort.insertSorted_perm`, `InsertionSort.sort_perm`), in the order of a total and transitive comparison (`InsertionSort.pairwise_sort`), which keeps the order of two elements that may each come before the other (`InsertionSort.pair_sublist_sort`). |
| `InputSelection/FunctionUpdate.lean` | A function with its value at one argument replaced, for a type of arguments with decidable equality (`Fun.update`), with its value at that argument and at every other (`Fun.update_self`, `Fun.update_of_ne`), one value replaced twice (`Fun.update_update`), the function with its own value at an argument (`Fun.update_eq_self`), and an element of lists that are empty except at one argument (`Fun.mem_update_nil`). |
| `InputSelection/CountChoices.lean` | The choices of counts for a list of keys with a greatest count for each key, from the greatest down (`CountChoices.choicesFrom`), and their order (`CountChoices.GreaterFirst`). The laws of this order and its decidability (`CountChoices.not_greaterFirst_nil`, `CountChoices.greaterFirst_cons_iff`, `CountChoices.decidableGreaterFirst`, `CountChoices.not_greaterFirst_self`, `CountChoices.GreaterFirst.congr`, `CountChoices.GreaterFirst.trans`, `CountChoices.greaterFirst_or_greaterFirst_or_eq`, `CountChoices.GreaterFirst.of_sublist`). The theorems about the choices: membership, order and no choice twice (`CountChoices.mem_choicesFrom_iff`, `CountChoices.pairwise_choicesFrom`, `CountChoices.nodup_choicesFrom`), their number (`CountChoices.length_choicesFrom`), and the choices with a property for smaller greatest counts (`CountChoices.filter_choicesFrom_eq`). A key is an element of a type with decidable equality. |
| `InputSelection/ChangeOutputs.lean` | Splits with their checked construction (`Split`, `Split.ofList?`), each with positive least values, the shielded change outputs of a change mode (`ChangeOutputs`), their number (`ChangeOutputs.count`) and their shielded change (`ChangeOutputs.toShieldedChange`), and the division of an amount among the outputs of a split (`SplitDivision`, `SplitDivision.divide`), each of them worth more than 0 (`SplitDivision.pos_of_mem_divide`). |
| `InputSelection/RuleV1.lean` | The settings of rule V1 (`DustAction`, `DustOutputPolicy`, `ChangeSettings`), the settings with another dust action (`ChangeSettings.withDustAction`) and with or without a change memo (`ChangeSettings.withMemo`), the condition on the value of a change output (`ChangeSettings.AllowsChangeValue`), rule V1 with a change memo (`ruleV1WithMemo`, `RuleV1Result`) and rule V1 (`ruleV1`, `RuleV1Admits`), and the theorems about rule V1: its agreement with `ruleV1WithMemo` (`ruleV1_of_hasMemo`, `ruleV1_split_eq`), the values of the change outputs (`ruleV1_allowsChangeValue`), and the table for one change output (`ruleV1_one_eq`). |
| `InputSelection/RuleV1Facts.lean` | The facts about the results of rule V1. For a split, the change values are the least values with the surplus beyond them divided by the division of the settings (`ruleV1_split_changeValues`). For every result: the number, the sum and the bound of the change values, the fee that the transaction pays against the fee argument, rule V2 for the change values, and the range lemmas. |
| `InputSelection/TransparentRuleV1.lean` | Rule V1 for a transparent change output: its dust cutoff (`DustOutputPolicy.transparentDustCutoff`), its change threshold (`transparentChangeThreshold`), which is at least its relay dust threshold (`relayDustThreshold_le_transparentChangeThreshold`), and the result of the rule (`transparentRuleV1`, `transparentRuleV1_eq_some_iff`, `eq_of_transparentRuleV1_eq_some`, `transparentRuleV1_isSome_iff`). |
| `InputSelection/ChangeThreshold.lean` | The change threshold (`changeThreshold`, `changeThreshold?`), the condition for listing a change mode (`ChangeOutputs.Listable`), and their theorems, among them `ruleV1Admits_iff_changeThreshold` and, without a change memo, `ruleV1Admits_iff_of_not_hasMemo`. |
| `InputSelection/Candidate.lean` | Candidates (`Candidate`) and the candidate without an input (`Candidate.empty`); the source value pools of a candidate and the agreement of its spend counts and input totals (`Candidate.sources`, `Candidate.CountsAgree`), candidates of notes (`Candidate.NotesOnly`, with their input totals under agreement, `Candidate.NotesOnly.totals_eq_zero`), with the source value pools of two candidates with the same spend counts and after one more spend in a source value pool (`Candidate.sources_eq_of_counts_eq`, `Candidate.sources_eq_of_counts_eq_addOne`), the comparison of two candidates with the same spend counts (`Candidate.TotalsLe`), a candidate with one more input (`Candidate.AddsInput`) with its input totals, their sum, its agreement of the counts and the totals, and the change with one more input and the same fee (`Candidate.change_eq_of_addsInput`). |
| `InputSelection/Records.lean` | The two kinds of records (`RecordKind`), and a pair with one optional record for each kind (`Records`, `Records.get`, `Records.ext_get`): without a record (`Records.empty`), with at most one (`Records.single`), one pair completed with another (`Records.or`, with its laws), and a function applied to each record (`Records.map`). |
| `InputSelection/SourceSummary.lean` | The source summary of a transaction (`SourceSummary`): the source value pools, and whether a source class holds coinbase outputs and post-quantum outputs; with the decidability of a predicate for every source summary (`SourceSummary.decForall`), the source summary of the notes of a set of value pools (`SourceSummary.ofPools`), and that of a candidate (`Candidate.sourceSummary`, `Candidate.pools_sourceSummary`). Candidates with the same source classes, with the same spend counts, and with one more spend in a source class have the same source summary (`Candidate.sourceSummary_eq_of_pos_iff`, `Candidate.sourceSummary_eq_of_counts_eq`, `Candidate.sourceSummary_eq_of_counts_eq_addOne`). The source summary of a candidate of notes is that of the notes of its source value pools (`Candidate.NotesOnly.sourceSummary_eq`). |
| `InputSelection/Mode.lean` | Change modes (`ChangeMode`): shielded change, transparent change, and a change mode without a change output, with their change destination and their number of change outputs (`ChangeMode.outputCount`), and three predicates: a change output (`ChangeMode.HasChangeOutput`), a split (`ChangeMode.IsSplit`) and one shielded change output (`ChangeMode.IsOneShieldedOutput`); the split of a change mode (`ChangeMode.split?`, `ChangeMode.split?_eq_some_iff`); the change mode without a split (`ChangeMode.withoutSplit`, `ChangeMode.withoutSplit_eq_self`, `ChangeMode.not_isSplit_withoutSplit`); the sizes of the transparent change outputs of a change mode (`ChangeMode.transparentOutputSizes`, `ChangeMode.transparentOutputSizes_cases`, `ChangeMode.transparentOutputSizes_withoutSplit`); the kind of the record that the wallet sets for a change mode (`ChangeMode.recordKind`, `ChangeMode.recordKind_eq_withoutChange_iff`); and the successor of a change mode without a change output (`Successor`, `Successor.toMode`, `ChangeMode.successor?`). The change mode of a successor is not a split and has a change output (`Successor.not_isSplit_toMode`, `Successor.hasChangeOutput_toMode`), and its change goes to a value pool exactly when the successor is one shielded change output there (`Successor.changePool_destination_toMode_iff`). It is the change mode with a transparent change output exactly when the successor is that output (`Successor.toMode_eq_transparent_iff`). |
| `InputSelection/BaseList.lean` | The facts about a list of change modes that a change strategy lists when it is asked for one change output (`BaseList`): no split, and the successors of the change modes without a change output (`SuccessorsFollow`, `SuccessorsFollow.head?_eq`). Whether a list has a change mode with a change output (`ListsChangeOutput`), and the one non-empty list with its successors that has none (`SuccessorsFollow.eq_noChangeOutput_of_not_listsChangeOutput`). The list with given change modes with one change output, after a change mode without a change output or alone (`baseListOf`, `baseListOf_true`, `baseListOf_false`), with its elements (`mem_baseListOf_iff`), the successors of a list of change modes with a change output (`successorsFollow_map_toMode`), `BaseList` for it (`baseList_baseListOf`), when it has a change mode with a change output (`listsChangeOutput_baseListOf_iff`), the value pools of its shielded change (`shielded_mem_of_mem_baseListOf`), and its transparent change outputs (`transparent_mem_of_mem_baseListOf`). |
| `InputSelection/ModeRuleV1.lean` | Rule V1 for a change mode (`ChangeMode.RuleV1Admits`, `ChangeMode.applyRuleV1`) with the sums, ranges and number of its values, change threshold (`ChangeMode.changeThreshold`) and its form as an amount (`ChangeMode.changeThreshold?`), with the condition that a surplus is at least the change threshold (`ChangeMode.MeetsThreshold`), which implies rule V1 (`ChangeMode.MeetsThreshold.ruleV1Admits`). No change value is 0 without a change memo (`ChangeMode.applyRuleV1_allowsChangeValue`). The module also holds the conditions under which the fee of a result of rule V1 for a change mode exceeds the fee argument, the fee of such a result (`ChangeMode.applyRuleV1_feePaid_eq_of_fee_lt`), and the bound on the excess (`ChangeMode.applyRuleV1_fee_lt_feePaid_iff`, `ChangeMode.applyRuleV1_feePaid_sub_fee_le`). For transparent change, the wallet admits no surplus below the relay dust threshold and never the surplus 0, and the transaction pays exactly the fee argument (`ChangeMode.relayDustThreshold_le_of_ruleV1Admits`, `ChangeMode.not_ruleV1Admits_transparent_zero`, `ChangeMode.applyRuleV1_transparent`). Rule V1 of the change mode of a successor holds for every surplus that is at least its dust cutoff, when the surplus is positive or the caller gave a change memo (`Successor.ruleV1Admits_of_dustCutoff_le`). |
| `InputSelection/NoChangeRuleV1.lean` | Rule V1 without a change output: the dust cutoff of a successor (`DustOutputPolicy.dustCutoff`), the condition under which the wallet adds a positive surplus to the fee (`SurplusToFee`, `surplusToFee_iff`), and the result of the rule (`noChangeRuleV1`, `noChangeRuleV1_eq_some_iff`, `eq_of_noChangeRuleV1_eq_some`, `noChangeRuleV1_isSome_iff`). |
| `InputSelection/RuleContext.lean` | The context of rules V0 to V3 (`RuleContext`), the auxiliary fee (`RuleContext.auxiliaryFee?`), the context with or without a change memo (`RuleContext.withMemo`), the facts about the context that the wallet guarantees (`RuleContext.Guarantees`), which do not depend on the dust action (`RuleContext.Guarantees.withDustAction`), the payments and the outputs in a closed value pool when no closed value pool holds a payment (`RuleContext.NoClosedPoolPayment.paymentValue_eq_zero`, `RuleContext.NoClosedPoolPayment.outputCountIn_eq`), a value pool that holds a payment as an open value pool (`RuleContext.Guarantees.closures_eq_notClosed`), and usable sources (`RuleContext.SourcesUsable`). |
| `InputSelection/Surplus.lean` | Rule V3 (`RuleV3`), rule V0 (`RuleV0`), the surplus of a candidate and its checked form (`RuleContext.surplus`, `RuleContext.surplus?`), the surplus for a given fee (`RuleContext.surplusWith`), and their theorems, among them the balance equation under rule V0 (`ruleV0_balance`) and the surplus and rule V0 for larger input totals with the same spend counts (`RuleContext.surplus_le_of_totals_le`, `ruleV0_of_totals_le`), and rule V0 as an inequality (`ruleV0_iff`). Rule V3 for a change mode that is not a split is membership in the list (`ruleV3_iff_mem`), and for a list without a split it holds exactly when some listed change mode is the same without a split (`ruleV3_iff_exists_withoutSplit_eq`). |
| `InputSelection/Admissible.lean` | Rule V2 at the surplus (`RuleContext.RuleV2Holds`), rule V1 at the surplus (`RuleContext.RuleV1Holds`) with its result (`RuleContext.ruleV1Result?`, `RuleContext.ruleV1Result?_eq`), the first value pool at which rule V2 fails (`RuleContext.firstRuleV2Failure?`), admissible and sufficient candidates (`Admissible`, `Sufficient`), rule V2 by its forms, under the guarantees of the context and for a candidate whose spend counts and input totals agree, whose source value pools are all usable, and that passes rules V3 and V0 (`ruleV2_iff_forms_of_ruleV3`, with the lemmas before it), and, under the guarantees of the context, the first stage of closure as the only closure state at which rule V2 fails for a candidate whose source value pools are all usable and that passes rule V3 (`closures_eq_firstStage_of_not_ruleV2At`). Under the guarantees of the context and for such a candidate, rule V2 at a value pool to which the change does not go (`ruleV2At_of_changePool_ne`), and rule V2 when the change goes to no value pool in the first stage of closure (`ruleV2_of_changePool_ne_firstStage`). Under the guarantees of the context, for such a candidate whose spend counts and input totals agree and that passes rule V0, the condition for rule V2 when the change goes to a value pool in the first stage of closure (`ruleV2Holds_iff_of_changePool_firstStage`). |
| `InputSelection/AdmissibleFacts.lean` | Facts about admissible and sufficient candidates: rule V1 as the last rule, also with the dust action `allowDustChange` (`admissible_iff_ruleV1`, `admissible_withDustAction_allowDustChange`, `sufficient_withDustAction_allowDustChange`, `admissible_transparent_allowDustChange_iff`), sufficient candidates for one shielded change output, for a split and for transparent change (`sufficient_admissible` and the theorems after it), a change threshold that is an amount for a change mode with a sufficient candidate (`changeThreshold?_isSome_of_sufficient`), rule V1 for an admissible candidate (`admissible_ruleV1Result?_isSome`), and where an admissible candidate has outputs and spends (`admissible_changePool`, `admissible_outputCountIn_eq_zero`, `admissible_counts_eq_zero_of_notActive`). |
| `InputSelection/Balance.lean` | Decidable equality of `Except`, scoped to the namespace `InputSelection`; the inputs, the errors and the result of the function (`BalanceInputs`, `ModeError`, `TransactionBalance`); the comparison of the fee that a transaction pays with an amount (`TransactionBalance.PaysAtMost`); the conversion of a result of rule V1 to amounts (`RuleV1Result.toBalance`); the conversion of a result of rule V1 for a change mode (`ChangeMode.applyRuleV1_toBalance`); the agreement of the fee argument (`RuleContext.FeeAgrees`); the function `balanceInMode`, and its value in each case. |
| `InputSelection/BalanceTheorems.lean` | The theorems about the results of `balanceInMode`: under the agreement of the fee argument and of the auxiliary fee, the function returns a result exactly when the fee argument holds a fee and the candidate is admissible (`balanceInMode_isOk_iff`); the values of the result, conservation, rule V2 for the change, the number of change values, and the change threshold. |
| `InputSelection/BalanceErrors.lean` | The theorems about the errors of `balanceInMode`: each error exactly in its case, the amounts that the errors carry, the consequences of the order of the tests, and, under the guarantees of the context and when every source value pool of the candidate is usable, the value pool of the change as the value pool of the error `closedPoolDeposit` (`balanceInMode_closedPoolDeposit_changePool`). |
| `InputSelection/BundlePadding.lean` | The default padding minimum of a builder (`defaultPaddingMinimum`), the padding that a caller passes for an action bundle (`BundlePadding`) with the default padding (`BundlePadding.default`), and the number of actions of an action bundle for a padding (`BundlePadding.actions`) with its equations. |
| `InputSelection/BundleStyle.lean` | The styles of a bundle (`BundleStyle`, `BundleStyle.padsOutputs`), whether a builder must build a bundle with its outputs enabled (`outputsEnabled`), whether a builder takes a padding argument for a style (`BundleStyle.takesPadding`), whether a padding requires a bundle of a style (`BundleStyle.requiresBundle`), and the minimum to which a builder pads a bundle of a style (`BundleStyle.paddingMinimum`). |
| `InputSelection/BundleLayout.lean` | The layout of one bundle (`BundleLayout`) as a function of its counts and its padding (`BundleLayout.ofCounts`), the numbers of each style with the empty bundle that a padding requires (`BundleLayout.ofCounts_zero_zero_of_required`), and the logical actions as the larger of the spends and the outputs with padding (`BundleLayout.logicalActions_ofCounts`). |
| `InputSelection/BundleGrowth.lean` | The comparison of the numbers of two bundle layouts (`BundleLayout.NumbersLe`), the theorem that the numbers of a bundle do not fall when its counts grow (`BundleLayout.numbersLe_ofCounts`), the change of the numbers with one more spend (`BundleLayout.logicalActions_ofCounts_succ_le` and the lemmas after it), the logical actions that the first spend adds to a bundle without spends and real outputs (`BundleLayout.firstSpendActions`) with the bound on one more spend for every padding (`BundleLayout.logicalActions_ofCounts_succ_le_firstSpend`), and the least logical actions of a non-empty bundle outside the second stage of closure (`BundleLayout.padding_le_logicalActions_ofCounts`). One more spend in a non-empty bundle adds no logical action or one (`BundleLayout.logicalActions_ofCounts_succ_eq_or`), and the condition under which it adds one for each style (`BundleLayout.logicalActions_succ_sharedActions_iff`, `BundleLayout.logicalActions_succ_separateActions_iff`, `BundleLayout.logicalActions_succ_spendsAndOutputs_iff`); in a bundle with separate spends and outputs, it adds one to the ZIP 218 number (`BundleLayout.zip218Count_succ_spendsAndOutputs`). |
| `InputSelection/Layout.lean` | The layout of a transaction (`TransactionLayout`, `TransactionLayout.ofCounts`) with its shielded logical actions, its transparent part (`TransactionLayout.transparent`), its total logical actions under a fee rule (`TransactionLayout.totalLogicalActions`) and the sum of its ZIP 218 numbers, the comparison of the numbers of two layouts (`TransactionLayout.NumbersLe`) and of their shielded bundles alone (`TransactionLayout.ShieldedNumbersLe`), the layout context (`LayoutContext`) with the padding of each value pool (`LayoutContext.padding`) and the size of a transparent input of each kind and size slot (`LayoutContext.inputSize`, `LayoutContext.classSize`), the layout function (`LayoutContext.layout`) with its transparent part (`LayoutContext.transparentPart`) and the projections of the transparent part (`LayoutContext.layout_transparent_inputs`, `LayoutContext.layout_transparent_inputSize`, `LayoutContext.layout_transparent_outputSizes`), and the theorems that the layout is a function of the change mode and the spend counts and that its numbers do not fall when the counts grow, among them the transparent input bytes (`LayoutContext.totalInputBytes_layout_le`), which are 0 for spend counts without a transparent input (`LayoutContext.layout_totalInputBytes_eq_zero`). The numbers of the layout in the change mode without a split are at most those in the change mode (`LayoutContext.layout_withoutSplit_numbersLe`), and without a change output they are at most those in every change mode (`LayoutContext.layout_numbersLe_of_not_hasChangeOutput`). The bundle of a value pool is a function of its spends and its real outputs (`LayoutContext.layout_shielded_eq_of_spends_eq`), and two bundles of a value pool have the same real outputs exactly when the two change modes have the same number of change outputs there (`LayoutContext.realOutputs_eq_iff_changeCountIn_eq`). |
| `InputSelection/LayoutClosure.lean` | The theorems about the layout that use the rules and the guarantees of the context: the condition that no bundle with separate actions holds a payment (`LayoutContext.NoPaymentInSeparateActions`), and the layout of value pools in the second stage of closure, not usable and not active, the last two for a padding that does not require the bundle (`LayoutContext.layout_notUsable`, `LayoutContext.layout_notActive`). |
| `InputSelection/LayoutSpend.lean` | The change of the numbers of a transaction with one more spend in one value pool (`LayoutContext.logicalActions_layout_addOne` and the lemmas after it), with the transparent part unchanged (`LayoutContext.layout_transparent_addOne_notes`), the least shielded logical actions of a transaction with shielded change outside the second stage of closure (`LayoutContext.padding_le_logicalActions_layout`), and the logical actions that the first spend adds to the bundle of a value pool (`LayoutContext.firstSpendActions`) with the bound on one more spend for every padding (`LayoutContext.logicalActions_layout_addOne_le_firstSpend`, `LayoutContext.totalLogicalActions_layout_addOne_le_firstSpend`), and the change of the total logical actions with one more spend (`LayoutContext.totalLogicalActions_layout_addOne_le`, `LayoutContext.totalLogicalActions_layout_addOne_le_padding`). |
| `InputSelection/PaddingFacts.lean` | The layout of one bundle with the default padding (`BundleLayout.ofCounts_default`); the logical actions that the first spend adds for each padding (`BundleLayout.firstSpendActions_of_not_required`, `BundleLayout.firstSpendActions_of_action_of_not_required`, `BundleLayout.firstSpendActions_of_required` and the lemmas after them), and at most `defaultPaddingMinimum` with the default padding (`BundleLayout.firstSpendActions_default_le`, `LayoutContext.firstSpendActions_le_of_default`); and the bundle that a padding requires in a value pool where the transaction has no spend and no real output (`LayoutContext.layout_of_required`), with its actions in the logical actions and in the sum of the ZIP 218 numbers of the transaction (`LayoutContext.logicalActions_layout_of_required`, `LayoutContext.zip218Total_layout_of_required`), and the first spend of such a bundle, which changes neither the logical actions nor the mode fee (`LayoutContext.logicalActions_layout_addOne_of_required`, `LayoutContext.modeFeeUnder_addOne_of_required`). |
| `InputSelection/SizeEstimate.lean` | The properties of the size estimate (`LayoutContext.EstimateMonotone`, `LayoutContext.EstimateCoversSpends`, `LayoutContext.ValidEstimate`, `LayoutContext.EstimateCoversTransparentInputs`), the bound of the estimate by the spends of a value pool (`LayoutContext.counts_mul_le_sizeEstimate`) and by the inputs of a transparent input class (`LayoutContext.counts_mul_classSize_le_sizeEstimate`), and the size estimate as the counts grow (`LayoutContext.EstimateMonotone.ofCounts`, `LayoutContext.sizeEstimate_layout_le`, `LayoutContext.sizeEstimate_layout_le_of_counts_le`, `LayoutContext.sizeEstimate_layout_le_of_count_le`). |
| `InputSelection/Limits.lean` | The limits (`Limits`, `Limit`) with the byte budget of the transparent inputs (`Limits.transparentInputBudget`, `Limit.transparentInputBytes`) and the order in which the wallet tests them (`Limit.order`), the test of one limit and of all limits (`Limits.Respects`, `Limits.WithinLimits`, `Limits.withinLimits_iff`), the first limit that a layout breaks (`Limits.firstBreak?`), a limit that a layout with smaller numbers respects (`Limits.respects_of_shieldedNumbersLe`, `Limits.respects_transparentInputBytes_of_le`, `Limits.respects_of_numbersLe`), spend counts without a transparent input within the byte budget (`Limits.respects_transparentInputBytes_of_notes`, `Limits.firstBreak?_ne_transparentInputBytes_of_notes`), and the breach of a limit as the spend counts grow (`Limits.not_respects_of_counts_le`). Let the size estimate not fall when the numbers of a layout grow (`LayoutContext.EstimateMonotone`). If the layout in a change mode is within the limits, then the layout in the change mode without a split is within the limits (`Limits.withinLimits_withoutSplit`). |
| `InputSelection/Cap.lean` | The cap (`Limits.bundleCap`, `Limits.sizeCap`, `Limits.cap`) with the theorem that the cap bounds the spend count (`Limits.counts_le_cap`) and the theorem that the cap does not depend on the paddings (`Limits.cap_withPadding`), and the cap of a transparent input class (`Limits.transparentCap`) with the theorem that it bounds the spend count of the class (`Limits.counts_le_transparentCap`) and its case 0 (`Limits.counts_eq_zero_of_transparentCap_eq_zero`). |
| `InputSelection/CeilDiv.lean` | Division rounded up (`ceilDiv`), with which the ZIP 317 rule counts the logical actions of the transparent part, its characterization (`ceilDiv_le_iff`), its value at 0 (`ceilDiv_zero_left`), its monotonicity in the dividend (`ceilDiv_le_ceilDiv`), the bound for a sum (`ceilDiv_add_le`), and its values for `n * d + a` and for a common factor (`ceilDiv_mul_add`, `ceilDiv_mul_mul`). |
| `InputSelection/TransparentLayout.lean` | The transparent part of the layout of a transaction (`TransparentLayout`): the inputs of each transparent input class, the size of one input of each class and the sizes of the transparent outputs, with the input bytes of a class (`TransparentLayout.inputBytes`), the weighted input bytes (`TransparentLayout.weightedInputBytes`), the input bytes without a weight (`TransparentLayout.totalInputBytes`, with `TransparentLayout.totalInputBytes_le_of_inputs_le`, `TransparentLayout.totalInputBytes_addOne`, `TransparentLayout.inputBytes_le_totalInputBytes` and `TransparentLayout.totalInputBytes_eq_zero`), the output bytes (`TransparentLayout.outputBytes`), the comparison of the numbers of two transparent parts (`TransparentLayout.NumbersLe`, with `TransparentLayout.numbersLe_of_inputs_le` and `TransparentLayout.weightedInputBytes_le_of_numbersLe`), and the transparent part with one more input of a class (`TransparentLayout.addOne`, `TransparentLayout.weightedInputBytes_addOne`) and with the inputs of one class alone (`TransparentLayout.weightedInputBytes_of_inputs_eq_zero`). |
| `InputSelection/FeeRule.lean` | The rates of the transparent part of a ZIP 317 rule (`TransparentRates`, with the standard rates before NU8 and from NU8, `TransparentRates.standardBeforeNU8`, `TransparentRates.standardFromNU8`) and the logical actions of the transparent part (`TransparentRates.actions`, `FeeRule.transparentActions`, `FeeRule.transparentActions_zip317`, `FeeRule.transparentActions_le_of_numbersLe`) with one more input of a transparent input class (`TransparentRates.actions_addOne_le`, `TransparentRates.actions_addOne_eq`), the floor of a transparent input class under a rule (`FeeRule.transparentInputFloor`), the fee rules (`FeeRule`: the ZIP 317 rule and the fixed rule), the standard ZIP 317 rule (`FeeRule.standard`), the fee for a number of logical actions (`FeeRule.fee`), the floor (`FeeRule.floor`), the minimum fee (`FeeRule.minimumFee`), the cap on a surplus that the wallet adds to the fee (`FeeRule.maxSurplusToFee`), and their theorems: the fee does not fall when the logical actions grow (`FeeRule.fee_le_fee`), the fee for one more logical action is at most the fee before plus the floor (`FeeRule.fee_succ_le`), it is exactly that sum for some number of logical actions (`FeeRule.exists_fee_succ_eq`), and no smaller number bounds that difference (`FeeRule.floor_le_of_fee_succ_le`). Under the ZIP 317 rule with a positive marginal fee, the fee stays the same exactly when the logical actions stay the same or stay within the grace actions (`FeeRule.fee_zip317_eq_iff`). |
| `InputSelection/ModeFee.lean` | The mode fee under a fee rule (`LayoutContext.modeFeeUnder`) and its checked form (`LayoutContext.modeFeeUnder?`), and the laws of the mode fee: it does not depend on the input totals (`LayoutContext.modeFeeUnder_eq_of_counts_eq`), it does not fall when a spend count or the number of change outputs grows (`LayoutContext.modeFeeUnder_le_of_counts_le`, `LayoutContext.modeFeeUnder_le_of_count_le`), and one more spend in a source value pool costs at most the floor (`LayoutContext.modeFeeUnder_addOne_le_of_pos`). It also holds the mode fee with the first spend of an empty bundle for every padding (`LayoutContext.modeFeeUnder_addOne_le_firstSpend`), and the grace actions and the padding (`LayoutContext.modeFeeUnder_zip317_of_graceActions_le`). The mode fee of the change mode without a split is at most the mode fee of the change mode (`LayoutContext.modeFeeUnder_withoutSplit_le`). The mode fee without a change output is at most the mode fee of every change mode, in particular that of its successor (`LayoutContext.modeFeeUnder_le_of_not_hasChangeOutput`). Under the ZIP 317 rule with a positive marginal fee, the mode fee stays the same when the counts grow exactly when the total logical actions stay the same or stay within the grace actions (`LayoutContext.modeFeeUnder_zip317_eq_iff`). |
| `InputSelection/ClassFloor.lean` | The layout with one more input of a transparent input class (`LayoutContext.layout_shielded_addOne_transparent`, `LayoutContext.layout_transparent_addOne`) and its transparent input bytes (`LayoutContext.layout_totalInputBytes_addOne`), the mode fee with it under the ZIP 317 rule (`LayoutContext.modeFeeUnder_addOne_transparent_zip317`), the floor of an input class (`LayoutContext.classFloor`, `LayoutContext.classFloor_notes`, `LayoutContext.classFloor_transparent`), which is 0 under a fixed rule (`LayoutContext.classFloor_fixed`), one more input of a transparent input class, also the first of the class, costs at most the floor of the class (`LayoutContext.modeFeeUnder_addOne_transparent_le`), and so does one more input of a transparent input class or one more note of a source value pool (`LayoutContext.modeFeeUnder_addOne_le_classFloor`), and the floor of a transparent input class is attained and is the least bound (`LayoutContext.exists_modeFeeUnder_addOne_eq_classFloor`, `LayoutContext.classFloor_le_of_forall`). |
| `InputSelection/DefaultThresholds.lean` | The dust output policy with the default thresholds of the wallet (`DustOutputPolicy.withDefaults`), which are floors of input classes under every fee rule (`DustOutputPolicy.withDefaults_dustThreshold`, `DustOutputPolicy.withDefaults_transparentDustThreshold`). |
| `InputSelection/ModeFeeContext.lean` | The condition that a context of the rules has the mode fee under a fee rule (`RuleContext.HasModeFee`) with the mode fee of one more spend (`RuleContext.HasModeFee.modeFee_le_addOne`), the context with that mode fee (`RuleContext.withModeFee`) and its lemmas, the condition that the cap of rule V1 comes from the standard rule (`RuleContext.MaxSurplusToFeeStandard`), the checked mode fee of an admissible candidate (`admissible_modeFeeUnder?_isSome`), and the surplus and the checked mode fee after one more input, a note of a source value pool or any transparent input (`sumClasses_add_modeFeeUnder_add_le_of_addInput`, `surplus_lt_of_addInput`, `modeFeeUnder?_isSome_of_addInput`), and, for a context that has the mode fee under a fee rule, rule V0 in the change mode without a split when rule V0 holds in the change mode (`ruleV0_withoutSplit`). For such a context, the surplus in a change mode is at most the surplus in the change mode without a split (`RuleContext.surplus_le_surplus_withoutSplit`). |
| `InputSelection/ModeFeeBalance.lean` | The agreement of the checked mode fee with a context that has the mode fee under the rule (`RuleContext.feeAgrees_of_hasModeFee`), the balance of a candidate under a fee rule (`balanceInModeUnder`: `balanceInMode` with the checked mode fee as its fee argument and the auxiliary fee under the rule), and its two equivalences (`balanceInModeUnder_isOk_iff`, `balanceInModeUnder_eq_feeUnavailable_iff`); the surplus for the mode fee under a fee rule (`RuleContext.surplusWith_modeFeeUnder`); and the evaluation of a candidate in a binary search: its inputs (`Candidate.inputs?`), its evaluation with `balanceInModeUnder` (`Candidate.evaluate`), the test of the change threshold (`Candidate.meetsThreshold`), and the probe as their composition (`Candidate.probe`), with its equivalence with "sufficient" (`Candidate.probe_eq_true_iff`); the test of rule V0 alone, for a change mode without a change output (`Candidate.covers`, `Candidate.covers_eq_true_iff`); and the values of the inputs and of the evaluation (`Candidate.inputs?_eq_none_iff`, `Candidate.evaluate_eq_none_iff`, `Candidate.evaluate_eq_some_iff`). |
| `InputSelection/LowerBound.lean` | Lower-bound modes on a set of source value pools (`LowerBoundModeOn`), lower-bound modes for a candidate as lower-bound modes on its source value pools (`LowerBoundMode`) with their form in terms of the spend counts (`lowerBoundMode_iff`), their dependence on a candidate only through its source value pools (`lowerBoundMode_iff_of_sources_eq`, `lowerBoundMode_iff_of_counts_eq`, `lowerBoundMode_iff_of_counts_eq_addOne`), and the theorems about a candidate with more value, each with those hypotheses of the glossary entry "Candidate with more value" that it needs: rule V3 (`ruleV3_iff_of_sourceSummary_eq`, `ruleV3_iff_of_counts_eq`), rule V1 above the change threshold (`ruleV1Holds_of_totals_le`), form 1 of rule V2 (`ruleV2At_form1_of_totals_le`), the input totals 0 outside the notes of the value pool of the change, in a lower-bound mode, for change in a value pool in the first stage of closure and a candidate of notes whose spend counts and input totals agree (`LowerBoundMode.sumClassesExcept_totals_eq_zero`), rule V2 for a value pool that is not in the first stage of closure (`ruleV2At_of_ne_firstStage`), rule V2 in a lower-bound mode, when rules V0 and V2 hold for the candidate with less value (`ruleV2Holds_of_totals_le`), a sufficient candidate that stays sufficient with more value in a lower-bound mode (`sufficient_of_totals_le`), candidates with the same spend counts are within the limits together (`Limits.withinLimits_layout_iff_of_counts_eq`, `sufficient_and_withinLimits_iff_of_totals_le`), and a lower-bound mode for a candidate with spend counts that are no greater (`LowerBoundMode.of_counts_le`). The facts about notes that these theorems need for the most valuable notes are proved in the module `MostValuable`. |
| `InputSelection/NoChangeFacts.lean` | Candidates in a change mode without a change output: rule V1 at the surplus (`ruleV1Holds_noChangeOutput_iff`, `ruleV1Holds_noChangeOutput_of_surplus_eq_zero`, `ruleV1Holds_noChangeOutput_iff_of_auxiliaryFee?_eq_none`, `ruleV1Holds_noChangeOutput_some_iff`); the cases in which rule V1 does not depend on the auxiliary fee (`ChangeMode.ruleV1Admits_iff_of_auxiliaryFee`); no sufficient candidate and no lower-bound mode (`not_sufficient_of_not_hasChangeOutput`, `not_lowerBoundMode_of_not_hasChangeOutput`); and a surplus that the wallet does not admit, compared with the successor (`ruleV1Holds_successor_of_not_ruleV1Holds`), with the conditions under which the wallet admits it with the successor, and in neither change mode (`ruleV0_and_ruleV1Holds_toMode_iff`, `not_ruleV1Holds_noChangeOutput_and_successor_iff`). |
| `InputSelection/LowerBoundFacts.lean` | A sufficient candidate stays sufficient with one more note, with the hypotheses of the glossary entry "One more note": in a lower-bound mode (`sufficient_of_addNote`), and in every change mode when the note is in the value pool of the change whenever that value pool is in the first stage of closure (`ruleV2Holds_of_addNote`, `sufficient_of_addNote_of_changePool`); and admissible candidates with more value (`admissible_of_totals_le`). |
| `InputSelection/Notes.lean` | Notes (`Note`) with the total value of a list of notes (`Note.valueSum`, `Note.valueSum_append`) and distinct positions (`Note.DistinctPositions`), under which two notes of a list with the same position are the same note (`Note.DistinctPositions.eq_of_position_eq`), the eligible notes of an attempt and the transparent outputs that every candidate of the attempt spends (`EligibleNotes`, `EligibleNotes.outputs`) with their total value (`EligibleNotes.totalValue`), the note counts of a list of notes for each value pool (`NoteCounts.ofNotes`), the candidate of a list of notes for each value pool and a list of transparent outputs (`Candidate.ofNotes`, `Candidate.ofNotes_counts`, `Candidate.ofNotes_totals`), a candidate of notes when the list of outputs is empty (`Candidate.notesOnly_ofNotes`), whose input totals sum to the total values of the lists of notes and of the outputs (`Candidate.sumClasses_ofNotes_totals`), whose spend counts are at most those of the candidate of lists that are at least as long in each value pool (`Candidate.ofNotes_counts_le`), and whose spend counts and input totals agree when every note is worth more than 0 (`Candidate.countsAgree_ofNotes`). It also holds the candidate of a list of notes with one more note in one value pool (`Note.valueSum_append_singleton`, `Candidate.addsNote_ofNotes_update_append`, `Candidate.addsNote_ofNotes_update_take_succ`), and two lists with distinct positions and no position in common together (`Note.DistinctPositions.append`). |
| `InputSelection/Selection.lean` | Selections of eligible notes (`Selection`) with their equality by their lists (`Selection.ext`) and the candidate of a selection (`Selection.candidate`), which is the same for two selections with the same notes in each value pool (`Selection.candidate_eq_of_mem_iff`), and the theorems about that candidate: its spend counts and input totals agree (`Selection.countsAgree_candidate`), each spend count is at most the number of eligible notes of the value pool (`Selection.counts_le`), a value pool that is not a source value pool of the attempt has the spend count 0 (`Selection.counts_eq_zero_of_not_source`), its input totals sum to at most the total value of the eligible notes and of the transparent outputs that every candidate of the attempt spends (`Selection.sumClasses_totals_le`, `Selection.sumClasses_totals_le_maxMoney`), the candidates of two selections have the same input total in every input class without a value pool (`Selection.totals_eq_of_pool?_eq_none`), and with a note in each source value pool of the attempt, its source value pools are those of the attempt (`Selection.counts_pos_iff_of_ne_nil`, `Selection.sources_candidate_eq_of_ne_nil`). It also defines the selection of all eligible notes (`EligibleNotes.allNotes`) with its candidate (`EligibleNotes.allNotes_candidate`, `EligibleNotes.sumClasses_allNotes_totals`). |
| `InputSelection/MostValuable.lean` | Lists of notes ordered most valuable first (`MostValuableFirst`) with the maximality of their first notes (`MostValuableFirst.valueSum_le_valueSum_take`) and the values of two such lists that are permutations of each other (`MostValuableFirst.map_value_eq_of_perm`, `MostValuableFirst.valueSum_take_eq_of_perm`); arrangements of the eligible notes ordered most valuable first (`MostValuableArrangement`); the most valuable notes for spend counts (`MostValuableArrangement.mostValuable`) with their spend counts (`MostValuableArrangement.counts_mostValuable`, `MostValuableArrangement.counts_mostValuable_candidate`), their input totals (`MostValuableArrangement.totalsLe_mostValuable`), their independence of the order of notes of equal value (`MostValuableArrangement.candidate_mostValuable_eq`), the dominance of the most valuable notes (`MostValuableArrangement.sufficient_mostValuable`, `MostValuableArrangement.withinLimits_mostValuable_iff`, `MostValuableArrangement.dominance`, `MostValuableArrangement.sufficient_and_withinLimits_of_exists`, `MostValuableArrangement.exists_sufficient_iff`) and the all-notes candidate (`MostValuableArrangement.candidate_mostValuable_allNotes`); the order in which storage lists the notes of one lock class most valuable first (`Note.mostValuableBefore`) and the arrangement in that order (`EligibleNotes.byValue`, `EligibleNotes.byValue_notes`), the most valuable notes of an arrangement as its first notes (`MostValuableArrangement.mostValuable_notes`); and the condition under which a selection with given spend counts exists (`EligibleNotes.exists_selection_counts_iff`). |
| `InputSelection/LeastCount.lean` | A binary search over a range of natural numbers for a predicate (`LeastCount.search`, `LeastCount.least`), its twin with the same recursion that records the counts at which it evaluates the predicate (`LeastCount.Run`, `LeastCount.run`, `LeastCount.probes`), the agreement of the two (`LeastCount.search_eq_run_result`, `LeastCount.least_eq_run_result`), predicates kept upward on a range (`LeastCount.KeptUpward`), and the theorems: a returned count is in the range and satisfies the predicate (`LeastCount.least_sound`); for a predicate kept upward, the function returns `none` exactly when no count of the range satisfies the predicate (`LeastCount.least_eq_none_iff`), and a returned count is the least such count (`LeastCount.eq_false_of_lt_least`, `LeastCount.least_eq_some_iff`); two predicates that agree on the range have the same result and the same evaluations (`LeastCount.least_congr`, `LeastCount.probes_congr`); and the number of evaluations (`LeastCount.length_probes_le`, `LeastCount.length_probes_le_log2`, `LeastCount.length_probes_le_nine`). |
| `InputSelection/Family.lean` | Families of candidates (`Family`) and their members (`Family.member`) with their notes, spend counts and candidates; families with the same members (`Family.member_eq_of_take_eq`, `Family.member_eq_of_earlier_eq_off_last`, `Family.member_eq_of_order_eq_take`); the step from one member to the next (`Family.addsNote_member_succ`) and the source value pools, the lower-bound mode, the agreement of the counts and the totals and the range of the members (`Family.sources_member_eq`, `Family.lowerBoundMode_member_iff`, `Family.countsAgree_member`, `Family.sumClasses_totals_member_le_maxMoney`); a property of candidates that one more note of the list keeps, for the members with greater counts (`Family.candidate_of_le`), and, in a lower-bound mode, a sufficient member with a count of at least 1 stays sufficient with a greater count when the eligible notes and the transparent outputs of the attempt are worth at most `MAX_MONEY` in all (`Family.sufficient_member_of_le`); under `LayoutContext.EstimateMonotone`, a member within the limits stays within the limits with a smaller count (`Family.withinLimits_member_of_le`); the checked mode fee along a family with a sufficient member (`Family.modeFeeUnder?_isSome_member`, `Family.balanceInModeUnder_ne_feeUnavailable`); the inputs of a member (`Family.memberInputs?`), the evaluation of a member with `balanceInModeUnder` (`Family.evaluate`), the test of the change threshold (`Family.meetsThreshold`), the probe of the search as their composition (`Family.probe`), each the function of the candidate of the member, and its equivalence with "sufficient" (`Family.probe_eq_true_iff`, `Family.probe_eq_of_member_eq`). |
| `InputSelection/FamilyLeastCount.lean` | The least sufficient count of a family (`Family.leastCount`) with its theorems (`Family.keptUpward_probe`, `Family.leastCount_sound`, `Family.leastCount_eq_none_iff`, `Family.not_sufficient_of_lt_leastCount`), and the same least sufficient count and evaluations of two families with the same members on a range (`Family.leastCount_eq_of_member_eq`, `Family.probes_eq_of_member_eq`); the least sufficient count and the limits (`Family.leastCount_of_sufficient_withinLimits`, `Family.not_withinLimits_of_leastCount`); and the family of the most valuable notes (`MostValuableArrangement.family`, `MostValuableArrangement.member_family_candidate`) with the least count within the limits (`MostValuableArrangement.leastCount_family`, `MostValuableArrangement.leastCount_family_cap`). |
| `InputSelection/NoteOrder.lean` | The orders of a note list (`NoteOrder`) with their comparisons (`NoteOrder.before`, `Note.leastValuableBefore`), lists in an order (`NoteOrder.Ordered`), the uniqueness of a list in a comparison that holds both ways only at one position (`Note.eq_of_perm_of_pairwise`) and of a list in an order when positions are distinct (`NoteOrder.eq_of_perm_of_ordered`), a list sorted by `List.mergeSort` as the only list in its order with its notes (`NoteOrder.ordered_mergeSort`, `NoteOrder.mergeSort_eq_of_perm_of_ordered`) and a list in the order `mostValuableFirst` as a list ordered most valuable first (`NoteOrder.Ordered.mostValuableFirst`); the merge of two note lists in an order (`NoteOrder.mergeBefore`, `NoteOrder.mergeLists`): the first list followed by the second for `oldestFirst`, and the stable merge by value alone, the first list first among notes of equal value, for the two orders by value, with `NoteOrder.mergeLists_oldestFirst`, `NoteOrder.mergeLists_perm` and `NoteOrder.take_mergeLists_take`; and the comparison of such a merge (`Note.listRank`, `Note.listRank_of_true`, `Note.listRank_of_false`, `NoteOrder.listsBefore`): for the two orders by value, by value, then the first list, then by position; for `oldestFirst`, the first list, then by position. The comparison is transitive, total and equal both ways only at one position (`NoteOrder.listsBefore_trans`, `NoteOrder.listsBefore_total`, `NoteOrder.position_eq_of_listsBefore_of_listsBefore`), the comparison of the order within one list and of the merge across the two (`NoteOrder.listsBefore_eq_before`, `NoteOrder.listsBefore_eq_mergeBefore`), so that a list in an order within one list and the merge of two lists in an order are in it (`NoteOrder.Ordered.pairwise_listsBefore`, `NoteOrder.pairwise_mergeLists`). |
| `InputSelection/LockClasses.lean` | The lock classes (`LockClass`) and the other lock class (`LockClass.other`), the spendable notes of a value pool in one view of the wallet that have a lock class (`SpendableNotes`) with distinct positions in each lock class and different positions across the lock classes (`SpendableNotes.distinctPositions_notes`, `SpendableNotes.position_ne_of_mem_of_ne`); and the lock classes of an attempt (`AttemptLocks`, with the extensionality lemma `AttemptLocks.ext`, `AttemptLocks.classes`, `AttemptLocks.classes_of_both`, `AttemptLocks.classes_of_not_both`, `AttemptLocks.preferred_mem_classes`, `AttemptLocks.nodup_classes`) and one lock class alone (`AttemptLocks.alone`); and for the lock classes of an attempt, whether a note is a spendable note of a lock class (`SpendableNotes.inClass`, `SpendableNotes.inClass_eq_false_of_mem_other`), the spendable notes that satisfy a predicate (`SpendableNotes.notesWhere`, with `SpendableNotes.notesWhere_of_both`, `SpendableNotes.notesWhere_of_not_both`, `SpendableNotes.mem_notesWhere_iff`, `SpendableNotes.distinctPositions_notesWhere`, `SpendableNotes.filter_notesWhere`), and the same notes in an order (`SpendableNotes.orderWhere`, with `SpendableNotes.orderWhere_of_both`, `SpendableNotes.orderWhere_of_not_both`): each lock class sorted in the order, and with both lock classes their merge `NoteOrder.mergeLists`, the preferred lock class first, a permutation of the notes, in the comparison `NoteOrder.listsBefore` and the only such list (`SpendableNotes.orderWhere_perm`, `SpendableNotes.pairwise_orderWhere`, `SpendableNotes.eq_orderWhere_of_perm_of_pairwise`); and the notes of `SpendableNotes.notesWhere` split by a second predicate (`SpendableNotes.notesWhere_perm_split`). |
| `InputSelection/NoteListRemainder.lean` | The remainder of a query with its total value as an optional amount (`Remainder`), the note list of a result (`NoteList`), and the checked total of a note list (`NoteList.qualifyingTotal?`), absent exactly when the total value of its remainder is absent (`NoteList.qualifyingTotal?_eq_none_iff`); the note list of the first notes of a list (`NoteList.ofSorted`); and the note list for both lock classes from the note lists for each lock class (`NoteList.mergeLockClasses`): the first notes, up to the bound, of their merge (`NoteOrder.mergeLists`), and the remainder from the two remainders and the notes that the bound cuts off, absent when one of them is absent or when the sum exceeds `MAX_MONEY`, with the note list of the first notes of a merge as its value for the note lists of the first notes of two lists (`NoteList.mergeLockClasses_ofSorted`). |
| `InputSelection/NoteLists.lean` | For one value pool: queries (`NoteListQuery`) with their lock classes, one lock class or both with the preferred one named, their qualifying condition (`NoteListQuery.qualifies`, `NoteListQuery.qualifies_eq_true_iff`) and the query for one lock class (`NoteListQuery.forClass`, `NoteListQuery.forClass_eq_self`); the qualifying set (`SpendableNotes.qualifying`), the sorted qualifying set (`SpendableNotes.sorted`), the notes of the remainder (`SpendableNotes.remainderNotes`), the result for one lock class (`SpendableNotes.classAnswer`) and the result of a query (`SpendableNotes.answer`), for both lock classes the function `NoteList.mergeLockClasses` of the results for each lock class (`SpendableNotes.answer_forClass`, `SpendableNotes.answer_of_both`, `SpendableNotes.sorted_of_both`), and for one lock class and for both the note list of the first `maxNotes` notes of the sorted qualifying set (`SpendableNotes.answer_eq_ofSorted`, `SpendableNotes.answer_notes`, `SpendableNotes.answer_remainder`); and their theorems: the sorted qualifying set is a permutation of the qualifying set, is in the order of the query (`NoteOrder.listsBefore` with the preferred lock class first), and is the only such list, so the qualifying set and this comparison determine it, and with the bound `maxNotes` they determine the result (`SpendableNotes.sorted_perm`, `SpendableNotes.ordered_sorted`, `SpendableNotes.sorted_eq_of_perm_of_ordered`, `SpendableNotes.answer_eq_of_ordered`); the result of a query does not depend on the order of the list of a lock class (`SpendableNotes.answer_eq_of_perm`); the notes of the result are qualifying notes, at most `maxNotes` of them, exactly `maxNotes` when the qualifying set has that many, at distinct positions and in the order of the query (`SpendableNotes.mem_qualifying_of_mem_answer`, `SpendableNotes.length_answer`, `SpendableNotes.length_answer_le`, `SpendableNotes.length_answer_eq_of_le`, `SpendableNotes.distinctPositions_answer`, `SpendableNotes.ordered_answer`, `SpendableNotes.before_of_mem_answer_of_mem_remainderNotes`), and none with the bound `maxNotes` equal to 0 (`SpendableNotes.answer_of_maxNotes_eq_zero`); the theorems about the remainder are in the module `NoteListAnswerFacts`. Every qualifying note is worth more than 0 (`SpendableNotes.value_pos_of_mem_qualifying`). |
| `InputSelection/NoteListAnswerFacts.lean` | For one value pool, the theorems about the remainder of the result of a query (`SpendableNotes.answer` of the module `NoteLists`): the remainder (`SpendableNotes.mem_remainderNotes_iff`, `SpendableNotes.length_answer_add_count`, `SpendableNotes.valueSum_answer_add_valueSum_remainderNotes`, `SpendableNotes.count_answer`, `SpendableNotes.remainder_eq_empty_iff`), whose total value is absent exactly when the total value of its notes exceeds `MAX_MONEY` (`SpendableNotes.totalValue_eq_none_iff`, `SpendableNotes.val_of_totalValue_eq_some`, `SpendableNotes.valueSum_answer_add_val_of_totalValue_eq_some`); the checked total of a result, which is the total value of the qualifying set when the total value of the remainder is present, and is absent exactly when that total value is absent (`SpendableNotes.qualifyingTotal?_answer_of_totalValue_eq_some`, `SpendableNotes.qualifyingTotal?_answer_eq_none_iff`, `SpendableNotes.eq_of_qualifyingTotal?_answer_eq_some`). |
| `InputSelection/NoteListRelations.lean` | The queries of one call: a query and the same query in another order (`SpendableNotes.qualifying_withOrder`, `SpendableNotes.mem_answer_or_mem_remainderNotes_withOrder_iff`, `SpendableNotes.count_withOrder`, `SpendableNotes.length_answer_add_count_add_count_withOrder`); queries for disjoint sets of lock classes (`SpendableNotes.position_ne_of_classes_disjoint`); a query for both lock classes and the queries for each lock class: the qualifying set of a query for one lock class of a query is part of the qualifying set of that query (`SpendableNotes.qualifying_forClass_sublist`), the notes of the result for both lock classes are the first notes of the merge of the sorted qualifying sets for each (`SpendableNotes.answer_notes_of_both`), and a note of the result is a note of the result for one of its lock classes (`SpendableNotes.mem_answer_forClass_of_mem_answer`); the spendable notes without the notes at given positions (`SpendableNotes.excluding`) with their notes and qualifying sets (`SpendableNotes.mem_notes_excluding_iff`, `SpendableNotes.qualifying_excluding`, `SpendableNotes.mem_qualifying_excluding_iff`, `SpendableNotes.qualifying_excluding_of_forall`) and the exclusion of no position (`SpendableNotes.excluding_nil`); without the positions of the result of a query, the qualifying set of the query holds the notes of its remainder (`SpendableNotes.mem_qualifying_excluding_answer_iff`, `SpendableNotes.perm_qualifying_excluding_answer`, `SpendableNotes.length_qualifying_excluding_answer`, `SpendableNotes.valueSum_qualifying_excluding_answer`), and the qualifying set of a query for other lock classes does not change (`SpendableNotes.qualifying_excluding_answer_of_classes_disjoint`); and the note lists of a call (`SpendableNotes.noteLists`): one result for each query, in the order of the queries, from the spendable notes without the excluded positions of the call (`SpendableNotes.length_noteLists`, `SpendableNotes.getElem_noteLists`). |
| `InputSelection/SearchLists.lean` | The queries of a search for the lock classes of an attempt (`NoteListQuery.forSearch`, `NoteListQuery.oldestFirstQuery`, `NoteListQuery.mostValuableQuery`) and their qualifying condition (`NoteListQuery.qualifies_forSearch`); the eligible notes and the dust notes of a lock class (`SpendableNotes.eligible`, `SpendableNotes.dust`, `Note.isDust`), and a note worth 0 in neither list (`SpendableNotes.not_mem_eligible_dust_of_value_eq_zero`); the eligible notes and the dust notes of the lock classes of an attempt in one value pool (`SpendableNotes.eligibleFor`, `SpendableNotes.dustFor`) with distinct positions across both lock classes, values above the floor or at most the floor, and total values (`SpendableNotes.eligibleFor_of_both`, `SpendableNotes.eligibleFor_of_not_both`, `SpendableNotes.distinctPositions_eligibleFor`, `SpendableNotes.mem_eligibleFor_iff`, `SpendableNotes.floor_lt_value_of_mem_eligibleFor`, `SpendableNotes.valueSum_eligible_le_eligibleFor`, `SpendableNotes.valueSum_eligibleFor_le`, `SpendableNotes.mem_dustFor_iff`, `SpendableNotes.value_le_of_mem_dustFor`); the qualifying sets and the sorted qualifying sets of the queries of a search (`SpendableNotes.qualifying_forSearch`, `SpendableNotes.sorted_forSearch`, `SpendableNotes.qualifying_forSearch_floor`, `SpendableNotes.qualifying_oldestFirstQuery`); the length of the result of a query of a search with the bound `minValue` equal to the floor (`SpendableNotes.length_answer_forSearch_floor`); the oldest-first query (`SpendableNotes.sorted_oldestFirstQuery`, `SpendableNotes.mem_eligible_of_mem_answer_oldestFirstQuery`, `SpendableNotes.length_answer_add_count_oldestFirstQuery`, `SpendableNotes.valueSum_answer_add_valueSum_remainderNotes_oldestFirstQuery`, and under a present total value of the remainder `SpendableNotes.valueSum_answer_add_val_oldestFirstQuery` and `SpendableNotes.eq_of_qualifyingTotal?_answer_oldestFirstQuery`); and the facts that eligible notes of an attempt need (`SpendableNotes.distinctPositions_eligible`, `SpendableNotes.distinctPositions_eligible_append`, `SpendableNotes.floor_lt_value_of_mem_eligible`, `SpendableNotes.mostValuableFirst_sorted`, `SpendableNotes.byValue_notes_eq_sorted`). An eligible note and a dust note of one value pool have different positions (`SpendableNotes.position_ne_of_mem_eligible_of_mem_dust`). |
| `InputSelection/MostValuableQuery.lean` | The most-valuable query of a search for the lock classes of an attempt: its qualifying set as the eligible notes and the dust notes of those lock classes (`SpendableNotes.perm_qualifying_mostValuableQuery`, `SpendableNotes.mem_qualifying_mostValuableQuery_iff`, `SpendableNotes.mem_dustFor_of_mem_orderWhere_isDust`), and its result (`SpendableNotes.sorted_mostValuableQuery`, `SpendableNotes.answer_mostValuableQuery_notes`, `SpendableNotes.eligible_before_dust_answer_mostValuableQuery`, `SpendableNotes.filter_answer_mostValuableQuery`, `SpendableNotes.exists_dust_mem_answer_mostValuableQuery_iff`, `SpendableNotes.lt_cap_of_mem_answer_mostValuableQuery`, `SpendableNotes.length_answer_add_count_mostValuableQuery`, `SpendableNotes.valueSum_answer_add_valueSum_remainderNotes_mostValuableQuery`). |
| `InputSelection/AttemptNotes.lean` | The policy of the wallet for locked notes (`LockedInputPolicy`) with its preferred lock class, whether it admits locked notes, the lock classes of its attempts in the order of the two groups and its own lock classes (`LockedInputPolicy.preferred`, `LockedInputPolicy.admitsLocked`, `LockedInputPolicy.attemptLocks`, `LockedInputPolicy.largestLocks`, `LockedInputPolicy.mem_attemptLocks_iff`, `LockedInputPolicy.largestLocks_mem_attemptLocks`, `LockedInputPolicy.nodup_attemptLocks`, `LockedInputPolicy.pairwise_both_attemptLocks`); the view of the wallet, with its spendable notes and its spendable transparent outputs, no two with the same outpoint (`WalletView`, `WalletView.outpoints_nodup`); the eligible notes of an attempt built from the view (`WalletView.attemptNotes`, `WalletView.attemptEligible`) with their membership (`WalletView.mem_attemptEligible_iff`) and their description as the qualifying sets of the oldest-first queries for the lock classes of the attempt (`WalletView.mem_attemptEligible_iff_qualifying`); the order of the eligible notes of an attempt in a value pool (`WalletView.attemptOrder`, `WalletView.attemptOrder_of_source`, `WalletView.attemptOrder_of_not_source`), a permutation of those notes in the comparison `NoteOrder.listsBefore` with the preferred lock class first, and the only such permutation (`WalletView.attemptOrder_perm`, `WalletView.pairwise_attemptOrder`, `WalletView.eq_attemptOrder_of_perm_of_pairwise`); the order by age as its instance (`WalletView.attemptByAge`, `WalletView.attemptByAge_of_source`, `WalletView.attemptByAge_perm`); and the arrangement of the eligible notes of an attempt by value: by value, among notes of equal value the preferred lock class first, and within one lock class by position (`WalletView.attemptByValue`, `WalletView.attemptByValue_notes`). |
| `InputSelection/AttemptLists.lean` | The parameters of a search with the policy for locked notes (`SearchParams`); the spendable transparent outputs of a class for the lock classes of an attempt (`WalletView.outputsFor`, `WalletView.outputsFor_perm`, `WalletView.outputsFor_pairwise_value`, `WalletView.outpoints_pairwise`, `WalletView.outpoint_ne_of_ne`, `WalletView.outpoints_nodup_flatMap`), and the total value and the number of the eligible ones (`WalletView.outputTotal`, `WalletView.outputCount`); the note lists of a search for each value pool and the lock classes of each attempt, with the lists of transparent outputs, their totals and their numbers (`SearchLists`, `WalletView.searchLists`, `WalletView.searchLists_oldestFirst`, `WalletView.searchLists_mostValuable`, `WalletView.oldestFirst_searchLists_notes`) as the note lists of a call without excluded positions (`WalletView.noteLists_searchLists`); two values of the note lists that agree on value pools and lock classes (`SearchLists.AgreeOn`, `SearchLists.AgreeOn.oldestFirst_eq`, `SearchLists.AgreeOn.mostValuable_eq`), or on their oldest-first lists alone (`SearchLists.OldestFirstAgreeOn`, `SearchLists.AgreeOn.oldestFirstAgreeOn`); the lists of an attempt that the wallet reads, with no merge and no bound: the notes of a most-valuable list that satisfy a predicate (`SearchLists.mostValuableWhere`), the list by value as its eligible notes (`SearchLists.eligibleByValue`), the list by age as the oldest-first list (`SearchLists.eligibleByAge`), and the most-valuable list with its dust notes (`SearchLists.byValueWithDust`); and the theorems that each depends only on the lists of its value pool and of the lock classes of the attempt (`SearchLists.mostValuableWhere_congr`, `SearchLists.eligibleByValue_congr`, `SearchLists.eligibleByAge_congr`, `SearchLists.byValueWithDust_congr`). |
| `InputSelection/AttemptListNotes.lean` | The note lists of the attempt and the eligible notes of an attempt: each note list of the attempt is the first notes, up to the cap, of the eligible notes of the attempt in its order (`WalletView.eligibleByValue_searchLists_of_both`, `WalletView.eligibleByValue_searchLists_eq_orderWhere`, `WalletView.eligibleByValue_searchLists` with the arrangement `WalletView.attemptByValue`, `WalletView.eligibleByAge_searchLists`, the merges of the answers for each lock class `WalletView.eligibleByValue_searchLists_eq_mergeLockClasses` and `WalletView.eligibleByAge_searchLists_eq_mergeLockClasses`, and for one lock class `WalletView.eligibleByValue_searchLists_of_not_both`, `WalletView.eligibleByAge_searchLists_of_not_both`): the list by value by value, among notes of equal value the preferred lock class first, and within one lock class by position; the merge with the dust notes holds the first notes of the spendable notes of the lock classes worth more than 0 in the same order, and its eligible notes are the list by value (`WalletView.byValueWithDust_searchLists`, `WalletView.filter_byValueWithDust_searchLists`); and the notes and the length of a note list of the attempt: every note of a note list of the attempt is an eligible note of the attempt, worth more than the floor, at a distinct position (`WalletView.mem_attemptEligible_of_mem_eligibleByValue`, `WalletView.floor_lt_value_of_mem_eligibleByValue`, `WalletView.distinctPositions_eligibleByValue`, and the same for the list by age); a note list of the attempt has the lesser of the cap and the number of eligible notes as its length, so it is a permutation of all eligible notes when they fit within the cap (`WalletView.length_eligibleByValue_searchLists`, `WalletView.eligibleByValue_perm_of_length_le`, `WalletView.mem_eligibleByValue_of_length_lt`, and the same for the list by age). |
| `InputSelection/ListTotals.lean` | The counts and the checked totals that the wallet computes from the oldest-first list for the lock classes of an attempt (`SearchLists.eligibleCount`, `SearchLists.eligibleTotal?`) and the numbers of the all-notes candidate (`SearchLists.allNotesCandidate?`), with the transparent outputs of the attempt as its transparent inputs (`SearchLists.counts_transparent_of_allNotesCandidate?_eq_some`); their theorems: each function depends only on the oldest-first lists that it covers, and on no most-valuable list (`SearchLists.eligibleCount_congr_oldestFirst`, `SearchLists.eligibleTotal?_congr_oldestFirst`, `SearchLists.allNotesCandidate?_congr_oldestFirst`, and the forms `SearchLists.eligibleCount_congr` and the others for `SearchLists.AgreeOn`); the counts and the totals are those of the eligible notes (`WalletView.eq_of_qualifyingTotal?_searchLists`, `WalletView.eligibleCount_searchLists`, `WalletView.eq_of_eligibleTotal?_searchLists`), a total is absent exactly when the total value of the remainder is absent (`SearchLists.eligibleTotal?_eq_none_iff`, `SearchLists.allNotesCandidate?_eq_none_iff`), and then the eligible notes are worth more than `MAX_MONEY` (`WalletView.lt_valueSum_of_totalValue_searchLists_eq_none`); with a count at most the cap, each note list of the attempt is a permutation of all eligible notes (`WalletView.eligibleByValue_perm_of_eligibleCount_le`, `WalletView.eligibleByAge_perm_of_eligibleCount_le`); and the numbers are those of the all-notes candidate (`WalletView.allNotesCandidate?_searchLists_eq_some`, `WalletView.allNotesCandidate?_searchLists_of_totalValue_le`). |
| `InputSelection/RangeTest.lean` | The test of the range (`SearchLists.rangeTotal?`, `SearchLists.rangeWithin` for one set of lock classes, `SearchLists.passesRange` for every set of lock classes of the attempts of the policy, because the wallet computes the all-notes candidate of an attempt from the oldest-first lists and their remainders for the set of lock classes of the attempt) and its theorems: the sum is absent exactly when a remainder has no total value (`SearchLists.rangeTotal?_eq_none_iff`); the test passes exactly when the test of each set passes, and the test of one set exactly when its sum is present and at most `MAX_MONEY` (`SearchLists.passesRange_eq_true_iff`, `SearchLists.rangeWithin_eq_true_iff`); the test reads one oldest-first list for each value pool with queries and each set of lock classes of the attempts, and depends only on these lists, and on no most-valuable list (`SearchLists.rangeTotal?_congr_oldestFirst`, `SearchLists.rangeWithin_congr_oldestFirst`, `SearchLists.passesRange_congr_oldestFirst`, `SearchLists.rangeTotal?_congr`, `SearchLists.passesRange_congr`); for lists that pass the test, `SearchLists.allNotesCandidate?` returns a candidate for every attempt of the policy whose source value pools have queries, also for lists that are not the lists of one view (`SearchLists.allNotesCandidate?_isSome_of_passesRange`); the test is exact, and for the lists of a view the test passes exactly when the test for the lock classes of the policy passes (`WalletView.rangeWithin_iff`, `WalletView.totalValue_le_largestLocks`, `WalletView.passesRange_eq_rangeWithin_largestLocks`, `WalletView.passesRange_iff`, `WalletView.passesRange_eq_false_iff`, `WalletView.eq_of_rangeTotal?_searchLists`, `WalletView.rangeTotal?_searchLists_of_valueSum_le`, `WalletView.passesRange_eq_false_of_totalValue_eq_none`); and when the test passes, the eligible notes of every attempt of the policy whose source value pools have queries are worth at most `MAX_MONEY` in all, and `SearchLists.allNotesCandidate?` returns their all-notes candidate (`WalletView.totalValue_le_of_passesRange`, `WalletView.allNotesCandidate?_searchLists_of_passesRange`). |
| `InputSelection/ListMembers.lean` | The members, probes and least sufficient counts that the wallet computes from the lists, the parameters and the transparent outputs that every candidate of the attempt spends, the least counts over the counts from 1 to the length of the note list of the attempt (`SearchLists.earlierNotes`, the order of a family and its list (`FamilyOrder`, `SearchLists.familyList`), the notes of a member (`SearchLists.memberNotes`), `SearchLists.valueMember`, `SearchLists.ageMember`, `SearchLists.valueProbe`, `SearchLists.ageProbe`, `SearchLists.valueLeastCount`, `SearchLists.ageLeastCount`, with `SearchLists.earlierNotes_of_source`, `SearchLists.earlierNotes_of_not_source`), which depend only on the lists of the attempt (`SearchLists.earlierNotes_congr`, `SearchLists.valueMember_congr`, `SearchLists.ageMember_congr`, `SearchLists.valueProbe_congr`, `SearchLists.ageProbe_congr`, `SearchLists.valueLeastCount_congr`, `SearchLists.ageLeastCount_congr`), the bound on the spend counts of a member by value (`SearchLists.valueMember_counts_le`), and the source value pools of a member with a note in each source value pool of the attempt (`SearchLists.valueMember_sources_eq`, `SearchLists.ageMember_sources_eq`). |
| `InputSelection/ListFamilies.lean` | The members of the module `ListMembers` as families of the eligible notes of the attempt (`WalletView.listEarlier`, `WalletView.valueListFamily`, `WalletView.ageListFamily`, with `WalletView.valueListFamily_member_candidate`, `WalletView.valueListFamily_probe`, `WalletView.valueListFamily_leastCount` and the same by age) and the family of all eligible notes by age (`WalletView.ageFamily`), the families of all eligible notes by value being those of the arrangement `WalletView.attemptByValue`; the earlier notes as the most valuable notes up to the cap (`WalletView.listEarlier_notes`, `WalletView.listEarlier_notes_of_min_le`, `WalletView.listEarlier_notes_of_not_source`); the members, probes, least sufficient counts and evaluations against the families of all eligible notes, up to the cap (`WalletView.member_valueListFamily`, `WalletView.valueMember_searchLists`, `WalletView.probe_valueListFamily`, `WalletView.leastCount_valueListFamily`, `WalletView.valueLeastCount_searchLists`, `WalletView.probes_valueListFamily`, and the same by age). |
| `InputSelection/ListFamilyFacts.lean` | The last value pool of a selection with a positive count there is a source value pool of the attempt (`WalletView.source_of_counts_eq_update`); the least count that the wallet computes from the lists within the limits (`WalletView.valueLeastCount_searchLists_cap`); and a member within the limits of a family of all eligible notes as the member from the lists (`WalletView.member_valueListFamily_of_withinLimits`, `WalletView.valueMember_of_withinLimits`, and the same by age). |
| `InputSelection/AgreeingLists.lean` | The agreement of lists with the view on the value pools with queries, the source classes and given lock classes (`SearchLists.AgreesFor`), the same for the lock classes of the attempts of the policy (`SearchLists.AgreesWith`), which the lists of the view have (`WalletView.searchLists_agreesFor`, `WalletView.searchLists_agreesWith`), and the main theorems of the note lists for every value of the lists that agrees with `v.searchLists params` there: the note lists of the attempt (`WalletView.eligibleByValue_of_agreeOn`, `WalletView.eligibleByAge_of_agreeOn`), the counts and the totals (`WalletView.eligibleCount_of_agreeOn`, `WalletView.eq_of_eligibleTotal?_of_agreeOn`), the test of the range (`WalletView.passesRange_iff_of_agreeOn`), the all-notes candidate and the note lists of the attempt that hold every eligible note (`WalletView.allNotesCandidate?_of_agreeOn`, `WalletView.eligibleByValue_perm_of_agreeOn`, `WalletView.eligibleByAge_perm_of_agreeOn`), the least counts (`WalletView.valueLeastCount_of_agreeOn`, `WalletView.ageLeastCount_of_agreeOn`), the least count within the limits (`WalletView.valueLeastCount_cap_of_agreeOn`) and the members within the limits (`WalletView.valueMember_of_agreeOn_of_withinLimits`, `WalletView.ageMember_of_agreeOn_of_withinLimits`). |
| `InputSelection/TransparentSources.lean` | The transparent sources that a request names (`TransparentSources`): the permitted transparent input classes, the numbers of ephemeral and of other transparent receivers, and the classes whose input size the wallet knows without an output; and the value for a request that names none (`TransparentSources.none`). |
| `InputSelection/SearchContext.lean` | The kind of an attempt (`AttemptKind`: `paymentPool` and `general`); the note selection of the spend policy of the caller (`NoteSelection`: `accumulate`, the released value `Accumulate`, and `preferFewest`, which has no counterpart in the released type); the fixed context of a search (`SearchContext`), with the change modes for the kind and the source summary (`SearchContext.listedModes`) and for the notes of a set of value pools (`SearchContext.changeModes`); the context of rules V0 to V3 for the attempts of each kind (`SearchContext.ruleContext`), with its fields (`SearchContext.ruleContext_closures` and the lemmas after it) and its mode fee under the fee rule (`SearchContext.ruleContext_hasModeFee`); the cap of each value pool (`SearchContext.cap`); the value pools of the request (`SearchContext.requestPools`, `SearchContext.requestPools_eq_true_iff`, `SearchContext.requestPools_of_no_ephemeral`, `SearchContext.requestPools_of_ephemeral`): the permitted value pools when the request names no ephemeral receiver, and none otherwise; the fixed context with other permitted value pools (`SearchContext.withPermitted`); the value pools with queries (`SearchContext.queried`, `SearchContext.queried_eq_true_iff`); the transparent source classes of a request (`SearchContext.isSourceClass`, `SearchContext.isSourceClass_eq_true_iff`), which depend on whether the policy of a payment is `requireTransparentChange` (`SearchContext.requiresTransparentChange`); the parameters of the call of a search (`SearchContext.params`) with their floor, cap, value pools with queries and policy (`SearchContext.params_floor`, `SearchContext.params_cap`, `SearchContext.params_queried`, `SearchContext.params_policy`); and the facts about the fixed context that the wallet guarantees (`SearchContext.Guarantees`); the fixed context with another dust action (`SearchContext.withDustAction`) with its rule contexts, its parameters and its guarantees (`SearchContext.ruleContext_withDustAction`, `SearchContext.params_withDustAction`, `SearchContext.Guarantees.withDustAction`); and the fixed context with or without a change memo (`SearchContext.withMemo`, `SearchContext.withMemo_eq_self`). The mode fee does not depend on the kind of the attempt (`SearchContext.modeFeeUnder_ruleContext`). |
| `InputSelection/ClassOrder.lean` | The order of the transparent input classes by the size of an input and the coinbase status (`SearchContext.classBefore`, `SearchContext.classBefore_total`, `SearchContext.classBefore_trans`); the classes with a property in the order in which the wallet goes through classes, those of the kinds that it spends before notes first (`SearchContext.orderedClasses`, `SearchContext.orderedSourceClasses` for the source classes of the request, `SearchContext.orderedClassesOf`, `SearchContext.mem_orderedClassesOf_iff`, `SearchContext.mem_orderedClasses_iff`, `SearchContext.orderedClasses_nodup`, `SearchContext.orderedClasses_pairwise`). |
| `InputSelection/OutputSets.lean` | The order of the transparent outputs over all classes (`SearchContext.outputBefore`, `SearchContext.outputBefore_total`, `SearchContext.outputBefore_trans`) and the eligible outputs of one class (`SearchContext.eligibleOutputsIn`, `SearchContext.mem_eligibleOutputsIn_iff`) and of the source classes in that order (`SearchContext.eligibleOutputs`, `SearchContext.eligibleOutputs_pairwise`, `SearchContext.mem_eligibleOutputs_iff`); the sets of a group with outputs of the kinds that the wallet spends before notes, the last of them, and the sets with outputs of the other kinds (`SearchContext.firstSets`, `SearchContext.lastFirstSet`, `SearchContext.lastFirstSet_eq_nil_or_mem`, `SearchContext.lastFirstSet_sublist`, `SearchContext.laterSets`); the property that every set of transparent outputs of a group has (`SearchContext.IsOutputSet`, `SearchContext.isOutputSet_nil`, `SearchContext.isOutputSet_of_mem_firstSets`, `SearchContext.isOutputSet_lastFirstSet`, `SearchContext.isOutputSet_of_mem_laterSets`), its outputs as eligible outputs (`SearchContext.IsOutputSet.of_mem`), for lists that agree with the view its outputs as outputs of the view (`SearchContext.outputs_sublist_of_agreesWith`, `SearchContext.IsOutputSet.mem_view`) and no two with the same outpoint (`SearchContext.IsOutputSet.outpoints_nodup`), and, for all lists, within the byte budget in every layout (`SearchContext.IsOutputSet.respects_transparentInputBytes`); and no output and no set without a source class (`SearchContext.eligibleOutputs_of_no_sources`, `SearchContext.firstSets_of_no_sources`, `SearchContext.lastFirstSet_of_no_sources`, `SearchContext.laterSets_of_no_sources`). |
| `InputSelection/OutputRange.lean` | The eligible outputs of a class in the lock classes of an attempt, worth at most those in the lock classes of the policy (`WalletView.outputTotal_le_largestLocks`); the source classes of a request as a list (`SearchContext.sourceClassList`, `SearchContext.mem_sourceClassList_iff`), the total value of their eligible outputs (`SearchContext.outputsTotal?`, `SearchContext.eq_of_outputsTotal?_of_agreesWith`, `SearchContext.outputsTotal?_isSome_of_agreesWith`) and the test of the range of a request (`SearchContext.passesRange`, `SearchContext.passesRange_eq_true_iff`), which implies the test for the notes and is that test without a source class (`SearchContext.notes_of_passesRange`, `SearchContext.passesRange_of_no_sources`); for lists that agree with the view, the test is exact (`SearchContext.passesRange_iff_of_agreesWith`), and bounds the outputs of a set and the eligible notes with them (`SearchContext.IsOutputSet.valueSum_le`, `SearchContext.totalValue_le_of_passesRange`). |
| `InputSelection/ChangeStrategy.lean` | The policy of a change strategy for transparent change (`TransparentChangePolicy`), a change strategy of the wallet (`ChangeStrategy`), and the list of change modes that it lists for a payment when it is asked for one change output (`ChangeStrategy.modes`). The value pools of the shielded change (`ChangeStrategy.generalPools`, `ChangeStrategy.changePools`) with their values (`ChangeStrategy.generalPools_of_open`, `ChangeStrategy.generalPools_of_no_open`, `ChangeStrategy.changePools_paymentPool`, `ChangeStrategy.changePools_general`, `ChangeStrategy.changePools_of_fallback`, `ChangeStrategy.changePools_of_no_fallback`), one shielded change output in each (`ChangeStrategy.shieldedChange`), and the transparent change output (`ChangeStrategy.transparentChange?`, `ChangeStrategy.transparentChange`), a post-quantum change output when a source class holds post-quantum outputs (`ChangeStrategy.transparentChange?_of_postQuantum`, `ChangeStrategy.transparentChange?_of_not_postQuantum`). The transparent change output that a transaction can have, before the policy chooses the change outputs of the list (`ChangeStrategy.transparentChange`): none with a source class with coinbase outputs or a change memo, and otherwise the output of `ChangeStrategy.transparentChange?`, when it is present (`ChangeStrategy.transparentChange_of_coinbase_or_memo`, `ChangeStrategy.transparentChange_of_not_coinbase`). The change outputs of the list (`ChangeStrategy.changeOutputs`), with one theorem for each policy (`ChangeStrategy.changeOutputs_of_shieldChange`, `ChangeStrategy.changeOutputs_of_transparentChangeAllowed`, `ChangeStrategy.changeOutputs_of_requireTransparentChange`), and one for a source class with coinbase outputs or a change memo with a policy other than `requireTransparentChange` (`ChangeStrategy.changeOutputs_of_coinbase_or_memo`). The fixed context with the lists of a change strategy (`SearchContext.withStrategy`), which do not depend on the dust action (`SearchContext.withStrategy_withDustAction`), and no source class with coinbase outputs with the policy `requireTransparentChange` (`SearchContext.isSourceClass_eq_false_of_requireTransparentChange`). |
| `InputSelection/ChangeStrategyFacts.lean` | The facts about the list of change modes of a change strategy, for every change strategy: the value pools of the shielded change (`ChangeStrategy.of_mem_generalPools`, `ChangeStrategy.of_mem_changePools`), each once (`ChangeStrategy.nodup_generalPools`, `ChangeStrategy.nodup_changePools`), and the forms of `ChangeStrategy.changePools` (`ChangeStrategy.changePools_cases`); when `ChangeStrategy.shieldedChange` is empty for the kind `general` (`ChangeStrategy.shieldedChange_eq_nil_iff`); the two forms of the change outputs of the list (`ChangeStrategy.changeOutputs_cases`) with the elements of the transparent one (`ChangeStrategy.mem_transparentChange_iff`), each change output once (`ChangeStrategy.changeOutputs_nodup`), the list as a list without splits (`ChangeStrategy.baseList_modes`), and its form without a change memo, with a change mode without a change output first (`ChangeStrategy.modes_of_not_hasMemo`); its shielded change in a value pool in which the account can receive change, open or a source value pool (`ChangeStrategy.mem_changePools_of_mem_modes`, `ChangeStrategy.canReceive_of_mem_modes`, `ChangeStrategy.open_or_source_of_mem_modes`), and in one value pool without a source value pool and with at most one open value pool (`ChangeStrategy.changePool_eq_of_mem_modes`); a change output in every change mode with a change memo (`ChangeStrategy.hasChangeOutput_of_hasMemo`); no transparent change output with a change memo, or a source class with coinbase outputs, or the policy `shieldChange` (`ChangeStrategy.transparentOutputSizes_of_mem_modes`); no shielded change with the policy `requireTransparentChange` (`ChangeStrategy.changePool_eq_none_of_mem_modes`), and an empty list with a change memo too (`ChangeStrategy.modes_eq_nil_of_requireTransparentChange`); transparent change only without shielded change with the policy `transparentChangeAllowed` (`ChangeStrategy.shieldedChange_eq_nil_of_mem_modes`); every transparent change output a post-quantum change output with a source class with post-quantum outputs (`ChangeStrategy.isPostQuantum_of_mem_modes`); and, for the kind `paymentPool` and one source value pool, the value pools of the shielded change (`ChangeStrategy.changePools_paymentPool_single`, `ChangeStrategy.changePool_eq_of_mem_modes_paymentPool`) and the list (`ChangeStrategy.modes_paymentPool_of_canReceive`, `ChangeStrategy.modes_paymentPool_of_not_canReceive`). The guarantees of the fixed context with the lists of a change strategy (`SearchContext.guarantees_withStrategy`). |
| `InputSelection/Attempts.lean` | Attempts (`Attempt`), with the transparent outputs that every candidate spends (`Attempt.outputs`), and their decidable equality; the attempt of a round in the value pool of the payments and the attempts of a round with the kind `general`, before the test of their change modes (`Attempt.paymentPool?`, `Attempt.generalAttempts`, `Attempt.mem_toList_paymentPool?_iff`, `Attempt.mem_generalAttempts_iff`); the source summary of the candidates of an attempt (`Attempt.sourceSummary`, `Attempt.sourceSummary_of_outputs_eq_nil`, `Attempt.sourceSummary_ofNotes`); the candidates of an attempt without a note (`Attempt.candidatesWithoutNotes`, `Attempt.mem_candidatesWithoutNotes_iff`). |
| `InputSelection/Rounds.lean` | Rounds (`Round`) with the attempt of a round with its transparent outputs alone and its attempts with notes (`Round.outputsAttempt?`, `Round.notesAttempts`, `Round.mem_toList_outputsAttempt?_iff`, `Round.mem_notesAttempts_iff`); the rule context of an attempt (`SearchContext.attemptContext`) as the rule context of its kind (`SearchContext.attemptContext_eq`); the test of the change modes (`SearchContext.hasChangeMode`); the attempts of a round (`SearchContext.roundAttempts`, `SearchContext.mem_roundAttempts_iff`, `SearchContext.locks_and_outputs_of_mem_roundAttempts`), of a list of rounds for given value pools of each group (`SearchContext.attemptsFrom`), and of a search from the lists (`SearchContext.eligiblePools`, `SearchContext.attempts`); the rounds of a group and of a request, in their order (`SearchContext.groupRounds`, `SearchContext.rounds`), with their lock classes and their sets of transparent outputs (`SearchContext.mem_groupRounds_iff`, `SearchContext.mem_groupRounds_of_mem_rounds`, `SearchContext.of_mem_rounds`, `SearchContext.outpoints_nodup_of_mem_rounds`), and the last set of a group (`SearchContext.lastSet`); the rounds and the attempts of a request without a source class (`SearchContext.rounds_of_no_sources`, `SearchContext.attempts_of_no_sources`); the conditions for an attempt in a list of rounds (`SearchContext.AttemptOf`), which hold exactly for the attempts of the list (`SearchContext.mem_attemptsFrom_iff`, `SearchContext.mem_attempts_iff`); and the attempts for another dust action (`SearchContext.attempts_withDustAction`). |
| `InputSelection/RoundOrder.lean` | The order of the rounds of a request (`SearchContext.rounds_pairwise_both`, `SearchContext.groupRounds_pairwise`, `SearchContext.rounds_pairwise_grow`, `SearchContext.rounds_pairwise_outputs`); a relation for each two attempts of a list of rounds and of one round (`SearchContext.attemptsFrom_pairwise`, `SearchContext.roundAttempts_pairwise`); the order of the attempts of a search (`SearchContext.attempts_pairwise_both`, `SearchContext.attempts_pairwise_paymentPool`, `SearchContext.attempts_pairwise_card`, `SearchContext.attempts_pairwise_outputs`); and no two equal attempts (`SearchContext.attempts_nodup`). |
| `InputSelection/AttemptFacts.lean` | The value pools of each group from the view (`SearchContext.viewPools`), and the facts about each attempt of the list: the facts of an attempt that satisfies the conditions (`SearchContext.AttemptOf.exists_round`, `SearchContext.AttemptOf.listed`, `SearchContext.AttemptOf.pools_of_source`, `SearchContext.AttemptOf.exists_source_or_outputs_ne_nil`, `SearchContext.AttemptOf.sources_eq_firstPools`, `SearchContext.AttemptOf.sources_eq_single`); each attempt of the list is well formed (`SearchContext.locks_mem_of_mem_attempts`, `SearchContext.exists_round_of_mem_attempts`, `SearchContext.isOutputSet_of_mem_attempts`, `SearchContext.changeModes_ne_nil_of_mem_attempts`, `SearchContext.exists_source_or_outputs_ne_nil_of_mem_attempts`, `SearchContext.queried_of_mem_attempts`, `SearchContext.eligibleCount_pos_of_mem_attempts`, `SearchContext.sources_eq_firstPools_of_mem_attempts`, `SearchContext.sources_eq_single_of_mem_attempts`, `SearchContext.locks_of_mem_attempts_of_not_admitsLocked`); for lists that agree with the view, the list is the list of the view and an attempt is in it exactly when it satisfies the conditions in the view (`SearchContext.eligiblePools_eq_viewPools`, `SearchContext.attempts_eq_attemptsFrom_viewPools`, `SearchContext.mem_attempts_iff_of_agreesWith`), with an eligible note in each source value pool and a selection with the source value pools of the attempt (`SearchContext.attemptNotes_ne_nil_of_mem_attempts`, `SearchContext.exists_selection_of_mem_attempts`); the bound on the total value and the least count for an attempt of the list (`SearchContext.totalValue_le_of_mem_attempts`, `SearchContext.valueLeastCount_cap_of_mem_attempts`); usable sources, and rule V3 for a candidate with the source summary of the attempt (`SearchContext.sourcesUsable_of_mem_attempts`, `SearchContext.ruleV3_attemptContext_iff`, and for a change mode that is not a split `SearchContext.ruleV3_attemptContext_iff_mem`); a value pool with the cap 0 (`SearchContext.sources_eq_false_of_cap_eq_zero`, `SearchContext.kind_eq_general_of_cap_eq_zero`); the change of the attempt in the value pool of the payments under the guarantees (`SearchContext.changePool_of_mem_attempts_of_paymentPool`, `SearchContext.changeModes_of_mem_attempts_of_paymentPool`); and, under the guarantees, the open source value pool of that attempt and rule V2 for every candidate with the source value pool of the attempt, in every change mode for which rule V3 holds (`SearchContext.closures_eq_notClosed_of_mem_attempts_of_paymentPool`, `SearchContext.ruleV2_of_mem_attempts_of_paymentPool`). |
| `InputSelection/FreeOutputs.lean` | The transparent outputs that can be free inputs: the free outputs of a class (`SearchContext.freeOutputsIn`, `SearchContext.mem_freeOutputsIn_iff`): its uneconomic outputs at the address of a transparent input of the unswept proposal, which are spendable outputs of the view when the lists hold outputs of the view (`SearchContext.mem_view_of_mem_freeOutputsIn`); a further transparent input of a proposal with first free outputs is a free output of its class (`SearchContext.mem_freeOutputsIn_of_mem_furtherOutputs`); for lists that agree with the view, no two of them have the same outpoint, and none has the outpoint of an output of the view worth more than its floor (`SearchContext.outpoints_nodup_append_freeOutputs_of_sublist`), such as an output of the attempt (`SearchContext.outpoints_nodup_append_freeOutputs`); a proposal with first free outputs spends from the addresses of the attempt (`SearchContext.sameAddresses_of_extendsOutputs`); each free transparent input has the kind and the size of an input of the attempt (`SearchContext.exists_classSize_eq_of_mem_furtherOutputs`), and a first coinbase input is at the address of one that is no coinbase output (`SearchContext.exists_not_coinbase_of_first_coinbase`); and a free transparent input occurs only for an attempt of the kind `general` (`SearchContext.kind_eq_general_of_furtherOutputs_ne_nil`). |
| `InputSelection/AttemptOutputs.lean` | The transparent outputs of the attempts of the list: none for a request without a source class (`SearchContext.outputs_eq_nil_of_no_sources`), no outpoint twice for lists that agree with the view (`SearchContext.outpoints_nodup_of_mem_attempts`), and for an attempt with a source value pool the last first set or a later set of its group (`SearchContext.outputs_of_source_of_mem_attempts`). |
| `InputSelection/LeastCountErr.lean` | A binary search over a range of natural numbers for a step that returns a truth value or an error (`LeastCount.searchErr`, `LeastCount.leastErr`), the predicate of a step (`LeastCount.okTrue`, with `LeastCount.okTrue_ok`, `LeastCount.okTrue_error`), its twin with the same recursion that records the counts at which it evaluates the step (`LeastCount.RunErr`, `LeastCount.runErr`, `LeastCount.probesErr`), the agreement of the two (`LeastCount.searchErr_eq_runErr_result`, `LeastCount.leastErr_eq_runErr_result`), the relation to the binary search without errors (`LeastCount.runErr_cases`), and the theorems: without an error at the evaluations of the binary search without errors, the result is `.ok` of its least count and the evaluations are the same (`LeastCount.runErr_eq_of_isOk`, `LeastCount.leastErr_eq_ok_of_isOk`, `LeastCount.probesErr_eq_of_isOk`, `LeastCount.leastErr_eq_ok_of_forall_isOk`); an error is the error of the step at the first such evaluation with an error, and no later count is evaluated (`LeastCount.leastErr_eq_error`), and the search returns an error exactly in that case (`LeastCount.leastErr_eq_error_iff`); the result is `.ok` exactly when no such evaluation has an error (`LeastCount.leastErr_isOk_iff`); the evaluations are in the range (`LeastCount.mem_probesErr`); and a returned count is in the range and satisfies the predicate of the step (`LeastCount.leastErr_sound`). |
| `InputSelection/BalanceCall.lean` | The errors that end a search (`SearchError`), the errors of `balanceInMode` that end a search (`ModeError.searchError?`, with `ModeError.searchError?_eq_some_feeUnavailable_iff`, `ModeError.searchError?_eq_some_inputTotalOutOfRange_iff`, `ModeError.searchError?_ne_poolTotalOutOfRange`, `ModeError.eq_of_searchError?_eq_some`), the result of a call of the balance function (`BalanceCall`, `BalanceCall.isFails`, `BalanceCall.isFails_eq_true_iff`, `Candidate.balanceCall`) with its value for each value of the evaluation (`Candidate.balanceCall_of_evaluate_eq_none` and the lemmas after it) and the evaluation for each value of the call (`Candidate.balanceCall_eq_ok_iff`, `Candidate.balanceCall_eq_fails_iff`, `Candidate.balanceCall_eq_ends_iff`). |
| `InputSelection/BalanceCallFacts.lean` | The facts of a call of the balance function in terms of the candidate: the conditions of each error that ends a search (`Candidate.balanceCall_eq_ends_poolTotalOutOfRange_iff`, `Candidate.balanceCall_eq_ends_of_balance_iff`, `Candidate.balanceCall_eq_ends_feeUnavailable_iff`, `Candidate.balanceCall_eq_ends_inputTotalOutOfRange_iff`, `Candidate.balanceCall_ends_iff`, `Candidate.balanceCall_ne_ends`), and the error of the fee rule as the only error that ends the search when the sum of the input totals is at most `MAX_MONEY` (`Candidate.eq_feeUnavailable_of_balanceCall_eq_ends`); for a rule context that has the mode fee under the fee rule (`RuleContext.HasModeFee`), a call returns a balance exactly when the candidate is admissible (`Candidate.balanceCall_isOk_iff`, `Candidate.not_admissible_of_balanceCall_eq_fails`); a failed test as an error of `balanceInMode` for inputs with the candidate (`Candidate.exists_balanceInMode_of_balanceCall_eq_fails`); and the facts of the failed tests with a surplus below the change threshold, a value too low and a closed pool deposit (`Candidate.balanceCall_eq_fails_changeBelowThreshold`, `Candidate.balanceCall_eq_fails_valueTooLow`, `Candidate.balanceCall_eq_fails_closedPoolDeposit`). A balance of a call as a result of `balanceInMode` for inputs with the candidate (`Candidate.exists_balanceInMode_of_balanceCall_eq_ok`). |
| `InputSelection/SearchStep.lean` | The step of a binary search of the wallet for a candidate (`Candidate.searchStep`), with its value for each value of the call (`Candidate.searchStep_of_balanceCall_eq_ok`, `Candidate.searchStep_of_balanceCall_eq_fails`, `Candidate.searchStep_of_not_hasChangeOutput`, `Candidate.searchStep_of_balanceCall_eq_ends`), and the theorems: the step returns an error exactly when the call ends the search (`Candidate.searchStep_eq_error_iff`); for a change mode with a change output, its value `true` is the probe (`Candidate.okTrue_searchStep`, `Candidate.eq_probe_of_searchStep_eq_ok`, `Candidate.searchStep_eq_ok_true_iff_probe`), and, for a rule context that has the mode fee under the fee rule (`RuleContext.HasModeFee`), it returns `.ok true` exactly when the candidate is sufficient (`Candidate.searchStep_eq_ok_true_iff`); for a change mode without one and such a rule context, it returns `.ok true` exactly when rule V0 holds, for a candidate whose input totals sum to at most `MAX_MONEY` (`Candidate.okTrue_searchStep_iff_ruleV0`); and it returns an error exactly when an input total exceeds `MAX_MONEY`, or rule V3 holds and the mode fee or the sum of the input totals exceeds `MAX_MONEY` (`Candidate.searchStep_error_iff`, `Candidate.searchStep_isOk_of_le`). |
| `InputSelection/ListLeastCountErr.lean` | The steps of the binary searches for the families from the note lists of the attempt (`SearchLists.valueStep`, `SearchLists.ageStep`) and their least counts with errors (`SearchLists.valueLeastCountErr`, `SearchLists.ageLeastCountErr`), with the theorems: for a change mode with a change output, the value `true` of a step is the probe (`SearchLists.okTrue_valueStep`, `SearchLists.okTrue_ageStep`); for lists that agree with the view and an attempt of the list, the members are those of the families of the view (`SearchContext.valueMember_eq_valueListFamily`, `SearchContext.ageMember_eq_ageListFamily`), the note lists of the attempt of the source value pools hold a note (`SearchContext.eligibleByValue_ne_nil_of_mem_attempts`, `SearchContext.eligibleByAge_ne_nil_of_mem_attempts`), a member with a positive count in each source value pool has the source value pools of the attempt (`SearchContext.valueMember_sources_of_mem_attempts`, `SearchContext.ageMember_sources_of_mem_attempts`), its spend counts and input totals agree (`SearchContext.valueMember_countsAgree_of_mem_attempts`, `SearchContext.ageMember_countsAgree_of_mem_attempts`), and its input totals sum to at most `MAX_MONEY` when the lists pass the test of the range (`SearchContext.sumClasses_valueMember_le_of_mem_attempts`, `SearchContext.sumClasses_ageMember_le_of_mem_attempts`); for such a change mode and without an error, the least count with errors is `.ok` of the least count (`SearchLists.valueLeastCountErr_eq_ok`, `SearchLists.ageLeastCountErr_eq_ok`); for lists that agree with the view and pass the test of the range, an attempt of the list and a family with a sufficient member with a positive count in a lower-bound mode, no step for that change mode returns an error (`SearchContext.valueStep_isOk_of_mem_attempts`, `SearchContext.ageStep_isOk_of_mem_attempts`, `SearchContext.valueLeastCountErr_eq_ok_of_mem_attempts`, `SearchContext.ageLeastCountErr_eq_ok_of_mem_attempts`); and the least count with errors is within the limits under the hypotheses of `SearchContext.valueLeastCount_cap_of_mem_attempts` (`SearchContext.valueLeastCountErr_cap_of_mem_attempts`). |
| `InputSelection/SurplusRecord.lean` | The record of a candidate that fails rule V1 (`SurplusRecord`), and the record of a failed balance test (`SurplusRecord.ofError?`, `SurplusRecord.ofError?_eq_some_iff`). |
| `InputSelection/Evaluation.lean` | The outcome of an evaluation (`EvaluationOutcome`), the value of an evaluation (`Evaluation`); the limit test and the balance test for a candidate of an attempt (`SearchContext.PassesLimitTest`, `SearchContext.balanceCall`), a change mode that fails a test without an error that ends the search (`SearchContext.FailsTests`, `SearchContext.not_failsTests_iff`, `SearchContext.FailsTests.not_admissible`) and one that sets a record of a kind (`SearchContext.SetsRecord`); a listed change mode that is not a split never fails rule V3 for a candidate with the source summary of the attempt (`SearchContext.balanceCall_ne_changeModeNotPermitted`); the evaluation over a list (`SearchContext.evaluateFrom`), its calls (`SearchContext.calledModes`), the change modes after a given one in a list (`SearchContext.laterModes`, `SearchContext.laterModes_append`) and the records that the wallet keeps at the end of an evaluation (`SearchContext.keptRecords`); the evaluation of a candidate of an attempt (`SearchContext.evaluate`) and its calls (`SearchContext.calls`); the value for each first change mode (`SearchContext.evaluateFrom_nil` and the lemmas after it); the evaluation and the calls of a list whose first change modes fail a test (`SearchContext.evaluateFrom_append`, `SearchContext.calledModes_append`, `SearchContext.calledModes_of_not_failsTests`, `SearchContext.failsTests_or_exists_first`); and the outcome over a list (`SearchContext.evaluateFrom_outcome_eq_passes_iff`, `SearchContext.evaluateFrom_outcome_eq_error_iff`, `SearchContext.evaluateFrom_outcome_eq_noChangeMode_iff`). |
| `InputSelection/EvaluationTheorems.lean` | Conservation and rule V2 for a call of the balance function that returns a balance (`SearchContext.conservation_of_balanceCall`, `SearchContext.ruleV2_of_balanceCall`); a passing evaluation (`SearchContext.evaluate_passes`, `SearchContext.evaluate_passes_mem`, `SearchContext.evaluate_passes_passesLimitTest`, `SearchContext.evaluate_passes_balance`, `SearchContext.evaluate_passes_admissible`, `SearchContext.evaluate_passes_conservation`, `SearchContext.evaluate_passes_ruleV2`, `SearchContext.evaluate_passes_first`); no change mode passes (`SearchContext.evaluate_noChangeMode`, `SearchContext.evaluate_noChangeMode_or_error`); an error (`SearchContext.evaluate_error`) and a called change mode whose call ends the search (`SearchContext.evaluate_outcome_of_mem_calls`); exactness without an error of the fee rule (`SearchContext.evaluate_ne_error_of_le`, `SearchContext.evaluate_ne_error_of_calls`, `SearchContext.evaluate_passes_iff_of_le`, `SearchContext.evaluate_passes_or_error_of_sufficient`, `SearchContext.evaluate_passes_of_sufficient`). |
| `InputSelection/EvaluationRecord.lean` | The records over a list (`SearchContext.evaluateFrom_records_eq_or`), and the record of a kind (`SearchContext.evaluateFrom_cons_record_of_setsRecord`, `SearchContext.evaluateFrom_cons_record_of_not_setsRecord`, `SearchContext.evaluateFrom_record_eq_none`, `SearchContext.evaluateFrom_record_eq_some_iff`); the change modes after the one that sets a record (`SearchContext.laterModes_of_setsRecord`); the records and the outcome (`SearchContext.evaluateFrom_outcome_eq`, `SearchContext.evaluate_outcome_eq`, `SearchContext.evaluate_records_eq_or`, `SearchContext.evaluate_evaluate_records`, `SearchContext.evaluate_record_eq_some_iff`, `SearchContext.evaluate_record_facts`); and a record from a listed change mode that sets one, when no change mode passes and, for a change mode without a change output, no later change mode breaks a limit (`SearchContext.evaluateFrom_record_isSome_of_setsRecord`, `SearchContext.evaluate_record_isSome_of_setsRecord`). |
| `InputSelection/CandidateRun.lean` | The outcome of a search within an attempt (`AttemptOutcome`: a result, no result, or an error) with its decidable equality, and its value with the records (`AttemptRun`); a search that ends with an error and keeps the records (`AttemptRun.ofError`) and a search followed by a further search after no result (`AttemptRun.andThen`), with the value in each case and associativity (`AttemptRun.andThen_of_noResult`, `AttemptRun.andThen_of_ne`, `AttemptRun.ofError_andThen`, `AttemptRun.andThen_assoc`); the outcome and the records of the evaluation of the candidate of a list of notes for each value pool (`SearchContext.candidateOutcome`, `SearchContext.candidateRecords`); the run over a list of candidates (`SearchContext.runCandidates`) and the candidates that the wallet evaluates in it (`SearchContext.runEvaluated`), with their value for each first candidate (`SearchContext.runCandidates_nil` and the lemmas after it, `SearchContext.mem_of_mem_runEvaluated`); and the run over two lists as the run over the first followed by the run over the second (`SearchContext.runCandidates_append`), and the run of a list whose first candidates have the outcome `.noChangeMode` (`SearchContext.evaluate_outcome_eq_candidateOutcome`, `SearchContext.runCandidates_outcome_of_forall_noChangeMode`, `SearchContext.runCandidates_append_of_noChangeMode`, `SearchContext.runEvaluated_append`, `SearchContext.noChangeMode_or_exists_first`). |
| `InputSelection/CandidateOutcomes.lean` | The three outcomes of a run over a list of candidates (`SearchContext.runCandidates_outcome_cases`, `SearchContext.runCandidates_outcome_eq_result_iff`, `SearchContext.runCandidates_outcome_eq_error_iff`, `SearchContext.runCandidates_outcome_eq_noResult_iff`, `SearchContext.runCandidates_result`, `SearchContext.runCandidates_error`, `SearchContext.runCandidates_noResult`), and an evaluated candidate whose evaluation ends with an error (`SearchContext.runCandidates_outcome_of_mem_runEvaluated`). |
| `InputSelection/RunResults.lean` | The records after the run (`SearchContext.runCandidates_cons_records_of_ne`, `SearchContext.runCandidates_record`) and the outcome, which does not depend on the records before it (`SearchContext.runCandidates_outcome_eq`); a sound proposal for a list of change modes (`SearchContext.ProposalSound`); and a sound result of a search within an attempt (`SearchContext.ResultSound`), the abbreviation for a sound proposal for the list of change modes that the change strategy lists for the attempt, which every result of a run over selections of the attempt with its source value pools is (`SearchContext.runCandidates_result_sound`). |
| `InputSelection/ProposalFacts.lean` | The facts of a sound proposal that follow from the structure alone: a sound proposal from a call that returns a balance (`SearchContext.ProposalSound.of_balanceCall`); rule V1 (`SearchContext.ruleV1Result?_of_balanceCall`, `SearchContext.ProposalSound.ruleV1`), the values of the change outputs without a change memo (`SearchContext.ProposalSound.changeValues_pos`), the least values of a split (`SearchContext.ProposalSound.leastValues`), and the facts of the fee (`SearchContext.FeeFacts`, `SearchContext.feeFacts_of_balanceCall`, `SearchContext.ProposalSound.fee`); and the policy dust threshold as a lower bound on the change outputs of a split, when every change mode of the list satisfies the condition for listing and the dust action is not `allowDustChange` (`SearchContext.ProposalSound.dustThreshold_le_of_listable`); and a note in each source value pool of the attempt (`SearchContext.ProposalSound.notes_ne_nil`). |
| `InputSelection/AttemptLowerBound.lean` | A lower-bound mode for an attempt as a lower-bound mode on its source value pools (`SearchContext.LowerBoundModeFor`) with its equivalence with `LowerBoundMode` for a candidate with the source value pools of the attempt (`SearchContext.lowerBoundModeFor_iff`), its form for one source value pool (`SearchContext.lowerBoundModeFor_single_iff`), and the lower-bound modes among the listed change modes of an attempt with one source value pool under the guarantees (`SearchContext.lowerBoundModeFor_of_mem_of_single`). Transparent change is a lower-bound mode for every attempt (`SearchContext.lowerBoundModeFor_transparent`). |
| `InputSelection/OneSourceAttempt.lean` | The candidate with the first notes of a list in one value pool and the sequence of these candidates (`Note.prefixIn`, `Note.prefixesIn`) with their notes, spend counts and membership (`Note.prefixIn_self`, `Note.prefixIn_of_ne`, `Note.counts_ofNotes_prefixIn`, `Note.mem_prefixesIn_iff`), for a bound at most the length of the list, the candidates of a sequence in the increasing order of their number of notes and no candidate twice in a sequence (`Note.prefixesIn_pairwise_length`, `Note.prefixesIn_nodup`), their notes as the notes of a selection (`Note.exists_selection_prefixIn`), and the all-notes candidate (`Note.ofNotes_prefixIn_length_eq_allNotes`); the spend counts of a selection of an attempt with one source value pool (`Selection.counts_eq_update_of_single`); the test that every listed change mode breaks the limits with given spend counts (`SearchContext.BreaksAllAt`) and with a count in one value pool as its case (`SearchContext.BreaksAll`) and the bound on the size (`SearchContext.sizeBound`) with its theorems (`SearchContext.sizeBound_le`, `SearchContext.not_breaksAll_of_lt_sizeBound`, `SearchContext.breaksAll_sizeBound_of_lt`, `SearchContext.breaksAll_of_sizeBound_lt`, `SearchContext.sizeBound_eq_self_iff`); the bounds and the sequences by age and by value (`SearchContext.ageBound`, `SearchContext.valueBound`, `SearchContext.ageSequence`, `SearchContext.valueSequence`), the candidates of an attempt with one source value pool (`SearchContext.oneSourceCandidates`) and the search within it, for its source value pool (`SearchContext.oneSourceSearch`), with the equations of the candidates (`SearchContext.oneSourceCandidates_of_accumulate`, `SearchContext.oneSourceCandidates_of_preferFewest`), the membership of a candidate (`SearchContext.mem_oneSourceCandidates_iff`, `SearchContext.prefixIn_mem_oneSourceCandidates_of_le`), and no candidate twice in a sequence (`SearchContext.nodup_ageSequence_valueSequence`). |
| `InputSelection/OneSourceSound.lean` | For lists that agree with the view and an attempt of the list with one source value pool: the note lists of the attempt of the view (`SearchContext.eligibleByValue_eq_view`, `SearchContext.eligibleByAge_eq_view`) and their lengths (`SearchContext.length_eligibleByValue_of_mem_attempts`, `SearchContext.length_eligibleByAge_of_mem_attempts`); each candidate of the list as a selection of eligible notes of the attempt (`SearchContext.selection_of_prefixIn`, `SearchContext.selection_of_mem_oneSourceCandidates`) with input totals that sum to at most `MAX_MONEY` when the lists pass the test of the range (`SearchContext.sumClasses_le_of_mem_oneSourceCandidates`); the candidates by value as the most valuable notes of the arrangement `WalletView.attemptByValue` and the candidates by age as the first notes by age (`SearchContext.prefixIn_eligibleByValue_eq_mostValuable`, `SearchContext.prefixIn_eligibleByAge_eq_byAge`); when the cap is at least the number of eligible notes of the attempt, the candidate with that number of first notes of each of the two lists as the all-notes candidate (`SearchContext.ofNotes_prefixIn_lists_eq_allNotes`); under a valid size estimate (`LayoutContext.ValidEstimate`), no selection with more notes than the bound within the limits in a listed change mode (`SearchContext.not_withinLimits_of_sizeBound_lt`); and soundness: a result is sound (`SearchContext.ResultSound`), and its notes lie in the source value pool (`SearchContext.oneSourceSearch_result_sound`). |
| `InputSelection/OneSourceComplete.lean` | The witness, completeness and the fewest notes are under the guarantees and a valid size estimate (`LayoutContext.ValidEstimate`), for lists that agree with the view and pass the test of the range and an attempt of the list with one source value pool. The witness of completeness (`SearchContext.witness_of_sufficient`); completeness of the search within an attempt with one source value pool (`SearchContext.oneSourceSearch_result_or_error`) and its form without an error (`SearchContext.oneSourceSearch_result_of_calls`); when a candidate of the list is within the limits and admissible in a listed change mode, the search returns a result or ends with an error, and the error can come from the evaluation of that candidate itself (`SearchContext.oneSourceSearch_ne_noResult_of_mem`); and the search without a result: the wallet evaluates every candidate, every positive count up to the bound by value and, under `accumulate`, every positive count up to the bound by age (`SearchContext.oneSourceSearch_noResult`, `SearchContext.oneSourceSearch_noResult_sizes`), the all-notes candidate in the sequence by value (`SearchContext.exists_allNotes_mem_valueSequence_iff`), and its evaluation (`SearchContext.oneSourceSearch_noResult_allNotes`), also when it is within the limits in a listed change mode (`SearchContext.oneSourceSearch_noResult_allNotes_of_withinLimits`); and the fewest notes under `preferFewest`: a result holds no more notes than any non-empty selection of eligible notes of the attempt that is sufficient and within the limits in a change mode with one change output (`SearchContext.oneSourceSearch_fewest`). |
| `InputSelection/EarlierChoices.lean` | The earlier value pools and the last value pool of an attempt (`Attempt.earlierPools`, `Attempt.lastPool?`, with `Attempt.members_eq_earlierPools_append`, `Attempt.source_of_lastPool?`, `Attempt.nodup_earlierPools`, `Attempt.mem_earlierPools_iff`, `Attempt.two_le_card_of_earlierPools_ne_nil`); the choices of earlier counts of an attempt (`SearchContext.earlierChoices`) with their theorems: membership, order and no choice twice, for an attempt of the list and lists that agree with the view (`SearchContext.mem_earlierChoices_iff`, `SearchContext.pairwise_earlierChoices`, `SearchContext.nodup_earlierChoices`); the test that leaves out a choice, `SearchContext.BreaksAllAt` of the module `OneSourceAttempt` for the earlier counts and one note of the last value pool (`SearchContext.ChoiceLeftOut`), and the kept choices (`SearchContext.keptChoices`, `SearchContext.mem_keptChoices_iff`); and the safety of the test under a size estimate that does not fall as the numbers grow (`SearchContext.not_withinLimits_of_choiceLeftOut`). |
| `InputSelection/AttemptSequence.lean` | A search without a result that keeps the records (`AttemptRun.start`, `AttemptRun.start_andThen`, `AttemptRun.andThen_start`), the end of a search with an error when one is given (`AttemptRun.ofError?`, with its records `AttemptRun.andThen_ofError?_records`), and a sequence of searches (`AttemptRun.seq`) with its value for no search, a first search, two lists and a sequence of sequences (`AttemptRun.foldl_andThen`, `AttemptRun.seq_nil`, `AttemptRun.seq_cons`, `AttemptRun.seq_append`, `AttemptRun.seq_map_seq`), its outcome (`AttemptRun.seq_outcome_eq_noResult_iff`, `AttemptRun.seq_eq_of_ne_noResult`, `AttemptRun.seq_result`, `AttemptRun.seq_error`) and its records (`AttemptRun.seq_records_eq_or`). |
| `InputSelection/AttemptSteps.lean` | The steps of a search within an attempt (`AttemptStep`): an error of a search for a least count, or a list of candidates; the candidates of a list of steps up to the first error and the first error (`AttemptStep.candidatesOf`, `AttemptStep.firstError?`) with their theorems (`AttemptStep.firstError?_eq_none_iff`, `AttemptStep.firstError?_eq_some_iff`, `AttemptStep.candidatesOf_append_of_none`, `AttemptStep.candidatesOf_append_error`, `AttemptStep.exists_of_mem_candidatesOf`, `AttemptStep.mem_candidatesOf_of_none`, `AttemptStep.firstError?_append`, `AttemptStep.exists_of_firstError?_map_eq_some`); the run of a step (`SearchContext.runStep`); and the sequence of the runs of a list of steps as the run over its candidates followed by its first error (`SearchContext.seq_map_runStep`), with its outcome, which does not depend on the records before it (`SearchContext.seq_map_runStep_outcome_eq`), its record of a kind (`SearchContext.seq_map_runStep_record`) and its outcomes (`SearchContext.seq_map_runStep_outcome_eq_result_iff`, `SearchContext.seq_map_runStep_outcome_eq_noResult_iff`, `SearchContext.seq_map_runStep_outcome_eq_error_iff`). |
| `InputSelection/FamilySearch.lean` | The binary search with errors for the least count of a family (`SearchLists.familyLeastCountErr`, `SearchLists.familyLeastCountErr_eq`, `SearchLists.familyLeastCountErr_sound`); the counts that searches return, in increasing order and each once (`LeastCount.ascending`, `LeastCount.mem_ascending_iff`, `LeastCount.pairwise_ascending`); the candidate of a member of a family (`SearchContext.memberCandidate`); the searched change modes of an attempt (`SearchContext.searchedModes`, `SearchContext.mem_searchedModes_iff`), of which one with a change output is a lower-bound mode (`SearchContext.lowerBoundModeFor_of_mem_searchedModes`); the searches for the least counts of a family (`SearchContext.familyLeastCounts`), the members that the wallet evaluates (`SearchContext.familyCandidates`), the step of a family (`SearchContext.familyStep`, `SearchContext.familyStep_of_error`, `SearchContext.familyStep_of_ok`) and the search within a family (`SearchContext.familySearch`, `SearchContext.familySearch_of_error`, `SearchContext.familySearch_of_ok`); and the counts of the members as exactly the returned counts, the result of the search of each searched change mode, and the first error with the mode and the count of the binary search at which the step returns it (`SearchContext.mem_ascending_familyLeastCounts_iff`, `SearchContext.exists_mem_of_familyLeastCounts_eq_ok`, `SearchContext.exists_of_familyLeastCounts_eq_error`, `SearchContext.exists_probe_of_familyLeastCounts_eq_error`). |
| `InputSelection/CoveringCount.lean` | The least covering count of a family, for a change mode without a change output. The definition is `SearchContext.IsLeastCoveringCount`. The theorems on families of a rule context are for a context that has the mode fee under the fee rule (`RuleContext.HasModeFee`) and for positive counts. The theorems on the search are for lists that agree with the view and an attempt of the list. Those on the step and on the result of a search are also for lists that pass the test of the range. The counts whose member covers are closed upward (`Family.ruleV0_member_of_le`), and no member before a member with the surplus 0 covers (`Family.not_ruleV0_member_of_surplus_eq_zero`); a candidate that covers in some change mode covers in every change mode without a change output (`ruleV0_of_not_hasChangeOutput`). The candidates of the members are those of a family of eligible notes (`SearchContext.exists_family_memberCandidate`); the step of the binary search returns `.ok true` exactly for a member that covers, and is kept upward (`SearchContext.okTrue_searchStep_memberCandidate_iff`, `SearchContext.keptUpward_searchStep_of_not_hasChangeOutput`); a search without an error returns exactly the least covering count (`SearchContext.familyLeastCountErr_eq_some_iff_isLeastCoveringCount`); an exact payment has the least covering count (`SearchContext.isLeastCoveringCount_of_surplus_eq_zero`); and, when the change strategy lists the change mode without a change output, some member covers in it, and all the least-count searches of the family end without an error (`SearchContext.familyLeastCounts`), the member with the least covering count is the first that the wallet evaluates (`SearchContext.head_ascending_of_isLeastCoveringCount`), and the result when the change mode is also the first listed one and the member is admissible in it and within the limits (`SearchContext.familySearch_of_isLeastCoveringCount`). |
| `InputSelection/SeveralSourceAttempt.lean` | The notes of every note of the lists by value (`SearchLists.allByValueNotes`, `SearchLists.allByValueNotes_of_source`); the families of a choice under each note selection (`SearchContext.familyOrders`, `SearchContext.familyOrders_of_accumulate`, `SearchContext.familyOrders_of_preferFewest`, `SearchContext.byValue_mem_familyOrders`), the steps of a choice and the search within it (`SearchContext.choiceSteps`, `SearchContext.choiceSearch`); the condition for the all-notes candidate (`SearchContext.AllNotesFit`), its step and its search (`SearchContext.allNotesStep`, `SearchContext.allNotesSearch`, `SearchContext.allNotesStep_of_fit`, `SearchContext.allNotesStep_of_not_fit`); the steps, the candidates and the search within an attempt with several source value pools (`SearchContext.severalSourceSteps`, `SearchContext.severalSourceCandidates`, `SearchContext.severalSourceSearch`) with their equations (`SearchContext.severalSourceSearch_eq_seq`, `SearchContext.severalSourceSearch_eq`, `SearchContext.familyStep_mem_severalSourceSteps`, `SearchContext.allNotesStep_mem_severalSourceSteps`); the pairs of a kept choice and a family order (`SearchContext.familyPairs`, `SearchContext.severalSourceSteps_eq_familyPairs`); and the search within any attempt, its steps and its candidates (`SearchContext.attemptSearch`, `SearchContext.attemptSteps`, `SearchContext.attemptCandidates`) in each case of the source value pools (`SearchContext.attemptSearch_cases`), as the sequence of the runs of its steps and as the run over its candidates followed by the first error of its steps (`SearchContext.attemptSearch_eq_seq`, `SearchContext.attemptSearch_eq`). |
| `InputSelection/SeveralSourceSound.lean` | The members and the all-notes candidate from the note lists of the attempt as selections with the source value pools of the attempt (`SearchContext.exists_selection_memberNotes`, `SearchContext.sources_memberNotes`, `SearchContext.exists_selection_allByValueNotes`, `SearchContext.sources_allByValueNotes`, `SearchContext.selection_of_sources_eq`); each candidate of the search as a selection with a note in each source value pool (`SearchContext.selection_of_mem_severalSourceCandidates`); each candidate without a note as a selection of an attempt without a source value pool (`SearchContext.selection_of_mem_candidatesWithoutNotes`), and as its only selection (`SearchContext.notes_eq_nil_of_no_source`, `SearchContext.candidatesWithoutNotes_of_mem_attempts`); soundness (`SearchContext.severalSourceSearch_result_sound`, `SearchContext.attemptSearch_result_sound`); the search within any attempt: its outcome does not depend on the records before it (`SearchContext.attemptSearch_outcome_eq`), its record of a kind (`SearchContext.severalSourceSearch_record`, `SearchContext.attemptSearch_record`), and its result, error and no result (`SearchContext.attemptSearch_outcome_eq_result_iff`, `SearchContext.attemptSearch_outcome_eq_error_iff`, `SearchContext.attemptSearch_outcome_eq_noResult_iff`); and the end of the search at an error of a family, as a statement about the value of the search (`SearchContext.severalSourceSearch_of_familyError`) and with the pair of a choice and a family that returned the error, or the evaluation that ended with it (`SearchContext.severalSourceSearch_error_cases`). |
| `InputSelection/SeveralSourceComplete.lean` | The search without a result (`SearchContext.severalSourceSearch_noResult`), the condition for the all-notes candidate in the view (`SearchContext.allNotesFit_iff`), the all-notes candidate from the note lists of the attempt (`SearchContext.ofNotes_allByValueNotes`) and its evaluation (`SearchContext.severalSourceSearch_noResult_allNotes`); and completeness: the witness (`SearchContext.severalSourceSearch_witness_of_sufficient`), and a result or an error for an attempt with several source value pools and for any attempt (`SearchContext.severalSourceSearch_result_or_error`, `SearchContext.attemptSearch_result_or_error`). |
| `InputSelection/PotentialAttempts.lean` | Potential attempts, with source value pools and transparent input classes (`PotentialAttempt`), and their source summary (`PotentialAttempt.sourceSummary`); the potential attempts of a request (`SearchContext.generalSourceSets`, `SearchContext.potentialAttempts`, with `SearchContext.mem_generalSourceSets_iff` and `SearchContext.mem_potentialAttempts_iff`), and those of a request without a source class (`SearchContext.potentialAttempts_of_no_sources`); the potential attempt of an attempt (`SearchContext.toPotential`, `SearchContext.mem_classes_toPotential_iff`), with the source summary of the attempt (`SearchContext.isSourceClass_of_mem_attempts`, `SearchContext.sourceSummary_toPotential`); and every attempt of the list as a potential attempt (`SearchContext.toPotential_mem_potentialAttempts`). |
| `InputSelection/TransparentChecks.lean` | The checks of a request about transparent outputs and transparent sources, each with the condition under which it fails: the relay dust threshold of each transparent output that the request fixes (`SearchContext.PayoutsAboveRelayDust`, `SearchContext.not_payoutsAboveRelayDust_iff`), coinbase outputs as the only sources of a request with a transparent output among the payouts or with the policy `requireTransparentChange` (`SearchContext.NotOnlyCoinbase`, `SearchContext.not_notOnlyCoinbase_iff`), and an ephemeral receiver with another transparent receiver (`SearchContext.EphemeralAlone`, `SearchContext.not_ephemeralAlone_iff`). |
| `InputSelection/RequestChecks.lean` | The checks of a request, the first two through the rule context of the kind `general` (`SearchContext.NoClosedPoolPayment`, `SearchContext.PaymentPoolsUsable`, `SearchContext.RequiredBundlesUsable`, `SearchContext.HasPotentialChangeMode`, `SearchContext.PassesChecks`, `SearchContext.passesChecks_iff`); the first value pool that fails each of the first three checks (`SearchContext.firstClosedPoolPayment?`, `SearchContext.firstPaymentNotUsable?` and `SearchContext.firstRequiredNotUsable?`, each with its conditions); the checks and the guarantees (`SearchContext.noClosedPoolPayment_iff`, `SearchContext.paymentPoolsUsable_iff`, `SearchContext.hasPotentialChangeMode_of_mem_attempts`, `SearchContext.not_hasPotentialChangeMode_of_no_source`, `SearchContext.passesChecks_of_mem_attempts`, `SearchContext.ruleGuarantees_of_passesChecks`); and the checks with another dust action (`SearchContext.passesChecks_withDustAction`). |
| `InputSelection/RequestCheckOrder.lean` | The errors of a request (`RequestError`), with that of a selection of an all-funds request that is too large (`RequestError.selectionTooLarge`), the error of one check (`RequestError.unless`, `RequestError.unless_eq_none_iff`, `RequestError.unless_eq_some_iff`), and the error of the first failed check in the order of the wallet (`SearchContext.checkError?`): none exactly when the checks pass (`SearchContext.checkError?_eq_none_iff`, `SearchContext.checkError?_of_passesChecks`), an error exactly when its check fails and the checks before it pass (`SearchContext.checkError?_eq_some_iff`), and one theorem for the error of each check (`SearchContext.checkError?_eq_closedPoolPayment_iff`, `SearchContext.checkError?_eq_paymentPoolNotUsable_iff`, `SearchContext.checkError?_eq_requiredBundleNotUsable_iff`, `SearchContext.checkError?_eq_payoutBelowRelayDust_iff`, `SearchContext.checkError?_eq_onlyCoinbaseSources_iff`, `SearchContext.checkError?_eq_ephemeralWithOtherReceiver_iff`, `SearchContext.checkError?_eq_noPotentialChangeMode_iff`). |
| `InputSelection/AttemptsSearch.lean` | The outcome of the search over the attempts (`SearchOutcome`, `SearchOutcome.ofAttempt`, `SearchOutcome.toAttemptOutcome`, with `SearchOutcome.toAttemptOutcome_ofAttempt`, `SearchOutcome.ofAttempt_eq_result_iff`, `SearchOutcome.ofAttempt_eq_error_iff`, `SearchOutcome.ofAttempt_eq_noResult_iff`), its records and its value (`AttemptRecord`, `SearchRun`, `SearchRun.afterRecords`); the outcome and the records of the search within an attempt with no record given (`SearchContext.attemptOutcome`, `SearchContext.attemptRecords`); the search over a list of attempts and the attempts that the wallet searches (`SearchContext.searchFrom`, `SearchContext.searchedFrom`); their value for each first attempt (`SearchContext.searchFrom_nil` and the lemmas after it) and for a list whose first attempts have no result (`SearchContext.searchFrom_append_of_noResult`, `SearchContext.searchedFrom_append_of_noResult`); and the three outcomes (`SearchContext.searchFrom_outcome_cases`, `SearchContext.searchFrom_outcome_eq_result_iff`, `SearchContext.searchFrom_outcome_eq_error_iff`, `SearchContext.searchFrom_outcome_eq_noResult_iff`, `SearchContext.searchFrom_result`, `SearchContext.searchFrom_error`, `SearchContext.searchFrom_noResult`, `SearchContext.mem_of_mem_searchedFrom`). |
| `InputSelection/RequestSearch.lean` | The search of a request (`SearchContext.search`), which is the search over the list of its attempts, and the attempts that the wallet searches (`SearchContext.searched`); the last round of each group (`SearchContext.lastRounds`), as a round of the request, and all rounds for a request without a source class (`SearchContext.mem_rounds_of_mem_lastRounds`, `SearchContext.lastRounds_of_no_sources`); the attempts of the report (`SearchContext.reportAttempts`), which are those of the last rounds, as attempts of the list, all of them for a request without a source class (`SearchContext.mem_attempts_of_mem_reportAttempts`, `SearchContext.reportAttempts_of_no_sources`); and the outcomes of the search of a request (`SearchContext.search_result`, `SearchContext.search_error`, `SearchContext.search_noResult`). |
| `InputSelection/SearchRecord.lean` | The record of a kind of the search over the attempts: the record of that kind of the first searched attempt whose search sets one, with that attempt (`SearchContext.searchFrom_record`, `SearchContext.attemptRecords_get_eq_some_iff`, `SearchContext.searchFrom_record_eq_some_iff`); the search over the attempts as the sequence of the searches within the attempts with the records carried through (`SearchContext.seq_map_attemptSearch`); the facts of a record of the search of a request (`SearchContext.search_record_facts`); and a record of the search over the attempts of a request without a result, from an evaluated candidate of an attempt of the list for which a listed change mode sets one that the wallet keeps (`SearchContext.search_record_isSome_of_setsRecord`). |
| `InputSelection/Request.lean` | The function for a request (`SearchContext.runRequest`), its value in each case (`SearchContext.runRequest_of_checkError?_eq_some`, `SearchContext.runRequest_of_passesRange_eq_false`, `SearchContext.runRequest_of_passesRange`), and the conditions for a value of the search and for each error of a request (`SearchContext.runRequest_eq_ok_iff`, `SearchContext.runRequest_eq_error_iff`). |
| `InputSelection/RequestSound.lean` | Soundness of the function for a request, for lists that agree with the view (`SearchContext.runRequest_result_sound`). Under the guarantees and for such lists, its form in the terms of the closure states (`SearchContext.runRequest_result_closureRules`), and no bundle in the layout of a result in a value pool that is not usable or not active (`SearchContext.runRequest_result_noBundle_of_notUsable`, `SearchContext.runRequest_result_noBundle_of_notActive`). For lists that agree with the view, the candidates of the search within an attempt of the list (`SearchContext.selection_of_mem_attemptCandidates`), and, when the lists also pass the test of the range, the bound on their input totals (`SearchContext.sumClasses_le_of_mem_attemptCandidates`). The evaluation of the candidate of a result passes in the change mode of the result, with its balance (`SearchContext.runRequest_result_candidateOutcome`). Under the guarantees, the facts of the closure states (`SearchContext.ClosureRuleFacts`) hold for every call of the balance function that returns a balance for a candidate whose spend counts and input totals agree and whose source value pools are usable (`SearchContext.closureRuleFacts_of_balanceCall`), and for every sound proposal of an attempt of the list (`SearchContext.ProposalSound.closureRules`). Under the guarantees and when the required bundles are usable, the layout has no bundle in a value pool that is not usable, for every candidate with usable source value pools for which rule V3 holds (`SearchContext.noBundle_of_ruleV3`), and for every sound proposal of an attempt of the list (`SearchContext.ProposalSound.noBundle_of_notUsable`). The theorems for a result follow from those for a sound proposal. |
| `InputSelection/RequestErrors.lean` | The errors of the function for a request: the members of the families of an attempt of the list (`SearchContext.sumClasses_memberNotes_le_of_mem_attempts`); a call of the wallet that returns the error of the fee rule (`SearchContext.FeeErrorCall`); an error of the search within an attempt and of the function for a request (`SearchContext.feeErrorCall_of_evaluation`, `SearchContext.feeErrorCall_of_familyLeastCounts`, `SearchContext.attemptSearch_error`, `SearchContext.runRequest_error`); the converse (`SearchContext.FeeErrorCall.attemptSearch_outcome`, `SearchContext.feeErrorCall_iff`); and the candidate of such a call (`SearchContext.FeeErrorCall.exists_candidate`). |
| `InputSelection/RequestComplete.lean` | Completeness of the function for a request, with the checks of the request as a hypothesis (`SearchContext.runRequest_ne_noResult`), and for a set of transparent outputs alone (`SearchContext.runRequest_ne_noResult_of_outputsAlone`); the spend counts at the caps of an attempt (`SearchContext.capCounts`, `SearchContext.capCounts_of_source`, `SearchContext.capCounts_of_not_source`), the checked mode fee at the caps (`SearchContext.FeeAtCaps`, `SearchContext.feeAtCaps_of_forall`, `SearchContext.modeFeeUnder_le_of_feeAtCaps`), the spend counts of the calls of the wallet (`SearchContext.counts_le_capCounts_of_passesLimitTest`, `SearchContext.counts_memberNotes_le_capCounts`), no call that returns the error of the fee rule (`SearchContext.not_feeErrorCall`), and completeness without an error (`SearchContext.runRequest_result_of_searched`, `SearchContext.runRequest_result_of_not_feeErrorCall`, `SearchContext.runRequest_result`); and the preference of the order (`SearchContext.search_noResult_of_not_rel`, `SearchContext.search_result_preferredLocks`, `SearchContext.search_result_paymentPool`, `SearchContext.search_result_fewerSources`, `SearchContext.search_result_earlierOutputs`). |
| `InputSelection/ReportPairs.lean` | The listed change modes that are not splits (`SearchContext.baseModes`, `SearchContext.mem_baseModes_iff`); and the pairs of a list of attempts and the pairs of the all-notes calls (`SearchContext.pairsFrom`, `SearchContext.allNotesPairs`) with their membership (`SearchContext.mem_pairsFrom_iff`, `SearchContext.mem_allNotesPairs_iff`), their order (`SearchContext.pairsFrom_cons`, `SearchContext.pairsFrom_append`, `SearchContext.allNotesPairs_eq_of_reportAttempts_eq`) and the condition for no pair (`SearchContext.allNotesPairs_eq_nil_iff`, and under the guarantees `SearchContext.allNotesPairs_eq_nil_iff_of_guarantees`). |
| `InputSelection/ReportCalls.lean` | The entry of an all-notes call (`AllNotesEntry`, `AllNotesEntry.pair`), its result as a result of a call of the balance function (`AllNotesEntry.call`, `AllNotesEntry.call_ne_ends`), the entry of a call (`AllNotesEntry.ofCall`, `AllNotesEntry.ofCall_eq_error_iff`, `AllNotesEntry.ofCall_eq_ok_iff`); the entry of a pair (`SearchContext.allNotesEntry`, `SearchContext.allNotesEntry_of_eq_some`, `SearchContext.allNotesEntry_of_eq_none`, `SearchContext.allNotesEntry_eq_error_iff`, `SearchContext.allNotesEntry_eq_ok_iff`, `SearchContext.allNotesEntry_isOk_iff`); the all-notes call for an attempt and a change mode (`SearchContext.allNotesCall`) with its value in each case (`SearchContext.allNotesCall_of_eq_some`, `SearchContext.allNotesCall_of_eq_none`); for lists that pass the test of the range, the numbers of the all-notes candidate of every attempt of the list (`SearchContext.allNotesCandidate?_isSome_of_mem_attempts`); for lists that agree with the view and pass the test of the range, the all-notes candidate of the view and the call for it (`SearchContext.allNotesCandidate?_of_mem_attempts`, `SearchContext.allNotesCall_of_mem_attempts`), with the error of the fee rule as the only error that ends such a call (`SearchContext.eq_feeUnavailable_of_allNotesCall_eq_ends`); and the all-notes calls that the wallet makes (`SearchContext.allNotesCalls`): the error of the first call that ends the search (`SearchContext.allNotesCalls_eq_error_iff`), or the entries of the pairs in order (`SearchContext.allNotesCalls_eq_ok_iff`). |
| `InputSelection/FailureReasons.lean` | The reasons of a failure (`FailureReason`); the spend counts with one spend in each source class of a potential attempt (`PotentialAttempt.oneSpendCounts`); for one entry: the condition that it covers the payouts (`AllNotesEntry.CoversPayouts`, `AllNotesEntry.not_coversPayouts_of_error`), its surplus for the reason "the surplus has no destination" (`AllNotesEntry.refusedSurplus?`, `AllNotesEntry.refusedSurplus?_eq_some_iff`, `AllNotesEntry.refusedSurplus?_eq_none_iff`), its value pool for the reason "closed value pool" (`AllNotesEntry.closedPool?`, `AllNotesEntry.closedPool?_eq_some_iff`), its values for the reason "insufficient funds" (`AllNotesEntry.shortfall?`, `AllNotesEntry.shortfall?_eq_some_iff`, `AllNotesEntry.exists_result_eq_valueTooLow`, `AllNotesEntry.not_coversPayouts_of_shortfall?_isSome`, `AllNotesEntry.result_ne_closedPoolDeposit_of_shortfall?_isSome`) and its rank (`AllNotesEntry.rank`, `AllNotesEntry.rank_of_present`, `AllNotesEntry.rank_of_absent`). |
| `InputSelection/FailureValues.lean` | The values of each reason: the layout of an entry and its limit for the reason "limit exceeded" (`SearchContext.entryLayout`, `SearchContext.entryBreak?`, `SearchContext.entryBreak?_eq_some_iff`, `SearchContext.entryBreak?_eq_none_iff`); for a list of entries: the value of each reason (`SearchContext.limitExceeded?`, `AllNotesEntry.surplusHasNoDestination?`, `AllNotesEntry.closedValuePool?`, `AllNotesEntry.insufficientFunds?`) and its value in each case (`SearchContext.limitExceeded?_eq_some_iff`, `SearchContext.limitExceeded?_eq_none_iff`, `AllNotesEntry.surplusHasNoDestination?_eq_some_iff`, `AllNotesEntry.surplusHasNoDestination?_eq_none_iff`, `AllNotesEntry.closedValuePool?_eq_some_iff`, `AllNotesEntry.closedValuePool?_eq_none_iff`, `AllNotesEntry.insufficientFunds?_eq_some_iff`, `AllNotesEntry.insufficientFunds?_eq_none_iff`); and the case without a pair: whether the wallet knows the size of an input of a class (`SearchContext.knowsSize`), the value of a potential attempt and a change mode, the values, and the required amount (`SearchContext.potentialValue?`, `SearchContext.potentialValues`, `SearchContext.noPairRequired?`, `SearchContext.potentialValue?_eq_some_iff`, `SearchContext.mem_potentialValues_iff`, `SearchContext.noPairRequired?_eq_some_iff`, `SearchContext.noPairRequired?_eq_none_iff`). |
| `InputSelection/ReasonChoice.lean` | The reason "insufficient funds" for a list of entries (`SearchContext.fundsReason?`, `SearchContext.fundsReason?_of_ne_nil`, `SearchContext.exists_of_fundsReason?_eq_some`), the choice of the reason (`SearchContext.chooseReason`, `SearchContext.chooseReason_eq_some_iff`), and the condition of each value of the choice: "limit exceeded" (`SearchContext.chooseReason_eq_limitExceeded_iff`), "the surplus has no destination" (`SearchContext.chooseReason_eq_surplusHasNoDestination_iff`), "closed value pool" (`SearchContext.chooseReason_eq_closedValuePool_iff`), "insufficient funds" without and with entries (`SearchContext.chooseReason_nil`, `SearchContext.chooseReason_eq_insufficientFunds_iff`, `SearchContext.chooseReason_insufficientFunds_facts`), and no reason (`SearchContext.chooseReason_eq_none_iff`); and the cases (`SearchContext.chooseReason_ne_changeWouldBeDust`, `SearchContext.chooseReason_cases`). |
| `InputSelection/Proposal.lean` | A proposal (`Proposal`): an attempt, the notes of a candidate in each value pool, a change mode and a balance, with its candidate (`Proposal.candidate`) and its decidable equality. |
| `InputSelection/ProposalOutcome.lean` | The outcome of a function that looks for a proposal, for any type of reasons for which there is none (`ProposalOutcome`), with its decidable equality; and the outcome with a function applied to its proposal (`ProposalOutcome.mapResult`), also for the value of a function for a request, which can be an error of the request (`ProposalOutcome.mapResultOk`), with the condition for each value (`ProposalOutcome.mapResultOk_eq_error_iff`, `ProposalOutcome.mapResultOk_eq_result_iff`, `ProposalOutcome.mapResultOk_eq_failure_iff`, `ProposalOutcome.mapResultOk_eq_searchError_iff`). |
| `InputSelection/FailureReport.lean` | The reason "change would be dust" of a record (`SearchContext.dustReason`), and the reason "the surplus has no destination" of one, with whether the change strategy lists a change mode with a change output for its attempt (`SearchContext.surplusReason`); the report of a search without a result (`SearchContext.failureReport`) with a record of the kind `RecordKind.withChange` (`SearchContext.failureReport_of_withChange_eq_some`), with a record of the kind `RecordKind.withoutChange` alone (`SearchContext.failureReport_of_withoutChange_eq_some`), and without a record (`SearchContext.failureReport_empty`, `SearchContext.failureReport_empty_eq_ok_iff`), with its cases (`SearchContext.failureReport_cases`, `SearchContext.failureReport_eq_error_iff`); the outcome of the function for a request with its report (`RequestOutcome`): the outcome `ProposalOutcome` for the reasons `FailureReason`; the outcome for a value of the search (`SearchContext.reportOutcome`) with its value in each case (`SearchContext.reportOutcome_of_result`, `SearchContext.reportOutcome_of_error`, `SearchContext.reportOutcome_of_noResult_of_ok`, `SearchContext.reportOutcome_of_noResult_of_error`, `SearchContext.reportOutcome_eq_result_iff`, `SearchContext.reportOutcome_eq_error_iff`, `SearchContext.reportOutcome_eq_failure_iff`); and the function for a request with its report (`SearchContext.runRequestReport`) with each of its values (`SearchContext.runRequestReport_eq_error_iff`, `SearchContext.runRequestReport_eq_ok_iff`, `SearchContext.runRequestReport_eq_result_iff`, `SearchContext.runRequestReport_eq_searchError_iff`, `SearchContext.runRequestReport_eq_failure_iff`). |
| `InputSelection/ReportEntries.lean` | The facts of the entries of the all-notes calls: the attempt of an entry as an attempt of the report (`SearchContext.attempt_mem_reportAttempts_of_mem_allNotesCalls`); the pair of an entry and the entry of a pair (`SearchContext.entry_pair_of_mem_allNotesCalls`, `SearchContext.exists_entry_of_mem_allNotesPairs`), the result of an entry as the call of the balance function for its candidate (`SearchContext.call_eq_balanceCall_of_mem_allNotesCalls`, `SearchContext.balanceCall_eq_ok_of_mem_allNotesCalls`, `SearchContext.balanceCall_eq_fails_of_mem_allNotesCalls`); the transparent inputs of the candidate of every entry (`SearchContext.counts_transparent_of_mem_allNotesCalls`); for lists that agree with the view and pass the test of the range, the candidate of an entry as the all-notes candidate of its attempt, its spend counts and the range of its input totals (`SearchContext.candidate_eq_of_mem_allNotesCalls`, `SearchContext.counts_pos_iff_of_mem_allNotesCalls`, `SearchContext.sumClasses_le_of_mem_allNotesCalls`), and its four results (`SearchContext.result_cases_of_mem_allNotesCalls`); the amounts of an entry with the error `valueTooLow` (`SearchContext.valueTooLow_facts_of_mem_allNotesCalls`); and the entries of a reported reason other than "change would be dust" and "the surplus has no destination" (`SearchContext.exists_entries_of_runRequestReport_eq_failure`). |
| `InputSelection/RecordFacts.lean` | The facts of a record of a kind of the search (`SearchContext.RecordFacts`, `SearchContext.record_facts_of_runRequest`), the change modes after that of a record of the kind `RecordKind.withoutChange` (`SearchContext.record_laterModes_of_runRequest`), and the facts of the reason "the surplus has no destination", from a record or from an entry of the all-notes calls (`SearchContext.EntrySurplusFacts`, `SearchContext.runRequestReport_surplusHasNoDestination_facts`), with a change mode with a change output in the list for an entry (`SearchContext.EntrySurplusFacts.listsChangeOutput`), in each of which rule V0 or rule V2 fails (`SearchContext.EntrySurplusFacts.not_ruleV0_or_not_ruleV2`); and the record and its list, the change mode without a change output alone, for a report whose list has no change output (`SearchContext.runRequestReport_not_listed_facts`). |
| `InputSelection/ReportLimit.lean` | The all-notes candidate within the limits after no result, as a candidate that the wallet evaluated without a passing change mode, whose notes are a permutation of the eligible notes in each value pool (`SearchContext.allNotes_mem_runEvaluated_of_withinLimits`, `SearchContext.allNotes_perm_of_withinLimits`); the candidate of an entry within the limits as a candidate that the wallet evaluated (`SearchContext.candidate_evaluated_of_mem_allNotesCalls`); the facts of an entry that covers the payouts within the limits when the search has no result and no record (`SearchContext.noChangeOutput_of_entryLayout_withinLimits`); and the report "limit exceeded" with the first entry that covers the payouts and breaks a limit, and the first limit that its layout breaks (`SearchContext.LimitReportFacts`, `SearchContext.runRequestReport_limitExceeded_facts`); and the byte budget is never the limit of that report (`SearchContext.runRequestReport_limitExceeded_ne_transparentInputBytes`). |
| `InputSelection/ReportReasons.lean` | For lists that agree with the view and a valid size estimate, one of the reasons applies to the entries of a search without a result and without a record (`SearchContext.chooseReason_ne_none`), and the function for a request with its report never returns a failure with no reason (`SearchContext.runRequestReport_ne_failure_none`). For lists that agree with the view, the error of that function is the error of the fee rule, from the search or from the first all-notes call that ends the reporting (`SearchContext.runRequestReport_error_facts`). |
| `InputSelection/ReportFunds.lean` | Rule V0 with more notes in value pools that already hold a note (`ruleV0_ofNotes_update_append`, `ruleV0_ofNotes_append`) and for all eligible notes (`Selection.ruleV0_allNotes`); the exactness of an entry with the error `valueTooLow` (`SearchContext.not_ruleV0_of_valueTooLow`); and the report "insufficient funds" with the entry that the wallet reads (`SearchContext.FundsReportFacts`, `SearchContext.runRequestReport_insufficientFunds_facts`). |
| `InputSelection/ReportClosed.lean` | Rule V2 at a value pool in the first stage of closure, in a rule context with the mode fee under a fee rule, for a selection that passes rule V0 and has a note in each source value pool. It fails when it fails for the candidate of all eligible notes, that candidate passes rule V0, and the change goes to the value pool as the only source value pool (`Selection.not_ruleV2At_of_allNotes`); the facts of an entry with the error `closedPoolDeposit`, for lists that agree with the view and pass the test of the range (`SearchContext.ClosedEntryFacts`, `SearchContext.closedPoolDeposit_facts_of_mem_allNotesCalls`); and the report "closed value pool", for lists that agree with the view and a valid size estimate (`SearchContext.ClosedReportFacts`, `SearchContext.runRequestReport_closedValuePool_facts`). |
| `InputSelection/ReportDust.lean` | A request with the dust action `allowDustChange` (`SearchContext.runRequest_allowDustChange`); the facts of the record (`SearchContext.DustRecordFacts`, `SearchContext.dustRecord_facts_of_runRequest`); and the report "change would be dust", about the attempt, the change mode and the candidate of the record (`SearchContext.DustReportFacts`, `SearchContext.runRequestReport_changeWouldBeDust_facts`). |
| `InputSelection/ListWithSplits.lean` | Lists with splits (`ListWithSplits`): the order of the splits (`ChangeMode.StepsDown`, `SplitsDescend`); a list without a split is a list with splits for itself (`listWithSplits_self`, `SearchContext.listWithSplits_changeModes`); the change modes of a list with splits that are not splits (`ListWithSplits.mem_base_of_not_isSplit`, `ListWithSplits.mem_of_mem_base`); one change output in the same value pool after a split (`ListWithSplits.withoutSplit_mem_after`), and every change mode of a list with splits, without its split, as a change mode of the list without splits (`ListWithSplits.withoutSplit_mem_base`); rule V3 for a change mode of a list with splits for the list of an attempt, and a candidate with the source summary of the attempt (`SearchContext.ruleV3_of_mem_listWithSplits`); and, for a size estimate that satisfies `LayoutContext.EstimateMonotone` and a split within the limits, the change mode without the split after it within the limits with a surplus at least that of the split (`SearchContext.withoutSplit_after_passesLimitTest`). A list with splits has no condition on the least values of a split, beyond that of a split itself; the condition for listing a split (`ChangeOutputs.Listable`) is a separate hypothesis of `SearchContext.ProposalSound.dustThreshold_le_of_listable`. A list with splits for a list that satisfies `BaseList` keeps the successors of that list (`ListWithSplits.successor_mem`). |
| `InputSelection/ChangeChoice.lean` | The choice of the change mode for a candidate over a list of change modes (`SearchContext.chooseChangeMode`), the change modes that the wallet skips and goes past (`SearchContext.SkipsSplit`, `SearchContext.GoesPast`, `SearchContext.withoutSkipped`), a change mode whose call returns a balance or a failed test is not skipped, and one that passes both tests is not gone past (`SearchContext.not_skipsSplit_of_balanceCall_eq_ok`, `SearchContext.not_skipsSplit_of_balanceCall_eq_fails`, `SearchContext.not_goesPast_of_balanceCall_eq_ok`), the value of the choice for each first change mode (`SearchContext.chooseChangeMode_nil` and the lemmas after it), the choice as the evaluation over the change modes that the wallet does not skip (`SearchContext.chooseChangeMode_eq_evaluateFrom`) and as the evaluation over a list without a split (`SearchContext.chooseChangeMode_eq_evaluateFrom_of_not_isSplit`, `SearchContext.chooseChangeMode_changeModes`), the conditions of each outcome (`SearchContext.chooseChangeMode_eq_passes_iff`, `SearchContext.chooseChangeMode_eq_error_iff`, `SearchContext.chooseChangeMode_eq_noChangeMode_iff`), the facts of a change mode of a choice (`SearchContext.chooseChangeMode_passes_facts`), and the order of preference for a change mode with two or more change outputs (`SearchContext.chooseChangeMode_passes_split`). |
| `InputSelection/UnsweptProposal.lean` | The change mode and the balance of the unswept proposal of a result, the proposal before the wallet adds further inputs to it (`SearchContext.unsweptProposal`, `SearchContext.unsweptProposal_none`, `SearchContext.unsweptProposal_some`); the choice for the candidate of a passing evaluation over a list with splits always returns a change mode (`SearchContext.chooseChangeMode_of_evaluate_passes`), and returns the change mode of the evaluation when the wallet goes past every split (`SearchContext.chooseChangeMode_eq_of_goesPast_splits`); the unswept proposal of a result always has a change mode when the wallet has no list or a list with splits for the list of the attempt (`SearchContext.runRequest_chooseChangeMode`, `SearchContext.runRequest_unsweptProposal_passes`), and has the change mode of the result over the list of the attempt (`SearchContext.runRequest_unsweptProposal_changeModes`); and the unswept proposal for the reason "change would be dust" (`SearchContext.DustReportFacts.unsweptProposal_passes`). |
| `InputSelection/ProposalSound.lean` | For lists that agree with the view, the soundness of the unswept proposal of a result (`SearchContext.runRequest_unsweptProposal_sound`), and the facts of the fee for it (`SearchContext.runRequest_unsweptProposal_fee`). Under the guarantees and for such lists, the facts of the closure states (`SearchContext.runRequest_unsweptProposal_closureRules`), and no bundle in a value pool that is not usable (`SearchContext.runRequest_unsweptProposal_noBundle_of_notUsable`). |
| `InputSelection/DownwardSearch.lean` | Searches over the counts from a bound downward (namespace `InputSelection.DownwardSearch`): the first count from a bound down to 1 for which a function returns a value (`DownwardSearch.firstSome`, with `DownwardSearch.firstSome_eq_some_iff`, `DownwardSearch.firstSome_eq_none_iff` and `DownwardSearch.firstSome_congr`), and the greatest count up to a bound that satisfies a predicate (`DownwardSearch.greatest`, with `Option.guard`), with its bound and its property (`DownwardSearch.greatest_le`, `DownwardSearch.greatest_spec_of_pos`, `DownwardSearch.greatest_spec`, `DownwardSearch.eq_false_of_greatest_lt`) and the initial segment of the counts with a predicate that holds below each count at which it holds (`DownwardSearch.eq_true_iff_le_greatest`); both searches are compositions of the core functions `List.findSome?` and `List.find?` over the reversed range (`DownwardSearch.firstSome_eq_findSome?`, `DownwardSearch.greatest_eq_find?`). |
| `InputSelection/DustNotes.lean` | The dust notes of a value pool for the lock classes of an attempt, the notes of the most-valuable list for those lock classes worth more than 0 and at most the floor, as an instance of the notes of a most-valuable list that satisfy a predicate (`SearchLists.dustNotes`, `SearchLists.mem_dustNotes_iff`); every dust note is worth more than 0 and at most the floor, and no dust note is an eligible note (`SearchLists.value_pos_of_mem_dustNotes`, `SearchLists.value_le_of_mem_dustNotes`, `SearchLists.not_mem_eligible_of_mem_dustNotes`); the dust notes depend only on the list of the attempt (`SearchLists.dustNotes_congr`); for the lists of a view, the dust notes are the first dust notes in the order by value of the notes of the lock classes, as many as the cap leaves after the eligible notes of the lock classes together, so a value pool has a dust note only when those lock classes together have fewer eligible notes than the cap (`WalletView.dustNotes_searchLists`, `WalletView.lt_cap_of_mem_dustNotes_searchLists`, `WalletView.dustNotes_sublist`); and for lists that agree with the view for some sets of lock classes, the dust notes are those of the view (`WalletView.dustNotes_of_agreeOn`), every dust note is a dust note of the view with a lock class of the attempt, the dust notes have distinct positions and are in the order by value, among notes of equal value the preferred lock class first (`WalletView.mem_dust_of_mem_dustNotes`, `WalletView.distinctPositions_dustNotes`, `WalletView.ordered_dustNotes`). |
| `InputSelection/FurtherInputs.lean` | The proposal of a candidate with further inputs, notes or transparent outputs: the attempt of a proposal with further inputs (`Attempt.withSources`, `Attempt.withSources_self`, `Attempt.kind_withSources_of_ne`, `Attempt.kind_withSources_of_outputs_ne`, `Attempt.sources_withSources`), with its source summary for further transparent inputs (`Attempt.sourceSummary_withSources_append`); the notes with further notes in one value pool (`Note.appendIn`, `NoteCounts.ofNotes_appendIn`), with the source value pools and the attempt for a value pool that has a note (`Candidate.sources_ofNotes_appendIn`, `Attempt.withSources_ofNotes_appendIn`); the proposal (`Proposal.withNotes`; the structure `Proposal` is in `Proposal.lean`), and a proposal whose notes are the notes of the result followed by first notes of given lists (`Proposal.ExtendsNotes`); the further notes of a proposal in one value pool (`Proposal.furtherNotes`, `Proposal.furtherNotes_eq_of_append`), and its further transparent inputs (`Proposal.furtherOutputs`, `Proposal.outputs_eq_append`); a proposal whose transparent inputs are those of the result followed by first outputs of given lists (`Proposal.ExtendsOutputs`, `Proposal.ExtendsOutputs.outputs_prefix`, `Proposal.extendsOutputs_of_eq`); and a proposal that spends the inputs of the result and no other input (`Proposal.SameInputs`). |
| `InputSelection/ClassInputs.lean` | Some inputs of one input class, notes of a value pool or transparent outputs of a class (`ClassInputs`), with their input class, their number and the first of them (`ClassInputs.cls`, `ClassInputs.length`, `ClassInputs.take`, `ClassInputs.length_take_of_le`, `ClassInputs.cls_take`); the notes and the transparent outputs of a candidate after the wallet adds them (`ClassInputs.addNotes`, `ClassInputs.addOutputs`, `ClassInputs.addNotes_of_ne`); and the spend counts of that candidate, when each output has the class of the inputs (`ClassInputs.OfClass`, `ClassInputs.OfClass.take`, `ClassInputs.counts_add`). |
| `InputSelection/FurtherTests.lean` | The tests of a candidate with further inputs: the test of the range of a candidate (`Candidate.InRange`); the balance of a call (`BalanceCall.balance?`, `BalanceCall.balance?_eq_some_iff`); the lists of change modes for every kind and source summary (`SearchContext.modesFor`, `SearchContext.modesFor_none`, `SearchContext.modesFor_some`, `SearchContext.SplitsFor`, `SearchContext.getD_map_eq_modesFor`, `SearchContext.listWithSplits_modesFor`); the test of the list for the attempt of a proposal (`SearchContext.ListsForSources`); the tests of a candidate with further inputs and their balance (`SearchContext.PassesFurtherTests`, `SearchContext.PassesFurtherTests.inRange`, `SearchContext.furtherBalance?`, `SearchContext.furtherBalance?_eq_some_iff`); and a proposal that passes the tests (`SearchContext.TestedProposal`), whose first transparent inputs are those of the result, with its call of the balance function (`SearchContext.TestedProposal.balanceCall_eq`). It also holds the lists with splits of `splits?.map` (`SearchContext.listWithSplits_of_mem_map`). |
| `InputSelection/FurtherSound.lean` | The unswept proposal passes the tests of a candidate with further inputs (`SearchContext.furtherBalance?_of_proposalSound`, `SearchContext.testedProposal_of_proposalSound`); a sound proposal with further inputs from given lists (`SearchContext.FurtherInputsSound`), with the lists with splits of the unswept proposal and of the tests of the proposal, and further notes worth more than 0 in usable value pools; and its facts (`SearchContext.FurtherInputsSound.balance`, `.limitTest`, `.admissible`, `.conservation`, `.change_add_feePaid`, `.ruleV2`, `.ruleV1`, `.fee`, `.listed`, `.ruleV3_of_listed`, `.mem_extra`, `.mem_notes_or_mem_extra`, `.countsAgree`, `.sourcesUsable`, `.closureRules`, `.noBundle_of_notUsable`); and the total value of the further inputs of a proposal (`Proposal.freeValue`), with the input totals of a proposal with further inputs and its inputs when that value is 0 (`Proposal.ExtendsNotes.sumClasses_totals`, `Proposal.ExtendsNotes.sameInputs_of_freeValue_eq_zero`); the total value is at least the value of the further notes in one value pool (`Proposal.valueSum_furtherNotes_le_freeValue`). |
| `InputSelection/FreeInputStep.lean` | The free inputs of one input class: the value pools in which the wallet looks for free inputs (`SearchContext.searchesFreeNotes`, `SearchContext.searchesFreeNotes_eq_true_iff`, `SearchContext.queried_of_searchesFreeNotes`), their dust notes (`SearchContext.dustIn`) and the list of the free inputs of each value pool (`SearchContext.freeNoteLists`, `SearchContext.freeNoteLists_of_searches`, `SearchContext.freeNoteLists_of_not_searches`, `SearchContext.mem_freeNoteLists`, `SearchContext.value_pos_of_mem_freeNoteLists`), whose notes are dust notes of the view (`SearchContext.mem_dust_of_mem_freeNoteLists`) and have other positions than eligible notes and than each other (`SearchContext.distinctPositions_append_take_freeNoteLists`); the inputs of the steps of the procedure, in order (`SearchContext.stepInputs`); whether the mode fee with a number of further spends in an input class is the mode fee of the unswept proposal (`SearchContext.sameModeFee`, `SearchContext.sameModeFee_eq_true_iff`, `SearchContext.sameModeFee_zero_iff`, `SearchContext.sameModeFee_of_le`), the greatest such number (`SearchContext.freeCount`) with its bound and the initial segment of the counts with the mode fee of the unswept proposal (`SearchContext.freeCount_le`, `SearchContext.sameModeFee_iff_le_freeCount`, `SearchContext.sameModeFee_freeCount_of_pos`, `SearchContext.sameModeFee_freeCount`), and the number 0 when the mode fee with one further spend is not the mode fee of the unswept proposal (`SearchContext.freeCount_eq_zero_of_sameModeFee_one`); a test of a new candidate (`CandidateTest`), and the test for a payment: the balance of a new candidate that passes the tests and pays at most the fee of the unswept proposal (`SearchContext.freeInputBalance?`, `SearchContext.freeInputBalance?_eq_some_iff`); and for any test, the search of one step (`SearchContext.keptSearch`, with `SearchContext.keptSearch_eq_some_iff` and `SearchContext.keptSearch_eq_none_iff`) and the step on a proposal (`SearchContext.freeInputStep`, `SearchContext.freeInputStep_of_some`, `SearchContext.freeInputStep_of_none`), which leaves the notes of every value pool of another input class unchanged (`SearchContext.freeInputStep_notes_of_ne`). |
| `InputSelection/FreeInputs.lean` | The procedure over the value pools and the transparent input classes, for any test of a new candidate (`SearchContext.addInputsBy`); the facts of a proposal in the procedure, with the change mode and the mode fee of the unswept proposal (`SearchContext.KeepsModeAndFee`, `SearchContext.FreeInputsFold`, `SearchContext.freeInputsFold_init`), the mode fee of each new candidate of a step (`SearchContext.KeepsModeAndFee.modeFee_trial`), the inputs of a step whose first ones extend those of the result (`SearchContext.TrialsExtend`), such as the dust notes of a value pool (`SearchContext.FreeInputsFold.trialsExtend_notes`) and the free outputs of a class (`SearchContext.FreeInputsFold.trialsExtend_outputs`, `SearchContext.extendsOutputs_append`), and the facts after the step of such inputs (`SearchContext.FreeInputsFold.freeInputStep`) and after the steps (`SearchContext.freeInputsFold_notes`, `SearchContext.freeInputsFold_outputs`, `SearchContext.addInputsBy_fold`); the proposal after the steps is the unswept proposal, or has more notes or more transparent inputs than the result (`SearchContext.addInputsBy_eq_or_lt`); and for a payment, the procedure with the test of a payment (`SearchContext.addFreeInputs`, `SearchContext.addFreeInputs_fold`, `SearchContext.addFreeInputs_eq_or_lt`), the facts of the free inputs of a kept proposal (`SearchContext.FreeInputsKept`, `SearchContext.FreeInputsFold.kept`), and the tests that it passes (`SearchContext.FreeInputsFold.unswept_or_testedProposal`). |
| `InputSelection/FreeInputSound.lean` | A sound proposal with free inputs (`SearchContext.FreeInputsSound`): a sound proposal with further inputs from the lists of free inputs, with the facts of the free inputs, and with the transparent inputs of the result followed by first free outputs of each class; under the guarantees, every value pool with a note in its list of free inputs is usable, for an attempt of the list and a change mode for which rule V3 holds (`SearchContext.usable_of_mem_freeNoteLists_of_mem_attempts`); and, under the guarantees and for lists that agree with the view, every free note is a dust note of the view (`SearchContext.FreeInputsSound.mem_dust`), the soundness of the proposal with free inputs of a result (`SearchContext.runRequest_addFreeInputs_sound`) and no bundle in a value pool that is not usable for it (`SearchContext.runRequest_addFreeInputs_noBundle_of_notUsable`), and, for lists with splits that satisfy `SearchContext.SplitsFor`, the proposal with free inputs exists and is sound (`SearchContext.runRequest_addFreeInputs_exists`). |
| `InputSelection/FreeInputFee.lean` | The fee saved (`Proposal.feeSaved`); the bounds on the fee of the unswept proposal (`SearchContext.ProposalSound.modeFee_le_feePaid_le`); for a proposal with further inputs that has a balance in the change mode of the unswept proposal, and the mode fee of the unswept proposal: its surplus, that of the unswept proposal plus the total value of the further inputs (`SearchContext.surplus_of_furtherInputs`), rule V1 for it and for the unswept proposal (`SearchContext.ruleV1_pair_of_furtherInputs`), its fee, which is that mode fee or that mode fee plus its own surplus (`SearchContext.feePaid_eq_or_of_furtherInputs`), and its fee, which is that mode fee when it is at most the fee of the unswept proposal and the further inputs are worth more than 0 (`SearchContext.feePaid_eq_modeFee_of_furtherInputs`); the proposal of a sweep can have another change mode or a higher mode fee, and these facts do not cover it then; for a sound proposal with free inputs, the input totals and the surplus (`SearchContext.FreeInputsSound.sumClasses_totals`, `SearchContext.FreeInputsSound.surplus_eq`), the proposal without a free input (`SearchContext.FreeInputsSound.eq_unswept_of_sameInputs`), also without a change output (`SearchContext.FreeInputsSound.eq_unswept_of_not_hasChangeOutput`), and the fee: at least the mode fee, exactly the mode fee with a free input, less than the fee of the unswept proposal exactly when the proposal has a free input and the unswept proposal pays more than its mode fee, with the surplus then at least the policy dust threshold or above the cap, and the fee saved 0 when the unswept proposal pays its mode fee and for a split (`SearchContext.FreeInputsSound.balanceCall_eq_ok`, `SearchContext.FreeInputsSound.modeFee_le_feePaid`, `SearchContext.FreeInputsSound.feePaid_eq_modeFee_of_not_sameInputs`, `SearchContext.FreeInputsSound.feePaid_lt_iff`, `SearchContext.FreeInputsSound.threshold_le_or_cap_lt_of_feePaid_lt`, `SearchContext.FreeInputsSound.feeSaved_eq_zero_of_feePaid_eq`, `SearchContext.FreeInputsSound.feeSaved_eq_zero_of_split`); and the bound on the fee in the procedure: with the fee of the unswept proposal or the fee of the kept proposal as the bound, the search of a step is the same (`SearchContext.keptSearch_feeBound_eq`). |
| `InputSelection/FreeInputValue.lean` | The change of a sound proposal with free inputs (`SearchContext.FreeInputsSound.change_sum`, `SearchContext.FreeInputsSound.change_one`, `SearchContext.FreeInputsSound.change_split`); and the net value of a value pool with free inputs: for one more note and the same fee paid, the net value of the value pool of the note and of every other value pool (`Candidate.netValue_addsNote_of_changePool_eq`, `Candidate.netValue_addsNote_of_changePool_ne`, `Candidate.netValue_addsNote_of_ne`), and the net value of each value pool of a sound proposal with free inputs, with the value of the free inputs and the fee saved in the value pool of the change (`SearchContext.FreeInputsSound.netValue`). |
| `InputSelection/SweepPlan.lean` | A sweep plan of a note-management policy (`SweepPlan`): the managed value pool, the greatest number of logical actions of its bundle, and the lists of notes that the policy admits, with the two failures of storage as two inputs; what must hold of the lists (`SweepPlan.ListsValid`, `SweepPlan.listsValid_iff`, `SweepPlan.ListsValid.of_mem_take`); the conditions of a sweep plan on the layout of a candidate (`SweepPlan.LayoutHolds`, `SweepPlan.layoutHolds_iff`); for layouts in one context, every bundle outside the managed value pool is that of the unswept proposal (`SweepPlan.LayoutHolds.shielded_eq`), every other value pool has the same number of change outputs as in the unswept proposal (`SweepPlan.LayoutHolds.changeCountIn_eq`), and the change outside the managed value pool (`SweepPlan.LayoutHolds.changePool_eq_some_iff`); with the conditions on the layout, the total logical actions and the mode fee of the candidate rise by at most the logical actions of the plan beyond those of the bundle of the managed value pool of the unswept proposal, and by at most the floor of the fee rule for each of them, and do not rise when that bundle has at least the logical actions of the plan (`SweepPlan.LayoutHolds.totalLogicalActions_le`, `SweepPlan.LayoutHolds.modeFeeUnder_le`); and the condition on the amount above the mode fee (`TransactionBalance.ExcessAtMost`), a comparison of the two amounts above the mode fees as integers. |
| `InputSelection/SweepStep.lean` | The procedure of a sweep: the transparent part of the layout of a new candidate is that of the unswept proposal exactly when the change modes have the same sizes of transparent change outputs (`SearchContext.layout_transparent_appendIn_iff`); the balance of a new candidate that the wallet keeps (`SearchContext.sweepBalance?`, `SearchContext.sweepBalance?_eq_some_iff`), the count that the wallet keeps for one list (`SearchContext.sweepList?`, `SearchContext.sweepList?_eq_some_iff`, `SearchContext.sweepList?_eq_none_iff`), the further notes that it keeps for a plan (`SearchContext.sweepLists?`, `SearchContext.sweepLists?_eq_some_iff`, `SearchContext.sweepLists?_eq_none_iff`, `SearchContext.exists_of_sweepLists?_eq_some`), and the proposal of a sweep (`SearchContext.sweep`, `SearchContext.sweep_of_some`, `SearchContext.sweep_of_none`), which is the unswept proposal, or has more notes in the managed value pool, has a change output, and passes the conditions on the layout and the two conditions on the fee (`SearchContext.sweep_eq_or_kept`, with the corollaries `SearchContext.sweep_eq_or_lt` and `SearchContext.sweep_eq_or_passes`). |
| `InputSelection/SweepSound.lean` | The facts of the notes of a proposal of a sweep (`SweepPlan.SweptNotes`, `SweepPlan.SweptNotes.of_append`); the attempt of the proposal of a sweep (`SearchContext.sweep_attempt`); a kept new candidate passes the tests (`SearchContext.testedProposal_of_sweepBalance?`); the notes of the proposal of a sweep (`SearchContext.sweep_sweptNotes`); and its soundness as a sound proposal with further inputs (`SearchContext.sweep_sound`). |
| `InputSelection/SweepFacts.lean` | The conditions of the plan on the layout of the proposal of a sweep with further notes (`SearchContext.sweep_layoutHolds`), and its change output (`SearchContext.sweep_hasChangeOutput`); the amount above the mode fee is at most that of the unswept proposal (`SearchContext.sweep_excessAtMost`); the fee that the transaction pays is at most that of the unswept proposal plus the value of the further notes (`SearchContext.sweep_feePaid_le`); the bound on the rise of the mode fee, for a kept part of a list and for the unswept proposal when the wallet keeps no part (`SearchContext.sweep_modeFee_le`); the change and the mode fee are together at least those of the unswept proposal plus the value of the further notes (`SearchContext.sweep_change_add_modeFee_le`); and the total value of the change outputs is at least that of the unswept proposal (`SearchContext.sweep_change_le`). The other facts of the fee are those of `SearchContext.sweep_sound`: `.fee.modeFee_le`, `.conservation`, `.extendsNotes.sumClasses_totals` and `.change_add_feePaid`. |
| `InputSelection/RequestProposal.lean` | The choice between a sweep and free inputs (`SearchContext.sweepPlan?`, `SearchContext.sweepPlan?_eq_some_iff`, `SearchContext.sweepPlan?_eq_none_iff`), with no sweep, and the same proposal for every sweep plan, with the policy `requireTransparentChange` (`SearchContext.sweepPlan?_of_requiresTransparentChange`, `SearchContext.proposeRequest_of_requiresTransparentChange`); the proposal with further inputs (`SearchContext.addFurtherInputs`, `SearchContext.addFurtherInputs_of_some`, `SearchContext.addFurtherInputs_of_none`), the proposal of a result (`SearchContext.finishProposal`, `SearchContext.finishProposal_of_passes`, `SearchContext.finishProposal_of_not_passes`), and the proposal of a request (`SearchContext.finishResult`, `SearchContext.finishOutcome`, `SearchContext.proposeRequest`), whose outcome is a `RequestOutcome`, with its outcomes (`SearchContext.proposeRequest_eq_error_iff`, `SearchContext.proposeRequest_eq_result_iff`, `SearchContext.proposeRequest_eq_failure_iff`, `SearchContext.proposeRequest_eq_searchError_iff`); every result has a proposal (`SearchContext.runRequest_proposeRequest`), which is the proposal with free inputs or the proposal of the sweep (`SearchContext.runRequest_finishProposal_of_none`, `SearchContext.runRequest_finishProposal_of_some`) and, for lists that agree with the view, is sound in each case, with free inputs under the guarantees and with a sweep when the lists of the sweep plan are valid (`SweepPlan.ListsValid`) (`SearchContext.runRequest_finishProposal_sound_of_none`, `SearchContext.runRequest_finishProposal_sound_of_some`), also when the choice for the result returns no change mode and the wallet finishes without lists with splits (`SearchContext.runRequest_finishProposal_fallback_sound_of_none`, `SearchContext.runRequest_finishProposal_fallback_sound_of_some`); and the proposal for the reason "change would be dust" (`SearchContext.DustReportFacts.proposeRequest_result`). |
| `InputSelection/StrategyRequest.lean` | The error of a request with a change strategy (`SearchContext.strategyError`, `SearchContext.strategyError_eq_iff`) and the error of its first check that fails (`SearchContext.checkErrorFor?`), with its value in each case (`SearchContext.checkErrorFor?_eq_none_iff`, `SearchContext.checkErrorFor?_eq_noChangeOutputForMemo_iff`, `SearchContext.checkErrorFor?_eq_noPotentialChangeMode_iff`, `SearchContext.checkErrorFor?_eq_some_iff_of_ne`, `SearchContext.checkErrorFor?_of_not_hasMemo`, `SearchContext.checkError?_ne_noChangeOutputForMemo`) and the meaning of the error of the change memo (`SearchContext.changePool_eq_none_of_noChangeOutputForMemo`); the check of the change modes without a change memo, which passes exactly when the request has a potential attempt (`SearchContext.hasPotentialChangeMode_withStrategy_iff`), and with one and the policy `requireTransparentChange`, which always fails (`SearchContext.not_hasPotentialChangeMode_of_requireTransparentChange`); and the functions for a request with a change strategy: the function for a request (`SearchContext.runRequestFor`, `SearchContext.runRequestFor_eq_ok_iff`, `SearchContext.runRequestFor_eq_error_iff`), its report (`SearchContext.runRequestReportFor`, `SearchContext.runRequestReportFor_eq`) and its proposal (`SearchContext.proposeRequestFor`, `SearchContext.proposeRequestFor_eq`), which does not depend on the sweep plan with the policy `requireTransparentChange` (`SearchContext.proposeRequestFor_of_requireTransparentChange`). |
| `InputSelection/ProposalTests.lean` | For lists that agree with the view and for every change mode: the proposal with further inputs of a sound unswept proposal, and every proposal of a request, pass the tests of a candidate with further inputs, with the transparent inputs of the result followed by first free outputs of each class (`SearchContext.addFurtherInputs_tested`, `SearchContext.proposeRequest_tested`). The attempt of a proposal of a request is the attempt of the result, up to its source value pools, its further transparent inputs and its kind. Each transparent output that a proposal of a request spends has a source class (`SearchContext.isSourceClass_of_extendsOutputs`) and is a spendable output of the view, each further one is worth at most the floor of its class, and no two have the same outpoint (`SearchContext.proposeRequest_transparentInputs`). A proposal of a request spends from the addresses of the result (`SearchContext.proposeRequest_sameAddresses`). Rule V3 (`SearchContext.proposeRequest_ruleV3`) and the facts of the fee (`SearchContext.proposeRequest_feeFacts`) hold for every proposal of a request. |
| `InputSelection/TransparentProposal.lean` | Transparent change in the report "change would be dust": sufficiency with the dust action `allowDustChange` (`SearchContext.DustRecordFacts.sufficientAllowDust_transparent_iff`) and a result for the request with that dust action (`SearchContext.DustReportFacts.proposeRequest_result_transparent`); the balance with transparent change (`SearchContext.transparentChange_of_balanceCall`); and, for lists that agree with the view, no proposal of a request has a transparent change output below its relay dust threshold (`SearchContext.proposeRequest_transparentChange`). |
| `InputSelection/TransparentOutputs.lean` | The statements on the proposals of a request are for lists that agree with the view. The transparent outputs of a proposal, the payouts and the transparent change output (`SearchContext.proposalTransparentOutputs`), as the transparent outputs of its layout (`SearchContext.map_size_proposalTransparentOutputs`), each worth at least its relay dust threshold (`SearchContext.proposeRequest_transparentOutputs`); and no transparent output in the layout of a transaction that spends a coinbase output, for a candidate of any input classes, when the class of the coinbase output is a source class of the request and rule V3 holds for the list of a change strategy (`SearchContext.outputSizes_eq_nil_of_coinbase`), and so in the layout of a proposal that spends a coinbase output (`SearchContext.proposeRequest_outputSizes_of_coinbase`); and a transparent change output beside a post-quantum input, which is a post-quantum output (`SearchContext.proposeRequest_isPostQuantum_change`); and no transparent change in a proposal for a change strategy with the policy `shieldChange` (`SearchContext.proposeRequest_transparentOutputSizes_of_shieldChange`), no shielded change and no coinbase input with the policy `requireTransparentChange` (`SearchContext.proposeRequest_changePool_of_requireTransparentChange`, `SearchContext.proposeRequest_coinbase_eq_false_of_requireTransparentChange`), with that policy and without a change memo the transparent change output that the account has for an attempt in the list of that attempt (`SearchContext.transparent_mem_listedModes_of_requireTransparentChange`), and transparent change only without shielded change with the policy `transparentChangeAllowed` (`SearchContext.proposeRequest_shieldedChange_of_transparentChangeAllowed`). |
| `InputSelection/NoChangeProposal.lean` | A change mode without a change output in a record and in the reason "the surplus has no destination" (`SearchContext.RecordFacts.noChangeOutput`, `SearchContext.runRequestReport_surplusHasNoDestination_noChangeOutput`); the balance and the fee of a proposal without a change output (`SearchContext.noChangeOutput_of_balanceCall`, `SearchContext.proposeRequest_noChangeOutput`); and no free input (`SearchContext.runRequest_finishProposal_of_not_hasChangeOutput`). |
| `InputSelection/StrategyReport.lean` | Whether the list of a change strategy of the wallet has a change mode with a change output: when its change outputs are not empty (`ChangeStrategy.listsChangeOutput_modes_iff`), and, for a list that has the change mode without a change output, when that change mode has a successor (`ChangeStrategy.listsChangeOutput_modes_iff_successor`); and the reason "the surplus has no destination" with the policy `shieldChange` for a request without shielded change, whose list has no change output (`SearchContext.runRequestReport_not_listed_of_shieldChange`). |
| `InputSelection/WholeSurplus.lean` | The cutoff for a positive surplus that one shielded change output has whole under rule V1 (`ChangeSettings.wholeSurplusThreshold`, `ruleV1_one_eq_whole_iff`). |
| `InputSelection/ResidualOutput.lean` | The residual output of an all-funds request (`ResidualOutput`) with the change mode of the transaction (`ResidualOutput.changeMode`), the payouts with the residual output at a value (`ResidualOutput.payouts`), whose number of payments and sizes do not depend on the value (`ResidualOutput.paymentCount_payouts`, `ResidualOutput.transparentOutputSizes_payouts`), the value of the change (`ResidualOutput.changeValue`, `ResidualOutput.total_payouts_add_changeValue`), the relay dust threshold (`ResidualOutput.relayThreshold`), and the least residual (`ResidualOutput.leastResidual`, `ResidualOutput.leastValue_le_leastResidual`) as one bound for the conditions on the output and rule V1 (`ResidualOutput.exists_applyRuleV1_changeValue_iff`); and the residual output with the split of a change mode (`ResidualOutput.withSplit?`, `ResidualOutput.of_withSplit?_eq_some`, `ResidualOutput.exists_withSplit?_eq_some`, `ResidualOutput.withSplit?_eq_none`), and the value of the change with a change output (`ResidualOutput.changeValue_of_hasChangeOutput`). |
| `InputSelection/AllFundsRequest.lean` | The bound of a request on the spend counts (`PathBound`, `PathBound.unbounded`, `PathBound.coinbaseInputs`); an all-funds request (`AllFundsRequest`) with other permitted value pools (`AllFundsRequest.withPermitted`), and its contexts for a value of the residual output (`AllFundsRequest.contextWith`, `AllFundsRequest.rules`, `AllFundsRequest.rules_hasModeFee`), which do not depend on the policy for transparent change (`AllFundsRequest.contextWith_requiresTransparentChange`), its change mode and least residual (`AllFundsRequest.mode`, `AllFundsRequest.leastResidual`, `AllFundsRequest.leastResidual_pos`); the layout and the mode fee for spend counts (`AllFundsRequest.layoutOf`, `AllFundsRequest.modeFee`, `AllFundsRequest.modeFee?`), which do not depend on the value of the residual output (`AllFundsRequest.layout_rules`, `AllFundsRequest.modeFee_rules`); the test of the limits with the bound (`AllFundsRequest.withinLimits`, `AllFundsRequest.withinLimits_eq_true_iff`, `AllFundsRequest.withinLimits_of_le`); the residual as an integer (`AllFundsRequest.residualOf`, `AllFundsRequest.residualOf_eq_sub`), greater with one more input worth more than the floor of its class, when the input is a transparent output or the candidate already has a note of its value pool, and at least as great with more value and the same spend counts (`AllFundsRequest.residualOf_lt_of_addsInput`, `AllFundsRequest.residualOf_le_of_totalsLe`); the preconditions (`AllFundsRequest.MeetsPreconditions`, `AllFundsRequest.guarantees_rules`, `AllFundsRequest.closures_ne_firstStage`); and rule V3 for every candidate (`AllFundsRequest.ruleV3`). |
| `InputSelection/AllFundsPaths.lean` | The all-funds requests of a send-max to a shielded recipient, to a transparent recipient and to a recipient of ZIP 320, of a shielding and of a coinbase shielding (`AllFundsRequest.sendMaxToPool`, `AllFundsRequest.sendMaxToTransparent`, `AllFundsRequest.sendMaxZip320`, `AllFundsRequest.shielding`, `AllFundsRequest.coinbaseShielding`). |
| `InputSelection/AllFundsAdmissible.lean` | The candidates with which the wallet can answer an all-funds request at a residual (`AllFundsRequest.AdmissibleAt`, `AllFundsRequest.Delivers`), the residual of such a candidate (`AllFundsRequest.ruleV1Result?_of_surplus_eq`, `AllFundsRequest.Delivers.residualOf_eq`, `AllFundsRequest.AdmissibleAt.residualOf_eq`), the input totals and rule V1 at the residual (`AllFundsRequest.sumClasses_totals_eq_of_residualOf_eq`, `AllFundsRequest.applyRuleV1_of_balanceCall_eq_ok`, `AllFundsRequest.delivers_of_balanceCall_eq_ok`), and the equivalence with the bound of the least residual (`AllFundsRequest.delivers_iff`, `AllFundsRequest.admissibleAt_iff`). |
| `InputSelection/AllFundsDelivery.lean` | The balance of a candidate for an all-funds request at its residual, or no balance (`AllFundsRequest.deliver?`): a balance call at the residual gives an admissible candidate (`AllFundsRequest.admissibleAt_of_balanceCall_eq_ok`), whose balance has the whole residual and exactly the mode fee (`AllFundsRequest.AdmissibleAt.of_balanceCall_eq_ok`); and the conditions for a balance (`AllFundsRequest.deliver?_eq_some_iff`, `AllFundsRequest.deliver?_isSome_iff`); no change output worth 0 without a change memo (`AllFundsRequest.changeValues_pos_of_deliver?_eq_some`); and a proposal that delivers a residual (`AllFundsRequest.ProposalDelivers`), with its change and its fee (`AllFundsRequest.ProposalDelivers.balance`). |
| `InputSelection/TakenChoices.lean` | For a list of keys, a greatest count of each key and a test of counts: the sets of sources (`CountChoices.sourceSets`, `CountChoices.mem_sourceSets_iff`), their number (`CountChoices.length_sourceSets`), and, for distinct keys, their order (`CountChoices.HasFirst`, `CountChoices.pairwise_sourceSets`); the sources of a choice (`CountChoices.sources`, `CountChoices.mem_sources_iff`); the choices that the wallet takes from a set and from all sets (`CountChoices.takenFrom`, `CountChoices.taken`), with the full choice (`CountChoices.fullChoice`, `CountChoices.fullChoice_of_mem`, `CountChoices.fullChoice_of_not_mem`, `CountChoices.takenFrom_of_full`) and the greatest count of the last key (`CountChoices.lastCount`, `CountChoices.eq_true_iff_le_lastCount`, `CountChoices.mem_takenFrom_iff`); for distinct keys, the order of the choices taken from one set (`CountChoices.pairwise_takenFrom`); the properties of the taken choices, for distinct keys with positive greatest counts (`CountChoices.of_mem_takenFrom`, `CountChoices.of_mem_taken`), and that, for distinct keys, the taken choices cover the choices that pass the test, have a positive count at some key and at no key outside the list, and have at most the greatest count of each key (`CountChoices.exists_mem_takenFrom`, `CountChoices.exists_mem_taken`). |
| `InputSelection/ChoiceOrder.lean` | The order in which the wallet goes through choices of counts (`CountChoices.Precedes`): the sources of a choice before its counts. The order as two comparisons of counts (`CountChoices.presence`, `CountChoices.hasFirst_iff_greaterFirst_presence`, `CountChoices.sources_eq_iff`, `CountChoices.precedes_iff`); it is a strict order (`CountChoices.not_precedes_self`, `CountChoices.Precedes.trans`, `CountChoices.Precedes.not_symm`), of two different choices with inputs of the keys alone one comes before the other (`CountChoices.precedes_or_precedes_of_ne`), and it stays the same for a longer list of keys (`CountChoices.Precedes.of_sublist`). The taken choices are in this order (`CountChoices.pairwise_taken`). |
| `InputSelection/ChoiceWork.lean` | The work of a selection of counts, for a list of keys, a greatest count of each key and a test of counts: the useful length of a key in a set of sources (`CountChoices.usefulLength`), the work of a set (`CountChoices.setWork`) and of a list of keys (`CountChoices.work`). For a test that smaller counts pass when greater ones do: no choice that passes the test is above the useful lengths (`CountChoices.le_usefulLength`). For keys without a duplicate too: from a set whose full choice fails the test, the wallet takes the same choices with the counts up to the useful lengths (`CountChoices.takenFrom_eq_usefulLength`); it takes from one set at most one choice more than the work of the set (`CountChoices.length_takenFrom_le`), and from all sets at most as many choices as the work (`CountChoices.length_taken_le_work`). The work of a set as a number of choices (`CountChoices.setWork_eq_length_choicesFrom`), the work when every full choice passes the test (`CountChoices.work_eq_length`), and the work 0 (`CountChoices.work_eq_zero_iff`). |
| `InputSelection/AllFundsLists.lean` | The named input classes of an all-funds request in order (`AllFundsRequest.namedPool`, `AllFundsRequest.namedPool_eq_false`, `AllFundsRequest.classes`, `AllFundsRequest.notes_mem_classes_iff`, `AllFundsRequest.transparent_mem_classes_iff`, `AllFundsRequest.nodup_classes`), the parameters and the lock classes of its lists (`AllFundsRequest.params`, `AllFundsRequest.locks`), the values of the list of each class, each more than the floor of the class, and their number (`AllFundsRequest.values`, `AllFundsRequest.classFloor_lt_of_mem_values`, `AllFundsRequest.lengths`), the named classes with a non-empty list (`AllFundsRequest.populated`, `AllFundsRequest.mem_populated_iff`, `AllFundsRequest.nodup_populated`), and the candidate of a choice of counts (`AllFundsRequest.candidateOf`). |
| `InputSelection/AllFundsSelection.lean` | The taken choices of an all-funds request (`AllFundsRequest.takenChoices`, `AllFundsRequest.of_mem_takenChoices`), a choice within the limits (`AllFundsRequest.ChoiceWithinLimits`, `AllFundsRequest.choiceWithinLimits_of_mem_takenChoices`), that the taken choices cover the choices within the limits (`AllFundsRequest.exists_mem_takenChoices`), the price of a choice (`PricedChoice`, `AllFundsRequest.price`, `AllFundsRequest.price_eq_ok_iff`, `AllFundsRequest.price_eq_error`, `AllFundsRequest.price_eq_feeUnavailable`), and the selection of the greatest residual (`AllFundsRequest.select`); more inputs with the same sources do not lower the residual (`AllFundsRequest.residualOf_candidateOf_le`), and one more input at least gives a greater one (`AllFundsRequest.residualOf_candidateOf_lt_addOne`, `AllFundsRequest.residualOf_candidateOf_lt`); the error of a selection (`AllFundsRequest.exists_of_select_eq_error`) and its value without an error (`AllFundsRequest.exists_of_select_eq_ok`, `AllFundsRequest.select_eq_none_iff`, `AllFundsRequest.select_eq_some`); the selection ends without an error and keeps no choice exactly when no choice is within the limits (`AllFundsRequest.select_eq_none_iff_forall_not_choiceWithinLimits`); and the kept choice has the greatest residual of all choices with at least one input within the limits (`AllFundsRequest.select_greatest`). |
| `InputSelection/AllFundsFirstGreatest.lean` | What the selection of an all-funds request keeps: the first choice within the limits with the greatest residual in the order of the choices (`AllFundsRequest.IsFirstGreatest`), which at most one choice is (`AllFundsRequest.IsFirstGreatest.unique`). The taken choices are in the order (`AllFundsRequest.pairwise_takenChoices`), and every choice with the greatest residual is a taken one (`AllFundsRequest.ChoiceWithinLimits.mem_takenChoices`). A selection that ends without an error keeps a choice exactly when it is the first one with the greatest residual (`AllFundsRequest.isFirstGreatest_of_select_eq_some`, `AllFundsRequest.kept_eq_some_iff_isFirstGreatest`). The case without a kept choice is in the module `AllFundsSelection`. |
| `InputSelection/AllFundsView.lean` | The lists of an all-funds request that agree with the view: a selection of eligible inputs of the view in the named input classes (`AllFundsRequest.EligibleSelection`, `AllFundsRequest.EligibleSelection.mem_classes`), the lists as first inputs of the view (`AllFundsRequest.eligibleByValue_eq`, `AllFundsRequest.eligibleOutputsIn_eq`), the first inputs of a list have the greatest value (`AllFundsRequest.EligibleSelection.le_first`), and, for a valid size estimate that covers the transparent inputs and source classes with a positive input size, spend counts within the limits are at most the caps (`AllFundsRequest.counts_le_caps`), and the residual of a selection within the limits is at most that of the choice with its counts (`AllFundsRequest.EligibleSelection.residualOf_le`). |
| `InputSelection/AllFundsRange.lean` | The test of the range of an all-funds request over the totals of all named input classes (`AllFundsRequest.eligibleTotal?`, `AllFundsRequest.rangeTotal?`, `AllFundsRequest.passesRange`, `AllFundsRequest.passesRange_eq_true_iff`), and the input totals of every choice within the range after it, for lists that agree with the view (`AllFundsRequest.eq_of_eligibleTotal?`, `AllFundsRequest.sum_values_le`, `AllFundsRequest.sumClasses_candidateOf_le_maxMoney`). |
| `InputSelection/AllFundsProposal.lean` | The first inputs of the lists for a choice of counts (`AllFundsRequest.firstNotes`, `AllFundsRequest.firstOutputs`) and the proposal that spends them (`AllFundsRequest.proposalOf`), whose candidate is that of the choice (`AllFundsRequest.ofNotes_first_eq_candidateOf`, `AllFundsRequest.candidate_proposalOf`); and the functions from the kept choice and from the lists to the proposal (`AllFundsRequest.finish`, `AllFundsRequest.greatestProposal`). |
| `InputSelection/AllFundsGreatest.lean` | The claim of the greatest residual: the kept choice against every non-empty selection of eligible inputs of the view within the limits (`AllFundsRequest.le_residual_of_select`), the inputs of the proposal as such a selection (`AllFundsRequest.eligibleSelection_first`), the assumptions of the theorems on the proposal, among them the preconditions of the request (`AllFundsRequest.Assumptions`), and the facts of the proposal (`AllFundsRequest.IsAnswer`, `AllFundsRequest.IsGreatest`, `AllFundsRequest.greatestProposal_isGreatest`), also from any priced choice within the limits (`AllFundsRequest.exists_finish_eq_of_price`, `AllFundsRequest.isAnswer_of_finish`, `AllFundsRequest.price_of_select_eq_some`, `AllFundsRequest.exists_finish_eq`, `AllFundsRequest.sourcesUsable_of_mem_classes`); no admissible selection with at least one input when the function returns `none` (`AllFundsRequest.not_admissibleAt_of_greatestProposal_eq_none`); and the fee rule as the only source of an error (`AllFundsRequest.eq_feeUnavailable_of_greatestProposal_eq_error`). |
| `InputSelection/AllFundsNumbers.lean` | The number of eligible inputs of each named input class of an all-funds request (`AllFundsRequest.eligibleCounts`, `AllFundsRequest.mem_classes_of_eligibleCounts_pos`), which for lists that agree with the view is the number in the view (`AllFundsRequest.eligibleCounts_notes`, `AllFundsRequest.length_orderWhere_eq_eligibleCounts`, `AllFundsRequest.eligibleCounts_transparent`, `AllFundsRequest.EligibleSelection.eligibleCounts_pos`); and, for such lists and the conditions of `AllFundsRequest.Assumptions` on the size estimate and the input sizes, the lists have enough inputs for every choice of eligible inputs within the limits (`AllFundsRequest.le_lengths_of_withinLimits`). |
| `InputSelection/EverythingReports.lean` | The reports of storage for a request for everything (`EverythingReports`): the numbers of the inputs that qualify in no lock class of the policy and, for a request that names all receivers of the account, of outputs at ephemeral receivers (`UnqualifiedInputs`), of the outputs of a class that the transaction excludes (`ExcludedOutputs`), and of the notes of a permitted value pool that is not usable; the classes of a report with an input worth more than the floor of the class (`reportedClasses`); and the numbers that a report has for given values (`UnqualifiedInputs.ofValues`, `UnqualifiedInputs.lt_greatest_ofValues_iff`, `ExcludedOutputs.ofValues`, `ExcludedOutputs.count_ofValues_pos_iff`). |
| `InputSelection/AllFundsReasons.lean` | The reasons for which an all-funds request has no proposal (`AllFundsReason`), the missing value of a priced choice (`AllFundsRequest.valueReason?`), and the outcome for a priced choice, which the functions for an all-funds request share (`AllFundsRequest.choiceOutcome`, `AllFundsRequest.choiceOutcome_cases`). |
| `InputSelection/AllFundsMaxSpendable.lean` | The function for an all-funds request that asks for the inputs that one transaction can spend (`AllFundsRequest.maxSpendable`) and the reason when the wallet takes no choice (`AllFundsRequest.noChoiceReason?`, `AllFundsRequest.firstOneInputClass?`, `AllFundsRequest.of_firstOneInputClass?_eq_some`, `AllFundsRequest.firstOneInputClass?_eq_none_iff`). Under the assumptions of `AllFundsRequest.Assumptions`, when the wallet takes no choice, no choice of eligible inputs with at least one input is within the limits and there is a reason (`AllFundsRequest.withinLimits_eq_false_of_select_eq_none`, `AllFundsRequest.single_le_eligibleCounts`, `AllFundsRequest.exists_noChoiceReason?_eq_some`, `AllFundsRequest.of_noChoiceReason?_eq_some`). The outcomes of the function (`AllFundsRequest.maxSpendable_cases`, `AllFundsRequest.maxSpendable_eq_result_iff`, `AllFundsRequest.of_maxSpendable_eq_failure`, `AllFundsRequest.of_maxSpendable_eq_failure_of_ne`), and, under the same assumptions, what each reason states (`AllFundsRequest.of_maxSpendable_eq_noEligibleInput`, `AllFundsRequest.of_maxSpendable_eq_outsidePathBound`, `AllFundsRequest.of_maxSpendable_eq_limitExceeded`, `AllFundsRequest.of_maxSpendable_eq_valueMissing`); the reason that inputs do not qualify does not occur, for any request (`AllFundsRequest.maxSpendable_ne_inputsDoNotQualify`). |
| `InputSelection/AllFundsEverything.lean` | The function for a request for everything (`AllFundsRequest.everything`): the reported inputs worth more than the floor of their class (`AllFundsRequest.unqualifiedInputs`, `AllFundsRequest.ephemeralOutputs`, `AllFundsRequest.excludedClass`, `AllFundsRequest.excludedOutputs`), those in a value pool of the request that is not usable (`AllFundsRequest.requestPoolNotUsable`, `AllFundsRequest.notUsableNotes`, `AllFundsRequest.notUsableNotes_eq_nil_iff`), that there is none (`AllFundsRequest.EveryInputQualifies`), and the first reason that needs no fee (`AllFundsRequest.everythingReason?`). The outcome depends on the reports only through the four lists of the reason `inputsDoNotQualify`, each entry with its numbers (`AllFundsRequest.everything_congr_reports`). Under the assumptions of `AllFundsRequest.Assumptions` and within the limits, the lists hold every eligible input (`AllFundsRequest.eligibleByValue_eq_of_withinLimits`, `AllFundsRequest.eligibleOutputsIn_eq_of_withinLimits`, `AllFundsRequest.mem_first_of_withinLimits`), and the input totals are those of the wallet (`AllFundsRequest.totals_candidateOf_eligibleCounts`). |
| `InputSelection/AllFundsEverythingFacts.lean` | The outcomes of the function for a request for everything: what each reason states (`AllFundsRequest.EverythingStates`, `AllFundsRequest.everythingReason?_eq_none_iff`, `AllFundsRequest.everythingStates_of_everythingReason?_eq_some`) and, under the assumptions of `AllFundsRequest.Assumptions` as in the rest of the row, that the function returns a reason exactly then (`AllFundsRequest.everything_eq_failure_iff`); the price and the outcome of all eligible inputs (`AllFundsRequest.price_eligibleCounts`, `AllFundsRequest.everything_eq_choiceOutcome`); a proposal answers the request and spends every eligible input (`AllFundsRequest.everything_isAnswer`), and exists exactly when no report has an input worth more than the floor of its class, there is an eligible input, and the candidate of all eligible inputs is admissible (`AllFundsRequest.exists_everything_eq_result_iff`); and the three kinds of outcome (`AllFundsRequest.everything_cases`). |
| `InputSelection/AllFundsSplit.lean` | The split of the change of an all-funds request: the request with a split (`AllFundsRequest.splitRequest?`, `AllFundsRequest.of_splitRequest?_eq_some`), with the contexts and the preconditions of the request (`AllFundsRequest.contextWith_of_splitRequest?`, `AllFundsRequest.meetsPreconditions_of_splitRequest?`), at least its mode fee when the change mode of the request is not a split (`AllFundsRequest.modeFee_le_of_splitRequest?`) and the same sum of the residual and the mode fee (`AllFundsRequest.residualOf_add_modeFee_of_splitRequest?`); the unswept proposal (`AllFundsRequest.unswept`, `AllFundsRequest.modesBefore`, `AllFundsRequest.splitProposal?`, `AllFundsRequest.splitProposal?_eq_some_iff`), which has the first split that the wallet does not skip, and is the first proposal when the wallet skips every one (`AllFundsRequest.unswept_cases`), and which, for a request without a change output, is the first proposal (`AllFundsRequest.unswept_eq_self`); its facts (`AllFundsRequest.IsUnswept`, `AllFundsRequest.unswept_isUnswept`, `AllFundsRequest.IsUnswept.candidate_eq`, `AllFundsRequest.IsUnswept.residual_le`); the values of the outputs of a split (`AllFundsRequest.changeValues_of_split`); and what a list with splits gives (`AllFundsRequest.modesBefore_of_listWithSplits`). |
| `InputSelection/AllFundsFreeInputs.lean` | The free inputs of an all-funds request (`AllFundsRequest.withFreeInputs`), by the procedure of a payment with another test of a new candidate; the value pools that take part are named (`AllFundsRequest.namedPool_of_searchesFreeNotes`); the facts of the proposal with free inputs, among them that its inputs are distinct inputs of the view (`AllFundsRequest.IsFinal`, `AllFundsRequest.withFreeInputs_isFinal`); and a candidate with the mode fee of an admissible candidate, usable source value pools and input totals of at least the same sum never fails by its value (`AllFundsRequest.deliver?_isSome_iff_of_modeFee_eq`), as every new candidate of a step (`AllFundsRequest.deliver?_isSome_iff_of_step`). |
| `InputSelection/AllFundsFinal.lean` | The final proposal of an all-funds request, after the choice of a split and the step with free inputs (`AllFundsRequest.finalProposal`), and the two functions for a whole request (`AllFundsRequest.maxSpendableFinal`, `AllFundsRequest.everythingFinal`) with the final proposal in the place of the first proposal, and with the same failures and errors; the facts of the final proposal (`AllFundsRequest.finalProposal_isFinal`), whose first inputs are those of the first proposal (`AllFundsRequest.IsUnswept.extends_first`, `AllFundsRequest.IsUnswept.freeValue_eq`), and which spends from the addresses of the first proposal (`AllFundsRequest.IsUnswept.sameAddresses`); and the facts for each of the two functions, with the greatest residual of the first proposal (`AllFundsRequest.maxSpendableFinal_isFinal`) and with every eligible input (`AllFundsRequest.everythingFinal_isFinal`). |
| `InputSelection/EphemeralRequest.lean` | Two requests that name an ephemeral receiver and differ in the permitted value pools alone, with the same other arguments, such as the lists, the change strategy, the reports of storage and the sweep plan. For a payment, they have the same parameters of the call to storage, the same error of the first check that fails, and the same outcomes of the functions for a request, its report and its proposal, with a change strategy and without one (`SearchContext.functions_withPermitted`). For an all-funds request, they have the same parameters of the call, the same outcomes of the two functions for the first proposal, the same proposal with free inputs and the same balance of a candidate (`AllFundsRequest.functions_withPermitted`), the same final proposal (`AllFundsRequest.finalProposal_withPermitted`) and the same outcomes of the two functions for a whole request (`AllFundsRequest.finalFunctions_withPermitted`). The proposal with a split is the same too, and the request beside it has the other permitted value pools (`AllFundsRequest.splitProposal?_withPermitted`). This is so for the unswept proposal and its request too (`AllFundsRequest.unswept_withPermitted`). A proposal has no note of a value pool that is no value pool of the request: for a payment, when the lists agree with the view (`SearchContext.proposeRequest_notes_eq_nil`), and for an all-funds request, under the assumptions of `AllFundsRequest.Assumptions` (`AllFundsRequest.maxSpendableFinal_notes_eq_nil`, `AllFundsRequest.everythingFinal_notes_eq_nil`). Two lemmas are about one step: the step with further inputs, for a value pool that is no source value pool of the attempt and of which the result has no note (`SearchContext.addFurtherInputs_notes_eq_nil`), and the final proposal, for a first proposal that answers the request, under the same assumptions (`AllFundsRequest.finalProposal_notes_eq_nil`). For a request for everything that names an ephemeral receiver, no reported note of a value pool that is not usable is a cause of a failure (`AllFundsRequest.notUsableNotes_of_ephemeral`). |
| `InputSelection/AllFundsWork.lean` | The work limit of an all-funds request: the work of the selection (`AllFundsRequest.selectionWork`), the error for a limit (`AllFundsRequest.workError?`, `AllFundsRequest.workError?_eq_none_iff`, `AllFundsRequest.of_workError?_eq_some`), and the outcome of a function with the limit (`AllFundsRequest.withWorkLimit`). The outcome is the same when the work is at most the limit (`AllFundsRequest.withWorkLimit_of_le`) and the error otherwise (`AllFundsRequest.withWorkLimit_of_lt`, `AllFundsRequest.withWorkLimit_of_lt_length`), for lists that pass the test of the range; an outcome with the limit that is `.ok` is the outcome without it (`AllFundsRequest.withWorkLimit_eq_ok_iff`); the limit and a function on the proposal (`AllFundsRequest.mapResultOk_withWorkLimit`); and the outcomes for the inputs that one transaction can spend (`AllFundsRequest.withWorkLimit_maxSpendable_cases`). The useful lengths (`AllFundsRequest.ChoiceWithinLimits.le_usefulLength`), and the work as a bound on the number of the sets and of the taken choices (`AllFundsRequest.length_sourceSets_le_selectionWork`, `AllFundsRequest.length_takenChoices_le_selectionWork`), when all inputs fit (`AllFundsRequest.selectionWork_eq_length_of_withinLimits`), and when it is 0 (`AllFundsRequest.selectionWork_eq_zero_iff`). |
| `InputSelection/Examples/Fixtures.lean` | The values that several example modules use: the closure states under the consensus rules from NU5 until NU6.3, from NU6.3 and from NU8, and with Sapling in the second stage of closure; payouts, among them payouts without a payment (`noPayouts`), settings of rule V1 and sets of value pools; change modes; spend counts and candidates; the contexts `nu8Context`, `nu8MemoContext`, which is `nu8Context` with a change memo, `orchardChangeContext` and `fee5000Context`; the styles of the bundles from NU5 until NU6.3 and from NU6.3 (`stylesUntilNU6_3`, `stylesFromNU6_3`), a partial size estimate after the formula of the wallet with the transparent input bytes, and the layout contexts `partialContext` and `nu8Layout`; the default limits (`defaultLimits`); amounts (`zat`); inputs of `balanceInMode` (`oneNoteInputs`); the two properties of the partial size estimate (`partialContext_validEstimate`); notes (`note`); a ZIP 317 rule with the marginal fee `MAX_MONEY / 3` (`thirdRule`); the fixed rule with the fee 10,000 (`fixedRule`); a fixed context of a search with the closure states from NU6.3 that lists one change output in Sapling and then one in Ironwood (`evalSearch`); an attempt with the source value pool Ironwood (`ironwoodAttempt`); the lock classes of attempts (`unlockedAlone`, `unlockedFirst`, `lockedAlone`, `lockedFirst`); a note list with an empty remainder (`listWith`); written-out note lists with unlocked notes alone, empty for the admitted-locked lock class alone (`unlockedLists`); the notes of each value pool (`notesOf`); a fixed context of the function for a request (`requestSearch`); two attempts of it (`payIronwood`, `generalSapling`); and a fixed context of the function for a request with the ZIP 317 rule whose change strategy lists change in Sapling for every set of source value pools with Sapling (`paySearch` with its guarantees). |
| `InputSelection/Examples/PoolSetFixtures.lean` | The sets of all value pools but one that several example modules use (`notIronwood`, `notOrchard`). |
| `InputSelection/Examples/BoundaryFixtures.lean` | The values at the boundary of the range of the mode fee that the modules `FeeErrorCases` and `ReportCases` use: an attempt of the function for a request in Sapling with both lock classes (`generalSaplingBoth`), two fixed contexts of the function for a request whose mode fee lies at the boundary of the range (`errorMemoSearch` with a change memo, and `stepSearch` without one), and note lists with one Sapling note of `4 * (MAX_MONEY / 5) + 1` (`boundarySaplingLists`). |
| `InputSelection/Examples/SettingsFixtures.lean` | The settings of rule V1 with the dust action, the policy dust threshold and the cap as arguments, without a change memo (`settingsWith`). |
| `InputSelection/Examples/SplitFixtures.lean` | The splits that several example modules use: change outputs and change modes with two or more change outputs (`splitOutputs`, `splitOf`), and a full request whose unswept proposal has a split in Orchard, with the closure states from NU8 (`closedSourcesSearch` with its guarantees, `seventyThirtyLists`, `saplingOrchardAttempt`, `orchardSplitEleven`). |
| `InputSelection/Examples/Amounts.lean` | Examples of `Zatoshis` at the boundary of the range. |
| `InputSelection/Examples/ClosureStates.lean` | The order between the closure states under the consensus rules from NU5 until NU6.3, from NU6.3 and from NU8, and examples of the rules of the first stage of closure, of the second stage of closure and of the state "not active". |
| `InputSelection/Examples/RuleV2Cases.lean` | Examples of transactions for which rule V2 holds or does not hold. |
| `InputSelection/Examples/RuleV1Cases.lean` | Results of rule V1 for one change output under each dust action, with and without a change memo, the change thresholds, results for splits, and an example of rule V1 after rule V2. |
| `InputSelection/Examples/AdmissibleCases.lean` | Candidates on both sides of rules V3, V0, V2 and V1, admissible and sufficient candidates, and a context with change only in a value pool in the first stage of closure. |
| `InputSelection/Examples/GuaranteeCases.lean` | Contexts that each break one guarantee of a context of the rules, with a payment in the second and in the first stage of closure; a context with a payment of the value zero in the first stage of closure, in which a candidate is admissible (`brokenZeroFirstStagePayment`). |
| `InputSelection/Examples/BalanceCases.lean` | Calls of `balanceInMode` that return each error, calls in which two tests fail, the amounts that the errors carry at the boundary of the range, the value pool of the error `closedPoolDeposit`, also with a greater input total of that value pool, and results for one change output under each dust action, two of them with a change memo, for a split and with a ZIP 233 amount. |
| `InputSelection/Examples/ClosedPoolCases.lean` | Closed value pools that hold no payment: the payments and the outputs in a closed value pool, rule V2 at a value pool to which the change does not go and for change in an open value pool, rule V2 for change in a value pool in the first stage of closure, the value pool of the error `closedPoolDeposit`, and a request with its change in a source value pool in the first stage of closure, with a result and with the report "closed value pool" for one more zatoshi in the other source value pool; the theorems about the report and about a result for lists that agree with a view (`saplingIronwoodView`); and the attempt in the value pool of the payments, with its shielded change in that value pool, or in another one when the account cannot receive change there, and with rule V2 for every candidate with the source value pool of the attempt that passes rule V3 (`paymentPoolSearch`, `saplingChangeSearch` and `transparentOnlySearch`, each with its guarantees). |
| `InputSelection/Examples/LayoutCases.lean` | The styles of the bundles from NU5 until NU6.3 and from NU6.3, the layout of bundles of each style, the layout of a transaction that crosses value pools, the change of the logical actions with one more spend, payments in a bundle with separate actions, layouts that break one limit each and a layout within all limits, with the byte budget respected, the first limit that a layout breaks, a split that breaks the Sapling limit, the caps with the default limits, and the empty bundle of a value pool that is not active. |
| `InputSelection/Examples/BaseListCases.lean` | The change mode of a successor; the list with given change modes with one change output, after a change mode without a change output and alone, also for no change mode with a change output; lists with and without a change mode with a change output; and the theorems about these lists instantiated. |
| `InputSelection/Examples/ChangeStrategyFixtures.lean` | Change strategies with a P2PKH change output and a post-quantum change output (`strategyWith`), source summaries (`withoutNotes`, `coinbaseWith`), and the empty set of value pools (`noPools`). |
| `InputSelection/Examples/ChangeStrategyCases.lean` | The value pools of the shielded change for both kinds of attempt, and without a source value pool, with an open and a closed fallback value pool; the list of change modes in each case without a change memo, with the lists that are a change mode without a change output alone; the list with a change memo in each case, also without a change mode; the lists for a value pool in the first stage of closure; the post-quantum change output, also for an account that has none; the theorem of each case instantiated; and the lists of a change strategy with another dust action. |
| `InputSelection/Examples/ChangeStrategyFactCases.lean` | The theorems about the list of a change strategy instantiated; the closure states from NU8 with a transaction that spends no note, for which the list has at most one shielded change mode; and requests with the lists of a change strategy: the guarantees (`requestSearch_withStrategy_guarantees`), rule V3 for two candidates without notes that differ in the coinbase status of their input (`transparentSearch`), no P2PKH change output for a post-quantum input with any change strategy, a result for each policy, a request of an account without a shielded receiver, which has a result with transparent change unless the policy is `shieldChange`, and a request with a change memo that fails the check of the change modes. |
| `InputSelection/Examples/SourceSummaryCases.lean` | Input classes with coinbase outputs and with post-quantum outputs; the source summaries of a candidate of notes, of the candidate of a list of notes for each value pool, and of candidates with one Ironwood note and one transparent input (`noteAndInput`); candidates with the same source classes; and a context whose list depends on the coinbase outputs (`coinbaseContext`), in which two candidates have the same source value pools and differ in rule V3, with rule V3 as a function of the source summary. |
| `InputSelection/Examples/TransparentFixtures.lean` | Transparent input classes (`p2pkh`, `p2pkhCoinbase`, `otherLegacy`, `otherCoinbase`, `pqSingle`), transparent change outputs (`p2pkhChange`, `p2shChange`, `pqChange`) and a change mode with one (`p2pkhMode`), the input sizes of transaction versions 6 and 7 (`v6InputSize`, `v7InputSize`) with layout contexts (`v6Layout`, `v7Layout`), transparent parts written out (`legacyAndPq`) and the layout with no shielded bundle (`transparentOnly`), the standard rules with the marginal fee 1,000 from NU8 and before (`fromNU8Rule`, `beforeNU8Rule`), a rule with 17 output bytes for one logical action (`outputRule17`), spend counts with transparent inputs (`transparentCounts`, `countsAt`), the candidate with one transparent input (`oneInput`), a spendable transparent output (`output`), at one address for each kind and size slot unless an example gives another number, payouts with two transparent payments of 25,000 (`twoTransparentPayments`), the P2PKH classes as the classes with a known input size (`p2pkhSizeKnown`), and the transparent sources with given permitted classes and one receiver that is not ephemeral (`classSources`). |
| `InputSelection/Examples/SpendableOutputCases.lean` | A function on the input classes from one function on the value pools and one on the transparent input classes (`twoAndThree`), with its comparison and its sum; and the numbers and the total values of the outputs of a list with two P2PKH outputs and one post-quantum output (`threeOutputs`). |
| `InputSelection/Examples/TransparentFeeCases.lean` | The input actions of six transparent parts from NU8 and before NU8, the output actions as the greater number, one, two and three P2PKH inputs with the grace actions hiding a rise and the floor attained at a count that is not a multiple of the divisor, the projection of the layout onto the transparent input classes, the first input of a transparent input class, one more input of a class of notes and of a transparent class, the surplus after the first input of a transparent class, the floors of the classes with the floor of a legacy class for every positive weight (`legacy_transparentInputFloor`), a bound of the floor from a bound of the mode fee, and the attainment of the floor. |
| `InputSelection/Examples/ThresholdCases.lean` | The relay dust thresholds of a P2PKH, a P2SH and a post-quantum change output, the input class of an input that spends a change output, one threshold of the caller for every change output, the default thresholds under the ZIP 317 rules from NU8 and before and under a fixed rule, one default threshold for an input size and rates that no one transaction has, and payments with a fixed fee under each dust action (`payUnder`): a surplus of 500 with the default thresholds and with the threshold 1,000 of the caller (`defaultPolicy`, `payFromNote`), and a surplus below and at the relay dust threshold of P2PKH change with the default thresholds (`payFromOutput`). |
| `InputSelection/Examples/TransparentChangeCases.lean` | One P2PKH change output: rule V1 for the surplus 0, below, at and above the relay dust threshold, and at the policy dust threshold, for each dust action; a surplus above the cap; a change threshold above `MAX_MONEY`; the layout and the mode fee with the change output counted (`twoPaymentsContext`); rule V3 for another change output; transparent change as a lower-bound mode; and calls of `balanceInMode`. |
| `InputSelection/Examples/TransparentRequestCases.lean` | A fixed context with one P2PKH change output alone as its list of change modes, written by hand, with its guarantees (`transparentChangeSearch`): a result with a transparent change output, reports "change would be dust" below the relay dust threshold and between it and the policy dust threshold with the outcome under `allowDustChange`, a report without a change threshold, the theorems on reports and proposals instantiated, the same change mode alone in the list of the attempt in the value pool of the payments, when the account can receive change in no value pool; and the condition of a sweep on the transparent part, for two lists that a change strategy does not give (`twoSizeSearch`, `mixedSearch`). |
| `InputSelection/Examples/NoChangeFixtures.lean` | Change modes without a change output (`noChangeThenP2pkh`, `noChangeThenIronwood`, `noChangeLast`); fixed contexts with two transparent payments of 25,000 (`noChangeSearchWith`, `noChangeSearch` with its guarantees); lists of two Ironwood notes (`twoIronwood`); the default limits with a limit of 1 on the Sapling bundle (`saplingLimitOne`); and whether a search has no result, with the surpluses of its two records (`recordsOf`). |
| `InputSelection/Examples/NoChangeCases.lean` | A candidate with one P2PKH input, for a list with a change mode without a change output and one P2PKH change output: the evaluation with its records for each dust action (`evaluationOf`), and the report with these records (`reportOf`); a shielded successor for which the wallet admits the surplus in neither change mode, and one with the surplus above the cap; a later change mode with a lower mode fee than the successor; a list with a split between a change mode without a change output and its successor; a change mode without a change output as the only change mode; an auxiliary fee that is not available (`unavailableSearch`); the successors of a list; rule V3, sufficiency and lower-bound modes; and the theorems of `NoChangeFacts`, `ListWithSplits.successor_mem` and the mode fee of a successor instantiated (`contextOf`). The lists of change modes are for tests of the general functions. |
| `InputSelection/Examples/SuccessorTableCases.lean` | A change mode without a change output and its successor with one shielded change output, without a change memo: the result of rule V1 for the first of them that admits its surplus as a table (`tableResult`), checked over a range of surpluses and policy dust thresholds under each dust action, for two differences of the mode fees; and a request that the wallet refuses under every dust action, because the change output would hold exactly 0 and the surplus without it is above the cap (`highFeePayment`), with its report also for a limit that the change output breaks. |
| `InputSelection/Examples/NoChangeRequestCases.lean` | Requests with Ironwood notes, for a list with a change mode without a change output and one P2PKH change output: an exact payment, the reason "the surplus has no destination", a surplus that goes to the fee, the order of the two records (`recordsOf` of the module `NoChangeFixtures`), a record before a result, a change mode without a change output as the only change mode, a search that goes on after an auxiliary fee that is not available, with a result and with a report, a dust note that is no free input, a sweep for an unswept proposal without a change output (`shieldedSearch`), the reason "insufficient funds", and the theorems on the report and the proposal instantiated, one of them on the lists of a view (`dustView`, `dustViewLists`). The lists of change modes are for tests of the general functions. |
| `InputSelection/Examples/BudgetCases.lean` | The byte budget 300 with legacy classes of 100 and 150 bytes (`smallInputSize`, `smallLayout`, `budget300`): the caps 3 and 2, three inputs of 100 bytes within the limits, and two of 100 bytes with one of 150 bytes breaking the byte budget first; the cap 1,324 of a P2PKH input of version 7 under the default limits; a layout context with fixed other bytes (`otherBytes`) for the three cases of the size bound alone, the byte budget alone and both, with the size bound first; a cap that is not reached; the size estimate of `v7Layout` covers the transparent inputs (`v7Layout_coversTransparentInputs`), with the cap as an upper bound and a cap of 0; one more input of a transparent input class; the transparent input bytes as the spend counts grow, in two change modes; a candidate of notes with a transparent payment within the byte budget (`transparentPayContext`); and the report "limit exceeded", whose limit is never the byte budget. |
| `InputSelection/Examples/FeeCases.lean` | The fees of the ZIP 317 rule with the marginal fees 5,000 and 1,000 and of a fixed rule, the minimum fee and the cap `maxSurplusToFee`, the cap of the standard rule against the cap of a fixed rule, a transparent part with three outputs, a transparent payment with the ephemeral output of ZIP 320 from the payouts to the fee (`zip320Context`), the mode fee for Ironwood spends with one and with two change outputs, the first spend of an empty bundle next to one more spend in a source value pool, a rule with more grace actions than the padding of a bundle, the checked mode fee at the boundary of the range with `balanceInModeUnder`, an admissible candidate with `balanceInModeUnder`, and one more note in a source value pool. |
| `InputSelection/Examples/PaddingFixtures.lean` | The values that the example modules of the paddings use: paddings with a given minimum (`minimumOf`, `requiredOf`), the numbers of a bundle layout (`numbers`), and a layout context with the minimum 4 for Ironwood (`ironwoodFourLayout`). |
| `InputSelection/Examples/PaddingCases.lean` | The layout of an action bundle for the default padding and for the minimums 1, 4 and 0, an empty bundle that the padding requires with the fee and the ZIP 218 numbers of a transaction that has it, the logical actions that the first spend adds for each padding, an action bundle in the second stage of closure with another padding, the cap of Ironwood under two paddings with a candidate at the cap, counterexamples for theorems whose hypothesis on the padding is left out, the grace theorem with the minimum 0 and 1 grace action, and the first spend of a required bundle under every fee rule. |
| `InputSelection/Examples/PaddingSearchCases.lean` | A search of a request (`zip317Search`, `paddedSearch`) whose result differs under the minimum 4 for Ironwood, and a request (`requiredNotActiveSearch`) whose layout would have a bundle of dummy actions in Ironwood, which is not active, and which fails the check of the required bundles. |
| `InputSelection/Examples/RequestCheckCases.lean` | The check of the required bundles: two value pools that fail it, with the first in the pool order in the error (`twoFailSearch`); the order of the check after the check of the payments and before the check of the change modes; a padding that requires the Sapling bundle, which passes the check; the value pool that the errors of a payment in a closed value pool and in a value pool that is not usable hold (`paymentsIn`); the error of one check and of the first check that fails; the checks for every dust action; a required bundle in a usable value pool that the transaction does not otherwise use, whose result has the bundle in its fee and its layout (`orchardRequiredSearch`); and, for the lists of a view (`ironwoodView`), no bundle in the layout of a result in a value pool that is not usable (`SearchContext.runRequest_result_noBundle_of_notUsable`). |
| `InputSelection/Examples/LowerBoundCases.lean` | Candidates with more value under the ZIP 317 rule with the closure states from NU8, form 2 with more value in the only source value pool and form 3 with more value in another source value pool, form 2 for one note with the input totals 0 outside the notes of its value pool, one counterexample for each hypothesis of `sufficient_of_totals_le`, among them more value in a transparent input class, one more note in a source value pool under the ZIP 317 rule and under a fixed rule, also a note worth exactly the floor, one counterexample each for the fee rule and for the range in `sufficient_of_addNote`, one more note in a mode that is not a lower-bound mode, and an admissible candidate that is not admissible with more value. |
| `InputSelection/Examples/NoteCases.lean` | Eligible notes in Sapling and Ironwood with notes of equal value (`twoPoolNotes`), these notes in the order in which storage lists the notes of one lock class most valuable first (`twoPoolByValue`), a test by `#guard` that `EligibleNotes.byValue` returns that order, three selections with the same spend counts and their candidates, a selection with the same notes in another order, two arrangements ordered most valuable first that differ in the order of notes of equal value, a sufficient selection and the candidate of the most valuable notes with the same spend counts, the test of a search and a spend count for which its converse direction fails without the bound on the spend counts, a selection with no note in a source value pool of the attempt, a spend count greater than the number of eligible notes, the all-notes candidate, and one counterexample each for a change mode that is not a lower-bound mode, for an admissible selection that is not sufficient, and for eligible notes worth more than `MAX_MONEY` in all. |
| `InputSelection/Examples/SelectionCases.lean` | An attempt with the source value pool Ironwood, two eligible notes and two P2PKH outputs that every candidate of the attempt spends (`notesAndOutputs`): the candidate of a selection, the sum of its input totals, the candidate with one more note, the input totals of two selections in a transparent input class, the most valuable note, and the bound `MAX_MONEY` on the total value for the two notes with one output worth `MAX_MONEY` in place of the two outputs, and for the two notes alone. |
| `InputSelection/Examples/NoteListFixtures.lean` | The spendable notes of one value pool in both lock classes with notes of equal value, a note worth exactly the floor, a note worth 0 and notes worth less than the floor (`view`), for the modules `NoteListCases` and `BothClassAnswerCases`. |
| `InputSelection/Examples/NoteListCases.lean` | The examples with the spendable notes `view` of the module `NoteListFixtures`: the sorted qualifying set of each order, proved by the uniqueness of a list in an order and tested once by `#guard`; a list ordered most valuable first that is not in the order `mostValuableFirst`; a query with `maxValue`; a result shorter than `maxNotes`; the two queries of a search with a cap below, equal to and above the number of eligible notes, and the dust notes in their results; a remainder without a total value, because its notes are worth more than `MAX_MONEY`, and a remainder with a total value whose sum with the value of the result exceeds `MAX_MONEY`, with the checked totals of these two note lists; a query with the bound `maxNotes` equal to 0; an oldest-first query without the bound of the floor, whose result holds dust notes in place of eligible notes; two queries that differ only in the order; two queries of a search whose remainders have no common note; two lock classes for which the two queries of a search have the same qualifying set; queries for disjoint lock classes; the spendable notes without given positions and without the positions of a result; a call with a repeated query; the same notes in another order; and eligible notes of an attempt from the eligible notes of a lock class. |
| `InputSelection/Examples/BothClassAnswerCases.lean` | The examples of queries for both lock classes with the spendable notes `view` of the module `NoteListFixtures`: the answer by value with a bound that cuts notes of both lock classes, with its remainder, against the function `NoteList.mergeLockClasses` of the answers for each lock class by `#guard`, the bound 1, the order by age with the admitted-locked lock class first, the order least valuable first, the list for the preferred lock class alone that the list for both lock classes does not determine, a remainder whose total value is absent for both lock classes although it is present for each, a remainder for both lock classes whose total value is absent although the total values of the remainders for each lock class add to exactly `MAX_MONEY`, because the note that the bound cuts off enters it, and the qualifying set of a query for one lock class as part of that for both. |
| `InputSelection/Examples/AttemptListFixtures.lean` | A view with Sapling and Ironwood in both lock classes, with two notes of equal value in the two lock classes of Ironwood, and two dust notes: one worth exactly the floor and one worth 500 (`view`), its source value pools Sapling and Ironwood (`saplingAndIronwood`), the parameters of a search (`params`), and the eligible notes of an attempt with both lock classes (`attempt4`), for the modules `AttemptListCases`, `RangeTestCases`, `OutputListCases` and `OutputViewCases`. |
| `InputSelection/Examples/AttemptListCases.lean` | The examples with the view `view` of the module `AttemptListFixtures`: the lock classes of the attempts of the policies; the eligible notes of attempts under each choice of the preferred lock class; the lists by value with the caps 3, 4, 6 and 8 and the lists by age with the caps 3 and 4, with the unlocked lock class first, and the list by value with the cap 3 and the list by age with the cap 4 also with the admitted-locked lock class first, with the ordered lists proved by the uniqueness of the order of the eligible notes of an attempt, and of the two notes worth 5,000 the note of the preferred lock class first, also the admitted-locked note at the position 5 before the unlocked note at the position 0; an attempt with one lock class; the most-valuable list with its dust notes and its eligible notes; a family from the lists whose least sufficient count, computed from the lists alone, is the least sufficient count of the family of all eligible notes by value; the note lists of the attempt with both lock classes as the notes of `NoteList.mergeLockClasses` of the answers for each lock class; and runs by `#guard` of the functions of the wallet on the lists. |
| `InputSelection/Examples/OutputSetFixtures.lean` | Input sizes of 150 and 200 bytes for the two legacy size slots (`sizes150And200`), three outputs of these classes (`threeOutputs`), fixed contexts with given source classes and a byte budget (`outputSearch`), lists of a search with outputs written out (`outputLists`), and the outpoints of a list of sets (`outpointsOf`). |
| `InputSelection/Examples/OutputPaymentFixtures.lean` | Payouts with one payment (`ironwoodPayoutOf`, `transparentPayoutOf`), a view with the notes of one value pool and transparent outputs (`viewWith`), a layout context whose size estimate counts the transparent outputs (`outputBytesLayout`), the fixed context of a payment with transparent sources (`outputPayment`, `withSizes`, `withoutShieldedReceiver`), one such context with the notes of a candidate (`outputPaymentSearch`, `ironwoodThirty`), change strategies (`toP2pkh`, `withoutTransparentChange`, `withP2pkhChangeAlone`, `withoutReceivers`), the lists and the value of a request for a view (`listsFor`, `proposalFor`), and a proposal with given inputs and change (`paymentProposal`). |
| `InputSelection/Examples/OutputSetCases.lean` | The sets from outputs of 150, 200 and 150 bytes with a byte budget of 300 and with other budgets; the order over classes with equal values and with equal sizes, also for two size slots with the same input size; the sets with post-quantum outputs; a class with the cap 0; and the theorems about the sets. |
| `InputSelection/Examples/OutputRoundCases.lean` | The rounds of a request with legacy and post-quantum sources for two groups (`fiveOutputLists`, `roundFacts`), also when no legacy output fits the byte budget; the last round of each group, also without an attempt; a request with a transparent source and without one, for the same lists; and the theorems about the rounds and the attempts. |
| `InputSelection/Examples/OutputPaymentCases.lean` | Payments with transparent inputs, each from a view: a legacy set alone, the first or the second (`twoOutputView`); the last legacy set with a note, also when notes alone would pay; a set with post-quantum outputs (`postQuantumView`); a set alone with a change memo and without one; a coinbase output with a transparent payment and without one (`coinbaseView`); a locked output and an unlocked note for two groups of lock classes (`lockedOutputView`); and a request without a result, although one output with the note would pay (`oneInputPayment`), without a change memo and with one; a payment from a transparent output and one from a note, with each policy for transparent change; and the policy `requireTransparentChange` with a change memo and with coinbase outputs, which the wallet does not spend: the error when they are the only permitted sources, and three requests that other inputs pay. |
| `InputSelection/Examples/ExactPaymentFixtures.lean` | The values that the examples of exact payments from notes use: the outcome of a request that spends one Ironwood note (`paid`), a payment with a fixed fee (`fixedFeePayment`), and two payments for which the mode fee is higher with a change output than without one (`twoPayments`), also with the change modes of a change strategy (`listedPayments`). |
| `InputSelection/Examples/ExactPaymentCases.lean` | Payments in Ironwood from Ironwood notes with the lists of a change strategy and without a change memo: a note that pays exactly, for every policy for transparent change and every dust action (`fixedFeePayment`), and the same request with a change memo; the first note alone when a further note is not necessary; an account that can receive no change, and one that can receive transparent change alone, with each policy for transparent change, also beside a transparent input; and a payment with a higher mode fee with a change output (`twoPayments`), for notes that pay exactly without a change output and with one, and for a small surplus above each, under each dust action; the notes that pay exactly with a change output, for a request with a change memo; and no change output worth 0 without a change memo. |
| `InputSelection/Examples/StrategyReportCases.lean` | Reports "the surplus has no destination" for a list of a change strategy without a change output: an account without a receiver for a change output, for every policy and dust action; an account with a receiver for Ironwood change alone, with each policy; and a coinbase output. Two requests whose attempts have lists with and without a change output, with the record from the attempt without one (`orchardChangeNotes`, `orchardAndIronwoodNote`) and from the attempt with one (`twoLockClasses`); and the theorems about the value in the report, instantiated. |
| `InputSelection/Examples/PaymentReportCases.lean` | Payments of notes in Ironwood with the lists of a change strategy and without a change memo, for which the mode fee is higher with a change output than without one: the outcome at each edge of the cases for one note, under each dust action, among them the reports "insufficient funds", "the surplus has no destination" and "change would be dust"; two candidates with the same spend counts, of which the one with less value is admissible in a listed change mode and the one with more value in none; and a dust note, which is no free input of a payment without a change output and is one of a payment with a change output. |
| `InputSelection/Examples/RecordLimitCases.lean` | The records of a search when a change output breaks a limit for a candidate, and the report. That evaluation gives no record of the surplus without a change output, and the wallet makes the all-notes calls only when it keeps no record of either kind. The examples: one payment with a limit that the change output breaks (`limitedPayments`), with inputs that pay for the change output and with inputs that do not, without a change memo and with one, and the same payment within the limits, which has the record; the record of an earlier candidate before a later candidate whose change output breaks a limit (`severalNotes`); two later change modes, of which one breaks a limit and the other fails by its value, also with a record of that other one (`twoLaterModes`); an all-notes call that ends the reporting with the error of the fee rule (`unavailableChangeFee`); and the theorem about the change modes after that of a record, for one request. |
| `InputSelection/Examples/OutputReportCases.lean` | Reports for requests with transparent inputs, each from a view: the five reasons with a set that is not empty (`payment`); a record of the first set of a group whose last set breaks a limit, of each kind, with the outcomes under the other dust actions and with another payment, also for a surplus below the relay dust threshold (`smallPaymentOf`, `smallPayment`, `recordView`, `withoutChange`); records of two sets, of one kind and of both; a short set with a note over the size bound with Ironwood change, and a closed value pool (`orchardChangePayment`, `orchardChangeView`), each without a change memo and with one; the account of `orchardChangePayment` with the lists of its attempts for the policy `transparentChangeAllowed`, and the outcomes with each policy for transparent change; a last set for which the list is a change mode without a change output alone (`noPostQuantumChange`, `noShieldedChange`), also with the post-quantum output in another group and with a record of the first set; a set without a listed change mode for a request with a change memo, and a class with the cap 0, each without an all-notes call; and two requests that have a result without their change memo. |
| `InputSelection/Examples/TransparentPotentialCases.lean` | A request whose only sources are transparent classes (`aloneSearch`): its potential attempts, the check of the change modes, and the required amount without a pair for the input sizes that the wallet knows; the potential attempts of a request with and without a source class; and the theorems about them. |
| `InputSelection/Examples/MemoErrorCases.lean` | Requests of an account without shielded change, with P2PKH outputs as the only sources (`memoSearch`), with and without a change memo: the error of the change memo, the error of an earlier check, the error of the change memo with the policy `requireTransparentChange` for an account that can receive change in every value pool, the error of the coinbase outputs before it when they are the only permitted sources, and the error of the change modes for a request without a source; the lists of change modes for the two orders of the change memo and the change strategy; and the theorems about these errors. |
| `InputSelection/Examples/OutputRangeCases.lean` | The test of the range for a note and transparent outputs that are worth more than `MAX_MONEY` together (`heavyView`, `twoOutputs`), and without a source class; and the bound for the last first set of a group. |
| `InputSelection/Examples/OutputViewCases.lean` | A view with transparent outputs in both lock classes (`outputView`): the order of the outputs of a class, the lists of a search with a cap, the total value of the eligible outputs, and lists that agree with the view, also for given lock classes alone; and the theorems about the sort of a list of outputs. |
| `InputSelection/Examples/OutputListCases.lean` | The view of the module `AttemptListFixtures`, and an attempt in which every candidate spends a P2PKH output and a post-quantum output (`twoOutputs`): the total value of its eligible notes and outputs, its all-notes candidate from the lists, the members of its families from the lists, and the least sufficient count of the family by value with the outputs and without them. |
| `InputSelection/Examples/RangeTestCases.lean` | The examples with the view `view` of the module `AttemptListFixtures`: the counts from the lists; the numbers of the all-notes candidate above the caps; note lists of the attempt that hold every eligible note when the count equals the cap; the test of the range passing, failing by the sum, failing by a remainder without a total value, and failing by the remainder of the list for both lock classes whose total value is absent although the totals for each lock class are present; lists that are not those of a view, for which the test for the lock classes of the policy alone passes and the test of the range fails, because the list for the preferred lock class alone has a remainder without a total value; lists that are not those of a view whose most-valuable lists the test of the range does not bound (`heavyMostValuableLists`); a value pool with the cap 0, whose notes do not enter the test of the range; one counterexample each for the hypotheses on the source value pools and on the lock classes of an attempt; and a value pool with eligible notes in the other lock class alone, whose note list of the attempt for the preferred lock class alone is empty. |
| `InputSelection/Examples/FamilyCases.lean` | The binary search on small ranges, for predicates kept upward, for a predicate that no count satisfies, for an empty range, for two predicates that are not kept upward, and for two predicates that agree on the range; the number of evaluations on a range of 300 counts; a family in the order of the positions and the family of the most valuable notes over the same eligible notes (`ageNotes`), the member with the count 0 and a member with a count above the length of the list, a family whose list holds the first notes of another list, and the least sufficient counts under a fixed fee; under a limit on the sum of the ZIP 218 numbers and under a size bound of the partial size estimate, a sufficient selection within the limits, the member with the least sufficient count of the family of the most valuable notes within the limits, and the member with the least sufficient count of the other family outside them, so that no member of that family is sufficient and within the limits; a range that excludes the witness; a family under the standard ZIP 317 rule in which one more note raises the mode fee; a family whose checked mode fee is absent at its only count; and a family in a change mode that is not a lower-bound mode, with a sufficient member, a member with a greater count that is not sufficient, and a binary search that returns no count. |
| `InputSelection/Examples/AttemptFixtures.lean` | The values that the example modules of the attempts use: fixed contexts with the closure states from NU8 (`nu8Search`) and from NU5 until NU6.3 (`untilNU6_3Search`), with their guarantees (`nu8Search_guarantees`, `untilNU6_3Search_guarantees`); note lists written out by their counts for each lock class, the list for both lock classes with the counts of both (`listsOf`); and the attempts of each kind (`paymentAttempt`, `generalAttempt`). |
| `InputSelection/Examples/AttemptCases.lean` | The caps and the value pools with queries when a value pool is not usable, not permitted, or has the cap 0; the attempts under each policy for locked notes with eligible notes in three value pools, and under some of the policies with eligible notes in one and in two value pools; payouts in one value pool, also a payment of the value zero and a ZIP 233 amount, and payouts with a transparent payment, also one of the value zero, with an ephemeral output, or with no payment; two attempts that differ only in their kind; a value pool that is a source value pool in the second group alone; and an attempt of the first group with the kind `general` before the attempt of the second group in the value pool of the payments. |
| `InputSelection/Examples/RoundFixtures.lean` | The fixed context `oneSearch` with the input sizes of version 7 (`sizedSearch`), P2PKH outputs (`p2pkhOutput`), a round with the unlocked class (`unlockedRound`), and Ironwood as the value pool of every group (`ironwoodPools`). |
| `InputSelection/Examples/RoundCases.lean` | The rounds of a request under two policies; the attempts of a round with a transparent output, with and without notes, and of a round without an output; the attempts of a list of rounds, each with the lock classes and the outputs of its round; and the order of the rounds and of their attempts. |
| `InputSelection/Examples/RequestSearchCases.lean` | The search over the attempts of rounds with transparent outputs that the examples write out: the record of an attempt with an output and a note; the records of an output alone, which stay before those of the attempts with notes of the same round, for the next group, and when a later round has another set, also when the change strategy lists no change mode for that round; the record of a request as that of the first attempt that sets one; and a result of an output alone. |
| `InputSelection/Examples/ReportAttemptCases.lean` | The attempts of the report, as attempts of the list, and the pairs of the all-notes calls of a request; and the candidate of an entry within the limits as a candidate that the wallet evaluated. |
| `InputSelection/Examples/AttemptViewCases.lean` | The attempt in the value pool of the payments when the account cannot receive change there, with the change modes of a general attempt; attempts that the wallet leaves out because the change strategy lists no change mode, while the other attempts of the group remain; a value pool with the cap 0; rule V3 for a change strategy that lists only a split; and the list of a view, by `SearchContext.mem_attempts_iff_of_agreesWith` and by `#guard`, with `SearchContext.totalValue_le_of_mem_attempts`. |
| `InputSelection/Examples/EvaluationCases.lean` | With the fixed context `evalSearch` and the attempt `ironwoodAttempt` of the module `Fixtures`, and a limit of 1 on the Sapling bundle (`saplingLimitOne` of the module `NoChangeFixtures`): evaluations in which the first listed change mode passes, the first fails the limit test or the balance test and the second passes, the first passes with a candidate that is admissible and not sufficient in it, no change mode passes with a record, a record is set and a later change mode passes, a given record is kept, and a given record of the other kind does not take the place of a record; under a fee rule with the marginal fee `MAX_MONEY / 3` (`thirdRule` of the module `Fixtures`, and `thirdSearch`), the comparison of an evaluation, in which a change mode with an unavailable fee fails the limit test and a later change mode passes, with a step for that change mode, which returns the error; an evaluation that ends with that error; an evaluation without an error in which a listed change mode within the limits has an unavailable fee (`thirdIronwoodFirst`); a check that `evalSearch` does not have the guarantees; the binary search with errors on small ranges (`stepFrom`, `stepWithError`); and the least count by value with errors of a family from written-out note lists (`threeIronwood`). |
| `InputSelection/Examples/OneSourceFixtures.lean` | A fixed context with the guarantees that lists one change output in Ironwood for the attempt in the value pool of the payments and one in Sapling and then one in Ironwood for every other attempt (`oneSearch`, `oneSearch_guarantees`), the same with a change memo (`oneMemoSearch`), the attempt of the kind `paymentPool` with the only source value pool Ironwood (`paymentIronwood`, from `ironwoodAttempt` of the module `Fixtures`), written-out note lists of Ironwood notes (`ironwoodLists`), and the notes of a candidate in Ironwood (`ironwoodOnly`). |
| `InputSelection/Examples/OneSourceCases.lean` | Searches in which the first candidate by age passes; in which no candidate by age passes and a candidate by value does, with a limit on the sum of the ZIP 218 numbers below the cap; under `accumulate` and `preferFewest` on the same notes, with an exact total, admissible and not sufficient, under `accumulate`; in which `preferFewest` does not take the fewest notes among admissible candidates (`fewestPair`); with no result and a record, and the same notes in both sequences, with a second evaluation of the same candidate that changes nothing and a run without the second occurrence; one run within one attempt that ends with an error of the fee rule at a candidate by age and has a result under `preferFewest`, in a fixed context with the guarantees (`quarterRule`, `quarterModes`, `quarterSearch`, `quarterSearch_guarantees`); with the cap binding, on lists with the remainders that a view gives (`capTwo`, `capped`); without the all-notes candidate below a limit on the sum (`globalThree`); for the two kinds of attempt with different results; with an exact total that is not the first notes of either order (`globalTwo`). |
| `InputSelection/Examples/OneSourceModeCases.lean` | Lower-bound modes for an attempt; a size estimate that falls when a spend is added (`bumpyEstimate`, `bumpyLayout`, `bumpyLayout_coversSpends`), under which the sequence ends before a sufficient candidate within the limits; and an empty selection that is sufficient and within the limits while the search has no result (`emptyMemoSearch`). |
| `InputSelection/Examples/SearchStepCases.lean` | The step of a binary search for a change mode without a change output and for one with a change output, on one Ironwood note for two Ironwood payments: inputs below the payouts and the mode fee, inputs that pay exactly, a surplus that rule V1 refuses without a change output, for which the step returns `.ok true`, inputs that are sufficient with a change output, and a fee rule whose mode fee is not an amount (`unavailableFee`), for which the step returns the error of the fee rule for both change modes; and the theorems of the step for the two kinds of change modes, instantiated. |
| `InputSelection/Examples/SeveralSourceCases.lean` | The number of notes of a candidate in each value pool (`noteCounts`) and attempts with two and three source value pools (`saplingIronwood`, `saplingOrchard`, `threePools`); searches in which a smaller earlier count has a result when a greater one has none, under a limit on the sum of the ZIP 218 numbers, with a transparent payment with an output of 34 bytes (`transparentSearch`, `smallerLists`); a choice that the wallet leaves out, and a size estimate that falls when a spend is added, under which the test that leaves out a choice loses a candidate within the limits (`oneSpendBumpEstimate`, `bumpSearch`); two listed change modes with different least counts in both orders of the strategy, in fixed contexts with the guarantees and for an attempt of the list (`twoModeSearch`, `twoModeLists`); a family by age whose least count breaks a limit while the family by value has a result, and the same notes under `accumulate` and `preferFewest` (`youngBigLists`); the all-notes candidate with an exact total as the result after no member passes (`exactLists`); an attempt with three source value pools and two earlier counts (`threeSearch`, `threeLists`); an error of the fee rule in a search for a least count of a change mode that breaks a limit, which ends the search before the wallet evaluates a member that would pass, with the record kept, in a fixed context with the guarantees and for an attempt of the list (`halfSearch`, `halfSearch_guarantees`, `bigLists`, `bigMember`); a change mode that is not a lower-bound mode, with a sufficient selection within the limits and no result, in a fixed context with the guarantees (`nonLowerBoundSearch`, `nonLowerBoundSearch_guarantees`, `nonLowerBoundLists`); and the search within any attempt for one and for two source value pools. |
| `InputSelection/Examples/CoveringCountCases.lean` | Requests that need notes of two value pools, with the lists of a change strategy and without a change memo. Most need a Sapling note and Ironwood notes (`twoPoolLists`), and those of `successorPayment` need a Sapling note and Orchard notes (`orchardLists`). Most examples show the least counts that the binary searches return. The examples: under `addDustToFee`, two requests in which one Ironwood note covers and its surplus becomes fee, where the least sufficient count with a change output is 2 (`largerPayments`, and `listedPayments` of the module `ExactPaymentFixtures`); an exact payment, for an account that can receive change, for one that can receive none, and with a change threshold that is not an amount (`outOfRangePayment`); a member that covers and that the wallet refuses, after which the search goes on; a member whose inputs pay exactly for the change output of the successor, which the wallet evaluates only as the all-notes candidate, so that a further note makes the request fail (`successorPayment`); a least covering count of 2; a member with the surplus 0 that does not cover; and the theorem about the result of a family, instantiated for an exact payment. |
| `InputSelection/Examples/OutOfRangeCases.lean` | A fixed context with the guarantees and a policy dust threshold above `MAX_MONEY` (`outOfRangeSettings`, `outOfRangeSearch`): the wallet makes no binary search, which would end with the error of the fee rule, and an exact payment passes in the evaluation of the all-notes candidate; for transparent change, no binary search under `reject` when its dust cutoff is above `MAX_MONEY`, and one under `allowDustChange` when its relay dust threshold is an amount; a binary search for a change mode without a change output, when no shielded change threshold is an amount; and a change threshold that is an amount for a change mode with a sufficient candidate. |
| `InputSelection/Examples/SearchCases.lean` | The guarantees of the fixed context `requestSearch` of the module `Fixtures`, which has the fixed fee 10,000 (`requestSearch_guarantees`); requests that each fail one of three checks (the usable value pools of the payments, the change modes, and the closed value pools), requests that fail two checks at once (`secondStageSearch`), requests with a payment of a positive value and of the value zero in the first stage of closure (`firstStageSearch`), and one that fails the test of the range (`overflowLists`); a search with a result in the first attempt (`oneIronwood`), with a result in a later attempt (`saplingIronwoodLists`), and with no result and a record that holds its attempt (`dustLists`); the potential attempts, and requests that pass the check of the change modes and have no attempt, without notes and with notes (`orchardOnlySearch`, `saplingOrchardLists`); a result of an attempt of the first group with two notes while the attempt of the kind `paymentPool` of the second group would have had a result with one note (`preferenceLists`); a request under each policy for locked notes (`policyLists`); and the lists of a view, with completeness without an error and a run by `#guard` (`ironwoodView`, `view`, `view_agreesWith`). |
| `InputSelection/Examples/TransparentCheckCases.lean` | The checks about transparent outputs and transparent sources: the boundary of the relay dust threshold for a P2PKH output, for a post-quantum output and for the ephemeral output of ZIP 320 (`paymentOf`); a request with a transparent payment that permits coinbase outputs, alone and with other sources (`sourcesSearch`), and its transparent source classes; the value pools of a request that names no ephemeral receiver; a request that names ephemeral receivers, alone and with other receivers (`receiverSources`), with and without a permitted value pool; the error of such a request with coinbase outputs as its only permitted transparent sources, with one receiver and with two; the check of the change modes for one ephemeral receiver alone and for a request without a source; and a request in which given checks fail (`failing`, `errorsInOrder`), with the checks that fail when each error is the first (`passed`), and the error of the first check for each adjacent pair of the order. |
| `InputSelection/Examples/TransparentOutputCases.lean` | A proposal with two transparent payments and transparent change (`paymentsSearch`, `paymentsProposal`) with its transparent outputs, and the theorems about them instantiated; a candidate with a P2PKH coinbase input (`coinbaseSearch`), whose layout has no transparent output for every change strategy with a policy other than `requireTransparentChange`, and whose class is no source class with that policy; and a request with transparent payments, for which the premise about the source class does not hold and the layout has transparent outputs; the theorem about a proposal that spends a coinbase output, instantiated; and the theorems about the change of a proposal with each policy for transparent change, instantiated. |
| `InputSelection/Examples/RequestFixtures.lean` | Written-out note lists with notes of both lock classes, the lists for both lock classes being the oldest-first concatenation and the merge by value (`classNotes`, `twoClassLists`), the lists of one Ironwood note (`oneIronwood`), the lists of one Sapling note and one Ironwood note (`oneSaplingOneIronwood`), and attempts in Ironwood with one lock class and with both, and in Sapling and Ironwood (`generalIronwood`, `payIronwoodBoth`, `generalSaplingIronwood`), and a fixed context with its guarantees whose change goes to a value pool in the first stage of closure (`closedChangeSearch`). |
| `InputSelection/Examples/FeeErrorCases.lean` | A search that ends with an error of the fee rule before an attempt that would have had a result, in the fixed context `errorMemoSearch` of the module `BoundaryFixtures`, which has the guarantees, on lists that agree with a view by `#guard` (`errorMemoSearch_guarantees`, `errorLists`, `errorView`); the same lists with the lock classes exchanged, for which no call of the searched attempts returns the error of the fee rule while a call of a later attempt does (`swappedErrorLists`, `swappedErrorView`, `swapped_searched_not_feeErrorCall`, with the attempt `generalSaplingBoth` of the module `BoundaryFixtures`); an attempt with one source value pool whose search has a result, so no call of it returns the error of the fee rule, while a search for a least count that the wallet never runs there would, with the fixed context `stepSearch` and the note lists `boundarySaplingLists` of the module `BoundaryFixtures` (`boundarySapling_not_feeErrorCall`). |
| `InputSelection/Examples/ReportCases.lean` | Fixed contexts with the guarantees (`dustSearch`, `limitSearch`, `excludeSearch`, `zip317Search`, `boundarySearch`, each with its guarantees), the limit 1 on the Orchard bundle (`orchardLimitOne`), and written-out note lists (`shortLists`, `orchardLists`, `smallIronwoodLists`, `splitLists`, `emptyLists`); a search without a result with a record, whose report is "change would be dust" while an all-notes call would end with the error of the fee rule, and the same note worth 2 less without a record, whose report is that error; one request with no result for each of the reasons "limit exceeded", "closed value pool" and "insufficient funds", with the entries of the calls; the choice from entries built by hand (`tooLowEntry`, `passingEntry`): the least rank at the second entry, two entries of equal rank, an absent required amount after a present one, a list for which no reason applies, and the first entry that covers the payouts and breaks a limit after one that covers them within the limits (`manySpendsEntry`), and a surplus from an entry within the limits (`refusedEntry`); requests with no attempt, with the least value over the potential attempts and with an absent required amount; and a result and an error of the search through the function for a request with its report. |
| `InputSelection/Examples/ReportClaimCases.lean` | Fixed contexts with the guarantees and the policy `exclude` (`ironwoodLimitSearch`, `onlyClosedSourceSearch`, `fundsSearch`, `firstSpendSearch`, each with its guarantees), the limit 1 on the Ironwood bundle (`ironwoodLimitOne`), and written-out note lists; for each reason, a request with that report and the conclusion of its theorem on the concrete values: "limit exceeded" with every entry that covers the payouts breaking a limit; "closed value pool" with the change in the only source value pool, where a selection with fewer notes passes rule V0 and fails rule V2, and with the change in the reported value pool and another source value pool, where a selection with fewer notes passes rule V2; "insufficient funds" with no selection that passes rule V0, and a request with that report in which a selection without a note in a source value pool passes rule V0; a change mode with more change outputs in another value pool and a lower mode fee (`oneIronwoodNote`). |
| `InputSelection/Examples/ReportDustCases.lean` | Fixed contexts with the guarantees and the policy `exclude` (`dustIronwoodSearch`, `twoModeDustSearch`, `tightSearch`, `tightClosedSearch`, each with its guarantees); "change would be dust" with a result under the dust action `allowDustChange` alone (`dustAllowedSearch`, `tightAllowedSearch`), two change modes with the same values of the report of which only the change mode of the record is a lower-bound mode (`twoModeDustSearch`), and no result when the closure states change as well; and the theorems about a request with that dust action and about the failure without a reason, instantiated on the lists of a view (`dustView`, `dustView_agreesWith`). |
| `InputSelection/Examples/ProposalCases.lean` | Fixed contexts with the guarantees (`maxNoteSearch`, `limitTwoSearch`, `orderSearch`, `closedOrchardSearch`, each with its guarantees), change modes with splits (`saplingSplit`, `splitTwo`, `splitThree`, `splitFiveThousand`, `orchardSplit`), and written-out note lists (`hundredLists`, `maxNoteLists`, `smallLists`); with the values `splitOutputs`, `splitOf`, `closedSourcesSearch`, `seventyThirtyLists`, `saplingOrchardAttempt` and `orchardSplitEleven` of the module `SplitFixtures`: lists that are lists with splits and lists that are not; a result whose unswept proposal has two change outputs, and the same result with a split whose least values the surplus does not cover; two splits of one value pool, of which the first fails and the second passes; one Ironwood note worth `MAX_MONEY`, where the wallet skips a split whose fee is not available while an evaluation over the same list ends with the error of the fee rule; a split that breaks a limit; a split with least values below the policy dust threshold, in a list with splits that does not satisfy the hypothesis on listing; the change modes with one change output in another order, over which the choice ends with the error of the fee rule; for one candidate, a split in Orchard in the first stage of closure, whose change goes to another value pool than the change of the evaluation; a full request with Sapling and Orchard in the first stage of closure whose unswept proposal has its change in Orchard, split, and the result its change in Sapling (`saplingOrchardAttempt`, `seventyThirtyCandidate`), with `SearchContext.chooseChangeMode_passes_split` and `SearchContext.withoutSplit_after_passesLimitTest` applied to it; and a list without the change mode of the result. |
| `InputSelection/Examples/AttemptOutputCases.lean` | An attempt whose candidates spend one P2PKH output (`withOutput`), with the input sizes of version 7 (`sizedSearch`) and one Ironwood note: its source summary, the spend counts at the caps, the mode fee with the output and without it, the search within the attempt, which has a result with the output and none without it, and the search with the output alone (`outputAlone`); the attempts of a request without a transparent source, whose candidates spend no transparent output; and the transparent outputs that the transaction of a proposal spends. |
| `InputSelection/Examples/FurtherOutputCases.lean` | A candidate with an Ironwood note and a further P2PKH output, which is an argument of the helper functions and no free input of a request, for the attempt in the value pool of the payments: the kind of the attempt of the proposal, the list of change modes for that kind, where the two kinds have different lists for one source summary (`kindSearch`), the balance of the candidate, and the further inputs of its proposal with their total value. |
| `InputSelection/Examples/FreeOutputFixtures.lean` | A fixed context of a payment with a ZIP 317 rule and a number of grace actions (`gracePayment`), a class of post-quantum coinbase outputs (`pqCoinbase`), a change strategy with shielded change (`toShielded`), the proposals of the examples for any fee (`proposalWithFee`), and a fixed context with the dust action `addDustToFee` (`dustToFee`). |
| `InputSelection/Examples/FreeOutputCases.lean` | The source classes of a request in the order in which the wallet goes through them, for five source classes (`manyClasses`), for other input sizes and for a transparent payment; the free outputs of a class; and the theorems about them, instantiated. |
| `InputSelection/Examples/FreeOutputRequestCases.lean` | Requests with free transparent inputs, each from a view: a free P2PKH output beside a P2PKH output of the result, and a further one that would raise the fee; no free output for a result with P2PKH change and no transparent input; an uneconomic coinbase output beside Ironwood change, and with the policy `requireTransparentChange`, under which the wallet does not read it; the same for uneconomic outputs at the address of a post-quantum input; and the theorems about a changed proposal and about the transparent inputs of a proposal, instantiated. |
| `InputSelection/Examples/FreeOutputFeeCases.lean` | The tests that limit the number of the free transparent inputs, on requests from a view: the shared rounding of the input bytes (`roundingSearch`), an eligible output that would cost nothing and stays unspent, the byte budget of a new candidate, the cap of a class, a class with the floor 0, a change mode without a change output, the rule of the first stage of closure, and two outputs under `addDustToFee` where neither passes alone: the wallet adds both when they are in one class, and none when they are in two, because the wallet does not go back to the first class after the wallet has passed over the output of that class. |
| `InputSelection/Examples/FreeOutputListCases.lean` | The list of change modes for a free transparent input, on requests from a view: beside a coinbase input, an output that changes no fact of the source summary; a first coinbase output for which the list has no change mode with a change output; a split that the list for the new candidate does not hold (`twoOutputSplit`); and a choice of the change mode that returns no change mode for the result. |
| `InputSelection/Examples/FreeOutputChoiceCases.lean` | The transparent outputs that the wallet adds as free inputs, on requests from a view: none beside a transparent payment or the ephemeral output of a ZIP 320 payment alone; one at the address of a transparent input, and none at another address; no class with coinbase outputs for a request with a transparent payout, such as an ephemeral output; the notes before the outputs, also where the other order would give another proposal, and one class after another; and the lock classes (`unlockedPreferred`), also with the ordered list of a class written out. |
| `InputSelection/Examples/FreeOutputAddressCases.lean` | The addresses of free transparent inputs: an uneconomic output at another address that takes the last place of the list of its class; two lists of outputs with and without the same addresses; and the theorems on the addresses, the kind and the size of the free transparent inputs of a payment, instantiated. |
| `InputSelection/Examples/ClassInputCases.lean` | Two P2PKH outputs and two Ironwood notes as inputs of one input class (`twoOutputs`, `twoNotes`), which are arguments of the helper functions and no free inputs of a request: their number, their input class, a candidate after the wallet adds them, and its spend counts, also for an output of another class; and the step of one input class for the two outputs, after which the attempt of the proposal has the kind `general`. |
| `InputSelection/Examples/FreeInputCountCases.lean` | Fixed contexts with the guarantees (`orchardSearch`, `orchardGraceSearch`, `orchardPadSearch`, `twoPoolSearch`, each with its guarantees) and written-out note lists; a bundle with separate actions with one spend and one change output, with no further spend under two grace actions and the free input under five grace actions or a padding with the minimum three; the hypothesis on 0 further spends of `SearchContext.sameModeFee_iff_le_freeCount`; one more spend in a bundle of each style, by the theorems of `BundleGrowth`, a bundle with separate actions with one real output and no spend, which has room for a spend, and the mode fee with a free input by `LayoutContext.modeFeeUnder_zip317_eq_iff`; and two value pools that share the grace actions, so that their order matters, with the procedure in the other order. |
| `InputSelection/Examples/FreeInputListCases.lean` | Fixed contexts with the guarantees (`otherListSearch`, `requiredSearch`, `splitSearch`, each with its guarantees) and written-out note lists; a free input in a value pool that holds a payment and is no source, which becomes a source of an attempt of the kind `general`, with the net values of the value pools, and the same where the change strategy does not list the change mode for the larger set of source value pools; the dust notes of two lock classes from the one most-valuable list for both lock classes, by `#guard`: no dust note where the eligible notes of the two lock classes fill the list to the cap, and dust notes of both lock classes, of equal value, with the dust note of the preferred lock class first; the dust notes of lists that agree with a view, from the greatest value; a value pool whose bundle only the padding requires, in which the wallet does not look for free inputs; lists with splits whose split the change strategy can list, for every kind and source summary, also lists for which rule V3 holds for a split and the test of the list fails; and a fixed fee rule with no dust note. |
| `InputSelection/Examples/FreeInputRequestCases.lean` | Fixed contexts with the guarantees (`rejectSearch`, `addDustMemoSearch`, `limitDustMemoSearch`, `capMemoSearch`, `twoPoolDustMemoSearch`, each with its guarantees), written-out note lists and a view (`dustToFeeView`); under `reject`, one free input that fails and two that pass; under `addDustToFee` with a change memo, an unswept proposal that adds its surplus to the fee: with one free input the fee would be higher and the wallet does not keep it, and with two the surplus is at least the policy dust threshold and the wallet keeps them, with the fee saved in the change; the same on the lists of a view, by `SearchContext.FreeInputsSound.threshold_le_or_cap_lt_of_feePaid_lt`; the same with a limit that the two free inputs break, so the wallet keeps neither; a free input with which the surplus is above a cap below the policy dust threshold; dust notes of two value pools with each of which alone the surplus stays below the policy dust threshold, which the wallet does not combine, and, where the dust note of one value pool alone brings the surplus to the threshold, the order of the value pools, on which the dust notes that the wallet spends depend; a free input beyond the range, without an error; and a free input in Ironwood for a full request with a split in Orchard, a value pool in the first stage of closure: the mode fee with the free input is the mode fee of the unswept proposal, and the candidate passes the test of the list, but rule V2 does not hold for it (`closedSourcesSearch` of the module `SplitFixtures`). |
| `InputSelection/Examples/SweepFixtures.lean` | The values that the example modules of sweeps use: a fixed context with the guarantees (`sweepSearch`, `sweepSearch_guarantees`), lists with splits for no further note (`noSplits`), the result of a request with one Ironwood note (`resultNotes`, `resultLists`, `resultBalance`), sweep plans for Ironwood with at most 4 logical actions (`planOf`), one with three dust notes (`threeNotes`, `threePlan`), and those with one note (`onePlan`), a view with a sweep plan from its notes (`sweepView`, `viewList`, `viewPlan`), and a result with one Ironwood note of 47,500 and a list of two notes of 100 (`smallNotes`, `smallBalance`, `firstList`). |
| `InputSelection/Examples/SweepStepCases.lean` | Fixed contexts with the guarantees (`edgeMemoSearch`, `otherSearch`, each with its guarantees) and sweep plans; a sweep in which the wallet keeps three notes, with a higher fee; a list whose whole fails, because of the logical actions of the plan and because of an error of the fee rule, and whose shorter part passes; two lists, of which the wallet keeps the first with fewer notes; a split in another value pool that the wallet does not keep (`splitOnTwo`); and the theorems of the layout applied to these values. |
| `InputSelection/Examples/SweepFeeCases.lean` | The two conditions on the fee of a sweep, with fixed contexts with the guarantees (`dustToFeeMemoSearch`, `lowDustSearch`, `allowSearch`, each with its guarantees): a candidate with which the change would become fee under `addDustToFee` with a change memo, which the wallet does not keep; the amount above the mode fee kept equal, kept lower, and failed by one note of a list whose two notes pass; a candidate that fails only the condition on the amount above the mode fee; a mode fee that falls, with a split that the change strategy can list (`splitWithoutSweep`); parts of a list that fail only the condition on the fee that the transaction pays (`allowSearch`, `sixOnesPlan`); and a mode fee that rises with no amount above it (`sixThousandsPlan`), which attains the bound on the rise of the mode fee. |
| `InputSelection/Examples/SweepChangeCases.lean` | The change output of an outcome of a sweep, for requests without a change memo and with the lists of a change strategy: two notes that raise the mode fee by their value, and two notes that take their value and a part of the surplus as fee under `addDustToFee` (`dustToFeeSearch`), each without a change output, with every other condition satisfied, so that the wallet keeps the unswept proposal; a swept note with which the transaction gains a change output in the managed value pool, where the unswept proposal has none; and the theorem that a proposal of a sweep with further notes has a change output, instantiated. |
| `InputSelection/Examples/SweepNoteCases.lean` | A result with two source value pools, which gets free inputs; a sweep whose lists all fail, without free inputs; the two failures of storage on one fixed context (`noListPlan`); a swept eligible note; the lists of a view that fit the result; a plan whose managed value pool is not a source value pool of the result (`saplingPlan`); and lists without each fact of `SweepPlan.ListsValid`. |
| `InputSelection/Examples/SweepRequestCases.lean` | The proposal of a request with a failure and with an error of the request (`excludeSweepSearch`, `notUsableSearch`); the choice over a list that is not a list with splits (`emptySplits`), after which the proposal is the one without lists with splits (`dustResultLists`); and the proposal of a request on the lists of a view, with the theorems of soundness and the bound on its change. |
| `InputSelection/Examples/SweepOutputCases.lean` | A sweep beside a P2PKH output that every candidate spends, on requests from a view (`sweptFor`) and once from the result: with a note of the plan, and with a plan that admits no note; an uneconomic P2PKH output that the wallet does not add with a plan that admits no note, that gives a sweep, or of which every part of the list fails (`failingView`), and adds without a sweep plan; a result with a P2PKH output and no note, for which the wallet does not sweep; no sweep with the policy `requireTransparentChange`, for a plan with a note that is no free input and for a plan with a dust note; and the theorem that the proposal of a sweep has the transparent inputs of the result, instantiated. |
| `InputSelection/Examples/AllFundsFixtures.lean` | The values that the example modules of all-funds requests use: a fixed context (`allFunds`), a fee rule with ten grace actions (`graceTen`), a send-max beside other payouts (`sendMaxBeside`), a send-max of notes (`sendMaxNotes`), a shielding with the dust action, the fee rule and the threshold as arguments (`shieldAbove`), one with a fixed fee (`shieldP2pkh`), a coinbase shielding (`shieldCoinbase`), a send-max of outputs with a byte budget (`sendMaxOutputs`) and the counts of its outputs (`legacyCounts`), a view with outputs alone (`viewOf`), one with two outputs of each of two classes (`fourOutputsView`), lists of written-out notes and of outputs from a view (`notesAndOutputs`), and written-out lists of notes (`notesByValue`, `orchardAndIronwood`, `fiveNotes`, `threeOfFiveNotes`), the last two of a view with five notes (`fiveNotesView`) for the send-max of notes and for that with a smaller bundle limit (`sendMaxThree`), a send-max with a ZIP 233 amount (`sendMaxZip233`), a proposal for the comparison with a result (`allFundsProposal`), and the properties of the size estimate (`outputBytesLayout_validEstimate`, `outputBytesLayout_coversTransparentInputs`). |
| `InputSelection/Examples/ResidualCases.lean` | The payouts, the value of the change and the least residual for each kind of residual output, also under each dust action; the requests of the paths with their preconditions, source classes and bound; the residual below 0 and with a ZIP 233 amount; the residual after a first transparent input; the balance call and the admissibility of a shielding of 2,500 with the fee 2,000 under each dust action; and the least residual, the change values and the admissibility of a shielding with a split into three change outputs. |
| `InputSelection/Examples/AllFundsDeliveryCases.lean` | The balance of a candidate at its residual for a shielding under each dust action, for the bound of a coinbase shielding, and for input totals and a mode fee above `MAX_MONEY`; the theorems on the function, instantiated; and the change and the fee of a proposal that answers a request. |
| `InputSelection/Examples/TakenChoicesCases.lean` | The sets of sources of three keys in order, the taken choices when all inputs pass the test and when they do not, a set without a taken choice, and the theorems about them, instantiated. |
| `InputSelection/Examples/ChoiceOrderCases.lean` | The order of the choices of the notes of three value pools: pairs of choices with different sources and with the same sources, and with a first source in the choice with the smaller counts, also for notes and transparent inputs; the order of the taken choices; and the laws of the order, instantiated. |
| `InputSelection/Examples/ChoiceWorkCases.lean` | The useful lengths and the work for three keys: with greatest counts that are too large, with useful lengths of 0, with greatest counts that all pass the test, and without a key; the choices taken from a set with the counts up to the useful lengths; and the theorems about them, instantiated. |
| `InputSelection/Examples/AllFundsCases.lean` | The named input classes and their lists; the selection when all inputs fit one transaction and when they do not, for two value pools of which the smaller set of sources wins, for two choices with the same residual, and for a coinbase shielding of the outputs of two classes with the counts 1, 2 and 0; a send-max to a transparent recipient under a spend policy that permits coinbase outputs alone; the errors of the selection; a greater residual with more inputs of one source; and the theorems on the kept choice, instantiated. |
| `InputSelection/Examples/AllFundsFirstGreatestCases.lean` | Two choices of transparent outputs with the greatest residual, of which the wallet keeps the one whose sources come first (`threeOutputs`); two choices with different notes and the same residual; the theorems on the kept choice, instantiated; and a selection that keeps no choice. |
| `InputSelection/Examples/AllFundsViewCases.lean` | The test of the range over all named input classes; the proposals of a send-max of notes and of outputs, of a shielding under each dust action and of a coinbase shielding; and the theorems on the proposal, for a view with two outputs of which the byte budget admits one. |
| `InputSelection/Examples/AllFundsFailureFixtures.lean` | The requests that the examples of all-funds requests without a proposal use: a shielding with room for one output (`shieldRoomForOne`), a send-max with a bound that excludes its first class (`noP2pkh`, `secondClassOnly`), a coinbase shielding with a byte budget (`shieldCoinbaseWithin`), a send-max with three other payments and a high marginal fee (`fourPayments`) with its lists (`feeErrorLists`), and a send-max of notes with the cap 0 of Sapling (`saplingCapZero`) with a view and its lists (`oneSaplingNote`, `oneSaplingNoteLists`); and reports of storage (`noReports`, `lockedReport`). |
| `InputSelection/Examples/AllFundsFailureCases.lean` | The function for the inputs that one transaction can spend: a proposal and the missing value of a shielding under each dust action, the missing value with a ZIP 233 amount, with room for one of two outputs and above `MAX_MONEY`; the reasons without a choice, also for a value pool with the cap 0; the failed test of the range; an error of the fee rule after a choice with a fee; and the theorems on the outcomes, instantiated. |
| `InputSelection/Examples/EverythingCases.lean` | The reports of storage for two lists of outputs; the function for a request for everything with a proposal, a missing value, the bound of the request, the limits on the Ironwood bundle and on the transparent input bytes, a value pool with the cap 0, no eligible input with and without a reported input, inputs that do not qualify in each of the four reports, an output at an ephemeral receiver in a class that the spend policy permits or not, notes of a value pool that is not usable (`sendMaxFrom`, `notUsableReport`, `orchardReport`) that the spend policy permits or not, worth exactly the floor, in two value pools and beside another report, a spend policy that permits such a value pool alone, a failed test of the range and an error of the fee rule; and the theorems on the outcomes, instantiated. |
| `InputSelection/Examples/AllFundsPathCases.lean` | An all-funds request with a policy that admits locked inputs, the preference among two outputs of equal value, a send-max of a note and a transparent output, a coinbase shielding from a fixed context with the lists of a change strategy, for each policy for transparent change, and the first transaction of a send-max to a recipient of ZIP 320, for two fees of the second transaction. |
| `InputSelection/Examples/PostQuantumOutputCases.lean` | Requests with a payout of 42 bytes, which stands for a post-quantum output: a send-max of the notes of two value pools, of transparent outputs beside a coinbase output, and with a permitted value pool that is not usable (`sendMaxToPostQuantum`); a payment from one Orchard note without a change output, and one with change, for each policy for transparent change and for an account whose transparent change output is a post-quantum output (`payFromOrchard`); and a send-max of all notes of another value pool, beside that payment. |
| `InputSelection/Examples/AllFundsSplitCases.lean` | The split of the change of a shielding: a split that the wallet skips for the least value of the request, for a limit and for a fee above `MAX_MONEY`, and the split after it, which it takes; a split in another value pool and a split after the change mode of the request, which it does not take; a missing list; the division of the residual among the outputs; a send-max and a coinbase shielding; and the theorems, instantiated. |
| `InputSelection/Examples/AllFundsFreeInputCases.lean` | The free inputs of an all-funds request: no transparent input beside a transparent payout alone; an output at the address of a transparent input of the unswept proposal, and none at another address or of a class that the request does not name; the dust note of the value pool of the residual output; the bound of a coinbase shielding, and its free coinbase output for each policy for transparent change; the range of the input totals, and both lock classes; and the theorems, instantiated. |
| `InputSelection/Examples/AllFundsFinalCases.lean` | The two functions for a whole all-funds request: a shielding with a split and then a free input that changes the value of every change output; a split that the wallet does not try again after the free inputs; a recipient of ZIP 320, whose ephemeral output grows, with a given fee of the second transaction and with one rule for both transactions; a request for everything with a free input; a transparent payout alone, without a free transparent input; a missing value that uneconomic inputs would supply; an eligible input that stays unspent beside a free input of another class; failures and errors, which stay the same; and the theorems, instantiated. |
| `InputSelection/Examples/EphemeralReceiverCases.lean` | Requests that name one ephemeral receiver, with a spend policy that permits value pools (`naming`, `pay`): a transparent payment that the output at the receiver pays (`outputAndNote`, `outputAlone`), with Ironwood permitted and not usable, permitted and usable, and not permitted, and for an account that can receive change in Ironwood; a payment that the output does not pay, although a note would; an Ironwood payment with Ironwood change, to which the wallet adds no free note; a send-max with lists from a view and with supplied reports that have notes (`sendMaxNaming`, `noteReports`), for everything and for the inputs that one transaction can spend; and the theorems, instantiated. Three of the examples also have a request that names one receiver that is not ephemeral, whose proposal or failure has the notes. |
| `InputSelection/Examples/AllFundsWorkCases.lean` | A send-max of the outputs of two classes that do not all fit, with a work limit equal to its work, with a smaller one, and with one below the number of its sets of sources (`fourOutputs`); requests whose inputs all fit; a class with a useful length below the length of its list; useful lengths of 0, also in a set of one class; an error of the limit in the place of a reason; requests with the work 0; lists out of range; and the theorems, instantiated. |

## Glossary

- **Value pool.** One of the shielded value pools Sapling, Orchard and Ironwood (`Pool`).
- **Pool order.** The order Sapling, Orchard, Ironwood, in which the network upgrades
  introduced the value pools (`Pool.all`). The position of a value pool in this order is
  `Pool.index`: 0 for Sapling, 1 for Orchard and 2 for Ironwood.
- **Closure state.** The state of a value pool at the target height of a transaction
  (`Closure`). The four states are open, the first stage of closure, the second stage
  of closure, and not active, in increasing order of strictness. A value pool in the
  first or the second stage of closure is closed. A transaction can spend the notes of a
  value pool in each of the first three states.
- **Output.** In the rules of the closure states, an output in a value pool is a payment
  or a shielded change output. Dummy outputs are not counted.
- **Open.** A closure state with no condition on a transaction in the value pool. The
  constructor is `Closure.notClosed`, because `open` is a keyword of Lean.
- **First stage of closure.** A closure state in which the outputs of a transaction in
  the value pool must be worth zero, or strictly less than the spends of the
  transaction in the value pool.
- **Second stage of closure.** A closure state in which a transaction must have no
  output in the value pool, also none of the value zero. A node cannot tell an output of
  the value zero from any other output. If the proofs of the value pool are unsound, a
  person can create an output whose value exceeds what the transaction spends. In the
  second stage of closure, no transaction has an output in the value pool, so no
  transaction can create such an output there.
- **Not active.** The strictest closure state. A transaction must have no spend and no
  output in the value pool. A value pool is not active before the network upgrade that
  introduces it, and from the network upgrade at which the consensus rules permit
  neither spends from the value pool nor outputs in the value pool.
- **Input class.** A set of inputs of a transaction (`InputClass`). The layout of a transaction
  depends on its inputs only through the number of inputs in each input class. An input class is
  the notes of one value pool (`InputClass.notes`), or a transparent input class
  (`InputClass.transparent`). The value pool of an input class is `InputClass.pool?`, and `none`
  for a transparent input class. The function on the input classes with the value `f x` at the
  notes of each value pool `x` and the value `g t` at each transparent input class `t` is
  `InputClass.ofParts`. With one given value at every transparent input class, it is
  `InputClass.ofPools`.
- **Transparent input class.** The transparent outputs of one kind, one size slot and one coinbase
  status (`TransparentClass`). The kind is legacy (an output to a P2PKH or a P2SH address) or
  post-quantum (an output to a post-quantum P2SH receiver of ZIP 273) (`TransparentKind`). A size
  slot stands for one serialized input size (`SizeSlot`). For one transaction version, the wallet
  assigns each input size of a kind to one size slot of that kind. All outputs of one kind and one
  input size are in that slot, for both coinbase statuses, and two different input sizes of one kind
  are in two different slots. The wallet builds no candidate with an input in a transparent input
  class of a size slot to which it assigns no output. The model has two size slots for each kind;
  each size slot has one transparent input class for each coinbase status (`sizeSlotCount`). No
  theorem depends on that number. The coinbase status is the status that storage records: `true` for
  the outputs that storage classifies as outputs of a coinbase transaction, and `false` for every
  other output, also for an output whose coinbase status storage does not know. The layout holds the
  number of inputs of each transparent input class. Under a ZIP 317 rule, the wallet computes the
  mode fee `LayoutContext.modeFeeUnder` from the layout, these numbers included; under the fixed
  rule, the mode fee is one constant. In its search, the wallet builds candidates of notes and of
  the outputs of a set of transparent outputs. For a request without a transparent source class, the
  spend count and the input total are 0 at every transparent input class.
- **Address of a transparent output.** The receiver that the output pays, as the wallet knows it
  (`OutputAddress`): the kind of its outputs, the size slot of an input that spends one of them, and
  a number that tells apart the addresses of one kind and one size slot. Two outputs at one address
  have the same kind and the same input size. They can differ in the coinbase status and in the lock
  class. The wallet must make sure that one receiver has one `OutputAddress`, in every list, in
  every lock class and for both coinbase statuses, and that two receivers have two.
- **Spendable transparent output.** A transparent output that the wallet can spend
  (`SpendableOutput`): its address, its coinbase status, its value, which is positive, and the place
  of its outpoint in the order of the outpoints. Its transparent input class has the kind and the
  size slot of the address, and the coinbase status (`SpendableOutput.cls`). An outpoint is the
  transaction identifier and the index of an output. The view of the wallet holds the fact that two
  different outputs have different places. For a list of these outputs, the number of outputs of a
  class is `SpendableOutput.countIn`, and their total value is `SpendableOutput.valueIn`.
- **Candidate of notes.** A candidate whose spend counts are 0 in every input class without a value
  pool (`Candidate.NotesOnly`). The candidate of a list of notes for each value pool without a
  transparent output is one (`Candidate.notesOnly_ofNotes`). For a request without a transparent
  source class, every candidate that the wallet evaluates is one.
- **Spend count.** For a set of inputs and an input class, the number of inputs of the set
  in that input class (`SpendCounts`). For the notes of a value pool, the number of notes of the
  set in that value pool.
- **Input total.** For a set of inputs and an input class, the total value in zatoshis of
  the inputs of the set in that input class (`InputTotals`). For the notes of a value pool, the
  total value of the notes of the set in that value pool.
- **Sum over the input classes.** The sum of a function over all input classes
  (`sumClasses`), and over all input classes except one (`sumClassesExcept`). The sum of the
  input totals is a sum over the input classes.
- **Note counts.** For each value pool, a number of notes (`NoteCounts`). In its search, the
  wallet uses note counts for the number of notes that it takes from the list of each value pool.
  The note counts of a list of notes for each value pool are the lengths of the lists
  (`NoteCounts.ofNotes`).
- **Payouts.** The outputs that a transaction must have to pay a payment request: the payments in
  each value pool, the transparent payments, and the ephemeral transparent output of ZIP 320. The
  structure `Payouts` holds, for each value pool, the list of the values of the payments there
  (`Payouts.payments`), the list of the transparent payments, each with its value and the serialized
  size of its output (`Payouts.transparentPayments`, `TransparentOutput`), the value of the
  ephemeral output of ZIP 320 when the request has one (`Payouts.ephemeralOutput`), and the ZIP 233
  amount (`Payouts.zip233Amount`). The transparent outputs that the request fixes are
  `Payouts.transparentOutputs`: the outputs of the transparent payments, and the ephemeral output
  with the size of a P2PKH output. The total value of everything that leaves the transaction for the
  request outside the payments in the value pools is `Payouts.outsideValuePools`: the transparent
  payments, the ephemeral output and the ZIP 233 amount. The number of payments in a value pool is
  `Payouts.paymentCount`, and their value is `Payouts.paymentValue`. A payment of the value zero
  counts as a payment, in a value pool and among the transparent payments.
- **ZIP 233 amount.** The value that a transaction removes from circulation under
  ZIP 233 (`Payouts.zip233Amount`). The ZIP 233 amount is not an output.
  `Payouts.outsideValuePools` is the sum of the transparent payments, the ZIP 320 output and
  the ZIP 233 amount: the ZIP 233 amount is part of the value that leaves the
  transaction.
- **Fee.** The fee `fee` is the fee under the fee rule of the wallet for the layout of
  the transaction, before the wallet adds any part of the surplus to the fee that the
  transaction pays. The balance equation uses that fee. The layout is, for each shielded
  bundle, its spends and outputs, and for the transparent part, its inputs and outputs.
  The numbers of inputs and outputs alone do not fix the fee, because transparent inputs
  of different sizes can have different fees. In the model, the fee is a given natural
  number.
- **`Payouts.outflowExcept`.** For a value pool `x`, the value that leaves the
  transaction apart from the payments in `x`: the payments in the other value pools,
  plus everything else that leaves the transaction for the request, plus the fee.
- **Surplus.** The sum of the input totals, minus the sum of the payouts and the ZIP 233
  amount (`Payouts.total`), minus the fee. The model represents the surplus as a natural
  number `r` with `sumClasses t = po.total + fee + r`. This equation is the balance
  equation.
- **Shielded change.** The value pool of the shielded change outputs of a transaction,
  and their number, which is at least 1, also when the surplus is 0
  (`ShieldedChange`).
- **Change destination.** The shielded change of a transaction, if the transaction has
  one (`ChangeDestination`). The value `none` covers every transaction without a
  shielded change output: a transaction with transparent change, and a transaction with
  no change output. "The change goes to `x`" means that the shielded change outputs are
  in the value pool `x` (`changePool`).
- **Rule V2.** For every value pool, the rule of its closure state holds for the spends
  and the outputs of the transaction there (`RuleV2`). The spends in a value pool are as
  many notes as the spend count of the notes of that value pool, worth their input total.
  In the value pool of the shielded change, the outputs are the payments in that value pool
  and the shielded change outputs, worth the payments plus the whole surplus.
  In every other value pool, the outputs are the payments in it. For a transaction
  without a shielded change output, the outputs in every value pool are the payments in
  it, whatever the surplus is.
- **Change mode.** Where the change of a transaction goes, and in how many outputs (`ChangeMode`). A
  change mode has shielded change outputs in one value pool (`ChangeMode.shielded`): one change
  output, or a split into two or more change outputs (`ChangeOutputs`). Or it has one transparent
  change output (`ChangeMode.transparent`). Or it has no change output
  (`ChangeMode.noChangeOutput`), and then it holds its successor. One shielded change output can
  have the value zero when the caller gave a change memo. No other change output has it. The change
  destination of a change mode is `ChangeMode.destination`, `none` for transparent change and for a
  change mode without a change output. The number of its change outputs is `ChangeMode.outputCount`.
  The definitions by cases on the form of a change mode or of a successor are in the modules `Mode`
  and `ModeRuleV1`, and that of the dust cutoff of a successor (`DustOutputPolicy.dustCutoff`) is in
  the module `NoChangeRuleV1`.
- **Split.** A change mode with two or more change outputs (`Split`, `ChangeOutputs.split`). A split
  has a positive least value for each of its outputs, in the order of the outputs, largest first.
  `Split.ofList?` builds a split from a list, and returns `none` for a list with fewer than two
  elements, not in that order, or with an element 0. So no output of a split is worth 0
  (`SplitDivision.pos_of_mem_divide`). The wallet gives each output of a split at least its least
  value. The wallet divides the rest of the surplus in equal parts, or adds all of the rest to the
  first output (`SplitDivision`). With equal parts, the first output also receives the remainder of
  the integer division.
- **Dust action.** What the wallet does with a surplus that is positive and less than the policy
  dust threshold, when the change mode has one shielded change output (`DustAction`): `reject`,
  `allowDustChange` or `addDustToFee`. The three actions are those of `DustAction` in
  `zcash_client_backend`. The result for a split does not depend on the dust action. For a
  transparent change output, the dust action decides which of two thresholds is the change threshold
  (`transparentChangeThreshold`). Without a change output, the wallet can admit more positive
  surpluses under `addDustToFee` than under the other two (`SurplusToFee`).
- **Policy dust threshold.** A setting of the wallet in zatoshis, which can be zero: for a shielded
  change output `DustOutputPolicy.dustThreshold`, and for a transparent change output a value for
  the input class of an input that spends the output (`DustOutputPolicy.transparentDustThreshold`).
  The structure `DustOutputPolicy` holds the dust action and these thresholds. When the caller sets
  one threshold, it is the threshold of every change output. When the caller sets none, the wallet
  uses default thresholds (`DustOutputPolicy.withDefaults`): under every fee rule, the floor of the
  input class of an input that spends the output, from the floors that the fee rule states
  (`FeeRule.floor`, and `FeeRule.transparentInputFloor` for a transparent input). Under a fixed rule
  every default threshold is 0, so no positive surplus is below a default threshold. The relay dust
  threshold of a transparent change output also applies with the policy dust threshold 0.
- **Transparent change output.** A transparent output of the wallet for the change: its serialized
  size, and the kind and the size slot of an input that spends it (`TransparentChange`). It is not a
  coinbase output, so the input class of that input has the coinbase status `false`
  (`TransparentChange.inputClass`).
- **Post-quantum change output.** A transparent change output of the kind `postQuantum`
  (`TransparentChange.IsPostQuantum`). The structure `PostQuantumChange` holds its size and the size
  slot of an input that spends it, and `PostQuantumChange.toTransparentChange` is the transparent
  change output.
- **Relay dust threshold.** For the serialized size of a transparent output, a value in zatoshis:
  nodes do not relay a transaction with a transparent output that is worth less
  (`relayDustThreshold`). It is a policy of the nodes and not a consensus rule. It is always
  positive, and it is neither the policy dust threshold nor the floor of an input class.
- **`maxSurplusToFee`.** A cap in zatoshis. The wallet adds a surplus to the fee only if the surplus
  is at most `maxSurplusToFee`. With one shielded change output, the wallet adds a surplus to the
  fee only with a change memo, and the surplus is also less than the policy dust threshold. The
  wallet sets `maxSurplusToFee` to ten times the least ZIP 317 fee of any transaction at the target
  height.
- **Settings of rule V1.** The dust output policy, `maxSurplusToFee`, the way in which the wallet
  divides an amount among the outputs of a split, and whether the caller gave a change memo
  (`ChangeSettings`).
- **Change memo.** A memo that the caller wants on the change. Only a shielded change output can
  carry it. The settings of rule V1 hold whether the caller gave one (`ChangeSettings.hasMemo`).
  Without one, no change output is worth 0: the condition on the value of a change output is that
  the value is positive or the caller gave a change memo (`ChangeSettings.AllowsChangeValue`). The
  list of a change strategy also depends on the change memo. `SearchContext.withMemo` is the fixed
  context with or without a change memo, and `RuleContext.withMemo` is the context of rules V0 to V3
  with or without one. The lists of change modes stay as they are in both. For the lists of a change
  strategy, apply `SearchContext.withMemo` before `SearchContext.withStrategy`, which computes the
  lists from the settings of its context.
- **Rule V1.** The rule by which the wallet decides what to do with the surplus (`ruleV1`, and
  `transparentRuleV1` for a transparent change output). For one shielded change output with a change
  memo (`ruleV1WithMemo`), the wallet admits every surplus, except a surplus that is positive and
  less than the policy dust threshold under `reject`. The change output is worth the surplus, and
  the transaction pays the fee. Under `addDustToFee`, the wallet adds to the fee a surplus that is
  less than the policy dust threshold and at most `maxSurplusToFee`, and the change output is worth
  zero. Without a change memo, the wallet refuses each surplus for which the change output would be
  worth zero, and the rule is the same for every other surplus (`ruleV1_one_eq`). For a split, the
  wallet admits a surplus of at least the sum of the least values, and the transaction pays the fee.
  For a transparent change output, the wallet admits a surplus of at least the change threshold, and
  never the surplus 0. The change output is worth the whole surplus, and the transaction pays the
  fee. Without a change output (`noChangeRuleV1`), the wallet admits the surplus 0 under every dust
  action. It admits a positive surplus only when the surplus is at most `maxSurplusToFee`, and one
  of two conditions holds: the change output of the successor would hold exactly 0, under every dust
  action, or it would hold less than its dust cutoff, under `addDustToFee`. In the first case the
  transaction pays the mode fee of the successor. Without a successor or without an auxiliary fee,
  it admits only the surplus 0. The transaction pays the fee plus the surplus.
  `ChangeMode.RuleV1Admits` is the condition under which the wallet admits a surplus in a change
  mode, and `RuleV1Admits` is that condition for shielded change outputs. For a candidate in a
  change mode, `RuleContext.RuleV1Holds` is `ChangeMode.RuleV1Admits` at the surplus of the
  candidate, and `RuleContext.ruleV1Result?` is the result at its mode fee and surplus. `ruleV1` is
  a function over natural numbers. A caller that stores its result as amounts of type `Zatoshis`
  must check the range.
- **Change threshold.** A value of a change mode with a change output (`changeThreshold`). For one
  shielded change output with a change memo, the change threshold is the policy dust threshold under
  `reject`, and zero under the other two dust actions. Without a change memo, it is the greater of 1
  and the cutoff from which the change output has a positive surplus whole
  (`ChangeSettings.wholeSurplusThreshold`). That greater number is the least surplus that the wallet
  admits (`ruleV1Admits_iff_of_not_hasMemo`). For a split, the change threshold is the sum of the
  least values. For a transparent change output, it is the relay dust threshold under
  `allowDustChange`, and under the other two dust actions the dust cutoff: the greater of the relay
  dust threshold and the policy dust threshold (`DustOutputPolicy.transparentDustCutoff`). The
  wallet admits every surplus of at least the change threshold (`ChangeMode.MeetsThreshold`). Below
  the change threshold, the wallet admits only the surplus 0, and only for one shielded change
  output with a change memo. A change mode without a change output has no change threshold, and no
  candidate is sufficient in it. When the change threshold exceeds `MAX_MONEY`, the change threshold
  has no value of type `Zatoshis` (`changeThreshold?`, and `ChangeMode.changeThreshold?` for a
  change mode).
- **List a change mode.** The change strategy of the wallet is its implementation of
  `ChangeStrategy` of the crate `zcash_client_backend`. The change strategy of the
  wallet lists a change mode when the change strategy includes the change mode among the
  change modes that the wallet may use for a transaction.
- **Condition for listing a change mode.** The change strategy of the wallet lists a split only if
  the dust action is `allowDustChange`, or each least value is at least the policy dust threshold
  (`ChangeOutputs.Listable`). The change strategy can list one change output, shielded or
  transparent, and a change mode without a change output, under every dust action. The wallet does
  not test this condition when it applies rule V1.
- **Set of value pools.** A function from the value pools to `Bool` (`PoolSet`). The
  value pool `x` is in the set `s` when `s x = true`.
- **Candidate.** A set of inputs of a transaction: notes and transparent outputs (`Candidate`). The
  model represents a candidate by its spend counts and its input totals.
- **Source value pool.** A value pool in whose notes the spend count of a candidate is
  positive (`Candidate.sources`). For a transaction, a value pool from which the
  transaction spends at least one note.
- **Agreement of the spend counts and the input totals.** For every input class, the spend
  count of a candidate is 0 exactly when the input total of the candidate is 0
  (`Candidate.CountsAgree`). The spend counts and the input totals of a set of notes agree
  when every note of the set is worth more than 0.
- **Usable value pool.** A value pool whose closure state is not "not active", whose
  bundle a transaction of the version that the wallet creates can have, for which the
  wallet can compute an anchor at the anchor height, and whose bundle the wallet can build in
  the form that applies under its closure state (`RuleContext.usable`).
- **Value pools in which the account can receive change.** The usable value pools for
  which the account has a receiver, and that are not in the second stage of closure
  (`RuleContext.canReceiveChange`).
- **Mode fee.** For a change mode and spend counts, the fee under the fee rule of the
  wallet for the layout of a transaction with that change mode and those spend counts
  (`RuleContext.modeFee`). In the context of the rules, the mode fee is a given function.
  The mode fee is the argument `fee` of rule V1, and the fee of the balance equation. The
  mode fee under a fee rule is `LayoutContext.modeFeeUnder`: the fee under the rule for the
  total logical actions of the layout. A context of the rules has the mode fee under a
  fee rule when its field `modeFee` is that function (`RuleContext.HasModeFee`).
  `RuleContext.withModeFee` is the context with the field replaced by that function.
- **Source class.** For a candidate, an input class with a positive spend count. A value pool is a
  source value pool exactly when its notes are a source class.
- **Source summary.** The source value pools of a transaction, and two facts about its source
  classes: whether one holds coinbase outputs, and whether one holds post-quantum outputs
  (`SourceSummary`). A change strategy of this model reads the source value pools and these two
  facts about the source classes, and nothing else about them. The source summary of a candidate is
  `Candidate.sourceSummary`. For a candidate of notes it is that of the notes of its source value
  pools (`SourceSummary.ofPools`, `Candidate.NotesOnly.sourceSummary_eq`). Two candidates can have
  the same source value pools and different source summaries.
- **Change modes that the change strategy lists.** For a source summary, the list of change modes
  that the change strategy of the wallet lists, most preferred first (`RuleContext.changeModes`).
  The change strategy has other inputs besides the source summary. A context holds the list that the
  change strategy returns for one fixed choice of those other inputs, and every use of one context
  refers to that one list. Rule V3 for a change mode `m` is membership of `m.withoutSplit` in that
  list.
- **Context of the rules.** The values that the wallet uses when it applies rules V0 to
  V3, for one evaluation of a candidate (`RuleContext`): the closure states, the
  payouts, the settings of rule V1, the usable value pools, the value pools in which the
  account can receive change, the mode fee, and the change modes that the change
  strategy lists.
- **Guarantees of the context.** Six facts about the context that the wallet guarantees before it
  applies rules V0 to V3 (`RuleContext.Guarantees`). No usable value pool is in the state "not
  active". Every value pool that holds a payment is usable. No value pool in the first or the second
  stage of closure holds a payment, also none of the value zero. The account can receive change only
  in a usable value pool that is not in the second stage of closure. The change of a listed change
  mode goes only to a value pool in which the account can receive change. A change mode that the
  change strategy lists has its change in a value pool in the first stage of closure only if that
  value pool is a source value pool. The facts about listed change modes constrain only change modes
  with shielded change outputs.
- **Change strategy of the wallet.** In the model, a change strategy of the wallet is the settings
  on which its list of change modes for a payment depends (`ChangeStrategy` of the model, not the
  trait of that name in `zcash_client_backend`). The change strategies of that crate also have a fee
  rule, a dust policy and a change memo. The structure of the model has none of them: they are
  values of the fixed context. The structure has the policy for transparent change
  (`TransparentChangePolicy`, with the values `shieldChange`, `transparentChangeAllowed` and
  `requireTransparentChange`), the fallback value pool, and two transparent change outputs. The
  first is the post-quantum change output of a transaction with a source class with post-quantum
  outputs (`PostQuantumChange`). The second is that of every other transaction, of the kind of the
  change receiver of the account. A transparent change output is absent when the account has no
  receiver for it, and when the wallet does not know the size of an input that spends it. The two
  outputs are inputs of the model: the wallet sets them from the receivers of the account and from
  the input sizes that it knows. The model has no relation between them: the second can have any
  kind, also the kind `postQuantum`, when the first is absent.
- **List of a change strategy.** The list of change modes of a change strategy of the wallet for a
  payment, when it is asked for one change output (`ChangeStrategy.modes`). It is a function of the
  change strategy, whether the caller gave a change memo, the closure states, the value pools in
  which the account can receive change, the kind of the attempt and the source summary. The list has
  one change mode for each of its change outputs. A change mode without a change output comes before
  them exactly when the caller gave no change memo. So no list is empty without a change memo
  (`ChangeStrategy.modes_of_not_hasMemo`), and the list is this one change mode when it has no
  change output. With a change memo, the list is empty when it has no change output. The list
  depends on no value of an input or of a payout, and not on the dust action.
- **Change outputs of the list of a change strategy.** For the arguments of the list of a change
  strategy, the change outputs of the list, most preferred first (`ChangeStrategy.changeOutputs`).
  They are shielded change outputs or the transparent change output. The shielded ones are one
  change output in each of the value pools of the shielded change (`ChangeStrategy.shieldedChange`).
  The policy of the change strategy says which change outputs the list has. With `shieldChange`,
  they are those of `ChangeStrategy.shieldedChange`
  (`ChangeStrategy.changeOutputs_of_shieldChange`). With `transparentChangeAllowed`, they are the
  same, and the transparent change output when `ChangeStrategy.shieldedChange` is empty
  (`ChangeStrategy.changeOutputs_of_transparentChangeAllowed`). With `requireTransparentChange`,
  they are the transparent change output, also when `ChangeStrategy.shieldedChange` is not empty
  (`ChangeStrategy.changeOutputs_of_requireTransparentChange`). No payment with this policy has a
  source class with coinbase outputs
  (`SearchContext.isSourceClass_eq_false_of_requireTransparentChange`), so without a change memo the
  list of every attempt has the transparent change output that the account has
  (`SearchContext.transparent_mem_listedModes_of_requireTransparentChange`). There is no transparent
  change output with a change memo or with a source class with coinbase outputs
  (`ChangeStrategy.transparentChange`). There is none either when the account has no receiver for
  it, or when the wallet does not know the size of an input that spends it
  (`ChangeStrategy.transparentChange?`). Whether `ChangeStrategy.shieldedChange` is empty is a fact
  of one transaction, because a value pool in the first stage of closure takes change only when it
  is a source value pool (`ChangeStrategy.shieldedChange_eq_nil_iff`). Each change output occurs
  once, and a transparent one is the only one (`ChangeStrategy.changeOutputs_nodup`). With a source
  class with post-quantum outputs, a transparent change output is a post-quantum change output
  (`ChangeStrategy.isPostQuantum_of_mem_modes`).
- **Fixed context with the lists of a change strategy.** For a fixed context and a change strategy
  of the wallet, the fixed context whose change modes are the lists of the change strategy
  (`SearchContext.withStrategy`). It also holds whether the policy is `requireTransparentChange`
  (`SearchContext.requiresTransparentChange`). It has the guarantees for every change strategy, when
  the closure states, the payouts, the usable value pools and the value pools in which the account
  can receive change satisfy the four guarantees that are not about a list
  (`SearchContext.guarantees_withStrategy`).
- **Value pools of the shielded change.** For a change strategy of the wallet, the value pools in
  which it can list shielded change, most preferred first (`ChangeStrategy.changePools`). They do
  not depend on the policy. With the policy `requireTransparentChange`, the list has no shielded
  change in any of them. For the kind `general`, they are the open value pools in which the account
  can receive change, the last value pool of the pool order first. If there is none, they are the
  source value pools in the first stage of closure in which the account can receive change
  (`ChangeStrategy.generalPools`). For the kind `paymentPool`, they are the source value pools in
  which the account can receive change, and if there is none, those for the kind `general`. Without
  a source value pool, the fallback value pool comes first when it is one of these value pools.
- **List without splits.** The list of change modes that the change strategy returns when it is
  asked for one change output (`BaseList`): it has no split, and the successor of each change mode
  without a change output is the change mode directly after it, or none for the last change mode of
  the list (`SuccessorsFollow`). For given change modes with one change output, `baseListOf` is the
  list of them, with or without a change mode without a change output before them, and it is a list
  without splits (`baseList_baseListOf`). A list without splits that has no change mode with a
  change output (`ListsChangeOutput`) is empty, or it is one change mode without a change output and
  without a successor (`SuccessorsFollow.eq_noChangeOutput_of_not_listsChangeOutput`).
- **Split change mode.** A change mode with two or more change outputs (`ChangeMode.IsSplit`).
- **One shielded change output.** A change mode with one change output in a value pool
  (`ChangeMode.IsOneShieldedOutput`).
- **Change mode without a split.** For shielded change outputs in a value pool: one change output in
  that value pool (`ChangeMode.withoutSplit`). A change mode that is not a split is its own change
  mode without a split.
- **Rule V3.** For the source summary of the candidate, the change strategy of the wallet lists
  the change mode without a split (`RuleV3`, with `ChangeMode.withoutSplit`). For a change mode that
  is not a split, rule V3 is membership in the list. For a split, rule V3 does not depend on the
  number of change outputs or their least values. Rule V3 depends on a candidate only through its
  source summary (`ruleV3_iff_of_sourceSummary_eq`).
- **Rule V0.** The payouts with the ZIP 233 amount, plus the mode fee, are worth at most
  the sum of the input totals of the candidate (`RuleV0`).
- **Surplus of a candidate.** For a candidate in a change mode, the sum of the input
  totals, minus `Payouts.total`, minus the mode fee (`RuleContext.surplus`). The value is a
  natural number, and it is the surplus only when rule V0 holds. Under rule V0 the
  balance equation holds for it (`ruleV0_balance`). The checked surplus
  (`RuleContext.surplus?`) is `none` exactly when rule V0 fails.
- **Rule V2 at the surplus.** Rule V2 for a candidate in a change mode, with the surplus
  of the candidate (`RuleContext.RuleV2Holds`).
- **Forms of rule V2.** For every value pool in the first stage of closure, the condition
  of form 1 if the change does not go to the value pool, and the inequality of forms 2
  and 3 if the change goes to the value pool (`RuleV2Forms`). Under the hypotheses of
  `ruleV2_iff_forms`, rule V2 holds exactly when the forms hold. Under the guarantees of the
  context, a closed value pool holds no payment. Let every source value pool of a candidate be
  usable, and let rule V3 hold. Then rule V2 holds at every value pool to which the change does not
  go (`ruleV2At_of_changePool_ne`). Let the change go to a value pool in the first stage of closure.
  Let the spend counts and the input totals of the candidate agree, and let rule V0 hold. Then rule
  V2 holds exactly when the input totals of the input classes other than the notes of that value
  pool sum to less than the payouts with the ZIP 233 amount, plus the mode fee
  (`ruleV2Holds_iff_of_changePool_firstStage`).
- **Admissible.** A candidate is admissible in a change mode when rule V3 holds, the sum
  of the input totals is at most `MAX_MONEY`, and rules V0, V2 and V1 hold, with rule V2
  and rule V1 at the surplus of the candidate (`Admissible`). The wallet applies the
  rules in the order V3, V0, V2, V1 and reports the first rule that fails. After rule V3
  and before rule V0, the wallet tests that the sum of the input totals is at most
  `MAX_MONEY`. Only the reported failure depends on the order. The wallet applies the
  rules only to candidates whose source value pools are usable and whose spend counts
  and input totals agree. Neither condition is part of any of the rules.
- **Sufficient.** A candidate is sufficient in a change mode when the candidate is admissible in the
  change mode and its surplus is at least the change threshold of the change mode (`Sufficient`,
  `ChangeMode.MeetsThreshold`).
- **Lower-bound mode on a set of source value pools.** A change mode with a change output is a
  lower-bound mode on a set of value pools unless the change goes to a value pool in the first stage
  of closure and some other value pool is in the set (`LowerBoundModeOn`). The lower-bound mode for
  a candidate and the lower-bound mode for an attempt are this property for their source value
  pools.
- **Lower-bound mode.** A change mode with a change output is a lower-bound mode for a candidate
  unless the change goes to a value pool in the first stage of closure and some other value pool is
  a source value pool of the candidate (`LowerBoundMode`): the change mode is a lower-bound mode on
  the source value pools of the candidate. The definition depends on the candidate only through its
  source value pools. A change mode whose change goes to a value pool that is not in the first stage
  of closure is a lower-bound mode for every candidate. For a change mode for which rule V3 holds,
  under the guarantees of the context, the change goes to a value pool in the first stage of closure
  only if that value pool is a source value pool. Under these two conditions, a change mode with a
  change output is not a lower-bound mode exactly when rule V2 has its third form: the change goes
  to a source value pool in the first stage of closure, and the candidate has another source value
  pool. The definition also covers change modes that rule V3 excludes. A change mode whose change
  goes to a value pool in the first stage of closure that is not a source value pool is not a
  lower-bound mode when another value pool is a source value pool. Transparent change goes to no
  value pool, so a change mode with transparent change is always a lower-bound mode. A change mode
  without a change output is never a lower-bound mode. In a lower-bound mode, rule V2 has two cases
  for a value pool in the first stage of closure. For such a value pool that does not receive the
  change, the condition of rule V2 is a lower bound on the input total of that value pool. For such
  a value pool to which the change goes, with its notes as the only source class, the condition does
  not depend on the input totals, when rule V0 holds and the spend counts and the input totals
  agree.
- **Candidate with more value.** For a candidate `c`, a candidate `c'` with `c.TotalsLe c'`
  (`Candidate.TotalsLe`): the two candidates have the same spend counts, and each input total of
  `c'` is at least the input total of `c` in the same input class. The theorems about `c'` have four
  more hypotheses, each theorem those that it needs. The spend counts and the input totals of `c`
  agree. The spend counts and the input totals of `c'` agree, so `c'` has the input total 0 in each
  input class with the spend count 0. The sum of the input totals of `c'` is at most `MAX_MONEY`. In
  every input class without a value pool, `c'` has the input total of `c`: with more value in a
  transparent input class, rule V2 can fail in a value pool in the first stage of closure to which
  the change goes. The properties of `c'` alone do not exclude a candidate `c` with a spend of the
  value 0, so the agreement of `c` is a separate hypothesis. In a lower-bound mode, if `c` is
  sufficient, then `c'` is sufficient (`sufficient_of_totals_le`). Candidates with the same spend
  counts have the same layout, so `c'` is within the limits exactly when `c` is
  (`sufficient_and_withinLimits_iff_of_totals_le`). With a positive input total in a value pool that
  is not a source value pool, rule V2 can fail when that input total grows. An admissible `c` need
  not have an admissible `c'`: under `reject`, with more value, the surplus 0, which the wallet
  admits with a change memo, can become a surplus that is positive and less than the policy dust
  threshold. Without a change memo, an admissible `c` in a lower-bound mode has an admissible `c'`
  (`admissible_of_totals_le`).
- **Note.** A note of a value pool, with its value in zatoshis and its position in the
  note commitment tree of the value pool (`Note`). A note does not hold its value pool.
  Equality of two values of `Note` compares both fields. Within the list of one value
  pool, the position determines the note: the eligible notes of one value pool have
  distinct positions, so two values of `Note` with one position and two values are never
  both eligible notes of that value pool. Notes of different value pools can have the same
  position. The total value of a list of notes is `Note.valueSum`.
- **Attempt.** One try of the wallet during input selection (`Attempt`). Each attempt has a set of
  source value pools (`Attempt.sources`, and `EligibleNotes.attemptSources` for its eligible
  notes), lock classes (`AttemptLocks`), a kind (`AttemptKind`), and a list of transparent outputs
  that every candidate of the attempt spends (`Attempt.outputs`). The change mode is not part of an
  attempt. Two attempts can have the same source value pools and lock classes and differ in their
  kind. The wallet makes each of them for which the change strategy lists a change mode.
- **Eligible note.** A note of an attempt that the wallet can select: a note in a source
  value pool of the attempt that the wallet can spend in the attempt, and that is worth
  more than the floor (`EligibleNotes`). The structure `EligibleNotes` holds the eligible
  notes of each value pool as a list without two notes at the same position. A value pool
  that is not a source value pool of the attempt has no eligible note. The structure also
  permits a source value pool of the attempt without an eligible note; the wallet makes no
  such attempt. Every theorem of the model holds for each order of the lists. The structure
  also holds the transparent outputs that every candidate of the attempt spends
  (`EligibleNotes.outputs`). The total value of the eligible notes and of these outputs is
  `EligibleNotes.totalValue`.
- **Selection.** A set of distinct eligible notes for each value pool (`Selection`). The
  model holds the set as a list of eligible notes without two notes at the same position.
  Every set of distinct eligible notes has such a list, in each order of its notes. Two
  selections with the same notes have the same candidate
  (`Selection.candidate_eq_of_mem_iff`). The structure also permits a selection without a
  note in a source value pool of the attempt; the wallet generates no candidate from such
  a selection. A selection with a note in each source value pool of the attempt has a
  candidate whose source value pools are those of the attempt
  (`Selection.sources_candidate_eq_of_ne_nil`).
- **Candidate of a selection.** The candidate with the number of selected notes of each
  value pool as its spend count there, and their total value as its input total there
  (`Selection.candidate`, `Candidate.ofNotes`). In each transparent input class, it has the
  number and the total value of the transparent outputs that every candidate of the attempt
  spends. Its spend counts and input totals agree, because each eligible note and each
  transparent output is worth more than 0. Its input totals sum to at most the total value of
  the eligible notes and of these outputs. With one more note at the end of the list of one value
  pool, the candidate of the notes is the candidate with one more note in that value pool
  (`Candidate.addsNote_ofNotes_update_append`, and
  `Candidate.addsNote_ofNotes_update_take_succ` for the first `k + 1` notes of a list
  against its first `k` notes).
- **All-notes candidate.** The candidate of the selection of all eligible notes of an
  attempt (`EligibleNotes.allNotes`).
- **Most valuable first.** A list of notes is ordered most valuable first when each note of
  the list is worth at least every note after it (`MostValuableFirst`). Such a list can hold
  notes of equal value in either order.
- **Arrangement ordered most valuable first.** For each value pool, a permutation of the
  eligible notes of the value pool that is ordered most valuable first
  (`MostValuableArrangement`). Among the notes of one lock class, storage lists notes of equal value
  by position (`Note.mostValuableBefore`, `EligibleNotes.byValue`). In a list by value of both lock
  classes, a note of the preferred lock class comes before a note of the other lock class of equal
  value (`NoteOrder.mergeLists`). The theorems on the most valuable notes and their dominance hold
  for every arrangement ordered most valuable first. For a value pool with queries, the lists of a
  search are in the order of storage when they agree with the view of the wallet
  (`SearchLists.AgreesWith`). The theorems that transfer the order of the view to the lists of a
  search have that agreement as a hypothesis.
- **Most valuable notes.** For note counts `n` and an arrangement ordered most valuable
  first, the first `n x` notes of the arrangement in each value pool `x`
  (`MostValuableArrangement.mostValuable`). In each value pool `x`, their number is the
  lesser of `n x` and the number of eligible notes of `x`
  (`MostValuableArrangement.counts_mostValuable`). They are a selection with the note
  counts `n` when no value pool has fewer than `n x` eligible notes. A selection with the
  note counts `n` exists exactly then (`EligibleNotes.exists_selection_counts_iff`). In
  one value pool, for a count `k` at most the number of eligible notes, the first `k` notes
  of an arrangement ordered most valuable first have the greatest total value among all sets
  of `k` distinct eligible notes of that value pool
  (`MostValuableFirst.valueSum_le_valueSum_take`). The theorem requires distinct notes: in
  a list that holds one note twice, two copies of that note are not a set of two distinct
  notes. For the candidate `c` of a selection `s`,
  the candidate `c'` of the most valuable notes with the note counts of `s` satisfies
  `c.TotalsLe c'` (`MostValuableArrangement.totalsLe_mostValuable`). With notes of equal
  value, several sets of notes are most valuable notes, and all of them have the same candidate
  (`MostValuableArrangement.candidate_mostValuable_eq`). The all-notes candidate is the
  candidate of the most valuable notes for its own note counts.
- **Dominance of the most valuable notes.** Let the total value of the eligible notes and of the
  transparent outputs that every candidate of the attempt spends (`EligibleNotes.totalValue`) be at
  most `MAX_MONEY`. Let the candidate of a selection be sufficient in a change mode that is
  a lower-bound mode for that candidate. Then the candidate of the most valuable notes with
  the note counts of the selection is sufficient in that change mode. The layout of either
  candidate is within the limits exactly when the layout of the other is
  (`MostValuableArrangement.dominance`). Let `m` be a lower-bound mode for the candidate of
  the most valuable notes for `n`. If some selection with the note counts `n` is
  sufficient in `m` and within the limits, then the candidate of the most valuable notes
  for `n` is sufficient in `m` and within the limits
  (`MostValuableArrangement.sufficient_and_withinLimits_of_exists`). When no value pool `x`
  has fewer than `n x` eligible notes, some selection with the note counts `n` is
  sufficient in `m` exactly when the candidate of the most valuable notes for `n` is
  (`MostValuableArrangement.exists_sufficient_iff`). Without that bound the converse
  direction is false, because the most valuable notes for `n` then hold fewer notes. The
  dominance can fail in a change mode that is not a lower-bound mode, for an admissible
  candidate that is not sufficient, and when the eligible notes and these outputs are worth more
  than `MAX_MONEY` in all. It need not fail there: when only one selection has the note counts `n`,
  the candidate of the most valuable notes is the candidate of that selection.
- **One more note.** For a candidate `c`, a value pool `x` that is a source value pool of
  `c`, and a value `v`: a candidate `c'` with the spend counts `c.counts.addOne (.notes x)`, the
  input total `c.totals (.notes x) + v` in the notes of `x`, and the input totals of `c` in every
  other input class (`c.AddsInput c' (.notes x) v`, `Candidate.AddsInput`). In a lower-bound
  mode, under a fee rule, a sufficient candidate stays sufficient with one more note
  (`sufficient_of_addNote`), when the spend counts and the input totals of `c` agree, `v`
  is at least the floor, and the sum of the input totals of the larger candidate is at most
  `MAX_MONEY`. With `v` equal to the floor, the surplus does not fall; with `v` greater
  than the floor, the surplus grows.
- **Inputs of `balanceInMode`.** The spend counts of a candidate, and the input total of
  each input class as an amount of type `Zatoshis` (`BalanceInputs`). Each input total is
  at most `MAX_MONEY`, and the sum of the input totals can exceed `MAX_MONEY`.
  The candidate with these spend counts and input totals is
  `BalanceInputs.toCandidate`.
- **Fee argument.** The argument of `balanceInMode` that holds the result of the fee rule
  of the wallet for the change mode and the spend counts: `some fee` for the fee `fee`,
  and `none` when the wallet could not compute the fee under its fee rule.
- **Agreement of the fee argument.** A fee that the fee argument holds equals the mode fee of the
  context (`RuleContext.FeeAgrees`). The theorems that compare `balanceInMode` with `Admissible`
  have this agreement as a hypothesis. Those about rule V1 also have the hypothesis that the
  argument of the auxiliary fee is the auxiliary fee of the context. The result of `balanceInMode`
  does not depend on the mode fee of the context.
- **Successor.** The change mode with one change output, shielded or transparent, that follows a
  change mode without a change output directly in the list without splits (`Successor`,
  `ChangeMode.successor?`). The last change mode of the list has none. In the list of a change
  strategy without a change memo, the successor is the first change output of the list, or none when
  the list has no change output. Two change modes without a change output and with different
  successors are different change modes.
- **Dust cutoff.** For a successor (`DustOutputPolicy.dustCutoff`): the policy dust threshold for a
  shielded change output, and the greater of the relay dust threshold and the policy dust threshold
  for a transparent one. It is a natural number, and can differ from the change threshold: under
  `addDustToFee` the change threshold of one shielded change output is 0 with a change memo, and at
  most `maxSurplusToFee + 1` without one.
- **Auxiliary fee.** For a change mode without a change output: the mode fee of its successor for
  the same spend counts, as an amount (`RuleContext.auxiliaryFee?`). It is `none` when that mode fee
  exceeds `MAX_MONEY`, and for a change mode without a successor. It is an argument of rule V1 for a
  change mode and of `balanceInMode`. The definition has no condition on the dust action or on the
  surplus, and the model has no notion of when the wallet asks the fee rule for the auxiliary fee.
  Whether the wallet admits a surplus depends on the auxiliary fee only for a positive surplus of at
  most `maxSurplusToFee` (`ChangeMode.ruleV1Admits_iff_of_auxiliaryFee`).
- **Surplus for a fee.** The sum of the input totals, minus `Payouts.total`, minus a given
  fee, and 0 when this difference is negative (`RuleContext.surplusWith`). For the mode
  fee, this value is the surplus of the candidate.
- **First failure of rule V2.** The first value pool in the pool order for which the rule
  of its closure state fails under rule V2 (`RuleContext.firstRuleV2Failure?`).
- **`balanceInMode`.** The function by which the wallet applies rules V3, V0, V2 and V1 to a
  candidate in a change mode, with amounts of type `Zatoshis`. The wallet applies the tests in this
  order: rule V3, the fee, the sum of the input totals at most `MAX_MONEY`, rule V0, rule V2 and
  rule V1. The result is the first failure (`ModeError`), or the values of the change outputs and
  the fee that the transaction pays (`TransactionBalance`). The result does not include the dummy
  outputs of the layout. Under the agreement of the fee argument and of the auxiliary fee, the
  function returns a result exactly when the fee argument holds a fee and the candidate is
  admissible (`balanceInMode_isOk_iff`).
- **Errors of `balanceInMode`.** The six constructors of `ModeError`, one for the failure of each
  test: `changeModeNotPermitted` (rule V3), `feeUnavailable` (the wallet could not compute the fee
  under its fee rule), `inputTotalOutOfRange` (the sum of the input totals exceeds `MAX_MONEY`),
  `valueTooLow` (rule V0), `closedPoolDeposit` (rule V2) and `changeBelowThreshold` (rule V1).
- **Required amount of "value too low".** The payouts with the ZIP 233 amount plus the
  fee that the function received as its fee argument, when this sum is at most
  `MAX_MONEY`. Under the agreement of the fee argument, rule V0 holds for a candidate with
  the same spend counts exactly when the sum of its input totals is at least this
  amount.
- **Value pool of "closed pool deposit".** The first value pool in the pool order for which rule V2
  fails, for a candidate that passes the tests before rule V2
  (`balanceInMode_eq_closedPoolDeposit_iff`). Under the guarantees of the context, and when every
  source value pool of the candidate is usable, this value pool is in the first stage of closure,
  and the change goes to it (`balanceInMode_closedPoolDeposit_changePool`).
- **Conversion of a result of rule V1.** The change values and the fee of a result of rule V1 as
  amounts of type `Zatoshis` (`RuleV1Result.toBalance`, and `ChangeMode.applyRuleV1_toBalance` for a
  result of rule V1 for a change mode). The arguments include proofs that each of these values is at
  most `MAX_MONEY`. In `balanceInMode`, these proofs follow from the earlier tests.
- **Real output.** An output of a bundle that is a payment or a change output in the value
  pool of the bundle (`BundleLayout.realOutputs`).
- **Dummy output.** An output of a bundle that is not a real output
  (`BundleLayout.dummyOutputs`). A builder creates each dummy output with the value zero.
- **Padding.** The dummy spends and the dummy outputs that a builder adds to a bundle, so
  that the bundle has at least a minimum number of outputs or actions. The default minimum of
  a builder is 2 (`defaultPaddingMinimum`). A builder adds no dummy output to a bundle with
  separate spends and outputs in a value pool in the second stage of closure.
- **Padding of a caller.** The padding that the caller passes for the action bundle of a
  value pool (`BundlePadding`, the type `BundlePadding` of `zcash_primitives`): whether a
  builder builds the bundle when the bundle has no spend and no real output, and the least
  number of actions of the bundle. A padding requires the bundle when its field
  `bundleRequired` is `true`. The default padding (`BundlePadding.default`) does not require
  the bundle and has the minimum `defaultPaddingMinimum`. For `r` requested actions, a builder
  of `orchard` 0.17.0 builds `BundlePadding.actions` actions: the larger of `r` and the minimum
  when `0 < r`; `max minimum 1` for `r = 0` when the padding requires the bundle; and 0
  otherwise. The layout context holds a padding for each value pool
  (`LayoutContext.padding`). A builder takes no padding argument for a bundle with separate
  spends and outputs (`BundleStyle.takesPadding`), and builds that bundle with the default
  padding. A padding requires a bundle of a style (`BundleStyle.requiresBundle`) when its field
  `bundleRequired` is `true` and a builder takes a padding argument for the style. For the default
  padding, the hypothesis that the padding does not require the bundle holds for every style by
  `rfl`. Each hypothesis that `defaultPaddingMinimum` or `1 + defaultPaddingMinimum` bounds the
  minimum of the padding holds for the default padding by `fun _ => by decide`. The theorems about a
  bundle that its padding requires do not apply to the default padding.
- **Bundle style.** How a builder places the spends and the outputs of a bundle
  (`BundleStyle`). A bundle with separate spends and outputs has spend descriptions and
  output descriptions, as the Sapling bundle has. In an action bundle, each action holds
  one spend and one output. A spend and an output can share an action in the Orchard
  bundle before NU6.3 and in the Ironwood bundle. A spend and a real output never share
  an action in the Orchard bundle from NU6.3. The layout context holds the style of each
  value pool.
- **Outputs enabled.** Whether a builder must build the bundle of a value pool with its
  outputs enabled (`outputsEnabled`): `false` exactly for a value pool in the second stage
  of closure. The wallet must pass this value as the flag `enableOutputs` to a builder of
  action bundles that supports the flag. For an action bundle with no real output, the
  numbers are the same with either value of the flag.
- **Empty bundle.** A bundle with no spend and no real output. Each number of an empty
  bundle is 0, except for an action bundle that its padding requires: that bundle has
  `max minimum 1` actions, each with a dummy spend and a dummy output, and both numbers are its
  actions (`BundleLayout.ofCounts_zero_zero_of_required`). These actions count toward the
  logical actions and the ZIP 218 numbers of the transaction
  (`LayoutContext.logicalActions_layout_of_required`,
  `LayoutContext.zip218Total_layout_of_required`).
- **Logical actions of a bundle.** The part of the bundle in the logical actions of the
  ZIP 317 fee (`BundleLayout.logicalActions`). The number is the larger of the spends and
  the outputs with padding (`BundleLayout.logicalActions_ofCounts`). For an action bundle
  the outputs with padding are the actions. One more spend in a non-empty bundle adds at
  most one logical action, for every padding. The first spend of an empty bundle adds
  `BundleLayout.firstSpendActions` logical actions. The number is `defaultPaddingMinimum` for a
  bundle whose outputs a builder pads, and one for a bundle with separate spends and outputs in
  a value pool in the second stage of closure. For an action bundle the number is
  `max 1 minimum` when the padding does not require the bundle, and 0 when it does. With the
  default padding the number is at most `defaultPaddingMinimum`. The shielded logical actions of
  a transaction are the sum over the value pools (`TransactionLayout.logicalActions`).
- **ZIP 218 number.** The number that ZIP 218 bounds for a bundle
  (`BundleLayout.zip218Count`). The number is the spends plus the outputs with padding for
  a bundle with separate spends and outputs, and the number of actions for an action
  bundle.
- **Layout.** For each shielded bundle of a transaction: the spends, the real outputs, the
  dummy outputs, the logical actions and the ZIP 218 number (`BundleLayout`,
  `TransactionLayout`). For the transaction, also its transparent part
  (`TransactionLayout.transparent`, `TransparentLayout`): the number of inputs of each
  transparent input class, the serialized size of one input of each class, and the serialized
  size of each transparent output. The layout of a transaction is the value of
  `LayoutContext.layout` for the layout context, the context of the rules, the change mode
  and the spend counts. The field `TransactionLayout.shielded` holds the layout of the
  shielded bundle of each value pool. The
  real outputs in a value pool are the payments there, and the change outputs of the
  change mode when its change goes to that value pool.
- **Layout context.** The values that the wallet uses to compute the layout and its size
  estimate (`LayoutContext`): the style of each bundle, the padding that the caller passes for the
  bundle of each value pool, the number of bytes for each spend of each value pool, the size
  estimate, and the serialized size of a transparent input of each kind and size slot
  (`LayoutContext.inputSize`). The size of an input of a transparent input class is the size of
  its kind and its size slot (`LayoutContext.classSize`), the same for both coinbase statuses.
- **Size estimate.** An upper bound in bytes on the serialized size of a transaction, as
  a function of its layout. In the model, the size estimate is a given function of the
  layout (`LayoutContext.sizeEstimate`). The theorems have three separate properties as
  hypotheses. First, the estimate does not fall when the numbers of a layout grow: for
  two layouts with `TransactionLayout.NumbersLe`, the estimate of the first is at most
  that of the second (`LayoutContext.EstimateMonotone`). For layouts built from counts,
  the estimate then does not fall when the spends or the real outputs of a bundle grow
  (`LayoutContext.EstimateMonotone.ofCounts`). Second, the estimate covers the spends:
  it is at least the spends of each value pool times the number of bytes for each spend
  of that value pool (`LayoutContext.EstimateCoversSpends`). Third, that number of bytes
  is positive (`LayoutContext.ValidEstimate.spendSize_pos`). The theorem about the cap has
  the second and the third property as hypotheses. The theorems about a larger vector of
  spend counts have the first. The second property alone holds with 0 bytes for each
  spend, which makes every cap 0, so positivity is a separate property.
  `LayoutContext.ValidEstimate` holds these three properties. Fourth, the estimate covers the
  transparent inputs: it is at least the input bytes of each transparent input class
  (`LayoutContext.EstimateCoversTransparentInputs`). The theorem about the cap of a transparent
  input class has the fourth property and a positive size of the class as hypotheses.
- **Limits.** Four kinds of bound on the layout of a transaction (`Limits`, `Limit`): for each value
  pool, a limit on the ZIP 218 number of its bundle; a limit on the sum of the ZIP 218 numbers, the
  global budget of ZIP 218; a bound on the size estimate; and the byte budget of the transparent
  inputs. A value of `Limits` holds the effective values. For each limit other than the byte budget,
  the effective value is the lesser of the configured value and the value under the consensus rules
  at the target height, and the configured value where the consensus rules have no such limit at the
  target height. The effective value of the byte budget is the lesser of the configured byte budget
  and the effective size bound; the consensus rules have no byte budget of their own. The model
  contains no computation of that minimum. The theorems of the model hold for every value of
  `Limits`, also one whose byte budget is more than its size bound. A layout is within the limits
  when it respects each of them (`Limits.WithinLimits`), and breaks a limit when it does not respect
  that limit (`Limits.Respects`). The wallet tests the limits in the order of `Limit.order`: the
  bundle of each value pool in the pool order, then the sum, then the size bound, then the byte
  budget. The wallet reports the first limit that the layout breaks (`Limits.firstBreak?`). A layout
  can break the size bound alone, the byte budget alone, or both; in the last case the wallet
  reports the size bound.
- **Byte budget.** The greatest transparent input bytes of a transaction
  (`Limits.transparentInputBudget`, the limit `Limit.transparentInputBytes`). The transparent input
  bytes of a layout are the sum over the transparent input classes of the number of inputs times the
  size of an input of the class, without a weight of a fee rule
  (`TransparentLayout.totalInputBytes`). The limits of the model (`Limits`) have none on the number
  of transparent inputs. Only a coinbase shielding has a limit on that number: the count of the
  caller (`PathBound.coinbaseInputs`).
  The effective value of the byte budget is the lesser of the configured byte budget and the
  effective size bound; the consensus rules have no byte budget of their own.
- **No payment in a bundle with separate actions.** No value pool whose bundle has
  separate actions holds a payment (`LayoutContext.NoPaymentInSeparateActions`). When
  cross-address transfers are disabled, the builder of `orchard` refuses every plain
  output, also an output to the address of a spent note, and adds change through a
  separate path. The wallet sends a payment for such a value pool to another value
  pool. Under this condition every real output of such a
  bundle is a change output.
- **Cap.** For a value pool, the lesser of two numbers (`Limits.cap`). The first is the
  limit on the bundle of the value pool, minus 2 when a builder pads the outputs of that
  bundle, and 0 when that difference is negative (`Limits.bundleCap`). The second is the
  size bound divided by the number of bytes for each spend of the value pool, rounded
  down (`Limits.sizeCap`). With a size estimate that covers the spends and a positive number of
  bytes for each spend of the value pool, the spend count of the value pool in every layout within
  the limits is at most the cap (`Limits.counts_le_cap`). The cap does not depend on the
  paddings (`Limits.cap_withPadding`): with a large minimum, a layout whose spend counts are
  at the cap can break the limit on its bundle.
- **Cap of a transparent input class.** For a transparent input class, the lesser of the byte
  budget and the size bound, each divided by the size of an input of the class and rounded down
  (`Limits.transparentCap`). For a class of the size 0 the cap is 0. For a class with a positive
  size and a size estimate that covers the transparent inputs, the spend count of the class in
  every layout within the limits is at most the cap (`Limits.counts_le_transparentCap`), and a
  class whose cap is 0 has no input (`Limits.counts_eq_zero_of_transparentCap_eq_zero`). The cap
  need not be reached.
- **The layout is a function of the change mode and the spend counts.** The numbers with a limit,
  among them the size estimate, are functions of the layout context, the context of the rules, the
  change mode and the spend counts. `LayoutContext.layout` is a function of these four values. A
  transaction has exactly the change outputs of its change mode (`LayoutContext.layout_realOutputs`
  for shielded change outputs, and `LayoutContext.layout_transparent_outputSizes` for a transparent
  change output), and the layout depends on the context of the rules only through the closure
  states, the number of payments in each value pool and the sizes of the transparent outputs
  (`LayoutContext.layout_congr`).
- **The numbers do not fall when the counts grow.** In a fixed change mode, each number with a
  limit, and the logical actions, do not fall when a spend count grows. For fixed spend counts and a
  fixed value pool of the change, the same numbers do not fall when the number of change outputs
  grows (`LayoutContext.layout_numbersLe`, `LayoutContext.sizeEstimate_layout_le`). For the size
  estimate, both facts hold when the estimate does not fall as the numbers of a layout grow
  (`LayoutContext.EstimateMonotone`). The transparent input bytes do not depend on the change mode,
  and do not fall when a spend count grows (`LayoutContext.totalInputBytes_layout_le`). The dummy
  outputs alone can fall when a real output is added. The consequence, under the same condition on
  the estimate: in a fixed change mode, if spend counts break a limit, then all spend counts at
  least as large in each input class break that limit too (`Limits.not_respects_of_counts_le`).
- **Logical action.** The unit of the ZIP 317 fee. The logical actions of a transaction
  are the shielded logical actions plus the logical actions of the transparent part. Under
  ZIP 317, the logical actions of the transparent part are the larger of its input actions
  and its output actions (`FeeRule.transparentActions`, `TransparentRates.actions`). With the
  legacy input bytes `T`, the post-quantum input bytes `P`, the output bytes `O`, and the rates
  `D`, `U` and `w` of the rule, the input actions are `ceilDiv (w * T + P) (w * D)` and the output
  actions are `ceilDiv O U` (`ceilDiv`). The fixed rule has no logical action of the transparent
  part. The total logical actions of a layout under a fee rule are its shielded logical actions
  plus the logical actions of its transparent part under the rule
  (`TransactionLayout.totalLogicalActions`).
- **Marginal fee.** The fee in zatoshis for each logical action under ZIP 317. Under the
  standard ZIP 317 rule, the marginal fee depends on the target height: 5,000 zatoshis
  before the fee reduction of ZIP 2009, and 1,000 zatoshis from it
  (`zip317::marginal_fee`). A non-standard ZIP 317 rule has its own marginal fee at every
  height. In the model, the marginal fee is a parameter of the ZIP 317 rule.
- **Grace actions.** A number of logical actions under ZIP 317. A transaction with fewer
  logical actions pays the fee of the grace actions. The standard number is 2
  (`GRACE_ACTIONS`, `zip317GraceActions`).
- **Fee rule.** The rule under which the wallet computes the fee of a transaction from its
  logical actions (`FeeRule`). Under the ZIP 317 rule with the marginal fee `f` and `g`
  grace actions, the fee for `n` logical actions is `f * max g n`. Under the fixed rule,
  the fee is the same for every transaction. The standard ZIP 317 rule has 2 grace
  actions (`FeeRule.standard`). A ZIP 317 rule also holds the rates of its transparent part
  (`TransparentRates`): the legacy input bytes for one logical action `D` (`inputBytesPerAction`),
  the output bytes for one logical action `U` (`outputBytesPerAction`), and the number `w` of
  post-quantum input bytes that count as one legacy input byte (`legacyByteWeight`). The standard
  rates are 150, 34 and 1 before NU8, and 160, 34 and 5 from NU8.
- **Floor.** The greatest difference between the fee for `n + 1` logical actions and the
  fee for `n` logical actions under a fee rule, over all `n` (`FeeRule.floor`): the
  marginal fee for the ZIP 317 rule, and 0 for the fixed rule. The fees are natural
  numbers, and the difference is taken before any test of the range of `Zatoshis`. The
  difference is at most the floor for every `n`, also below the grace actions
  (`FeeRule.fee_succ_le`), and equals the floor for some `n` (`FeeRule.exists_fee_succ_eq`). The fee
  rule states its floor: the floor of the parameters of a search (`SearchContext.params_floor`) and
  the default policy dust threshold of a shielded change output
  (`DustOutputPolicy.withDefaults_dustThreshold`) are the value `FeeRule.floor` of the rule.
- **Floor of an input class.** The floor of the fee rule for the notes of a value pool, and for a
  transparent input class `t` the marginal fee times `ceilDiv a (w * D)`, where `a` is the weighted
  size of an input of `t`: `w` times its size for a legacy class, and its size for a post-quantum
  class (`LayoutContext.classFloor`, `FeeRule.transparentInputFloor`). Under the fixed rule the
  floor of every class is 0 (`LayoutContext.classFloor_fixed`). With one more input of a transparent
  input class, also the first input of the class, the mode fee is at most the mode fee before plus
  the floor of the class; with one more note of a value pool that is already a source, it is at most
  the mode fee before plus the floor of the rule
  (`LayoutContext.modeFeeUnder_addOne_le_classFloor`). For a transparent input class, for some spend
  counts, the mode fee with one more input of the class is the mode fee before plus exactly the
  floor (`LayoutContext.exists_modeFeeUnder_addOne_eq_classFloor`). So no smaller number is such a
  bound for all spend counts (`LayoutContext.classFloor_le_of_forall`). The floor of the notes of a
  value pool is the floor of the eligible notes and of the dust notes of the search.
- **Minimum fee.** The least fee under a fee rule for any number of logical actions
  (`FeeRule.minimumFee`): the marginal fee times the grace actions for the ZIP 317 rule
  (`zip317::minimum_fee` for the standard rule), and the fixed fee for the fixed rule. The
  wallet sets `maxSurplusToFee` to ten times the minimum fee of the standard ZIP 317 rule
  at the target height (`FeeRule.maxSurplusToFee`), whatever the fee rule of its change
  strategy, also for a fixed fee (`RuleContext.MaxSurplusToFeeStandard`).
- **Checked mode fee.** The mode fee under a fee rule as an amount of type `Zatoshis`, and
  `none` when the mode fee exceeds `MAX_MONEY` (`LayoutContext.modeFeeUnder?`). The wallet
  passes the checked mode fee to `balanceInMode` as the fee argument in every call
  (`balanceInModeUnder`). For a context that has the mode fee under the rule, the checked
  mode fee agrees with the mode fee of the context (`RuleContext.feeAgrees_of_hasModeFee`).
- **The laws of the mode fee.** The mode fee does not depend on the input totals. In a
  fixed change mode, the mode fee does not fall when a spend count grows. For fixed spend
  counts and a fixed value pool of the change, the mode fee does not fall when the number
  of change outputs grows. With one more spend in a value pool that is already a source,
  the mode fee is at most the mode fee before plus the floor
  (`LayoutContext.modeFeeUnder_addOne_le_of_pos`), for every padding. With one more spend in
  any value pool, also the first spend of an empty bundle, the mode fee is at most the mode
  fee before plus the floor times the larger of 1 and the logical actions that the first spend
  adds to the bundle of that value pool (`LayoutContext.firstSpendActions`), for every padding
  (`LayoutContext.modeFeeUnder_addOne_le_firstSpend`). When the first spend adds at most
  `defaultPaddingMinimum` logical actions, as it does with the default padding, the bound is
  `defaultPaddingMinimum` times the floor (`LayoutContext.modeFeeUnder_addOne_le_padding`).
- **The surplus after one more input.** Let one more input worth `v` be added to a candidate
  (`Candidate.AddsInput`): a note of a source value pool, or a transparent input, also the first of
  its class. Write `floor` for the floor of its input class, `S` and `F` for the sum of the input
  totals and the mode fee before, and `S'` and `F'` after. Without any further hypothesis,
  `S + F' + v ≤ S' + F + floor`
  (`sumClasses_add_modeFeeUnder_add_le_of_addInput`): the difference `S' - F'` as an integer exceeds
  `S - F` when `v` exceeds the floor. The surplus of the model is a natural number. Its strict
  growth holds under rule V0 for the smaller candidate (`surplus_lt_of_addInput`). For an input
  worth at least the floor, the surplus does not fall, with no condition on rule V0
  (`surplus_le_of_addInput`). For such an input, under rule V0 for the smaller candidate, and with
  the sum of the input totals of the larger candidate at most `MAX_MONEY`, the larger candidate has
  a checked mode fee (`modeFeeUnder?_isSome_of_addInput`).
- **Least count.** For a predicate on the natural numbers and a range `lo … hi`, the least
  count of the range at which the predicate holds. `LeastCount.least p lo hi` is a binary
  search for it (`LeastCount.search`). The function returns a count of the range at which `p`
  holds, or `none`. Its twin `LeastCount.run` follows the same recursion and records the counts
  at which it evaluates `p` (`LeastCount.probes`). Their number is at most `k` when the range
  has fewer than `2 ^ k` counts, so at most 9 for a range of at most 300 counts. Two predicates
  that agree on the range have the same result and the same evaluations.
- **Kept upward.** A predicate is kept upward on a range when, for every count `k` with
  `lo ≤ k < hi`, the predicate holds at `k + 1` whenever it holds at `k`
  (`LeastCount.KeptUpward`). For such a predicate, `LeastCount.least` returns the least count,
  and `none` exactly when no count of the range satisfies the predicate. For another predicate,
  the function can return a count that is not the least, or `none` although some count
  satisfies the predicate.
- **Last value pool and earlier value pools.** The source value pools of an attempt are in the
  pool order (`PoolSet.members`). The last of them is the last value pool of the attempt
  (`Attempt.lastPool?`), and the others are the earlier value pools (`Attempt.earlierPools`). The
  last value pool is also a field of a family (`Family.last`).
- **Family.** For an attempt with several source value pools: fixed notes of the earlier value pools
  as a selection (`Family.earlier`), the last value pool, and a list of distinct eligible notes of
  the last value pool (`Family.order`). The member with the count `a` (`Family.member`) holds the
  notes of the selection outside the last value pool, and the first `a` notes of the list in the
  last value pool. Every candidate also spends the transparent outputs of the attempt
  (`EligibleNotes.outputs`). The family consists of the members with the counts from 1 to the length
  of the list. The member with the count `a + 1` is the member with the count `a` with one more note
  in the last value pool (`Family.addsNote_member_succ`). Members with positive counts have the same
  source value pools, so a change mode is a lower-bound mode for all of them or for none of them.
  For each choice of the earlier counts, the wallet uses up to two families, as its policy for the
  selection of notes says, both with the most valuable notes of the earlier value pools: the family
  of the most valuable notes, and the family with every eligible note of the last value pool in the
  order by age: by position within each lock class, the eligible notes of the preferred lock class
  first. The structure also permits any list of distinct eligible notes of the last value pool, such
  as the first notes of a longer list, and other earlier notes. The statements within a family hold
  for every such list. The transfer from an arbitrary selection to the least sufficient count holds
  for the family of the most valuable notes, and for a family whose list is the first notes of its
  list, up to their number.
- **Family of the most valuable notes.** For an arrangement ordered most valuable first and
  note counts `n`, the family with the most valuable notes for `n` as the notes of the earlier
  value pools and the arrangement of the last value pool `x` as the list
  (`MostValuableArrangement.family`). Its member with the count `b` has the candidate of the
  most valuable notes for `n` with `b` in place of `n x`.
- **Evaluation and probe.** For a candidate, a layout context, a fee rule, a context and a change
  mode, the evaluation of the candidate (`Candidate.evaluate`) is `balanceInModeUnder` on the inputs
  of the candidate (`Candidate.inputs?`), and its probe (`Candidate.probe`) is the result of the
  evaluation and the test of the change threshold (`Candidate.meetsThreshold`). For a family, the
  evaluation of a member (`Family.evaluate`) is the evaluation of its candidate, on the inputs of
  the member (`Family.memberInputs?`). Its value is `none` when the input totals of the member
  cannot be represented as amounts, an error of `balanceInModeUnder`, or a balance. The probe of a
  family (`Family.probe`) is, for a change mode with a change output, the predicate on counts that
  the wallet evaluates in the binary search for a sufficient member: the probe of the candidate of
  the member, which is `true` when the evaluation returns a balance and the surplus is at least the
  change threshold (`Family.meetsThreshold`). Under a fee rule that the context has as its mode fee,
  the probe returns `true` exactly when the candidate is sufficient (`Candidate.probe_eq_true_iff`,
  `Family.probe_eq_true_iff`). A probe whose balance returns an error has the value `false`; the
  wallet ends its search with the error of the fee rule instead. For a change mode without a change
  output, no candidate is sufficient, so the probe is `false`, and the wallet evaluates another
  predicate (see "Step of a binary search with errors"). For one change mode, under five conditions,
  the checked mode fee of every member is present, so no probe of the family has that error
  (`Family.modeFeeUnder?_isSome_member`): the context has the mode fee under the fee rule, the floor
  of the eligible notes is the floor of the fee rule, the eligible notes and the transparent outputs
  of the attempt are worth at most `MAX_MONEY` in all, the change mode is a lower-bound
  mode for the members, and some member with a positive count is sufficient in it.
- **Least sufficient count of a family.** The least count from 1 to `hi` whose member is
  sufficient in a change mode (`Family.leastCount`: `LeastCount.least` with the probe). In a
  lower-bound mode, under a fee rule, with eligible notes over the floor of that rule and worth
  at most `MAX_MONEY` in all, the probe is kept upward, so the function returns the least
  sufficient count, or `none` when no member of the range is sufficient. With a size estimate
  that does not fall when the numbers of a layout grow, the member with that count is within
  the limits whenever some member of the range is sufficient and within the limits. When the
  member with the least sufficient count is not within the limits, no member of the family is
  both.
- **Witness of the transfer.** Let the context have the mode fee under the fee rule, and let the
  floor of the eligible notes be the floor of that rule. Let the eligible notes and the transparent
  outputs of the attempt be worth at most `MAX_MONEY` in all. Let the size estimate not fall when
  the numbers of a layout grow. For the family of the most valuable notes, the member with the
  least sufficient count is within the limits whenever a witness exists
  (`MostValuableArrangement.leastCount_family`). The witness is a selection of the same eligible
  notes that is sufficient in the same change mode, for which that change mode is a lower-bound
  mode, and whose layout in that change mode is within the limits. It has the earlier counts of
  the family, a count from 1 to `hi` in the last value pool, and the count 0 in every other value
  pool. A selection with a greater count in the last value pool is no witness: the search over
  `1 … 1` can return `none` while a sufficient selection with two notes of the last value pool
  is within the limits. For a valid size estimate (`LayoutContext.ValidEstimate`), and with `hi` the
  lesser of the cap and the number of eligible notes of the last value pool, every selection within
  the limits has a count of at most `hi` there
  (`MostValuableArrangement.leastCount_family_cap`). For a family in another order, the member
  with the least sufficient count can be outside the limits while a witness exists.
- **Lock class.** The class of a spendable note or of a spendable transparent output under the
  policy of the wallet for locked notes (`LockClass`). The rules for an output are those for a note.
  A note is unlocked when it carries no lock, or when the expiry height of its lock is below the
  target height. A note is admitted-locked when it carries a lock that has not expired and the
  wallet admits the owner of the lock under that policy. No note has both lock classes. A spendable
  note whose lock has not expired and belongs to an owner that the wallet does not admit has no lock
  class. A note whose lock has expired is unlocked, whoever owns the lock. In the model, the lock
  class of each note and of each output is given.
- **Spendable note.** In a call, a note of a value pool that the account received there, that is
  unspent, whose nullifier and position storage knows, for which storage can produce a witness
  at the anchor height, and that satisfies the confirmations rule. The lock class and the bounds
  on the value belong to the query. In the model, the spendable notes that have a lock class are
  given: the structure `SpendableNotes` holds, for one value pool in one view of the wallet, the
  list of the spendable notes of each lock class. A spendable note whose lock has not expired and
  belongs to an owner that the wallet does not admit is in neither list. No two notes of the two
  lists have the same position. A spendable note can have the value 0. The notes of a wallet are
  worth at most `MAX_MONEY` each; the model does not assume this bound, and no theorem of the
  model has it as a hypothesis.
- **Order of a note list.** One of three orders (`NoteOrder`). Oldest first is the increasing
  order of position. Most valuable first is the decreasing order of value, and the increasing
  order of position among notes of equal value (`Note.mostValuableBefore`). Least valuable first
  is the increasing order of value, and the increasing order of position among notes of equal
  value. A list is in an order when the comparison of the order (`NoteOrder.before`) is `true`
  for every note and every note after it (`NoteOrder.Ordered`). On notes with distinct
  positions, each order is total: two lists in one order that are permutations of each other are
  equal (`NoteOrder.eq_of_perm_of_ordered`).
- **Query.** A request for one note list of one value pool (`NoteListQuery`): its lock classes, one
  lock class or both with the preferred one named (`AttemptLocks`), an order, the bound `minValue`,
  the optional bound `maxValue`, and the greatest length `maxNotes` of the list. The argument of the
  storage API is a positive `maxNotes`, and the wallet makes no query with the bound 0. In the
  model, the bound 0 gives an empty result. The value pool is not a field, because the model covers
  one value pool.
- **Qualifying set.** The spendable notes of the lock classes of a query that are worth more than
  `minValue`, and at most `maxValue` if the query has one (`SpendableNotes.qualifying`). Every
  qualifying note is worth more than 0. For one lock class, the sorted qualifying set
  (`SpendableNotes.sorted`) is the qualifying set in the order of the query. For both lock classes,
  it is the merge of the sorted qualifying sets of the two lock classes
  (`SpendableNotes.sorted_of_both`). In the merge for oldest first, every note of the preferred lock
  class comes before every note of the other lock class. In the merge for an order by value, the
  preferred lock class comes first among notes of equal value. For one lock class, the qualifying
  set and the order determine the sorted qualifying set. For both lock classes, the sorted
  qualifying set depends also on the lock class of each note and on the preferred lock class. The
  sorted qualifying set and the bound `maxNotes` determine the result.
- **Result of a query.** The note list that storage returns for a query
  (`SpendableNotes.answer`, `NoteList`): the first `maxNotes` notes of the sorted qualifying set,
  and the remainder. For a query for both lock classes, the result is defined as the function
  `NoteList.mergeLockClasses` of the results for each lock class: the first `maxNotes` notes of the
  merge of the two results, and the remainder from the two remainders and the notes that the bound
  cuts off. In the merge for oldest first, every note of the preferred lock class comes before every
  note of the other lock class. In the merge for an order by value, the preferred lock class comes
  first among notes of equal value. A
  backend can call this function, and a test can compare a backend with it.
- **Remainder.** The number of the qualifying notes of a query that are not in its result, and
  their total value as an optional amount (`Remainder`). The total value is absent exactly when
  the total value of those notes exceeds `MAX_MONEY`. The notes of the remainder are
  `SpendableNotes.remainderNotes`. The length of the result plus the count of the remainder is
  the number of qualifying notes, and the total value of the result plus the total value of the
  notes of the remainder is the total value of the qualifying notes; when the total value of the
  remainder is present, it is the total value of those notes, and the sum can still exceed
  `MAX_MONEY`. The remainder is empty, with the count 0 and the total value `some 0`, exactly
  when the qualifying set has at most `maxNotes` notes. Two queries that differ only in the order
  have the same qualifying set, so the wallet must not add their remainders. The qualifying set of
  a query for one lock class is part of that of the query for both, so the wallet does not add
  those two remainders either.
- **Checked total of a note list.** The total value of the notes of a note list plus the value of
  the total value of its remainder, when that total value is present, and `none` when it is
  absent (`NoteList.qualifyingTotal?`). For a result, a present checked total is the total value
  of the qualifying set. It is a natural number, and can itself exceed `MAX_MONEY`, so the
  wallet compares the sum of the checked totals of its lists with `MAX_MONEY` in its test of the
  range.
- **Call.** One request of the wallet to storage (`SpendableNotes.noteLists`): a list of excluded
  positions and a list of queries. Storage answers every query of the call from one view of the
  wallet, without the notes at the excluded positions (`SpendableNotes.excluding`), and returns
  one note list for each query, in the order of the queries. Within one value pool and one view,
  no two notes have the same position. The call of a search has no excluded position.
- **Eligible notes of a lock class.** The spendable notes of a lock class that are worth more
  than the floor (`SpendableNotes.eligible`). They are the eligible notes of a value pool for an
  attempt with that lock class alone (`EligibleNotes`).
- **Dust note.** A spendable note worth more than 0 and at most the floor (`SpendableNotes.dust`). A
  note worth 0 is neither an eligible note nor a dust note. The search selects no dust note. The
  wallet takes the dust notes of a value pool from its most-valuable list for the lock classes of
  the attempt of the result, in the order of the list (`SearchLists.dustNotes`,
  `SearchContext.dustIn`). With both lock classes, the list holds a dust note only when the two lock
  classes together have fewer eligible notes than the cap.
- **Queries of a search.** For the lock classes of an attempt, a floor and a cap, two queries with
  `maxNotes`
  equal to the cap and no `maxValue`: the oldest-first query
  with `minValue` equal to the floor (`NoteListQuery.oldestFirstQuery`), and the most-valuable
  query with `minValue` equal to 0 (`NoteListQuery.mostValuableQuery`). The qualifying set of the
  oldest-first query is the list of the eligible notes of the lock classes. The number of eligible
  notes is the length of its result plus the count of its remainder, and their total value is
  the total value of its result plus the total value of its remainder, when that total value is
  present. The wallet makes no query for a value pool with the cap 0. The
  qualifying set of the most-valuable query holds the eligible notes and the dust notes. In its
  result every eligible note comes before every dust note, its eligible notes are the result of
  the same query with `minValue` equal to the floor, and it holds a dust note exactly when the
  lock classes together have fewer eligible notes than the cap and have a dust note.
- **View of the wallet.** The spendable notes of each value pool and the spendable transparent
  outputs that have a lock class, in one view of the wallet (`WalletView`). Storage answers every
  query of one call from one view. Within one value pool and one view, no two notes have the same
  position. In one view, no two transparent outputs have the same outpoint
  (`WalletView.outpoints_nodup`).
- **Preferred lock class.** The lock class of the attempts that the wallet makes first
  (`AttemptLocks.preferred`). Under the policy for locked notes `preferLocked`, it is the
  admitted-locked class; under `preferUnlocked` and under `exclude`, it is the unlocked class
  (`LockedInputPolicy.preferred`). Under `exclude`, the wallet admits no lock owner, so no spendable
  note and no spendable transparent output is admitted-locked. The preference of the policy is the
  order of the two groups of attempts: the attempts with the preferred lock class alone come first.
- **Lock classes of an attempt.** The preferred lock class alone, or both lock classes with the
  preferred lock class first (`AttemptLocks`, `AttemptLocks.classes`). The wallet makes the
  attempts with the preferred lock class alone first, and then the attempts with both lock
  classes, except under `exclude` (`LockedInputPolicy.attemptLocks`,
  `LockedInputPolicy.admitsLocked`). Each source value pool of an attempt has an eligible note in
  the lock classes of the attempt, so the second group need not have the same attempts as the
  first. With two such value pools, one attempt has the first of them alone as its source. The
  lock classes of the policy are both lock classes, and the unlocked class
  alone under `exclude` (`LockedInputPolicy.largestLocks`).
- **Eligible notes of an attempt.** In each source value pool of the attempt, the eligible notes
  of the preferred lock class, followed by those of the other lock class when the attempt has
  both (`SpendableNotes.eligibleFor`, `WalletView.attemptEligible`). They are the union of the
  qualifying sets of the oldest-first queries of a search for the source value pools and the lock
  classes of the attempt.
- **Order by age.** Of the eligible notes of an attempt in one value pool: the eligible notes of
  the preferred lock class by position, followed by those of the other lock class by position
  (`WalletView.attemptByAge`). With both lock classes, this order is not the order by position: a
  younger note of the preferred lock class comes before an older note of the other lock class.
- **Order by value.** Of the eligible notes of an attempt in one value pool: by value from the
  greatest, among notes of equal value the notes of the preferred lock class first, and within
  one lock class by position (`WalletView.attemptByValue`, `WalletView.attemptOrder`). Its first
  notes can include notes of the other lock class: a note of the other lock class that is worth
  more comes first. The order is the only order of the eligible notes with these properties
  (`WalletView.eq_attemptOrder_of_perm_of_pairwise`).
- **Parameters of a search.** The floor, the cap of each value pool, the value pools for which the
  wallet makes queries, the policy for locked notes, and the source classes with the floor and the
  cap of each transparent input class (`SearchParams`). In the wallet, the cap of a value pool is
  `Limits.cap`, and the wallet makes no query for a value pool with the cap 0. Each property of
  these values that a proof uses is a hypothesis of its theorem. The parameters of the call of a
  search are `SearchContext.params`: the floor of the fee rule, the cap `Limits.cap` for the limits,
  the layout context and the closure states of the fixed context, the value pools with queries, the
  policy of the fixed context, the source classes `SearchContext.isSourceClass`, the floors
  `LayoutContext.classFloor` and the caps `Limits.transparentCap`.
- **Lists of outputs of a search.** For the lock classes of each attempt and each transparent input
  class, the most valuable spendable outputs of the class, with the cap of the class as the bound
  (`SearchLists.outputs`). Among outputs of equal value, those of the preferred lock class come
  first, and then the outpoint decides (`WalletView.outputsFor`). A query for outputs has the least
  value 0, so a list can hold an output that is not worth more than the floor of its class. For each
  class, the wallet also has the total value of all eligible outputs in the lock classes of its
  policy (`SearchLists.outputTotal?`), which is absent when it is more than `MAX_MONEY`, and their
  number (`SearchLists.outputCount`).
- **Lists of a search.** For each value pool and the lock classes of each attempt, the result of the
  oldest-first query and the result of the most-valuable query of a search, with the cap of the
  value pool as the bound; and the lists of outputs of the search with the total values and the
  numbers of the eligible outputs (`SearchLists`, `WalletView.searchLists`). The call of a search
  excludes no position. The wallet holds the lists of the value pools with queries for the lock
  classes of the attempts of its policy (`LockedInputPolicy.attemptLocks`): the preferred lock class
  alone, and both lock classes unless the policy for locked notes is `LockedInputPolicy.exclude`. It
  reads no other entry. Two values of the lists agree on value pools and lock classes when they hold
  the same note lists there (`SearchLists.AgreeOn`). With its other arguments fixed, every function
  of the note lists has the same value for two values that agree on the value pools and the lock
  classes that it covers (the congruence theorems `SearchLists.eligibleByValue_congr`,
  `SearchLists.passesRange_congr`, `SearchLists.valueLeastCount_congr` and the others of the same
  form), so the main theorems hold for every value that agrees with the view where the wallet made
  queries, for the value pools and for the source classes (`SearchLists.AgreesWith`, module
  `AgreeingLists`). The same agreement for given lock classes, whether or not they are those of the
  attempts, is `SearchLists.AgreesFor`. The counts, the totals, the all-notes candidate and the test
  of the range for the notes depend on no other note list than the oldest-first lists
  (`SearchLists.OldestFirstAgreeOn` and the congruence theorems
  `SearchLists.eligibleCount_congr_oldestFirst`, `SearchLists.eligibleTotal?_congr_oldestFirst`,
  `SearchLists.allNotesCandidate?_congr_oldestFirst` and
  `SearchLists.passesRange_congr_oldestFirst`).
- **Order of the transparent input classes.** The order in which the wallet goes through classes
  (`SearchContext.orderedClasses`): first the classes of the kinds that it spends before notes, and
  then those of the other kinds. Within one part, the class with the smaller input comes first; for
  equal sizes, the class without coinbase outputs (`SearchContext.classBefore`). The source classes
  of the request in this order are `SearchContext.orderedSourceClasses`.
- **Eligible transparent output.** An output of a source class in a list of the search that is worth
  more than the floor of its class (`LayoutContext.classFloor`). Those of one class and one list are
  `SearchContext.eligibleOutputsIn`. The wallet goes through the
  eligible outputs of the kinds that it spends before notes, and then separately through those of
  the other kinds. So an output of the other kinds never comes before the first sets, whatever its
  value. Both times, the order is that of `SearchContext.eligibleOutputs`: the most valuable first;
  among outputs of equal value, those with the smaller input first; for equal sizes, those that are
  not coinbase outputs first (`SearchContext.classBefore`); for the same coinbase status, by the
  order of the classes in `TransparentClass.all`; and within one class, in the order of the list.
- **Set of transparent outputs.** For the lock classes of a group, the wallet goes through the
  eligible outputs of the kinds that it spends before notes, and adds each output with which the
  input bytes of the set are within the byte budget. It passes over every other output
  (`SpendableOutput.growingSets`). The set after each added output is a first set
  (`SearchContext.firstSets`). The last of them, or the empty set, is `SearchContext.lastFirstSet`.
  From it, the wallet goes on in the same way through the eligible outputs of the other kinds
  (`SearchContext.laterSets`). For lists that agree with the view, no outpoint occurs twice in a set
  (`SearchContext.IsOutputSet.outpoints_nodup`).
- **Note list of an attempt.** A list of an attempt in a value pool that the wallet reads from the
  lists of a search, for the lock classes of the attempt. The list by value
  (`SearchLists.eligibleByValue`) is the eligible notes of the most-valuable list. The list by age
  (`SearchLists.eligibleByAge`) is the oldest-first list. In a source value pool, each note list of
  the attempt is the first notes, up to the cap, of the eligible notes of the attempt in its order
  (`WalletView.eligibleByValue_searchLists`, `WalletView.eligibleByAge_searchLists`). With both lock
  classes, they are the lists that a merge of the answers for each lock class gives
  (`WalletView.eligibleByValue_searchLists_eq_mergeLockClasses`,
  `WalletView.eligibleByAge_searchLists_eq_mergeLockClasses`). No dust note enters a note list of
  the attempt, and when the attempt has at most as many eligible notes in the value pool as the cap,
  a note list of the attempt is a permutation of all of them. The most-valuable list with its dust
  notes (`SearchLists.byValueWithDust`) has the list by value as its eligible notes.
- **Counts and totals from the lists.** For each value pool and the lock classes of an attempt, the
  number of eligible notes is the length of the oldest-first list plus the count of its remainder,
  and their total value is the checked total of the list when present (`SearchLists.eligibleCount`,
  `SearchLists.eligibleTotal?`). The numbers of the all-notes candidate of an attempt are these
  counts and totals, and the number and the total value of the transparent outputs that every
  candidate of the attempt spends in each transparent input class
  (`SearchLists.allNotesCandidate?`), so the wallet has them without the notes beyond the cap.
- **Test of the range for the notes.** For each set of lock classes of the attempts of its policy,
  the wallet adds the checked totals of the oldest-first lists of every value pool for which it
  makes queries, one list for each value pool, of the query for that set
  (`SearchLists.rangeTotal?`). The test of one set passes when every checked total is present and
  the sum is at most `MAX_MONEY` (`SearchLists.rangeWithin`), and the test of the range passes when
  the test of every set passes (`SearchLists.passesRange`). For an attempt, the wallet computes the
  numbers of the notes of the all-notes candidate from the oldest-first lists and their remainders
  for the set of lock classes of the attempt. The wallet makes the test for each set of lock classes
  of the attempts of its policy, each test independent of the other tests. So the tests cover every
  oldest-first list and remainder from which the wallet computes the numbers of the notes of an
  all-notes candidate, also for lists that are not the lists of one view
  (`SearchLists.allNotesCandidate?_isSome_of_passesRange`). In the test, the wallet reads no
  most-valuable list, so the test does not bound the notes of a most-valuable list that is not the
  list of a view. For the lists of a view, the test of the range passes exactly when the test for
  the lock classes of the policy passes (`WalletView.passesRange_eq_rangeWithin_largestLocks`). The
  test passes exactly when the eligible notes of the value pools with queries in the lock classes of
  the policy are worth at most `MAX_MONEY` in all (`WalletView.passesRange_iff`). A remainder
  without a total value fails the test. The wallet makes the test also when the search has no
  attempt. When the test passes, the eligible notes of every attempt of the policy whose source
  value pools have queries are worth at most `MAX_MONEY` in all
  (`WalletView.totalValue_le_of_passesRange`). The result of the test does not depend on a value
  pool without queries: its notes do not enter the sum. The test depends on no most-valuable list
  (`SearchLists.passesRange_congr_oldestFirst`).
- **Test of the range.** For each set of lock classes of the attempts of its policy, the wallet adds
  the sum of the test for the notes (`SearchLists.rangeTotal?`) and the total value of the eligible
  transparent outputs of the source classes (`SearchContext.outputsTotal?`). The second total covers
  all lock classes of the policy. The test passes when each total is present and each sum is at most
  `MAX_MONEY` (`SearchContext.passesRange`). For lists that agree with the view, the test passes
  exactly when the eligible notes and the eligible outputs of the source classes, in the lock
  classes of the policy, are worth at most `MAX_MONEY` together
  (`SearchContext.passesRange_iff_of_agreesWith`). The eligible notes of an attempt and a set of
  transparent outputs of its group are then worth at most `MAX_MONEY` together
  (`SearchContext.totalValue_le_of_passesRange`). For a request without a source class, the test is
  the test for the notes (`SearchContext.passesRange_of_no_sources`).
- **Families from the lists.** For an attempt, earlier counts and a last value pool: the most
  valuable notes of the earlier value pools from their lists by value (`SearchLists.earlierNotes`),
  and the first notes of the list by value or by age of the last value pool (`FamilyOrder`,
  `SearchLists.familyList`, `SearchLists.memberNotes`). The wallet computes the members, the probes
  and the least sufficient counts from the lists, the parameters and the transparent outputs that
  every candidate of the attempt spends (`SearchLists.valueMember`, `SearchLists.valueProbe`,
  `SearchLists.valueLeastCount`, and the same by age). As families of the eligible notes of the
  attempt they are `WalletView.valueListFamily` and `WalletView.ageListFamily`. When each earlier
  count is at most the cap of its value pool, these families have the members of the families of all
  eligible notes (`MostValuableArrangement.family` for `WalletView.attemptByValue`, and
  `WalletView.ageFamily`) for every count up to the cap of the last value pool, so the same probes,
  least sufficient counts and evaluations there. The next statements are for the caps `Limits.cap`
  and a valid size estimate (`LayoutContext.ValidEstimate`). The first is also for the floor of the
  fee rule, and for a context that has the mode fee under that rule. In the first, the eligible
  notes and the transparent outputs of the attempt are worth at most `MAX_MONEY` in all. For the
  family by value, in a lower-bound mode, the least sufficient count that the wallet computes from
  the lists, over the counts from 1 to the length of the note list of the attempt, is within the
  limits whenever a selection with the same
  earlier counts and a count of the last value pool from 1 to that length is sufficient and within
  the limits (`WalletView.valueLeastCount_searchLists_cap`). For the family by age, the statement is
  for a member of that family: a member of a family of all eligible notes that is within the limits
  is the member from the lists with the same count (`WalletView.valueMember_of_withinLimits`,
  `WalletView.ageMember_of_withinLimits`).
- **First value pools of a set.** For a set of value pools `s` and a number `k`, the set of the
  first `k` value pools of `s` in the pool order (`PoolSet.firstPools`). The value pools of a set
  in the pool order are `PoolSet.members`, and their number is `PoolSet.card`. When `s` has at
  most `k` value pools, the first `k` value pools of `s` are the value pools of `s`.
- **Payouts in one value pool.** Every payout of a request is a payment in the value pool `x`
  (`Payouts.InOnePool`) when the request has a payment in `x`, no payment in another value pool, no
  transparent payment and no ephemeral output of ZIP 320. A payment of the value zero counts as a
  payment, in `x` and among the transparent payments. The ZIP 233 amount is not a payout, and
  does not enter the condition. A request with no payment has its payouts in no value pool.
  `Payouts.onePool?` returns the value pool `x`.
- **Kind of an attempt.** The attempt in the value pool of the payments, or every other attempt
  (`AttemptKind`, with the values `paymentPool` and `general`). The change strategy of the wallet
  lists change modes for the kind of an attempt and a source summary (`SearchContext.listedModes`).
  The list for the notes of the source value pools alone is `SearchContext.changeModes`. For an
  attempt, the wallet takes the list for the source summary of its candidates
  (`Attempt.sourceSummary`, `Attempt.sourceSummary_ofNotes`).
- **Attempt in the value pool of the payments.** The attempt whose only source value pool is the
  value pool `x` that holds every payment of the request (the kind `paymentPool`). A group has this
  attempt when every payout is a payment in `x`, `x` has queries, `x` has an eligible note in the
  lock classes of the group, the change strategy lists a change mode for it, and the group has a
  round with the empty set of outputs. A group with a set of legacy outputs has no such round. Under
  the guarantees of the fixed context, all listed shielded change goes to `x` when the account can
  receive change in `x` (`SearchContext.changePool_of_mem_attempts_of_paymentPool`). When the
  account cannot, the attempt has the change modes of the attempt of the kind `general` with the
  only source value pool `x`. Its shielded change then goes to another value pool
  (`SearchContext.changeModes_of_mem_attempts_of_paymentPool`), and the attempt can also have
  transparent change. With a change strategy whose policy is `requireTransparentChange`, the attempt
  has no shielded change in either case. The guarantees allow transparent change and a change mode
  without a change output in every list. The list of a change strategy starts with a change mode
  without a change output exactly when the caller gave no change memo. Under the guarantees, `x` is
  open, and rule V2 holds for every candidate with the source value pool of the attempt, in every
  change mode for which rule V3 holds (`SearchContext.ruleV2_of_mem_attempts_of_paymentPool`).
- **Permitted value pool.** A value pool that the spend policy of the caller permits as a source
  (`SearchContext.permitted`). A value pool is a source value pool of an attempt only if it is
  usable and is a value pool of the request.
- **Value pools of the request.** The value pools that a request can have as sources, whether or not
  they are usable (`SearchContext.requestPools`). When the request names no ephemeral receiver, they
  are the permitted value pools (`SearchContext.requestPools_of_no_ephemeral`). A request that names
  an ephemeral receiver has no value pool, whatever the spend policy permits
  (`SearchContext.requestPools_eq_true_iff`). Such a request can still have a payment in a value
  pool, and shielded change. Take two requests that name an ephemeral receiver and differ in the
  permitted value pools alone. With the same other arguments, such as the lists, the change
  strategy, the reports of storage and the sweep plan, they have the same parameters of the call to
  storage, the same error of the first check that fails, and the same outcomes of the functions of a
  payment (`SearchContext.functions_withPermitted`) and of an all-funds request
  (`AllFundsRequest.functions_withPermitted`, `AllFundsRequest.finalFunctions_withPermitted`). For
  lists that agree with the view, no proposal of a payment that names an ephemeral receiver has a
  note (`SearchContext.proposeRequest_notes_eq_nil`). Under the assumptions of
  `AllFundsRequest.Assumptions`, no proposal of an all-funds request that names one has a note
  (`AllFundsRequest.maxSpendableFinal_notes_eq_nil`,
  `AllFundsRequest.everythingFinal_notes_eq_nil`).
- **Fixed context.** The inputs of a search that the search does not change, for all its attempts
  (`SearchContext`): the closure states, the payouts, the settings of rule V1, the usable value
  pools, the value pools in which the account can receive change, the permitted value pools, the
  transparent sources that the request names, the policy for locked notes, the note selection of the
  spend policy, the layout context, the fee rule, the limits, the change modes that the change
  strategy lists when it is asked for one change output (the split policy
  `SplitPolicy::single_output()` of `zcash_client_backend::fees`), for each kind of attempt and each
  source summary, and whether the policy of the change strategy of a payment is
  `requireTransparentChange` (`SearchContext.requiresTransparentChange`).
- **Note selection.** A setting of the spend policy of the caller, under which the wallet generates
  the candidates of an attempt (`NoteSelection`). The value `accumulate` is the value `Accumulate`
  of the type `NoteSelection` of `zcash_client_backend`. The value `preferFewest` has no counterpart
  in that type. The source value pools of an attempt are in the pool order, and the last of them is
  the last value pool. Under `accumulate`, the wallet first generates the candidates whose notes in
  the last value pool are the first notes of its list by age. It then generates the candidates whose
  notes there are the first notes of its list by value. Under `preferFewest`, the wallet generates
  only the candidates of the second kind.
- **Rule context of an attempt.** The context of rules V0 to V3 for the attempts of one kind
  (`SearchContext.ruleContext`, and `SearchContext.attemptContext` for an attempt): the values of
  the fixed context, the change modes for that kind, and the mode fee under the fee rule of the
  fixed context (`RuleContext.withModeFee`). It is a context of the rules, so every theorem about a
  context of the rules holds for it.
- **Value pools with queries.** The usable value pools of the request with a cap of at least 1
  (`SearchContext.queried`). The cap is `Limits.cap` for the limits, the layout context and the
  closure states of the fixed context (`SearchContext.cap`). The wallet makes the queries of a
  search for these value pools only.
- **Guarantees of the fixed context.** The facts about the fixed context that the wallet guarantees
  before a search (`SearchContext.Guarantees`): the rule context of each kind of attempt has the
  guarantees of a context of the rules; each list that the change strategy returns when it is asked
  for one change output is a list without splits, with its successors (`BaseList`); and, for the
  attempt in the value pool `x` of the payments, all listed shielded change goes to `x` when the
  account can receive change in `x`, and the list is that of the attempt of the kind `general` with
  the only source value pool `x` when the account cannot. Rule V3 for a change mode that is not a
  split, and a candidate with the source summary of an attempt, holds exactly when the change
  strategy lists that change mode for the attempt (`SearchContext.ruleV3_attemptContext_iff_mem`).
- **Value pools of a group.** For the lock classes of a group, the value pools with queries that
  have an eligible note in those lock classes. The wallet computes them from the oldest-first
  lists: the count of eligible notes is positive (`SearchContext.eligiblePools`). The same value
  pools from the view are `SearchContext.viewPools`. For lists that agree with the view, the two
  are equal for every group of the policy (`SearchContext.eligiblePools_eq_viewPools`).
- **Round.** The lock classes of a group, a set of transparent outputs that every candidate of the
  round spends, and whether the wallet searches the notes in the round (`Round`). The attempts of a
  round (`SearchContext.roundAttempts`) are the attempt with the outputs alone, when the set is not
  empty, and then the attempts with notes. The first of these is the attempt in the value pool of
  the payments, if the set is empty and the group has one. The attempts with the kind `general`
  follow, with the first one, the first two, and so on, of the value pools of the group as their
  source value pools. The wallet leaves out every attempt for which the change strategy lists no
  change mode, and makes the other attempts of the round.
- **Rounds of a request.** The rounds that the wallet makes, in their order
  (`SearchContext.rounds`): the groups of lock classes of the policy in the order of
  `LockedInputPolicy.attemptLocks`, and in each group its sets of transparent outputs
  (`SearchContext.groupRounds`). For each first set but the last, the round has no notes. The round
  with the last first set, or with the empty set when there is none, and the round of each later set
  have notes. The sets of a group grow strictly (`SearchContext.rounds_pairwise_grow`). For a
  request without a transparent source class, each group has one round, with the empty set and with
  notes (`SearchContext.rounds_of_no_sources`).
- **Attempts of a search.** The attempts of the rounds of the request, in their order
  (`SearchContext.attempts`), computed from the lists and the fixed context alone. The list has no
  two equal attempts. Every attempt has a source value pool, or a transparent output that every
  candidate of the attempt spends. For a request without a transparent source class, the attempts
  are those of `SearchContext.attempts_of_no_sources`, and their candidates spend no transparent
  output (`SearchContext.outputs_eq_nil_of_no_sources`).
- **Conditions for an attempt.** The conditions under which the wallet makes an attempt, for a list
  of rounds and the value pools of each group (`SearchContext.AttemptOf`): the attempt with the
  outputs of a round alone, the attempt of a round in the value pool of the payments under its
  conditions, or an attempt of a round with the kind `general` whose source value pools are the
  first `k` value pools of its group, for some `k` from 1 to their number; in each case with the
  lock classes and the outputs of the round, and with a change mode that the change strategy lists.
  An attempt is in the list of a search exactly when it satisfies the conditions for the rounds of
  the request and the value pools from the lists (`SearchContext.mem_attempts_iff`), and, for lists
  that agree with the view, for the value pools from the view
  (`SearchContext.mem_attempts_iff_of_agreesWith`).
- **Error that ends a search.** An error with which the wallet ends a search (`SearchError`): the
  fee rule returned an error (`feeUnavailable`), the sum of the input totals of a candidate exceeds
  `MAX_MONEY` (`inputTotalOutOfRange`), or an input total of a candidate exceeds `MAX_MONEY`, so the
  inputs of `balanceInMode` cannot be formed (`poolTotalOutOfRange`). The last two are impossible
  for a candidate whose input totals sum to at most `MAX_MONEY`. The model holds no payload of an
  error of the fee rule.
- **Failed test.** An error of `balanceInMode` that does not end a search: `changeModeNotPermitted`,
  `valueTooLow`, `closedPoolDeposit` or `changeBelowThreshold` (`ModeError.searchError?` is `none`).
  After a failed test, the wallet goes on with the next change mode. For a listed change mode that
  is not a split, and a candidate with the source summary of the attempt, the failed test is never
  `changeModeNotPermitted` (`SearchContext.balanceCall_ne_changeModeNotPermitted`). Under the
  guarantees of the fixed context, no change mode that the change strategy lists is a split.
- **Call of the balance function.** The result of `balanceInModeUnder` for a candidate, with the
  errors that end a search apart from the failed tests (`BalanceCall`, `Candidate.balanceCall`):
  a balance, a failed test, or an error that ends the search. A call returns a balance exactly when
  the candidate is admissible.
- **Limit test.** For a candidate of an attempt and a change mode: the layout of the change mode and
  the spend counts of the candidate is within the limits (`SearchContext.PassesLimitTest`).
- **Balance test.** For a candidate of an attempt and a change mode: the call of the balance
  function for the layout context and the fee rule of the fixed context and the rule context of the
  attempt (`SearchContext.balanceCall`). The change mode passes the balance test when the call
  returns a balance.
- **Evaluation of a candidate.** The work of the wallet for one candidate of an attempt
  (`SearchContext.evaluate`): the wallet goes through the change modes that the change strategy
  lists for the attempt, most preferred first. For each change mode, the wallet applies the limit
  test, and calls the balance function only when the change mode passes the limit test. The wallet
  stops at the first change mode that passes both tests, and at the first call that ends the
  search. The outcome (`EvaluationOutcome`) is the change mode and the balance at which the
  candidate passes, no change mode, or the error that ends the search. The calls of an evaluation
  are the change modes for which the wallet calls the balance function (`SearchContext.calls`).
- **Change mode that the wallet reaches.** In an evaluation, a change mode such that every change
  mode before it in the list fails the limit test, or passes it and fails the balance test without
  an error that ends the search (`SearchContext.FailsTests`).
- **Kind of record.** `RecordKind.withChange` for a change mode with a change output, and
  `RecordKind.withoutChange` for a change mode without a change output (`RecordKind`,
  `ChangeMode.recordKind`). The records of the two kinds are a pair of optional records (`Records`).
- **Record of a candidate that fails rule V1.** The candidate, a change mode in which the candidate
  passes the limit test and fails the balance test with `changeBelowThreshold`, and the surplus
  (`SurplusRecord`). The wallet has at most one such record of each kind of record: the record of
  the first change mode of that kind that the wallet reaches and in which the candidate passes the
  limit test and fails the balance test with that error. At the end of an evaluation, the wallet
  drops the record of a change mode without a change output when a change mode after it in the list
  fails the limit test for the candidate (`SearchContext.keptRecords`). So a candidate for which a
  later change output in the list breaks a limit has no such record. The wallet sets no record of a
  kind of which it already has one, and never replaces a record:
  `(sc.evaluate a c r).records = r.or (sc.evaluate a c .empty).records`
  (`SearchContext.evaluate_records_eq_or`). The outcome of an evaluation does not depend on the
  records before it (`SearchContext.evaluate_outcome_eq`). The wallet can set a record in an
  evaluation that then passes with a later change mode. A step of a binary search sets no record. A
  second evaluation of a candidate, with the records that the first returns, has the value of the
  first (`SearchContext.evaluate_evaluate_records`).
- **Step of a binary search with errors.** For a candidate and a change mode, the call of the
  balance function without a limit test (`Candidate.searchStep`): the error that ends the search, or
  `.ok b`. For a change mode with a change output, `b` is the probe of the candidate, so the step
  returns `.ok true` exactly when the candidate is sufficient in the change mode. For a change mode
  without a change output, `b` is the test of rule V0 (`Candidate.covers`), also when the call
  returns the failed test of another rule. So, for a candidate whose input totals sum to at most
  `MAX_MONEY`, the step returns `.ok true` exactly when rule V0 holds
  (`Candidate.okTrue_searchStep_iff_ruleV0`).
- **Binary search with errors.** The binary search over a step that can return an error
  (`LeastCount.leastErr`). The search evaluates the step at the counts at which the binary search
  without errors evaluates the predicate "the step returns `.ok true`" (`LeastCount.okTrue`), up to
  the first count at which the step returns an error, and then returns that error. Without such an
  error, the result is `.ok` of the least count of the binary search without errors. For the
  families from the note lists of the attempt, the searches are `SearchLists.valueLeastCountErr` and
  `SearchLists.ageLeastCountErr`.
- **Outcome of a search within an attempt.** A result, no result, or an error that ends the search
  (`AttemptOutcome`). A result holds the notes of a candidate in each value pool, and the change
  mode and the balance of its passing evaluation. The search returns the outcome together with the
  records after it (`AttemptRun`).
- **Run over a list of candidates.** The work of the wallet for a list of candidates of an attempt,
  in the order of the search (`SearchContext.runCandidates`). The wallet evaluates the candidates in
  order, each with the records after the evaluation before it. It stops at the first candidate that
  passes the evaluation, with a result, and at the first evaluation that ends with an error. When no
  change mode passes for any candidate, the outcome is "no result". The candidates that the wallet
  evaluates are `SearchContext.runEvaluated`. The record of a kind after the run is the record of
  that kind that the run is given, if any, and otherwise the record of that kind of the first
  evaluated candidate that sets one (`SearchContext.runCandidates_record`). The outcome does not
  depend on the records before the run.
- **Candidate of the first notes of a list.** For a list of notes, a value pool `x` and a count `k`:
  the candidate with the first `k` notes of the list in `x` and no note elsewhere (`Note.prefixIn`).
  The sequence of a list up to a bound holds these candidates for `k = 1, 2, …` up to the bound
  (`Note.prefixesIn`).
- **Bound on the size.** For an attempt, a value pool `x` and the length of a note list of the
  attempt: the least count `k` from 1 to the length at which every listed change mode breaks the
  limits with `k` spends in `x` (`SearchContext.BreaksAll`, the test `SearchContext.BreaksAllAt` for
  the spend counts with `k` in `x`, 0 in every other value pool, and the transparent outputs of the
  attempt in the transparent input classes), or the length when no count does
  (`SearchContext.sizeBound`). Under `LayoutContext.EstimateMonotone`, every greater count up to the
  length breaks the limits in every listed change mode too. The bounds of the two sequences use the
  lengths of the two note lists of the attempt (`SearchContext.ageBound`,
  `SearchContext.valueBound`).
- **Sequence by age and sequence by value.** For an attempt with the only source value pool `x`:
  the candidates of the first notes of the list by age of `x` up to the bound by age
  (`SearchContext.ageSequence`), and the candidates of the first notes of the list by value
  up to the bound by value (`SearchContext.valueSequence`). For lists that agree with the view, the
  candidates by value hold the most valuable notes. No sequence holds a candidate twice, and the two
  sequences can hold candidates with the same notes.
- **Candidates of an attempt with one source value pool.** The sequence by age followed by the
  sequence by value under the note selection `accumulate`, and the sequence by value under
  `preferFewest` (`SearchContext.oneSourceCandidates`). Each candidate also spends the transparent
  outputs of the attempt (`Attempt.outputs`).
- **Search within an attempt with one source value pool.** For an attempt and its only source value
  pool, the run over the candidates of the attempt, with the records before the search
  (`SearchContext.oneSourceSearch`).
- **A search followed by a further search.** For the value of a search and a further search: the
  value of the further search, with the records after the first, when the first has no result; and
  the value of the first otherwise (`AttemptRun.andThen`). The run over two lists is the run over
  the first followed by the run over the second (`SearchContext.runCandidates_append`). A search
  that ends with an error and keeps the records is `AttemptRun.ofError`.
- **Sound proposal.** For a fixed context, a view, an attempt, a list of change modes, notes, a
  change mode and a balance: a selection of the eligible notes of the attempt holds the notes, their
  candidate has the source value pools of the attempt, the change mode is in the list, the candidate
  passes the limit test and is admissible in the change mode, the call of the balance function
  returns the balance, the value is conserved, and rule V2 holds for the change
  (`SearchContext.ProposalSound`).
- **Sound result.** A sound proposal for the list of change modes that the change strategy lists for
  the attempt (`SearchContext.ResultSound`).
- **Lower-bound mode for an attempt.** A change mode with a change output is a lower-bound mode for
  an attempt unless its change goes to a value pool in the first stage of closure and another value
  pool is a source value pool of the attempt (`SearchContext.LowerBoundModeFor`): the change mode is
  a lower-bound mode on the source value pools of the attempt. Such a change mode is a lower-bound
  mode for every candidate with the source value pools of the attempt
  (`SearchContext.lowerBoundModeFor_iff`). Under the guarantees, every change mode with a change
  output that the change strategy lists for an attempt with one source value pool is a lower-bound
  mode for it (`SearchContext.lowerBoundModeFor_of_mem_of_single`).
- **Choice of earlier counts.** For an attempt: note counts with a count from 1 to the length of
  the list by value in each earlier value pool, and 0 in every other value pool
  (`SearchContext.earlierChoices`). For lists that agree with the view, the length is the lesser of
  the cap and the number of eligible notes. The wallet goes through the choices from the greatest
  down: the counts of the first earlier value pool downward, and for each of them the choices of the
  other earlier value pools in the same order (`CountChoices.choicesFrom`,
  `CountChoices.GreaterFirst`).
- **Test that leaves out a choice.** The wallet leaves out a choice of earlier counts when every
  listed change mode breaks the limits with the earlier counts of the choice, one note of the last
  value pool and the transparent outputs of the attempt (`SearchContext.ChoiceLeftOut`). The kept
  choices are the other choices, in the same order (`SearchContext.keptChoices`). Under
  `LayoutContext.EstimateMonotone`, no spend counts with the earlier counts of a choice that the
  wallet leaves out, at least one note of the last value pool and at least the transparent outputs
  of the attempt are within the limits in a listed change mode.
- **Family by age and family by value.** For a choice of earlier counts and the last value pool: the
  members with the first notes of the lists by value of the earlier value pools, as many as the
  choice gives, and the first notes of the list by age, or by value, of the last value pool
  (`FamilyOrder`, `SearchLists.memberNotes`). The notes of the earlier value pools are the same in
  both families. Every candidate also spends the transparent outputs of the attempt
  (`Attempt.outputs`).
- **Searched change modes.** The change modes for which the wallet makes a binary search for a
  family, when it reaches the family in the search within an attempt with several source value
  pools, in the order of the strategy (`SearchContext.searchedModes`). Membership does not say that
  the wallet reaches a family, and an attempt with one source value pool or with none has no binary
  search. They are the listed change modes without a change output, and the listed lower-bound modes
  whose change threshold is an amount. For a change mode without a change output, the search finds
  the least covering count, and for a lower-bound mode the least sufficient count. A surplus of a
  candidate that passes the test of the range is at most `MAX_MONEY`, so no candidate reaches a
  change threshold above `MAX_MONEY`. The wallet makes no binary search for a change mode with such
  a change threshold, and none for a change mode with a change output that is not a lower-bound
  mode. The evaluation of a candidate keeps the whole list of the strategy, and stops at the first
  change mode that passes, or at an error that ends the search. The searches for the change modes of
  a family come before its evaluations. A search for a change mode without a change output can end
  with the error of the fee rule, and the model does not prove that such a search adds no error to
  those of the other searches.
- **Least covering count.** For a family from the note lists of an attempt and a change mode, the
  least count, from 1 to the length of the list of the last value pool, whose member covers
  (`SearchContext.IsLeastCoveringCount`). A member covers when rule V0 holds for its candidate: the
  inputs are worth at least the payouts and the mode fee. The wallet searches for this count for a
  change mode without a change output, in which no candidate is sufficient. Every greater count
  covers too (`Family.ruleV0_member_of_le`). The wallet can refuse the member with the least
  covering count, by another rule or by a limit.
- **Counts in increasing order and each once.** For the results of searches for least counts over
  the counts from 1 to `hi`: each count from 1 to `hi` that some search returned, in increasing
  order (`LeastCount.ascending`).
- **Search within a family.** The binary search with errors for the least count of the family for
  each searched change mode, in the order of the strategy (`SearchContext.familyLeastCounts`). The
  first error ends the search within the attempt, before the wallet evaluates a member of the
  family. Otherwise, the run over the members with the counts that the searches returned, in
  increasing order and each once (`SearchContext.familyCandidates`, `SearchContext.familySearch`).
- **Step of a search within an attempt.** An error of a search for a least count, or a list of
  candidates to evaluate in order (`AttemptStep`). The run of a step ends the search with the error
  and keeps the records, or runs over the candidates (`SearchContext.runStep`).
- **Sequence of searches.** For a list of searches, each a function of the records before it: the
  wallet runs each search with the records after the searches before it, and stops at the first
  search with a result or an error (`AttemptRun.seq`). A search without a result that keeps the
  records is `AttemptRun.start`.
- **Search within an attempt with several source value pools.** For an attempt and its last value
  pool: the sequence of the searches within the families of each kept choice, in the order of the
  choices, followed by the evaluation of the all-notes candidate when every source value pool has at
  most as many eligible notes as its cap (`SearchContext.severalSourceSearch`). The candidates of
  the search are the members of these families and the all-notes candidate, up to the first error of
  a search for a least count (`SearchContext.severalSourceCandidates`).
- **Search within an attempt.** For an attempt with the last value pool `x` and no earlier value
  pool, the search within an attempt with one source value pool `x`; for an attempt with earlier
  value pools, the search within an attempt with several source value pools for its last value pool;
  for an attempt without a source value pool, the evaluation of the transparent outputs that every
  candidate of the attempt spends, without a note, and no result when the attempt has no such output
  (`SearchContext.attemptSearch`, `Attempt.candidatesWithoutNotes`). Its steps
  (`SearchContext.attemptSteps`) are the form in which the theorems describe it: the search is the
  sequence of the runs of its steps (`SearchContext.attemptSearch_eq_seq`). The wallet computes each
  step only when the steps before it have no result.
- **Pairs of a choice and a family.** For an attempt with several source value pools: each kept
  choice of earlier counts with each order of its families, in the order of the search
  (`SearchContext.familyPairs`). The steps of the families are the steps of these pairs; the pairs
  identify the family that returned an error (`SearchContext.severalSourceSearch_error_cases`).
- **Potential attempt.** A kind of attempt with a set of source value pools and a list of
  transparent source classes, without lock classes and without regard to eligible notes and outputs
  (`PotentialAttempt`). The potential attempts of a request are the kind `general` with every set of
  value pools with queries and every set of source classes, not both empty, and the kind
  `paymentPool` with the value pool of the payments alone, when the payouts are payments in one
  value pool and that value pool has queries (`SearchContext.potentialAttempts`). The wallet knows
  them from the fixed context alone. Every attempt of the list has its kind, its source value pools
  and the classes of its outputs among them. For a request without a source class, no potential
  attempt has a transparent class (`SearchContext.potentialAttempts_of_no_sources`).
- **Checks of a request.** The facts about the fixed context that the wallet checks before the
  search, after it routes each payment to a value pool or to a transparent output, in order: no
  value pool in the first or the second stage of closure holds a payment, also none of the value
  zero (`SearchContext.NoClosedPoolPayment`); every value pool that holds a payment is usable
  (`SearchContext.PaymentPoolsUsable`); every value pool whose bundle the padding of the caller
  requires is usable (`SearchContext.RequiredBundlesUsable`); each transparent output that the
  request fixes is worth at least its relay dust threshold (`SearchContext.PayoutsAboveRelayDust`);
  coinbase outputs are not the only sources of a request with a transparent output among its payouts
  or with the policy `requireTransparentChange` (`SearchContext.NotOnlyCoinbase`); a request that
  names an ephemeral receiver names no other transparent receiver (`SearchContext.EphemeralAlone`);
  and the change strategy lists a change mode for some potential attempt
  (`SearchContext.HasPotentialChangeMode`).
  The error of the first check that fails is `SearchContext.checkError?`. The check of the required
  bundles depends on the padding of a value pool only when a builder takes a padding argument for
  the style of its bundle. The guarantees and the attempts do not imply this check, nor the three
  checks after it. The three checks do not depend on the notes or on the transparent outputs that
  the wallet holds. The last check depends on no cap of a transparent input class. A request without
  a value pool and without a transparent source class has no potential attempt, so it
  fails the last check (`SearchContext.not_hasPotentialChangeMode_of_no_source`). For the lists of a
  change strategy and a request without a change memo, no list is empty, so the last check passes
  exactly when the request has a potential attempt
  (`SearchContext.hasPotentialChangeMode_withStrategy_iff`). The model has the first transaction of
  a ZIP 320 payment alone, and no transaction version. The first two checks are facts of the
  guarantees of the rule context of each kind of attempt. These two checks pass for the payments
  that the wallet routed: the wallet routes a payment only to a transparent output, or to a value
  pool that is usable and in neither the first nor the second stage of closure. The model has no
  routing and takes the payouts as given. The definitions of the checks apply to every fixed
  context, also to one that the routing does not produce, for which the first two checks can fail.
- **Transparent sources of a request.** What the request names as transparent sources, in the field
  `SearchContext.transparentSources` (`TransparentSources`): the transparent input classes that the
  spend policy of the caller permits, the number of distinct ephemeral receivers, the number of
  distinct other transparent receivers, and the classes whose input size is known without an output.
  A permitted class need not hold a spendable output.
- **Ephemeral receiver.** A transparent receiver that the wallet made for the ephemeral output of a
  ZIP 320 payment. A request that names an ephemeral receiver spends from that receiver alone. The
  rule has two parts. The request has no value pool as a source, whatever the spend policy permits
  (`SearchContext.requestPools`), and a permitted value pool is no error. The other part is a
  condition on storage: the lists hold only outputs at the receivers that the request names. The
  model has the two numbers of the receivers and the permitted transparent input classes. It does
  not connect the address of an output with a receiver that the request names. A request that names
  an ephemeral receiver and another transparent receiver fails the check of the ephemeral receivers
  (`SearchContext.EphemeralAlone`). The error of the request is
  `RequestError.ephemeralWithOtherReceiver`, unless an earlier check fails too: the error is then
  that of the earlier check. For an all-funds request, the wallet makes the check before it calls a
  function of the model.
- **Transparent source class of a request.** A permitted transparent input class. When the payouts
  have a transparent output, or the policy of a payment is `requireTransparentChange`
  (`SearchContext.requiresTransparentChange`), a class with coinbase outputs is not one
  (`SearchContext.isSourceClass`): by a consensus rule, a transaction that spends a coinbase output
  has no transparent output. An all-funds request does not depend on that policy
  (`AllFundsRequest.contextWith_requiresTransparentChange`).
- **Transparent outputs of a proposal.** The transparent outputs that the request fixes, and the
  transparent change output of the proposal (`SearchContext.proposalTransparentOutputs`). The facts
  about proposals in this entry are for lists that agree with the view, and those about coinbase
  outputs are for the lists of a change strategy. Each output is worth at least its relay dust
  threshold (`SearchContext.proposeRequest_transparentOutputs`). A transaction that spends a
  coinbase output has no transparent output, when the class of the coinbase output is a source class
  of the request and rule V3 holds for the list of a change strategy
  (`SearchContext.outputSizes_eq_nil_of_coinbase`). The search forms a candidate with a
  coinbase output only when its class is a source class, so a proposal that spends an output that
  the wallet has as a coinbase output has no transparent output
  (`SearchContext.proposeRequest_outputSizes_of_coinbase`). With the policy
  `requireTransparentChange`, no proposal spends such an output
  (`SearchContext.proposeRequest_coinbase_eq_false_of_requireTransparentChange`).
- **Error of a request.** A failed check of a request, a failed test of the range, or a selection of
  an all-funds request that is too large (`RequestError`). The last one holds a number and the work
  limit of the wallet (`RequestError.selectionTooLarge`), and a payment never has it. Three errors
  hold a value pool, the first in the pool order that fails the check: a value pool in the first or
  the second stage of closure that holds a payment (`RequestError.closedPoolPayment`), a value pool
  that holds a payment and is not usable (`RequestError.paymentPoolNotUsable`), and a value pool
  whose bundle the padding of the caller requires and that is not usable
  (`RequestError.requiredBundleNotUsable`). A payment of the value zero counts as a payment. The
  first two of these errors do not occur for the payments that the wallet routed (see "Checks of a
  request"). When the wallet cannot route a payment, the request fails with an error of the routing.
  An error of the routing can hold the position of the payment in the request. The model has no
  error of the routing and no position of a payment, so no error of the model holds such a position.
  The other errors of a request hold no value, among them those of the three checks about
  transparent outputs and transparent sources (`RequestError.payoutBelowRelayDust`,
  `RequestError.onlyCoinbaseSources`, `RequestError.ephemeralWithOtherReceiver`). An error of a
  request is not an error that ends a search.
- **Search over a list of attempts.** The wallet goes through the attempts in order, runs the search
  within each attempt with no record given, and stops at the first attempt whose search returns a
  result or ends with an error (`SearchContext.searchFrom`). The attempts that the wallet searches
  are `SearchContext.searchedFrom`. The value is the value of the sequence of the searches within
  the attempts with the records carried through, without the attempts
  (`SearchContext.seq_map_attemptSearch`).
- **Outcome of the search over the attempts.** A result with its attempt, no result, or an error
  that ends the search (`SearchOutcome`). The search returns the outcome together with its records
  (`SearchRun`).
- **Record of the search over a list of attempts.** For each kind of record, the first record in the
  order of the search, together with the attempt whose search set it (`AttemptRecord`): the record
  of the first searched attempt whose search, with no record given, ends with a record of that kind
  (`SearchContext.searchFrom_record`).
- **Search of a request.** The search over the list of the attempts of the request, in their order
  (`SearchContext.search`): the attempts of its rounds, round after round. The wallet stops at the
  first attempt whose search returns a result or ends with an error. The wallet keeps the first
  record of each kind of the whole search. The attempt of a record can have any set of transparent
  outputs of any group, and the last set of its group need not be that set.
- **Error of a change memo.** A change memo needs a shielded change output. For a request with a
  change strategy, the check of the change modes can fail with the change memo and pass without it.
  That check is the last one, and the wallet makes it only when every earlier check passes. When it
  fails with the change memo and passes without it, the error of the request is
  `RequestError.noChangeOutputForMemo` in place of `RequestError.noPotentialChangeMode`
  (`SearchContext.strategyError`, `SearchContext.checkErrorFor?`). No change mode that the change
  strategy lists without the change memo for a potential attempt of the request then has a shielded
  change output (`SearchContext.changePool_eq_none_of_noChangeOutputForMemo`). The function for a
  request with a change strategy, its report and its proposal return this error
  (`SearchContext.runRequestFor`, `SearchContext.runRequestReportFor`,
  `SearchContext.proposeRequestFor`). For a fixed context with any lists of change modes,
  `SearchContext.checkError?` never returns `RequestError.noChangeOutputForMemo`. Without the change
  memo, the check of the change modes passes exactly when the request with the change strategy has a
  potential attempt (`SearchContext.hasPotentialChangeMode_withStrategy_iff`). With the change memo
  and the policy `requireTransparentChange`, that check always fails
  (`SearchContext.not_hasPotentialChangeMode_of_requireTransparentChange`). So a request with a
  change strategy has the error `RequestError.noPotentialChangeMode` only when it has no potential
  attempt (`SearchContext.checkErrorFor?_eq_noPotentialChangeMode_iff`).
- **Function for a request.** The checks of a request in order, then the test of the range, then
  the search over the attempts (`SearchContext.runRequest`). Its value is the error of the first
  failed check or test, or the value of the search.
- **Call that returns the error of the fee rule.** In the search within an attempt: an evaluation of
  a candidate that the wallet evaluated, in a listed change mode that passes the limit test, or, in
  an attempt with two or more source value pools, a step of a search for a least count, for a
  searched change mode, at a count at which the wallet evaluates the step
  (`SearchContext.FeeErrorCall`). For lists that agree with the view, after the checks and the test
  of the range, every error of the search over the attempts is the error of the fee rule from such a
  call (`SearchContext.runRequest_error`). Conversely, such a call
  ends the search within its attempt with that error (`SearchContext.feeErrorCall_iff`).
- **Checked mode fee at the caps.** For every attempt of the list and every listed change mode, the
  checked mode fee is present for these spend counts (`SearchContext.capCounts`,
  `SearchContext.FeeAtCaps`). They are the cap in the notes of each source value pool of the
  attempt, and 0 in the notes of every other value pool. In each transparent input class, they are
  the number of the transparent outputs that every candidate of the attempt spends. The wallet can
  check this condition. The mode fee does not fall when the counts grow. So, for lists that agree
  with the view and a valid size estimate (`LayoutContext.ValidEstimate`), no evaluation and no step
  of a search for a least count within the attempts then returns the error of the fee rule
  (`SearchContext.not_feeErrorCall`). The condition gives no guarantee for a call that the wallet
  makes for a report with more spends in a source value pool than the cap of that value pool.
- **Attempts of the report.** The attempts of the last round of each group, in the order of the
  search (`SearchContext.reportAttempts`). The last round of a group is the one with its last set of
  transparent outputs (`SearchContext.lastRounds`). When that round has no attempt, the report has
  no attempt of the group. The wallet makes the all-notes calls for these attempts, after a search
  without a result and without a record of any attempt. For a request without a transparent source
  class, each group has one round, so they are all the attempts of the list
  (`SearchContext.reportAttempts_of_no_sources`).
- **Pair of an all-notes call.** An attempt of the report with a change mode that the change
  strategy lists for its kind and its source summary and that is not a split
  (`SearchContext.allNotesPairs`). The pairs come in the order of the attempts, and for one attempt
  in the order of the change strategy.
- **All-notes call.** For a pair: the call of the balance function for the all-notes candidate of
  the attempt in the change mode of the pair, in the rule context of the attempt, without a limit
  test (`SearchContext.allNotesCall`). The wallet takes the numbers of the notes from the
  oldest-first lists and their remainders, and those of the transparent inputs from the transparent
  outputs that every candidate of the attempt spends. When a remainder has no total value, the call
  ends with the error `SearchError.poolTotalOutOfRange`.
- **Entry of an all-notes call.** The attempt, the change mode, the all-notes candidate and the
  result of a call that does not end the search: a balance or an error of the balance function
  (`AllNotesEntry`). The wallet makes the calls in the order of the pairs, and stops at the first
  call that ends the search (`SearchContext.allNotesCalls`).
- **Covers the payouts.** An entry covers the payouts when its result is a balance or the error
  `changeBelowThreshold` (`AllNotesEntry.CoversPayouts`).
- **Reason of a failure.** Why the search over the attempts of a request has no result
  (`FailureReason`): change would be dust, with the surplus of the record and the change threshold
  of its change mode; the surplus has no destination, with the surplus of the record or, without a
  record and without an entry that covers the payouts and breaks a limit, of the first entry with
  the error `changeBelowThreshold`, and with whether the change strategy lists a change mode with a
  change output for the attempt of that record or entry (for an entry, the model reports `true`,
  which is right under the guarantees, for lists that agree with the view and a valid size estimate:
  `SearchContext.runRequestReport_surplusHasNoDestination_facts`); limit exceeded, with the first
  limit that the layout of the first entry that covers the payouts and breaks a limit breaks; closed
  value pool, with a value pool; or insufficient funds. With entries, insufficient funds holds the
  sum of the input totals of one entry and its required amount. Without a pair, it holds the sum 0
  and the least value over the potential attempts, which need not exceed 0.
- **Rank of an entry.** For an entry with the error `valueTooLow` and a sum of the input totals of
  at most `MAX_MONEY`: the excess of the required amount over that sum, and `MAX_MONEY + 1` when the
  required amount is absent (`AllNotesEntry.rank`). For the reason "insufficient funds", the wallet
  reads the first entry of the least rank.
- **Required amount without a pair.** The least value, over the potential attempts and their listed
  change modes that are not splits, of the payouts with the ZIP 233 amount plus the mode fee for one
  spend in each source class of the potential attempt, when that least value is at most `MAX_MONEY`
  (`SearchContext.noPairRequired?`). A change mode whose checked mode fee is absent has no value,
  and so has a potential attempt with a transparent class whose input size the wallet does not know
  (`SearchContext.potentialValues`, `SearchContext.knowsSize`). The wallet knows the size of an
  input of the P2PKH classes without an output (`TransparentSources.sizeKnown`), and that of another
  class when a list of the class has an output.
- **Choice of the reason.** For the entries of the all-notes calls: the first reason that applies,
  in the order "limit exceeded", "the surplus has no destination", "closed value pool" and
  "insufficient funds", or no reason (`SearchContext.chooseReason`).
- **Report of a search without a result.** With a record of the kind `RecordKind.withChange`, the
  reason "change would be dust". Otherwise, with a record of the kind `RecordKind.withoutChange`,
  the reason "the surplus has no destination" (`SearchContext.surplusReason`), whose second value is
  about the list of the attempt of the record, and not about the request or the account. Without a
  record, the error of the all-notes calls, or the choice of the reason from their entries
  (`SearchContext.failureReport`).
- **Function for a request with its report.** The function for a request, with the report of a
  search without a result in place of "no result" (`SearchContext.runRequestReport`). Its outcome
  is a result as a proposal, a failure with its reason or with no reason, or an error that ends
  the search (`RequestOutcome`, which is `ProposalOutcome` for the reasons `FailureReason`).
- **Fixed context with another dust action.** For a fixed context `sc` and a dust action `action`,
  the fixed context `sc.withDustAction action`: it agrees with `sc` in every field but the dust
  action, which is `action`. Its rule context of each kind is the rule context of `sc` with that
  dust action, and its list of the attempts is the list of `sc`.
- **Exactness of the reason "insufficient funds".** For every attempt of the report and every listed
  change mode that is not a split, no selection of eligible notes of the attempt with a note in each
  source value pool passes rule V0, in that change mode or in a split in its value pool.
- **List with splits.** For the list of change modes that the change strategy lists for an attempt
  when it is asked for one change output: a list of change modes whose change modes that are not
  splits are that list, in the same order, and in which every split is directly followed by a change
  mode in the same value pool with fewer change outputs (`ListWithSplits`, `SplitsDescend`). The
  change strategy lists a list with splits when it is asked for splits. A list with splits has no
  condition on the least values of a split, beyond that of a split itself.
- **Choice of the change mode.** For a candidate of an attempt and a list of change modes: the first
  change mode of the list that passes the limit test and the balance test, with the balance of its
  call (`SearchContext.chooseChangeMode`). The wallet skips a split whose call ends with the error
  of the fee rule (`SearchContext.SkipsSplit`). Every other call that ends the search ends the
  choice with its error. The wallet goes past a change mode when the change mode fails a test
  without an error that ends the search, or when the wallet skips it (`SearchContext.GoesPast`).
- **Unswept proposal.** For a result of the function for a request: the proposal before the wallet
  adds further inputs to it. It has the attempt and the notes of the result, with the change mode
  and the balance of the choice of the change mode over the list with splits that the change
  strategy lists for the attempt. When storage gives no answer to the wallet, the change mode and
  the balance are those of the result (`SearchContext.unsweptProposal`).
- **Free input.** A dust note or an uneconomic output that the wallet spends in addition to the
  inputs of the result, where the mode fee with the spend is the mode fee without it. For a payment,
  its value goes to the change, and the wallet adds no free input to a proposal without a change
  output. For an all-funds request, its value goes to the residual output, with or without a change
  output. For such a request, the lock classes are all lock classes of the policy together, and
  there is no search and no attempt of a search. A free input is not an eligible note and not an
  eligible output. A free transparent input is at the address of a transparent input of the proposal
  without its free inputs.
- **Uneconomic output.** A spendable transparent output worth more than 0 and at most the floor of
  its class. The search selects no uneconomic output.
- **Free output of a class.** An output of a transparent input class that can be a free input: an
  uneconomic output of the class at the address of a transparent input of the proposal without its
  free inputs. The free outputs are from the list of the class, in the order of the list
  (`SearchContext.freeOutputsIn`). For a payment, the list is that for the lock classes of the
  attempt of the result. For an all-funds request, it is that for all lock classes of the policy
  together.
- **Same addresses.** Two lists of transparent outputs have the same addresses when each output of
  either list is at the address of an output of the other (`SpendableOutput.SameAddresses`). The
  transparent inputs of a proposal with free inputs have the same addresses as those of the proposal
  without them (`SearchContext.sameAddresses_of_extendsOutputs`).
- **Value pool searched for free inputs.** The wallet looks for free inputs in a value pool when the
  value pool is a source value pool of the result, holds a payment or is the value pool of the
  change, when it is a value pool of the request, and when its cap is at least 1
  (`SearchContext.searchesFreeNotes`). The wallet does not look for free inputs in a value pool
  whose bundle only the padding of the caller requires.
- **List of the free inputs of a value pool.** The dust notes of a value pool searched for free
  inputs, and no note for every other value pool (`SearchContext.freeNoteLists`).
- **Attempt of a proposal with further inputs.** For the attempt of the result, and the source value
  pools and the transparent inputs of the proposal: the attempt with those source value pools and
  those inputs, and with the lock classes of the attempt of the result. Its kind is the kind of the
  result when the source value pools and the transparent inputs are those of the result, and
  `general` otherwise (`Attempt.withSources`). In a search, a free transparent input occurs only for
  a result of the kind `general` (`SearchContext.kind_eq_general_of_furtherOutputs_ne_nil`).
- **Lists of change modes for every kind.** For each kind of attempt and source summary: the list
  with splits that the change strategy lists when storage gives an answer to the wallet, and the
  list of `SearchContext.listedModes` otherwise (`SearchContext.modesFor`). The hypothesis that each
  is a list with splits is `SearchContext.SplitsFor`.
- **Tests of a candidate with further inputs.** The test of the range, the test that the change
  strategy lists the change mode for the attempt of the proposal, the limit test, and the call of
  the balance function, which returns a balance (`SearchContext.PassesFurtherTests`,
  `SearchContext.furtherBalance?`). A candidate that fails a test is no error. A candidate with free
  inputs must also pay at most the fee of the unswept proposal (`TransactionBalance.PaysAtMost`).
- **Test of a new candidate.** In the procedure with free inputs, a function from the notes and the
  transparent inputs of a new candidate to the balance with which the wallet keeps the candidate, or
  to no balance when the wallet does not keep it (`CandidateTest`). A new candidate of a step has
  the inputs of the proposal that the wallet has kept, and first inputs of the step. The steps of
  the procedure are the same for every test (`SearchContext.addInputsBy`). For a payment, the
  balance is that of the tests of a candidate with further inputs, when it pays at most the fee of
  the unswept proposal (`SearchContext.freeInputBalance?`).
- **Inputs of one input class.** Notes of one value pool, or transparent outputs of one transparent
  input class, in the order in which the wallet adds them to a candidate (`ClassInputs`). A step of
  the procedure with free inputs is for such inputs. The inputs of the steps are the dust notes of
  each value pool searched for free inputs, in the pool order, and then the free outputs of each
  source class of the request, in order (`SearchContext.stepInputs`).
- **Number of further spends.** For the inputs of a step and the proposal that the wallet has kept:
  the greatest number, up to the number of the inputs, for which the mode fee with that many further
  spends in their input class is the mode fee of the unswept proposal (`SearchContext.freeCount`,
  `SearchContext.sameModeFee`). The numbers of further spends whose mode fee is the mode fee of the
  unswept proposal are the numbers from 0 to that number.
- **Proposal.** An attempt, the notes of a candidate in each value pool, a change mode and a balance
  (`Proposal`). The result of the function for a request with its report is a proposal, and the
  procedure with free inputs keeps a proposal from step to step. The candidate of a proposal is that
  of its notes and of the transparent outputs that every candidate of its attempt spends
  (`Proposal.candidate`).
- **Proposal with free inputs.** For a result and its unswept proposal: the proposal after the
  wallet goes through the value pools searched for free inputs, in the pool order, and then through
  the source classes of the request, and keeps, for each, the greatest number of first dust notes or
  first free outputs, up to the number of further spends, whose candidate passes the tests of a
  candidate with further inputs and pays at most the fee of the unswept proposal
  (`SearchContext.addFreeInputs`). It is the unswept proposal when the wallet keeps no free input.
- **Sound proposal with further inputs.** A proposal whose notes in each value pool are the notes of
  a sound unswept proposal followed by first notes of a given list, with distinct positions, worth
  more than 0 and in usable value pools, and that passes the tests of a candidate with further
  inputs (`SearchContext.FurtherInputsSound`). Its first transparent inputs are those of the result.
- **Sound proposal with free inputs.** A sound proposal with further inputs from the lists of the
  free inputs, with the transparent inputs of the result followed by first free outputs of each
  source class of the request, the change mode of the unswept proposal, the mode fee of the unswept
  proposal and a fee at most the fee of the unswept proposal (`SearchContext.FreeInputsSound`).
- **Fee saved.** For a proposal with free inputs: the fee of the unswept proposal less the fee of
  the proposal (`Proposal.feeSaved`). It is positive only when the unswept proposal adds its surplus
  to the fee and the surplus with the free inputs is at least the policy dust threshold or above the
  cap.
- **Total value of the further inputs.** For the attempt and the notes of the result and a proposal:
  the sum, over the value pools, of the total value of the further notes of the proposal in the
  value pool, plus the total value of its further transparent inputs (`Proposal.freeValue`).
- **Net value of a value pool.** For a transaction: the value of its outputs in the value pool,
  payments and change, less the value of its spends in the value pool, as an integer.
- **Note-management policy.** A running component of the wallet that keeps the notes of one value
  pool close to a target distribution of values. In the model, the outputs of the policy are
  inputs.
- **Managed value pool.** The value pool in which a note-management policy keeps its distribution
  (`SweepPlan.pool`).
- **Sweep.** The further notes that the wallet spends in the managed value pool, in addition to the
  inputs of the result, to consolidate small notes for a note-management policy.
- **Sweep plan.** What a note-management policy returns for a sweep: the managed value pool, the
  greatest number of logical actions of its bundle, and the lists of notes of the managed value pool
  that the policy admits, in its order of preference (`SweepPlan`). Without a policy, without a
  plan, or without an answer to the request to storage before the choice of the change mode, the
  wallet has no sweep plan. Without an answer from storage to a query of a sweep, the sweep plan has
  no list. With a change strategy whose policy is `requireTransparentChange`, the wallet does not
  sweep, and the proposal of a request is the same for every sweep plan as for none
  (`SearchContext.sweepPlan?`, `SearchContext.proposeRequest_of_requiresTransparentChange`).
- **Request to storage before the choice of the change mode.** The one request with which the
  wallet reads what the note-management policy needs, before it chooses the change mode of the
  unswept proposal.
- **Lists of a sweep plan that fit the result.** Every note of every list is a spendable note of the
  managed value pool in a view, with a lock class of the attempt of the result, is worth more than
  0, and has no position of a note of the result; the notes of each list have distinct positions
  (`SweepPlan.ListsValid`).
- **Conditions of a sweep plan on the layout.** The bundle of the managed value pool has at most the
  logical actions of the plan, every other bundle has the spends and the real outputs of the unswept
  proposal, and the transparent part is that of the unswept proposal (`SweepPlan.LayoutHolds`).
- **Amount above the mode fee.** For a transaction: the fee that it pays less the mode fee of its
  change mode for its spend counts, as an integer.
- **Conditions on the fee of a sweep.** Two conditions on the transaction of a candidate of a sweep.
  The transaction pays at most as much above its mode fee as the transaction of the unswept proposal
  pays above its own mode fee (`TransactionBalance.ExcessAtMost`). The transaction pays at most the
  fee that the transaction of the unswept proposal pays plus the total value of the notes of the
  sweep (`TransactionBalance.PaysAtMost`).
- **Number of change outputs in a value pool.** For a change destination and a value pool: the
  number of shielded change outputs when the change goes to the value pool, and 0 otherwise
  (`changeCountIn`).
- **Proposal of a sweep.** For a result, its unswept proposal and a sweep plan: the proposal with
  the first notes of the first list of the plan for which the wallet keeps a count, with the
  greatest such count; the unswept proposal when the wallet keeps none (`SearchContext.sweep`). The
  wallet keeps a count only when the change mode of its candidate has a change output, so a proposal
  of a sweep with further notes has one (`SearchContext.sweep_hasChangeOutput`).
- **Further notes of a proposal.** For the notes of the result, a proposal and a value pool: the
  notes of the proposal in the value pool after the notes of the result (`Proposal.furtherNotes`).
- **Further transparent inputs of a proposal.** For the attempt of the result and a proposal: the
  transparent outputs that the proposal spends after those that every candidate of the attempt
  spends (`Proposal.furtherOutputs`). The further inputs of a proposal are its further notes and
  these transparent inputs. A proposal without a further input spends the inputs of the result alone
  (`Proposal.SameInputs`). The proposal of a sweep has no further transparent input.
- **Proposal of a request.** The outcome of the function for a request with its report, with the
  proposal of the result in place of the result: the unswept proposal, then the proposal of a sweep
  when the wallet sweeps, and the proposal with free inputs otherwise
  (`SearchContext.proposeRequest`).
- **All-funds request.** A request to spend all funds in the input classes that it names
  (`AllFundsRequest`): a send-max, a shielding or a coinbase shielding. In a send-max, the residual
  output is the payment to the recipient, and for a recipient of ZIP 320 the ephemeral output. In a
  shielding, the sources are transparent outputs alone, and the residual output is shielded change:
  one change output at the start, which the wallet can split. In a coinbase shielding, the sources
  are coinbase outputs alone, at most as many as the count of the caller, and the residual output is
  a shielded payment to a given address. An all-funds request has the other payouts and the ZIP 233
  amount in its fixed context, a residual output, a least value of that output and a bound on the
  spend counts. It does not depend on the policy of a change strategy for transparent change
  (`AllFundsRequest.contextWith_requiresTransparentChange`). The other requests of the model are
  payments, whose payouts are fixed.
- **Residual output.** The output of an all-funds request that has what the inputs leave after the
  other payouts, the ZIP 233 amount and the mode fee (`ResidualOutput`): a payment in a value pool,
  a transparent output of a given size, or the shielded change outputs of the transaction: one
  change output, or a split. A shielding starts with one shielded change output, and the wallet can
  split it after the first proposal. The change mode of the transaction follows from it
  (`ResidualOutput.changeMode`). With a payment or a transparent output, the transaction has no
  change output, and the change mode has no successor.
- **Fixed context with the residual output at a value.** For an all-funds request, its fixed context
  with the change mode of the request, without its split, as the one listed change mode. For a
  payment in a value pool and for a transparent output, the payouts have the residual output at that
  value. For a shielding, the payouts are the other payouts alone, and the wallet delivers the
  residual as change (`AllFundsRequest.contextWith`, `AllFundsRequest.rules`). The layout and the
  mode fee do not depend on the value (`AllFundsRequest.layoutOf`, `AllFundsRequest.modeFee`).
- **Bound of a request on the spend counts.** A condition on the spend counts of all input classes
  together that still holds when a count falls (`PathBound`). A send-max and a shielding have none
  (`PathBound.unbounded`). In a coinbase shielding, the inputs with coinbase outputs are at most the
  count of the caller, over all their classes together (`PathBound.coinbaseInputs`).
- **Within the limits of an all-funds request.** Spend counts are within the limits of the request
  when the layout is within the limits and the spend counts satisfy the bound of the request
  (`AllFundsRequest.withinLimits`).
- **Residual.** For an all-funds request and a candidate: the sum of the input totals, less the
  other payouts with the ZIP 233 amount, less the mode fee (`AllFundsRequest.residualOf`). It is an
  integer, and can be less than 0. The surplus of a payment is a natural number.
- **Least residual.** The least residual with which the wallet can answer an all-funds request
  (`AllFundsRequest.leastResidual`). For a payment in a value pool it is the least value of the
  request. For a transparent output it is the greater of that value and the relay dust threshold.
  For a split of the change it is the greater of that value and the sum of the least values of the
  outputs. For one shielded change output it is the greater of that value and the cutoff from which
  the output has a positive surplus whole (`ChangeSettings.wholeSurplusThreshold`): the policy dust
  threshold under `reject`, 0 under `allowDustChange`, and under `addDustToFee` the lesser of the
  policy dust threshold and `maxSurplusToFee + 1`.
- **Candidate that is admissible at a residual.** For an all-funds request: a candidate within the
  limits of the request for which the balance call succeeds with the residual output at that value,
  with the whole residual in the residual output and exactly the mode fee. The value is at least the
  least value of the path and at least the relay dust threshold of a transparent residual output
  (`AllFundsRequest.AdmissibleAt`). The value is then the residual of the candidate
  (`AllFundsRequest.AdmissibleAt.residualOf_eq`). Under the preconditions of the request, a
  candidate with inputs from usable value pools and input totals within the range of amounts is
  admissible at a value exactly when it is within the limits, the value is its residual, and the
  value is at least the least residual (`AllFundsRequest.admissibleAt_iff`).
- **Balance of a candidate at its residual.** For an all-funds request and a candidate: the balance
  of the balance call with the residual output at the residual of the candidate, when the input
  totals are in the range, the spend counts are within the limits of the request, the residual is at
  least the least residual, and the call returns a balance (`AllFundsRequest.deliver?`). Otherwise
  there is no balance, also when the fee rule returns an error. There is a balance exactly when the
  candidate is admissible at its residual (`AllFundsRequest.deliver?_eq_some_iff`).
- **Proposal that delivers a residual.** For an all-funds request: a proposal with the change mode
  of the request, a candidate that is admissible at the residual, and the balance of the balance
  call there (`AllFundsRequest.ProposalDelivers`). A proposal that answers the request delivers its
  residual (`AllFundsRequest.IsAnswer`).
- **Request with a split.** For an all-funds request with shielded change and a split in the same
  value pool: the request with that split as its change outputs (`AllFundsRequest.splitRequest?`).
  It has the fixed contexts and the preconditions of the request without the split. Its layout, its
  mode fee and its least residual are those with the split, and the wallet tests that layout against
  the same limits.
- **First proposal of an all-funds request.** The proposal that the function for the request
  returns: `AllFundsRequest.maxSpendable`, or `AllFundsRequest.everything` for a request for
  everything. Under the assumptions of `AllFundsRequest.Assumptions`, the proposal answers the
  request (`AllFundsRequest.IsAnswer`) in the change mode of the request.
- **Unswept proposal of an all-funds request.** The proposal after the choice of a split and before
  the wallet adds further inputs. The wallet makes no sweep for an all-funds request. For the
  choice, the wallet goes through the list of change modes for the request, in order, up to the
  change mode of the request (`AllFundsRequest.unswept`, `AllFundsRequest.modesBefore`). The wallet
  skips a change mode that is no split in the value pool of the change, and a split with which the
  candidate has no balance at its residual. The unswept proposal has the inputs of the first
  proposal, with the first split that the wallet does not skip. When it skips every change mode, and
  without a list, it is the first proposal. The residual plus the mode fee is the same for both
  proposals.
- **Free inputs of an all-funds request.** The dust notes and the uneconomic outputs that the wallet
  adds to the unswept proposal, by the procedure of a payment (`AllFundsRequest.withFreeInputs`,
  `SearchContext.addInputsBy`). The wallet looks for them in the named input classes alone, and in
  the lists from storage, behind the eligible inputs. A value pool with a cap of at least 1 takes
  part when it is a source value pool, or holds the residual output or another payout. Every named
  transparent input class takes part. The wallet takes only its uneconomic outputs at the address of
  a transparent input of the unswept proposal. The test of a new candidate is
  `AllFundsRequest.deliver?` for the request of the unswept proposal. So the value of a free input
  goes to the residual output, and the residual is computed again for each new candidate. A new
  candidate of a step has the mode fee of the unswept proposal, and never fails by its value
  (`AllFundsRequest.deliver?_isSome_iff_of_step`).
- **Final proposal of an all-funds request.** The first proposal after the choice of a split and the
  step with free inputs (`AllFundsRequest.finalProposal`). The functions for a whole request return
  it in the place of the first proposal (`AllFundsRequest.maxSpendableFinal`,
  `AllFundsRequest.everythingFinal`). The next facts hold under the assumptions of
  `AllFundsRequest.Assumptions`. The first inputs of the final proposal are those of the first
  proposal. The free inputs of the final proposal are of named input classes, worth more than 0 and
  at most the floors of their classes. Its transaction pays exactly its mode fee, and its residual
  is that of the unswept proposal plus the value of the free inputs. The claim of the greatest
  residual is about the first proposal, and not about the final one. For a request for everything,
  the final proposal spends every eligible input.
- **Preconditions of an all-funds request.** The guarantees of the context of the rules for the
  request (`AllFundsRequest.MeetsPreconditions`). In particular, the residual output is in no value
  pool in the first or the second stage of closure. The model has them as a hypothesis of theorems,
  and no function that returns an error for a request that does not meet them. They are weaker than
  the test of a request before the selection: the wallet checks more, for example that the spend
  policy of a send-max to a transparent recipient does not permit coinbase outputs alone.
- **Choice of counts.** In the selection of an all-funds request: for each named input class, a
  number from 0 to the length of its list, and not 0 for all. Its sources are the classes with a
  positive number.
- **Set of sources.** In the selection of an all-funds request: a non-empty set of the input classes
  with a non-empty list. The wallet goes through all of them. Of two sets, the one that has the
  first class at which they differ comes first, so a set comes before each of its subsets
  (`CountChoices.sourceSets`).
- **Taken choice.** A choice of counts that the wallet takes from a set of sources
  (`CountChoices.takenFrom`). When the choice with every input of the lists of the set is within the
  limits, the wallet takes it alone. Otherwise the wallet goes through the choices of positive
  counts of all classes of the set but the last, and takes for each the choice with the greatest
  count of the last class that is within the limits, if there is one. Every choice within the limits
  has a taken choice with the same sources and at least as many inputs of each class
  (`CountChoices.exists_mem_taken`). The model has the greatest count of the last class as the
  result of a search from the greatest number downward (`CountChoices.lastCount`). It states this
  result and the order of the taken choices, and neither the steps of a binary search nor their
  number.
- **Order of the choices.** The order in which the wallet goes through choices of counts
  (`CountChoices.Precedes`), for the named input classes in their order. The sources come first:
  when the sources of two choices differ, the choice with an input of the first class at which they
  differ comes before the other. When the sources are the same, the choice with the greater count of
  the first class at which the counts differ comes before the other. The comparison of the sources
  is over all classes, the notes and the transparent input classes, before any comparison of counts.
  So one input of each of two classes comes before two inputs of the first class alone. Of two
  different choices, exactly one comes before the other. The taken choices are in this order
  (`CountChoices.pairwise_taken`).
- **Useful length.** For an input class of a set of sources, and the lists of an all-funds request:
  the greatest count of the class, up to the length of its list, with which the choice with that
  count and one input of each other class of the set is within the limits. It is 0 when there is
  none (`CountChoices.usefulLength`). With a size estimate that does not fall as a layout grows, no
  choice within the limits with inputs of every class of the set has more inputs of the class
  (`CountChoices.le_usefulLength`).
- **Work of a set of sources.** It is 0 when the choice with every input of the lists of the set is
  within the limits. Otherwise it is the product of the useful lengths of all classes of the set but
  the last (`CountChoices.setWork`): the number of the choices of counts of these classes, each
  count up to its useful length (`CountChoices.setWork_eq_length_choicesFrom`). For a set of one
  class, that product is 1.
- **Named input class.** For an all-funds request: the notes of a usable value pool of the
  request, also with the cap 0 (`AllFundsRequest.namedPool`), or a source class of the
  request (`AllFundsRequest.classes`). Beside a transparent residual output, a class with coinbase
  outputs is no source class. The notes of a value pool of the request that is not usable are no
  named input class (`AllFundsRequest.requestPoolNotUsable`).
- **List from storage.** For an input class, an all-funds request and all lock classes of the policy
  together: the inputs of the class that storage returns, most valuable first, and at most as many
  as the cap of the class. The eligible inputs come first. When the cap leaves room, the uneconomic
  inputs come behind them: dust notes, or uneconomic outputs. The argument `lists` of a function for
  an all-funds request holds these lists.
- **List of a named input class.** The eligible inputs of the class, at the front of its list from
  storage. The selection reads this list, and the wallet takes no choice with another input. So a
  class with uneconomic inputs alone has an empty list, and is no source. The uneconomic inputs
  behind it are no part of it, and the wallet looks for free inputs among them. An all-funds request
  has no attempts and no groups of lock classes. The values of the inputs of the list are
  `AllFundsRequest.values`.
- **Price of a choice.** For a choice of counts in an all-funds request: the choice with the
  residual of its candidate, or an error, when the mode fee or the sum of the input totals exceeds
  `MAX_MONEY` (`AllFundsRequest.price`).
- **Kept choice.** In the selection of an all-funds request, the first of the taken choices with the
  greatest residual (`AllFundsRequest.select`, `AllFundsRequest.select_eq_some`). The first is that
  in the order of the choices, and it can have fewer inputs than another choice with the same
  residual. When the selection keeps a choice, that choice is also the first one with the greatest
  residual of all choices within the limits (`AllFundsRequest.kept_eq_some_iff_isFirstGreatest`).
  Several choices can have the greatest residual, and at most one of them is the first
  (`AllFundsRequest.IsFirstGreatest.unique`). The selection ends without an error and keeps no
  choice exactly when no choice is within the limits
  (`AllFundsRequest.select_eq_none_iff_forall_not_choiceWithinLimits`). The first error of a price
  ends the selection instead, also when the wallet has kept a choice before.
- **Test of the range of an all-funds request.** One test for the request, before the selection: the
  total values of the eligible inputs of all named input classes, also of a class with the cap 0,
  are present and sum to at most `MAX_MONEY` (`AllFundsRequest.passesRange`).
- **Selection of eligible inputs for an all-funds request.** Distinct eligible notes and outputs of
  the view in the named input classes, in all lock classes of the policy
  (`AllFundsRequest.EligibleSelection`). The wallet need not have its inputs in a list.
- **Proposal with the greatest residual.** The proposal that the wallet makes for an all-funds
  request from the kept choice (`AllFundsRequest.greatestProposal`). Its inputs are the first inputs
  of the lists, as many as the choice has. The value of the residual output is the residual of its
  candidate (`AllFundsRequest.residualOf`), and a proposal has no field for it. Under the
  assumptions of `AllFundsRequest.Assumptions`, it is at least the residual of every selection of
  eligible inputs of the view with at least one input with which the wallet can answer the request
  (`AllFundsRequest.IsGreatest`). When the function returns `none` under the same assumptions, no
  such selection is admissible (`AllFundsRequest.not_admissibleAt_of_greatestProposal_eq_none`).
- **Number of eligible inputs of a named input class.** For an all-funds request: the number of the
  inputs of the class worth more than its floor, in all lock classes of the policy together
  (`AllFundsRequest.eligibleCounts`). The wallet has it from storage, also for a class with the cap
  0. The list of the class can have fewer inputs, because of the cap.
- **Function for the inputs that one transaction can spend.** The function of the wallet for an
  all-funds request that asks for the greatest residual (`AllFundsRequest.maxSpendable`). The wallet
  makes the test of the range, then the selection. A failed test is an error of the request. After
  the test, under the assumptions of `AllFundsRequest.Assumptions`, the outcome is the proposal with
  the greatest residual, a failure with one reason, or the error of the fee rule
  (`AllFundsRequest.maxSpendable_cases`). The wallet makes the checks of the request before the
  call. Its proposal is the first proposal of the request. The function for the whole request is
  `AllFundsRequest.maxSpendableFinal`. Both functions are without a work limit, and a wallet returns
  the outcome with the limit (`AllFundsRequest.withWorkLimit`).
- **Work of a request.** For an all-funds request and its lists: the number of the sets of sources,
  plus the works of these sets (`AllFundsRequest.selectionWork`). It is 0 when no named class has a
  non-empty list. The next two facts are for a size estimate that does not fall as a layout grows.
  When all inputs of the lists fit one transaction, the work is the number of the sets, for lists of
  any length (`AllFundsRequest.selectionWork_eq_length_of_withinLimits`). The wallet takes at most
  as many choices of counts as the work (`AllFundsRequest.length_takenChoices_le_selectionWork`).
  The work does not count the tests with which the wallet finds the useful lengths.
- **Work limit.** A number that is a setting of the wallet, for the work of an all-funds request
  that makes a selection. The model has it as an argument, and has no value for it. After the test
  of the range and before the selection, the wallet returns the error
  `RequestError.selectionTooLarge` when the work is more than the limit
  (`AllFundsRequest.withWorkLimit`). The error has the number of the sets of sources when that
  number alone is more than the limit, and otherwise the work (`AllFundsRequest.workError?`). The
  error does not say whether a choice is within the limits. A request for everything has no work
  limit.
- **Reason of an all-funds request without a proposal.** One of these (`AllFundsReason`): inputs do
  not qualify, for a request for everything alone; there is no eligible input; the spend counts do
  not satisfy the bound of the request; the layout breaks a limit; or a value is missing. For the
  inputs that one transaction can spend, with an eligible input and without a choice within the
  limits, the reason is about choices of one input (`AllFundsRequest.noChoiceReason?`): for no class
  with an eligible input does one input satisfy the bound, or the layout of one input of the first
  class that does breaks the limit of the reason. For a request for everything, the bound and the
  limits are about all eligible inputs. The reasons of a payment are another type (`FailureReason`),
  because they are about the attempts of a search.
- **Missing value.** For an all-funds request and a priced choice with a residual less than the
  least residual: the least residual less the residual, as integers
  (`AllFundsRequest.valueReason?`). Under the assumptions of `AllFundsRequest.Assumptions`, for the
  kept choice, it is the least value that is missing for a selection of eligible inputs with at
  least one input within the limits (`AllFundsRequest.of_maxSpendable_eq_valueMissing`). It does not
  say how much a further input must be worth.
- **Request for everything.** An all-funds request that asks for every unspent input that the spend
  policy permits and that is worth more than the floor of its class (`AllFundsRequest.everything`).
  A request that names an ephemeral receiver asks for no note. A request that names all receivers of
  the account does not ask for an output at an ephemeral receiver that is in no report of storage
  (`EverythingReports`). The request fails when a report of storage has an input worth more than the
  floor of its class, in a named input class or outside the named input classes. The outcome is a
  proposal only when no report has such an input (`AllFundsRequest.EveryInputQualifies`) and there
  is an eligible input (`AllFundsRequest.exists_everything_eq_result_iff`). The wallet makes no
  selection. After the test of the range, under the assumptions of `AllFundsRequest.Assumptions`,
  the outcome is a proposal that spends every eligible input, a failure with one reason, or the
  error of the fee rule (`AllFundsRequest.everything_cases`). The outcome depends on the reports
  only through the four lists of the reason `AllFundsReason.inputsDoNotQualify`: the classes and the
  value pools with a reported input worth more than the floor of its class, each with its numbers
  (`AllFundsRequest.everything_congr_reports`). Within the limits, the lists hold every eligible
  input (`AllFundsRequest.mem_first_of_withinLimits`). Its proposal is the first proposal of the
  request. The function for the whole request is `AllFundsRequest.everythingFinal`.
- **Reports of storage for a request for everything.** Four reports on the unspent inputs that the
  request cannot spend, from the view of the lists (`EverythingReports`). The first has, for each
  named input class, a count, a total value and a greatest value of the inputs at the receivers of
  the request that qualify in no lock class of the policy, without the outputs at ephemeral
  receivers when the request names all receivers of the account. The second is empty for a request
  that does not name all receivers of the account. For a request that names all of them, it has the
  same three numbers for unspent outputs at the ephemeral receivers of the account, for each
  transparent input class that the spend policy permits, also a class that the transaction excludes.
  Such an output is in the report when the transaction that created it has no input of the wallet,
  or when storage has seen the output unspent at a height above the expiry height of that
  transaction. The lock class, the confirmations and the maturity of the output do not matter for
  the report. For such a request, every other unspent output at an ephemeral receiver is in no
  report. Such a request does not ask for that output, and can have a proposal without it. The third
  has, for each class that the spend policy permits and the transaction excludes, the count and the
  total value of the outputs at the receivers of the request worth more than the floor, also locked
  and immature ones, without the outputs at ephemeral receivers when the request names all receivers
  of the account. The fourth has, for each value pool that the spend policy permits and that is not
  usable, the same three numbers as the first for the unspent notes of the account in it, whatever
  their lock class and their confirmations. The wallet does not read the fourth report for a request
  that names an ephemeral receiver, so storage need not compute it. The first, the second and the
  fourth report have no floor, so their numbers can have inputs worth at most the floor. Storage
  must keep each unspent note or output in at most one report, and in no list when it is in a
  report. The model takes this contract as given, and has no theorem about it.
- **Class that the transaction excludes.** For an all-funds request: a transparent input class that
  the spend policy permits and that is no source class, because it has coinbase outputs and the
  transaction has a transparent payout, such as a transparent residual output
  (`AllFundsRequest.excludedClass`).
- **Inputs that do not qualify.** The reason of a request for everything when some reported input is
  worth more than the floor of its class (`AllFundsReason.inputsDoNotQualify`). It has the numbers
  that storage reports for each such class, and in a list of its own those for each value pool of
  the request that is not usable and that has a reported note worth more than the floor of its class
  (`AllFundsRequest.notUsableNotes`). It is the first of the reasons, before "no eligible input",
  the bound of the request, the limits and the missing value (`AllFundsRequest.EverythingStates`).
