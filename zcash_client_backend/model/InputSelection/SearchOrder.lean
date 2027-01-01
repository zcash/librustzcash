import InputSelection.RequestSearch

/-!
# The preference of the order of the attempts

This module holds the theorems about the attempts before the attempt of a result. A result of the
search over the attempts of a request comes from the first attempt, in the order of
`SearchContext.attempts`, whose search does not return "no result" (`SearchContext.search_result` of
the module `RequestSearch`). So each of these attempts has no result:

* every attempt with the preferred lock class alone, when the result comes from an attempt with both
  lock classes (`SearchContext.search_result_preferredLocks`);
* within a group, every ordinary attempt, when the result comes from a further attempt
  (`SearchContext.search_result_further`);
* within a group, every ordinary attempt with an earlier set of transparent outputs
  (`SearchContext.search_result_earlierOutputs`);
* within a group, the attempt of the kind `paymentPool`, when the result comes from an attempt of
  the kind `general` (`SearchContext.search_result_paymentPool`);
* within a group, every ordinary attempt of the kind `general` with the same set of transparent
  outputs and fewer source value pools (`SearchContext.search_result_fewerSources`).

No definition or theorem of this module names a particular value pool. -/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists}

/-! ## The preference of the order -/

/-- An attempt before the attempt of a result, in the order of the list. Let the search over the
attempts of a request return `.result a notes m b`, and let a relation `R` hold for each two
attempts of the list, the earlier first. Let `a'` be an attempt of the list other than `a`, and let
`R a a'` fail. Then the search within `a'` returns no result. -/
theorem search_noResult_of_not_rel {a a' : Attempt} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} {R : Attempt → Attempt → Prop}
    (h : (sc.search lists).outcome = .result a notes m b)
    (hpair : (sc.attempts lists).Pairwise R) (ha' : a' ∈ sc.attempts lists) (hne : a' ≠ a)
    (hR : ¬ R a a') : sc.attemptOutcome lists a' = .noResult := by
  obtain ⟨pre, post, hl, hpre, _, _⟩ := search_result h
  rw [hl] at hpair ha'
  rcases List.mem_append.mp ha' with hmem | hmem
  · exact hpre a' hmem
  · rcases List.mem_cons.mp hmem with heq | hpost
    · exact absurd heq hne
    · obtain ⟨_, hcons, _⟩ := List.pairwise_append.mp hpair
      exact absurd ((List.pairwise_cons.mp hcons).1 a' hpost) hR

/-- The preferred lock class first. If the search over the attempts of a request returns a result
for an attempt `a` with both lock classes, then the search within every attempt `a'` of the list
with the preferred lock class alone returns no result. -/
theorem search_result_preferredLocks {a a' : Attempt} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance}
    (h : (sc.search lists).outcome = .result a notes m b) (hboth : a.locks.both = true)
    (ha' : a' ∈ sc.attempts lists) (halone : a'.locks.both = false) :
    sc.attemptOutcome lists a' = .noResult := by
  refine search_noResult_of_not_rel h (sc.attempts_pairwise_both lists) ha' (fun heq => ?_)
    (fun hR => ?_)
  · rw [heq, hboth] at halone
    nomatch halone
  · rw [hR hboth] at halone
    nomatch halone

/-- The attempt of the kind `paymentPool` first within a group. If the search over the attempts of a
request returns a result for an attempt `a` of the kind `general`, then the search within the
attempt `a'` of the list of the kind `paymentPool` with the lock classes of `a` returns no result.
-/
theorem search_result_paymentPool {a a' : Attempt} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} (h : (sc.search lists).outcome = .result a notes m b)
    (hk : a.kind = .general) (ha' : a' ∈ sc.attempts lists) (hk' : a'.kind = .paymentPool)
    (hlocks : a'.locks = a.locks) : sc.attemptOutcome lists a' = .noResult := by
  refine search_noResult_of_not_rel h (sc.attempts_pairwise_paymentPool lists) ha'
    (fun heq => ?_) (fun hR => ?_)
  · rw [heq, hk] at hk'
    nomatch hk'
  · rw [hR hlocks.symm] at hk'
    nomatch hk'

/-- The ordinary attempts first within a group. If the search over the attempts of a request returns
a result for a further attempt `a`, then the search within every ordinary attempt `a'` of the list
with the lock classes of `a` returns no result. -/
theorem search_result_further {a a' : Attempt} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} (h : (sc.search lists).outcome = .result a notes m b)
    (hfur : a ∈ sc.furtherAttempts lists a.locks) (ha' : a' ∈ sc.attempts lists)
    (hord : a' ∈ sc.ordinaryAttempts lists a'.locks) (hlocks : a'.locks = a.locks) :
    sc.attemptOutcome lists a' = .noResult := by
  have hnot : a' ∉ sc.furtherAttempts lists a'.locks := fun h =>
    not_mem_ordinaryAttempts_of_mem_furtherAttempts h hord
  refine search_noResult_of_not_rel h (sc.attempts_pairwise_further lists) ha' (fun heq => ?_)
    fun hR => hnot (hR hlocks.symm hfur)
  subst heq
  exact hnot hfur

/-- Fewer source value pools first within a group and one set of transparent outputs. If the search
over the attempts of a request returns a result for an attempt `a` of the kind `general`, then the
search within every ordinary attempt `a'` of the list with the lock classes and the outputs of `a`
and fewer source value pools returns no result. A further attempt can have fewer source value pools
than `a` and come after it. -/
theorem search_result_fewerSources {a a' : Attempt} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} (h : (sc.search lists).outcome = .result a notes m b)
    (hk : a.kind = .general) (ha' : a' ∈ sc.attempts lists)
    (hord : a' ∈ sc.ordinaryAttempts lists a'.locks) (hlocks : a'.locks = a.locks)
    (houtputs : a'.outputs = a.outputs) (hcard : a'.sources.card < a.sources.card) :
    sc.attemptOutcome lists a' = .noResult := by
  refine search_noResult_of_not_rel h (sc.attempts_pairwise_card lists) ha' (fun heq => ?_)
    (fun hR => ?_)
  · rw [heq] at hcard
    exact Nat.lt_irrefl _ hcard
  · have hlt := hR hlocks.symm hord houtputs.symm hk
    omega

/-- Earlier sets of transparent outputs first within a group. If the search over the attempts of a
request returns a result for an attempt `a`, then the search within every ordinary attempt `a'` of
the list with the lock classes of `a` whose outputs are the first outputs of `a`, and not all of
them, returns no result. So the wallet spends a further transparent output only after every ordinary
attempt with the sets before it has failed. A further attempt has no output, and can come after `a`.
-/
theorem search_result_earlierOutputs {a a' : Attempt} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} (h : (sc.search lists).outcome = .result a notes m b)
    (ha' : a' ∈ sc.attempts lists) (hord : a' ∈ sc.ordinaryAttempts lists a'.locks)
    (hlocks : a'.locks = a.locks) {s : List SpendableOutput}
    (hs : s ≠ []) (houtputs : a.outputs = a'.outputs ++ s) :
    sc.attemptOutcome lists a' = .noResult := by
  refine search_noResult_of_not_rel h (sc.attempts_pairwise_outputs lists) ha' (fun heq => ?_)
    (fun hR => ?_)
  · rw [heq] at houtputs
    exact hs (List.append_right_eq_self.mp houtputs.symm)
  · obtain ⟨s', hs'⟩ := hR hlocks.symm hord
    rw [houtputs, List.append_assoc] at hs'
    exact hs (List.append_eq_nil_iff.mp (List.append_right_eq_self.mp hs'.symm)).1

end SearchContext

end InputSelection
