/-!
# A function with errors mapped over a list

This module holds lemmas about a function with errors mapped over a list (`List.mapM` for
`Except`), which the model of the search within a family and the model of the reports use: the
result for a first element with a result or an error, every element with a result among the results,
every result as the result of an element, and the first element with an error, with its converse;
and the results of a function whose result determines its argument. Core Lean has no equivalent of
these items.
-/

/-! ## A function with errors mapped over a list -/

namespace InputSelection.ListExcept

variable {α β ε : Type}

/-- When `f a` returns `.ok b`, mapping `f` over `a :: l` returns `b` followed by the result of
mapping `f` over `l`, or the error of that. -/
theorem mapM_cons_of_ok {f : α → Except ε β} {a : α} {b : β} (hb : f a = .ok b) (l : List α) :
    (a :: l).mapM f = (l.mapM f).map (b :: ·) := by
  rw [List.mapM_cons, hb]
  cases l.mapM f with
  | error e => rfl
  | ok bs => rfl

/-- When `f a` returns `.error e`, mapping `f` over `a :: l` returns `.error e`. -/
theorem mapM_cons_of_error {f : α → Except ε β} {a : α} {e : ε} (he : f a = .error e)
    (l : List α) : (a :: l).mapM f = .error e := by
  rw [List.mapM_cons, he]
  rfl

/-- When mapping `f` over `a :: l` returns `.ok rs`, `f a` returns `.ok b`, mapping `f` over `l`
returns `.ok bs`, and `rs` is `b :: bs`. -/
theorem exists_of_mapM_cons_eq_ok {f : α → Except ε β} {a : α} {l : List α} {rs : List β}
    (h : (a :: l).mapM f = .ok rs) :
    ∃ b bs, f a = .ok b ∧ l.mapM f = .ok bs ∧ b :: bs = rs := by
  cases ha : f a with
  | error e =>
    rw [mapM_cons_of_error ha] at h
    nomatch h
  | ok b =>
    rw [mapM_cons_of_ok ha] at h
    cases hl : l.mapM f with
    | error e =>
      rw [hl] at h
      nomatch h
    | ok bs =>
      rw [hl] at h
      exact ⟨b, bs, rfl, rfl, Except.ok.inj h⟩

/-- When mapping `f` over `l` returns `.ok rs`, every element `a` of `l` has a result `.ok r` of
`f a` with `r` an element of `rs`. -/
theorem exists_mem_of_mapM_eq_ok {f : α → Except ε β} :
    ∀ {l : List α} {rs : List β}, l.mapM f = .ok rs → ∀ a ∈ l, ∃ r ∈ rs, f a = .ok r
  | [], _, _, _, ha => absurd ha List.not_mem_nil
  | x :: l, rs, h, a, ha => by
    obtain ⟨b, bs, hx, hl, hrs⟩ := exists_of_mapM_cons_eq_ok h
    rw [← hrs]
    cases List.mem_cons.mp ha with
    | inl hax => exact ⟨b, List.mem_cons_self, by rw [hax, hx]⟩
    | inr hal =>
      obtain ⟨r, hr, hfr⟩ := exists_mem_of_mapM_eq_ok hl a hal
      exact ⟨r, List.mem_cons_of_mem b hr, hfr⟩

/-- When mapping `f` over `l` returns `.ok rs`, every element `r` of `rs` is the result `.ok r` of
`f a` for an element `a` of `l`. -/
theorem exists_mem_of_mem_of_mapM_eq_ok {f : α → Except ε β} :
    ∀ {l : List α} {rs : List β}, l.mapM f = .ok rs → ∀ r ∈ rs, ∃ a ∈ l, f a = .ok r
  | [], rs, h, r, hr => by
    have hrs : [] = rs := Except.ok.inj h
    rw [← hrs] at hr
    exact absurd hr List.not_mem_nil
  | x :: l, rs, h, r, hr => by
    obtain ⟨b, bs, hx, hl, hrs⟩ := exists_of_mapM_cons_eq_ok h
    rw [← hrs] at hr
    cases List.mem_cons.mp hr with
    | inl hrb => exact ⟨x, List.mem_cons_self, by rw [hrb, hx]⟩
    | inr hrbs =>
      obtain ⟨a, ha, hfa⟩ := exists_mem_of_mem_of_mapM_eq_ok hl r hrbs
      exact ⟨a, List.mem_cons_of_mem x ha, hfa⟩

/-- When mapping `f` over `l` returns `.error e`, the list is `pre ++ a :: post`, `f` returns no
error at any element of `pre`, and `f a` returns `.error e`. -/
theorem exists_of_mapM_eq_error {f : α → Except ε β} :
    ∀ {l : List α} {e : ε}, l.mapM f = .error e →
      ∃ pre a post, l = pre ++ a :: post ∧ (∀ b ∈ pre, (f b).isOk = true) ∧ f a = .error e
  | [], _, h => nomatch h
  | x :: l, e, h => by
    cases hx : f x with
    | error e' =>
      rw [mapM_cons_of_error hx] at h
      have he : e' = e := Except.error.inj h
      rw [he] at hx
      exact ⟨[], x, l, rfl, fun _ hb => absurd hb List.not_mem_nil, hx⟩
    | ok b =>
      rw [mapM_cons_of_ok hx] at h
      cases hl : l.mapM f with
      | ok bs =>
        rw [hl] at h
        nomatch h
      | error e' =>
        rw [hl] at h
        have he : e' = e := Except.error.inj h
        rw [he] at hl
        obtain ⟨pre, a, post, hsplit, hpre, ha⟩ := exists_of_mapM_eq_error hl
        refine ⟨x :: pre, a, post, by rw [hsplit]; rfl, fun c hc => ?_, ha⟩
        cases List.mem_cons.mp hc with
        | inl hcx =>
          rw [hcx, hx]
          rfl
        | inr hcpre => exact hpre c hcpre

/-- The converse of `ListExcept.exists_of_mapM_eq_error`. When `f` returns no error at any element
of `pre` and `f a` returns `.error e`, mapping `f` over `pre ++ a :: post` returns `.error e`. -/
theorem mapM_append_cons_of_error {f : α → Except ε β} {a : α} {e : ε} (he : f a = .error e) :
    ∀ {pre : List α}, (∀ b ∈ pre, (f b).isOk = true) → ∀ post : List α,
      (pre ++ a :: post).mapM f = .error e
  | [], _, post => mapM_cons_of_error he post
  | x :: pre, hpre, post => by
    cases hx : f x with
    | error e' =>
      have hok := hpre x List.mem_cons_self
      rw [hx] at hok
      nomatch hok
    | ok b =>
      rw [List.cons_append, mapM_cons_of_ok hx,
        mapM_append_cons_of_error he (fun y hy => hpre y (List.mem_cons_of_mem x hy)) post]
      rfl

/-- The results of a function with errors mapped over a list. Let `f a` return `.ok b` exactly when
`g b = a` and `P b` hold, for all `a` and `b`. Then mapping `f` over `l` returns `.ok rs` exactly
when `rs.map g = l` and `P b` holds for every element `b` of `rs`. -/
theorem mapM_eq_ok_iff {f : α → Except ε β} {g : β → α} {P : β → Prop}
    (hf : ∀ a b, f a = .ok b ↔ g b = a ∧ P b) :
    ∀ (l : List α) (rs : List β), l.mapM f = .ok rs ↔ rs.map g = l ∧ ∀ b ∈ rs, P b
  | [], rs => by
    rw [List.mapM_nil]
    constructor
    · intro h
      have hrs : [] = rs := Except.ok.inj h
      rw [← hrs]
      exact ⟨rfl, fun _ hb => absurd hb List.not_mem_nil⟩
    · intro ⟨hmap, _⟩
      rw [List.map_eq_nil_iff.mp hmap]
      rfl
  | a :: l, rs => by
    constructor
    · intro h
      obtain ⟨b, bs, ha, hl, hrs⟩ := exists_of_mapM_cons_eq_ok h
      obtain ⟨hg, hP⟩ := (hf a b).mp ha
      obtain ⟨hmap, hall⟩ := (mapM_eq_ok_iff hf l bs).mp hl
      rw [← hrs, List.map_cons, hg, hmap]
      exact ⟨rfl, List.forall_mem_cons.mpr ⟨hP, hall⟩⟩
    · intro ⟨hmap, hall⟩
      cases rs with
      | nil => nomatch hmap
      | cons b bs =>
        rw [List.map_cons, List.cons.injEq] at hmap
        obtain ⟨hga, hmapl⟩ := hmap
        obtain ⟨hb, hbs⟩ := List.forall_mem_cons.mp hall
        rw [mapM_cons_of_ok ((hf a b).mpr ⟨hga, hb⟩), (mapM_eq_ok_iff hf l bs).mpr ⟨hmapl, hbs⟩]
        rfl

end InputSelection.ListExcept
