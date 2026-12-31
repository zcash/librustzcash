import InputSelection.Layout

/-!
# The layout under the rules and the guarantees

This module holds the theorems about the layout of a transaction (module `InputSelection.Layout`)
that use the rules and the guarantees of the context, in three groups. The first group is about the
payments in a bundle with separate actions: the condition that no bundle with separate actions holds
a payment (`LayoutContext.NoPaymentInSeparateActions`), and the real outputs of such a bundle under
that condition. The second group is about the form of a bundle under rule V2: a bundle in the form
`BundleForm.realOutputsOnly` has no output, and the bundle of a shielded change has the form
`BundleForm.padded`. The third group is about the layout of the bundles of value pools in the second
stage of closure, not usable and not active. -/

namespace InputSelection

namespace LayoutContext

/-! ## Payments in a bundle with separate actions -/

/-- No value pool whose bundle has separate actions holds a payment. The argument `lctx` is
the layout context, and `ctx` is the context of the rules. The proposition is that, for
every value pool `x` with `lctx.style x = .separateActions`,
`ctx.payouts.paymentCount x = 0`. When cross-address transfers are disabled, the builder
of `orchard` refuses every plain output, also an output to the address of a spent note.
The builder adds a change output through a separate path. So a bundle with separate
actions holds no payment output. The wallet sends a payment to a receiver of such a value
pool to another value pool. -/
def NoPaymentInSeparateActions (lctx : LayoutContext) (ctx : RuleContext) : Prop :=
  ∀ x, lctx.style x = .separateActions → ctx.payouts.paymentCount x = 0

/-- `NoPaymentInSeparateActions` is decidable. -/
instance (lctx : LayoutContext) (ctx : RuleContext) :
    Decidable (lctx.NoPaymentInSeparateActions ctx) :=
  inferInstanceAs
    (Decidable (∀ x, lctx.style x = .separateActions → ctx.payouts.paymentCount x = 0))

/-- Every real output of a bundle with separate actions is a change output. Let no value
pool whose bundle has separate actions hold a payment, and let the bundle of the value pool
`x` have separate actions. With the change outputs `outputs` in the value pool `y`, the
bundle of `x` has `outputs.count` real outputs when `y = x`, and none otherwise. -/
theorem layout_realOutputs_of_noPaymentInSeparateActions {lctx : LayoutContext}
    {ctx : RuleContext} {x : Pool} (hpay : lctx.NoPaymentInSeparateActions ctx)
    (hx : lctx.style x = .separateActions) (y : Pool) (outputs : ChangeOutputs)
    (counts : SpendCounts) :
    ((lctx.layout ctx (.shielded y outputs) counts).shielded x).realOutputs =
      if y = x then outputs.count else 0 := by
  rw [layout_realOutputs, hpay x hx, Nat.zero_add]

/-! ## The form of a bundle under rule V2 -/

/-- A bundle in the form `BundleForm.realOutputsOnly` has no real output, when rule V2 holds. Let
rule V2 hold for the candidate `c` in the change mode `m`, and let the bundle of the value pool `x`
have that form. Then the transaction has no payment and no change output in `x`. -/
theorem outputCountIn_eq_zero_of_realOutputsOnly {lctx : LayoutContext} {ctx : RuleContext}
    {c : Candidate} {m : ChangeMode} {x : Pool} (hv2 : ctx.RuleV2Holds c m)
    (hx : lctx.form ctx c.counts x = .realOutputsOnly) :
    ctx.payouts.outputCountIn m.destination x = 0 := by
  have hv : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) x := hv2 x
  unfold RuleV2At at hv
  unfold form at hx
  cases hc : ctx.closures x with
  | notClosed =>
    rw [hc, BundleStyle.form_notClosed] at hx
    nomatch hx
  | firstStage =>
    rw [hc] at hv hx
    refine hv.2.resolve_right fun hzero => ?_
    rw [RuleV2.usageIn_outsideCount] at hzero
    rw [hzero, BundleStyle.form_firstStage_zero] at hx
    nomatch hx
  | secondStage =>
    rw [hc] at hv
    exact hv
  | notActive =>
    rw [hc] at hv
    exact hv.2

/-- The layout of a bundle in the form `BundleForm.realOutputsOnly`, when rule V2 holds. Let rule V2
hold for the candidate `c` in the change mode `m`, and let the bundle of the value pool `x` have
that form. Then the bundle has `c.counts (.notes x)` spends, no output at all, `c.counts (.notes x)`
logical actions, and the ZIP 218 number `c.counts (.notes x)`. -/
theorem layout_of_realOutputsOnly {lctx : LayoutContext} {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} {x : Pool} (hv2 : ctx.RuleV2Holds c m)
    (hx : lctx.form ctx c.counts x = .realOutputsOnly) :
    (lctx.layout ctx m c.counts).shielded x =
      { spends := c.counts (.notes x), realOutputs := 0, dummyOutputs := 0,
        logicalActions := c.counts (.notes x), zip218Count := c.counts (.notes x) } := by
  have hstyle : lctx.style x = .spendsAndOutputs := Decidable.byContradiction fun hne => by
    rw [form, BundleStyle.form_of_action hne] at hx
    nomatch hx
  rw [layout_apply, outputCountIn_eq_zero_of_realOutputsOnly hv2 hx, hx, hstyle,
    BundleLayout.ofCounts_spendsAndOutputs_realOutputsOnly_noOutputs]

/-- The bundle of a shielded change has the form `BundleForm.padded`, when rule V2 holds. Let rule
V2 hold for the candidate `c` in the change mode `m`, and let the change of `m` go to the value pool
`y`. Then a builder pads the bundle of `y`. -/
theorem form_eq_padded_of_changePool {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    {y : Pool} (hv2 : ctx.RuleV2Holds c m) (hy : changePool m.destination = some y)
    (lctx : LayoutContext) : lctx.form ctx c.counts y = .padded := by
  cases hform : lctx.form ctx c.counts y with
  | padded => rfl
  | realOutputsOnly =>
    have hzero := outputCountIn_eq_zero_of_realOutputsOnly hv2 hform
    exact absurd hy ((ctx.payouts.outputCountIn_eq_zero_iff m.destination y).mp hzero).2

/-! ## Value pools in the second stage of closure and not active -/

/-- A bundle with its outputs disabled has no real output. Let rule V2 hold for the
candidate `c` in the change mode `m`. If the outputs of the bundle of the value pool `x`
are disabled (`outputsEnabled (ctx.closures x) = false`), then the bundle of `x` has no
real output. -/
theorem layout_realOutputs_of_outputsDisabled {ctx : RuleContext} {c : Candidate}
    {m : ChangeMode} {x : Pool} (hv2 : ctx.RuleV2Holds c m)
    (hx : outputsEnabled (ctx.closures x) = false) (lctx : LayoutContext) :
    ((lctx.layout ctx m c.counts).shielded x).realOutputs = 0 := by
  have hsecond := (outputsEnabled_eq_false_iff (ctx.closures x)).mp hx
  have hv : RuleV2At ctx.closures c.counts c.totals ctx.payouts m.destination
      (ctx.surplus c m) x := hv2 x
  obtain ⟨hq, hne⟩ := (ruleV2At_secondStage_iff hsecond).mp hv
  rw [layout_apply, BundleLayout.realOutputs_ofCounts]
  exact (ctx.payouts.outputCountIn_eq_zero_iff m.destination x).mpr ⟨hq, hne⟩

/-- A transaction has no real output in a value pool in the second stage of closure. Let
the context `ctx` satisfy its guarantees, and let rule V3 hold for the candidate `c` in the
change mode `m`. If the value pool `x` is in the second stage of closure, then the bundle
of `x` has no real output. -/
theorem layout_realOutputs_secondStage {ctx : RuleContext} {c : Candidate} {m : ChangeMode}
    {x : Pool} (hguar : ctx.Guarantees) (hv3 : RuleV3 ctx c m)
    (hx : ctx.closures x = .secondStage) (lctx : LayoutContext) :
    ((lctx.layout ctx m c.counts).shielded x).realOutputs = 0 := by
  obtain ⟨hq, hne⟩ := ruleV3_secondStage hguar.noClosedPoolPayment
    hguar.receiveChangeUsable hguar.listedCanReceiveChange hv3 x hx
  rw [layout_apply, BundleLayout.realOutputs_ofCounts]
  exact (ctx.payouts.outputCountIn_eq_zero_iff m.destination x).mpr ⟨hq, hne⟩

/-- The bundle with separate spends and outputs of a value pool in the second stage of
closure. Let the context `ctx` satisfy its guarantees, and let rule V3 hold for the
candidate `c` in the change mode `m`. If the value pool `x` is in the second stage of
closure and its bundle has the style `spendsAndOutputs`, then the bundle has `c.counts (.notes x)`
spends, no output at all, `c.counts (.notes x)` logical actions, and the ZIP 218 number
`c.counts (.notes x)`. -/
theorem layout_secondStage_spendsAndOutputs {lctx : LayoutContext} {ctx : RuleContext}
    {c : Candidate} {m : ChangeMode} {x : Pool} (hguar : ctx.Guarantees)
    (hv3 : RuleV3 ctx c m) (hx : ctx.closures x = .secondStage)
    (hstyle : lctx.style x = .spendsAndOutputs) :
    (lctx.layout ctx m c.counts).shielded x =
      { spends := c.counts (.notes x), realOutputs := 0, dummyOutputs := 0,
        logicalActions := c.counts (.notes x), zip218Count := c.counts (.notes x) } := by
  have ho := layout_realOutputs_secondStage hguar hv3 hx lctx
  rw [layout_apply, BundleLayout.realOutputs_ofCounts] at ho
  rw [layout_apply, form, hstyle, hx, ho]
  exact BundleLayout.ofCounts_spendsAndOutputs_realOutputsOnly_noOutputs _ _

/-- The action bundle of a value pool in the second stage of closure keeps the minimum of its
padding. Let the context `ctx` satisfy its guarantees, and let rule V3 hold for the
candidate `c` in the change mode `m`. If the value pool `x` is in the second stage of
closure, its bundle has an action style, and `0 < c.counts (.notes x)`, then the bundle has no real
output and `max (c.counts (.notes x)) (lctx.padding x).minimum` actions. -/
theorem layout_secondStage_action {lctx : LayoutContext} {ctx : RuleContext}
    {c : Candidate} {m : ChangeMode} {x : Pool} (hguar : ctx.Guarantees)
    (hv3 : RuleV3 ctx c m) (hx : ctx.closures x = .secondStage)
    (hstyle : lctx.style x ≠ .spendsAndOutputs) (hpos : 0 < c.counts (.notes x)) :
    (lctx.layout ctx m c.counts).shielded x =
      BundleLayout.ofActions (c.counts (.notes x)) 0
          (max (c.counts (.notes x)) (lctx.padding x).minimum) := by
  have ho := layout_realOutputs_secondStage hguar hv3 hx lctx
  rw [layout_apply, BundleLayout.realOutputs_ofCounts] at ho
  rw [layout_apply, ho, BundleLayout.ofCounts_action_noOutputs hstyle _ _ hpos]

/-- The bundle of a value pool that is not usable is empty when the padding of the value pool does
not require the bundle. Let the context `ctx` satisfy its guarantees, let every source value pool of
the candidate `c` be usable, and let rule V3 hold for `c` in the change mode `m`. Let the padding of
the bundle of the value pool `x` not require the bundle (`BundleStyle.requiresBundle`). If `x` is
not usable, then the layout of its bundle is `BundleLayout.empty`. -/
theorem layout_notUsable {ctx : RuleContext} {c : Candidate} {m : ChangeMode} {x : Pool}
    {lctx : LayoutContext} (hguar : ctx.Guarantees) (husable : ctx.SourcesUsable c)
    (hv3 : RuleV3 ctx c m) (hx : ctx.usable x = false)
    (hreq : (lctx.style x).requiresBundle (lctx.padding x) = false) :
    (lctx.layout ctx m c.counts).shielded x = BundleLayout.empty := by
  obtain ⟨hs, hq, hne⟩ := ruleV3_notUsable hguar.paymentsUsable hguar.receiveChangeUsable
    hguar.listedCanReceiveChange husable hv3 x hx
  have ho : ctx.payouts.outputCountIn m.destination x = 0 :=
    (ctx.payouts.outputCountIn_eq_zero_iff m.destination x).mpr ⟨hq, hne⟩
  rw [layout_apply, hs, ho, BundleLayout.ofCounts_empty hreq]

/-- The bundle of a value pool that is not active is empty when the padding of the value pool does
not require the bundle. Let the context `ctx` satisfy its guarantees, let every source value pool of
the candidate `c` be usable, and let rule V3 hold for `c` in the change mode `m`. Let the padding of
the bundle of the value pool `x` not require the bundle (`BundleStyle.requiresBundle`). If `x` is
not active, then the layout of its bundle is `BundleLayout.empty`. -/
theorem layout_notActive {ctx : RuleContext} {c : Candidate} {m : ChangeMode} {x : Pool}
    {lctx : LayoutContext} (hguar : ctx.Guarantees) (husable : ctx.SourcesUsable c)
    (hv3 : RuleV3 ctx c m) (hx : ctx.closures x = .notActive)
    (hreq : (lctx.style x).requiresBundle (lctx.padding x) = false) :
    (lctx.layout ctx m c.counts).shielded x = BundleLayout.empty :=
  layout_notUsable hguar husable hv3
    (Bool.eq_false_iff.mpr fun hu => hguar.usableActive x hu hx) hreq

end LayoutContext

end InputSelection
