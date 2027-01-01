import InputSelection.RuleV1

/-!
# Settings of rule V1 that several example modules use

The settings of rule V1 with the dust action, the policy dust threshold and the cap as arguments
(`settingsWith`). A change to this function changes the examples of every module that uses it. The
root module `InputSelection` and the model modules import no example module.
-/

namespace InputSelection.Examples.SettingsFixtures

open InputSelection

/-- The settings of rule V1 with the dust action `action`, the policy dust threshold `threshold` for
every change output, the cap `cap` and the division in equal parts, without a change memo. -/
def settingsWith (action : DustAction) (threshold cap : Nat) : ChangeSettings :=
  { dustPolicy := { action := action, dustThreshold := threshold }
    maxSurplusToFee := cap
    splitDivision := .equalParts
    hasMemo := false }

end InputSelection.Examples.SettingsFixtures
