import InputSelection.Examples.Fixtures

/-!
# Values for the examples at the boundary of the range of the mode fee

An attempt of the function for a request with both lock classes (`generalSaplingBoth`), two fixed
contexts of the function for a request with a mode fee at the boundary of the range
(`errorMemoSearch`, `stepSearch`), and note lists with one Sapling note (`boundarySaplingLists`).
The modules `FeeErrorCases` and `ReportCases` use these values.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.BoundaryFixtures

open InputSelection
open InputSelection.Examples.Fixtures
  (generalSapling requestSearch rejectSettings orchardOne ironwoodOne unlockedLists notesOf note)

/-! ## An attempt, fixed contexts and note lists at the boundary of the range -/

/-- The attempt of the kind `general` with the source value pool Sapling and both lock classes, the
unlocked lock class first. -/
def generalSaplingBoth : Attempt :=
  { generalSapling with locks := { preferred := .unlocked, both := true } }

/-- The fixed context `requestSearch` with a change memo, one payment of the value zero in Ironwood,
the dust action `allowDustChange`, and the ZIP 317 rule with the marginal fee `MAX_MONEY / 5` and 2
grace actions. The marginal fee is not a realistic value. It is chosen so that the mode fee lies at
the boundary of the range: the mode fee is at most `MAX_MONEY` for at most five logical actions, and
exceeds `MAX_MONEY` for six. The change strategy lists one change output in Orchard for the attempt
of the kind `general` in Sapling alone, and one change output in Ironwood for every other attempt.
-/
def errorMemoSearch : SearchContext :=
  { requestSearch with
    payouts := { payments := fun | .ironwood => [0] | _ => [], transparentPayments := [],
                 ephemeralOutput := none, zip233Amount := 0 }
    settings := { rejectSettings with
      dustPolicy := { action := .allowDustChange, dustThreshold := 5_000 }
      hasMemo := true }
    feeRule := .zip317 (MAX_MONEY / 5) 2 .standardFromNU8
    listedModes := fun k src => match k with
      | .general => if src.pools = PoolSet.single .sapling then [orchardOne] else [ironwoodOne]
      | .paymentPool => [ironwoodOne] }

/-- The fixed context `errorMemoSearch` without its change memo, with one change output in Ironwood
and then one in Orchard for the attempt of the kind `general` in Sapling alone, and one change
output in Ironwood for every other attempt. -/
def stepSearch : SearchContext :=
  { errorMemoSearch.withMemo false with
    listedModes := fun k src => match k with
      | .general =>
        if src.pools = PoolSet.single .sapling then [ironwoodOne, orchardOne] else [ironwoodOne]
      | .paymentPool => [ironwoodOne] }

/-- One unlocked Sapling note of `4 * (MAX_MONEY / 5) + 1`: the mode fee of `errorMemoSearch` for
four logical actions, plus 1. -/
def boundarySaplingLists : SearchLists :=
  unlockedLists (notesOf [note (4 * (MAX_MONEY / 5) + 1) 0] [] [])
    (notesOf [note (4 * (MAX_MONEY / 5) + 1) 0] [] [])

end InputSelection.Examples.BoundaryFixtures
