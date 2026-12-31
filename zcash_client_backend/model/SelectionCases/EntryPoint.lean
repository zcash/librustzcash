import SelectionCases.Json

/-!
# Entry points

This module defines an entry point of the program `selection-cases` (`EntryPoint`): a function of
the model with the decoder of its arguments, and the encoder and the decoder of its result. The
function `EntryPoint.ofFunction` makes an entry point from these parts.
-/

namespace SelectionCases

open Lean (Json)

/-- A result that differs from the expected result of a case. -/
structure Mismatch where
  /-- The JSON form of the expected result. -/
  expected : Json
  /-- The JSON form of the result that the program computed. -/
  computed : Json

/-- A function of the model that the program can call for a case. -/
structure EntryPoint where
  /-- The name of the function in a case. -/
  name : String
  /-- The JSON form of the result for an input. The argument is the input of a case. -/
  answer : Decoder Json
  /-- The comparison of the result for an input with an expected result. The arguments are the input
  and the expected result of a case. The value is `none` when the two results are equal. -/
  mismatch? : Value → Value → Except DecodeError (Option Mismatch)

/-- The entry point of a function. The argument `name` is the name of the function in a case,
`input` is the decoder of its arguments, `compute` is the function, `encode` is the encoder of its
result, and `decode` is the decoder of its result. The function `mismatch?` of the entry point
decodes the expected result, and compares two values of the type `ρ`. -/
def EntryPoint.ofFunction {ι ρ : Type} [DecidableEq ρ] (name : String) (input : Decoder ι)
    (compute : ι → ρ) (encode : ρ → Json) (decode : Decoder ρ) : EntryPoint where
  name := name
  answer v := return encode (compute (← input v))
  mismatch? v w := do
    let computed := compute (← input v)
    let expected ← decode w
    if computed = expected then
      return none
    else
      return some { expected := encode expected, computed := encode computed }

end SelectionCases
