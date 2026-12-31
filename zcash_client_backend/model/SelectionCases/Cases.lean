import SelectionCases.Balance

/-!
# Documents with cases

This module lists the entry points of the program `selection-cases` (`entryPoints`), and defines the
two functions on a document with cases: the results of the cases (`runCases`), and the comparison of
the results with the expected results (`checkCases`).
-/

namespace SelectionCases

open Lean (Json)

/-- The entry points that a case can name. -/
def entryPoints : List EntryPoint := [balanceEntryPoint]

/-- The decoder of the name of an entry point. -/
def entryPoint : Decoder EntryPoint := choice (entryPoints.map fun e => (e.name, e))

/-- The decoder of a document with cases. The argument `case` is the decoder of one case. The
argument of the result is the document. -/
def decodeCases {α : Type} (case : Decoder α) (text : String) : Except DecodeError (List α) := do
  let json ← parseDocument text
  object (field "cases" (list case)) { place := [], json := json }

/-- The answer to a document with cases. The argument `text` is the document. The result is the
object with the key `results`, which holds one result for each case, in the order of the cases. A
case can have the keys `name` and `expected`. The function accepts every value of these keys, and
its result does not depend on the values. -/
def runCases (text : String) : Except DecodeError Json := do
  let answers ← decodeCases (text := text) <| object do
    let _ ← optionalField "name" .ok
    let _ ← optionalField "expected" .ok
    let entry ← field "entry" entryPoint
    field "input" entry.answer
  return .mkObj [("results", .arr answers.toArray)]

/-- The comparison of one case. -/
structure CheckedCase where
  /-- The name of the case, when it has one. -/
  name? : Option String
  /-- The expected and the computed result when they differ, and `none` when they are equal. -/
  mismatch? : Option Mismatch

/-- The comparison of the results of the cases of a document with their expected results. The
argument `text` is the document. The result has one element for each case, in the order of the
cases. -/
def checkCases (text : String) : Except DecodeError (List CheckedCase) :=
  decodeCases (text := text) <| object do
    let name? ← optionalField "name" string
    let entry ← field "entry" entryPoint
    let input ← field "input" .ok
    let expected ← field "expected" .ok
    match entry.mismatch? input expected with
    | .ok mismatch? => return { name? := name?, mismatch? := mismatch? }
    | .error e => throw e

/-- The lines that report the mismatches of a comparison. The argument `cases` is the result of
`checkCases`. A line has the index of the case, its name when it has one, and the two results. -/
def mismatchLines (cases : List CheckedCase) : List String :=
  cases.zipIdx.filterMap fun (case, index) =>
    case.mismatch?.map fun m =>
      let name := (case.name?.map fun name => s!" {quoted name}").getD ""
      s!"cases[{index}]{name}: expected {m.expected.compress}, computed {m.computed.compress}"

end SelectionCases
