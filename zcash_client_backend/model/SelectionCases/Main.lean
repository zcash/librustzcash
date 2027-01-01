import SelectionCases.Cases

/-!
# The program `selection-cases`

This module holds the entry point `main` of the program, and its two commands. The command `run`
(`SelectionCases.runCommand`) answers the cases of the standard input. The command `check`
(`SelectionCases.checkCommand`) compares the results of the cases of a file with the expected
results in the file. The document `cases-format.md` describes the commands and the JSON form of a
case.
-/

namespace SelectionCases

/-- The exit status of the command `check` when a result differs from the expected result: 1. -/
def mismatchStatus : UInt32 := 1

/-- The exit status after an error: 2. The errors are a wrong command line, a file that the program
cannot read, a document that it cannot decode, and an output that it cannot write. -/
def errorStatus : UInt32 := 2

/-- The report of an error. The argument `message` is the message. The program writes the message to
the standard error. The result is `errorStatus`. -/
def reportError (message : String) : IO UInt32 := do
  IO.eprintln message
  return errorStatus

/-- The command `run`. The program reads a document with cases from the standard input, and writes
the document with the results to the standard output. When it cannot read or decode the document
with cases, it writes nothing to the standard output. The result is the exit status. -/
def runCommand : IO UInt32 := do
  match runCases (← (← IO.getStdin).readToEnd) with
  | .error e => reportError e.text
  | .ok results =>
    IO.println results.compress
    return 0

/-- The command `check`. The argument `file` is the path of a file with cases. The program writes
one line for each mismatch, and a line with the number of cases and of mismatches, to the standard
output. When it cannot read or decode the file, it writes nothing to the standard output. The result
is the exit status. -/
def checkCommand (file : String) : IO UInt32 := do
  match checkCases (← IO.FS.readFile file) with
  | .error e => reportError e.text
  | .ok cases =>
    let lines := mismatchLines cases
    lines.forM IO.println
    IO.println s!"cases: {cases.length}, mismatches: {lines.length}"
    return if lines.isEmpty then 0 else mismatchStatus

end SelectionCases

open SelectionCases in
/-- The program. The argument `args` is the command line. The result is the exit status. -/
def main (args : List String) : IO UInt32 := do
  try
    let status ← match args with
      | ["run"] => runCommand
      | ["check", file] => checkCommand file
      | _ => reportError "usage: selection-cases run | selection-cases check <file>"
    (← IO.getStdout).flush
    return status
  catch e =>
    reportError (toString e)
