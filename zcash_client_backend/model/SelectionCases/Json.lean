import Lean.Data.Json
import Std.Data.TreeSet

/-!
# Strict decoding of JSON

This module defines the generic parts of the decoders of the program `selection-cases`: a place in
a document (`Place`), an error of a decoder (`DecodeError`), the parser of a document
(`parseDocument`), the decoders of numbers, Booleans, strings, options and lists, and the decoders
of objects (`object`, `variant`, `function`). The parser and the decoders are strict. They refuse
every document that differs from the form in `cases-format.md`, and they never supply a value that
the document does not have.

The parser `Lean.Json.parse` accepts three things that the program must refuse, and does not report
them. It reads `1e2` as the integer 100, and `-0` as the integer 0. When an object has a key twice,
it keeps the last value. It replaces the escape of an unpaired UTF-16 surrogate, for example
`\ud800`, by the character U+FFFD. So `parseDocument` first reads the characters of the document for
these three things (`checkLiterals`), and then calls `Lean.Json.parse`.

This module does not use the model.
-/

namespace SelectionCases

open Lean (Json)

/-! ## Places and errors -/

/-- One step from a JSON value to a value inside it. -/
inductive Step where
  /-- The step to the value of the key `name` of an object. -/
  | key (name : String)
  /-- The step to the element at the position `position` of an array. The first element has the
  position 0. -/
  | index (position : Nat)

/-- A place in a document: the steps from the whole document to a value, the last step first. -/
abbrev Place := List Step

/-- The form of a string in a message: the JSON string, with its quotation marks. The argument is
the string. -/
def quoted (s : String) : String := (Json.str s).compress

/-- The form of a place in a message, for example `cases[3].input.context`. The argument `place` is
the place. A key with a character other than an ASCII letter, a digit, `_` or `?` has the form
`["legacy.0.false"]`. The result for the whole document is `document`. -/
def Place.text (place : Place) : String :=
  if place.isEmpty then "document"
  else
    place.foldr (init := "") fun step before =>
      match step with
      | .index position => s!"{before}[{position}]"
      | .key name =>
        if name.isEmpty || !name.all (fun c => c.isAlphanum || c == '_' || c == '?') then
          s!"{before}[{quoted name}]"
        else if before.isEmpty then name
        else s!"{before}.{name}"

/-- What is wrong at a place in a document. -/
inductive Problem where
  /-- The document is not JSON. The string `message` is the message of `Lean.Json.parse`. -/
  | notJson (message : String)
  /-- The number `literal` has a sign, a fraction or an exponent. -/
  | notNatural (literal : String)
  /-- A string has the escape `escape` of a UTF-16 surrogate that is not in a pair of a high
  surrogate and a low surrogate. -/
  | unpairedSurrogate (escape : String)
  /-- The object has the key `key` more than once. -/
  | duplicateField (key : String)
  /-- The object does not have the required key `key`. -/
  | missingField (key : String)
  /-- The object has the key `key`, which its form does not have. -/
  | unknownField (key : String)
  /-- The value has a wrong type. The string `expected` says what the decoder expected. -/
  | wrongType (expected : String)
  /-- The string `name` is not one of the strings `known`. -/
  | unknownName (name : String) (known : List String)
  /-- The value breaks a condition of its Lean type. The string `message` states the failure. -/
  | brokenCondition (message : String)

/-- The message for a problem. The argument is the problem. -/
def Problem.text : Problem → String
  | notJson message => s!"not a JSON document: {message}"
  | notNatural literal =>
    s!"the number {literal} is not written as a natural number, with digits alone"
  | unpairedSurrogate escape => s!"a string has the unpaired surrogate escape {escape}"
  | duplicateField key => s!"duplicate field {quoted key}"
  | missingField key => s!"missing field {quoted key}"
  | unknownField key => s!"unknown field {quoted key}"
  | wrongType expected => s!"expected {expected}"
  | unknownName name known =>
    s!"unknown name {quoted name}, expected one of {", ".intercalate (known.map quoted)}"
  | brokenCondition message => message

/-- The error of a decoder: a problem and its place in the document. -/
structure DecodeError where
  /-- The place of the problem. -/
  place : Place
  /-- The problem. -/
  problem : Problem

/-- The message for an error: the place, a colon and the problem. The argument `e` is the error. -/
def DecodeError.text (e : DecodeError) : String := s!"{e.place.text}: {e.problem.text}"

/-! ## The parser -/

/-- A token of a document that `checkLiterals` uses. The literals `true`, `false` and `null`, the
colon and white space have no token. -/
inductive Token where
  /-- The character `[`. -/
  | openArray
  /-- The character `{`. -/
  | openObject
  /-- The character `]` or `}`. -/
  | close
  /-- The character `,`. -/
  | comma
  /-- A string. The value `literal` is the string as the document has it, with its quotation
  marks. -/
  | string (literal : String)
  /-- A number. The value `literal` is the number as the document has it. -/
  | number (literal : String)

/-- The token that the reader of the characters has begun and not ended. -/
inductive OpenToken where
  /-- No token. -/
  | none
  /-- The string that begins with the characters `literal`. The value `escaped` is `true` when the
  last character of `literal` is a backslash that begins an escape sequence. -/
  | string (literal : String) (escaped : Bool)
  /-- The number that begins with the characters `literal`. -/
  | number (literal : String)

/-- The tokens after one more character that is in no string and in no number. The argument `done`
is the tokens before the character `c`. The result is the tokens that have ended, and the token that
`c` begins. -/
def startToken (done : Array Token) (c : Char) : Array Token × OpenToken :=
  match c with
  | '[' => (done.push .openArray, .none)
  | '{' => (done.push .openObject, .none)
  | ']' | '}' => (done.push .close, .none)
  | ',' => (done.push .comma, .none)
  | '"' => (done, .string "\"" false)
  | _ => if c.isDigit || c == '-' then (done, .number (String.singleton c)) else (done, .none)

/-- The tokens after one more character. The arguments are the tokens that have ended, with the
token that has not, and the character. -/
def nextToken : Array Token × OpenToken → Char → Array Token × OpenToken
  | (done, .none), c => startToken done c
  | (done, .string literal true), c => (done, .string (literal.push c) false)
  | (done, .string literal false), c =>
    if c == '"' then (done.push (.string (literal.push c)), .none)
    else (done, .string (literal.push c) (c == '\\'))
  | (done, .number literal), c =>
    if c.isDigit || "+-.eE".contains c then (done, .number (literal.push c))
    else startToken (done.push (.number literal)) c

/-- The tokens of a document. The argument `text` is the document. A string without its closing
quotation mark is not in the result. -/
def tokens (text : String) : Array Token :=
  match text.foldl nextToken (#[], .none) with
  | (done, .number literal) => done.push (.number literal)
  | (done, _) => done

/-- An array or an object that the reader of the tokens has entered and not left. -/
inductive Frame where
  /-- An array, with the position of its current element. -/
  | array (position : Nat)
  /-- An object, with the set of its keys so far, and the key of its current value. The key is
  `none` where the next string is a key. -/
  | object (keys : Std.TreeSet String) (current : Option String)

/-- The place of the current value. The argument `frames` is the arrays and the objects around the
value, the innermost first. -/
def framesPlace (frames : List Frame) : Place :=
  frames.filterMap fun
    | .array position => some (.index position)
    | .object _ current => current.map .key

/-- Whether four hexadecimal digits begin a list of characters and are the number of a UTF-16
surrogate. The argument is the list. The result is `some true` for a high surrogate (`d800` to
`dbff`), `some false` for a low surrogate (`dc00` to `dfff`), and `none` otherwise. -/
def isHighSurrogate? : List Char → Option Bool
  | a :: b :: c :: d :: _ =>
    if "dD".contains a && "0123456789abcdefABCDEF".contains c &&
        "0123456789abcdefABCDEF".contains d then
      if "89abAB".contains b then some true
      else if "cdefCDEF".contains b then some false
      else none
    else none
  | _ => none

/-- The first unpaired surrogate escape among parts of a string. Each part is the characters after
one `\u` of the string, up to the next `\u`. A high surrogate is in a pair when its part has its
four digits alone and the next part begins with a low surrogate. The argument is the list of the
parts. The result is the escape, for example `\ud800`, and `none` when every surrogate is in a
pair. -/
def unpairedAmong? : List (List Char) → Option String
  | [] => none
  | [part] => (isHighSurrogate? part).map fun _ => String.ofList ('\\' :: 'u' :: part.take 4)
  | part :: next :: rest =>
    if part.length = 4 ∧ isHighSurrogate? part = some true ∧ isHighSurrogate? next = some false then
      unpairedAmong? rest
    else if (isHighSurrogate? part).isSome then
      some (String.ofList ('\\' :: 'u' :: part.take 4))
    else
      unpairedAmong? (next :: rest)

/-- The first unpaired surrogate escape of a string. The argument `literal` is the string as the
document has it. The function replaces each escaped backslash first, so every `\u` that remains
begins an escape. -/
def unpairedSurrogate? (literal : String) : Option String :=
  unpairedAmong? (((literal.replace "\\\\" "  ").splitOn "\\u").tail.map String.toList)

/-- The check of a string. The argument `literal` is the string as the document has it. The argument
`frames` is the arrays and the objects around the value that the error reports, the innermost first.
The result is the error `unpairedSurrogate` when the string has an unpaired surrogate escape. The
function computes the place of that value only for the error. -/
def checkString (frames : List Frame) (literal : String) : Except DecodeError Unit :=
  match unpairedSurrogate? literal with
  | none => .ok ()
  | some escape => .error { place := framesPlace frames, problem := .unpairedSurrogate escape }

/-- The check of one token. The argument `frames` is the arrays and the objects around the token,
the innermost first. The result is those after the token, or the error `notNatural`,
`unpairedSurrogate` or `duplicateField`. The place of an error in a key is the object that has the
key. The function compares keys after it has replaced their escape sequences. -/
def checkToken (frames : List Frame) (token : Token) : Except DecodeError (List Frame) :=
  match token, frames with
  | .openArray, _ => .ok (.array 0 :: frames)
  | .openObject, _ => .ok (.object ∅ none :: frames)
  | .close, _ => .ok frames.tail
  | .comma, .array position :: outer => .ok (.array (position + 1) :: outer)
  | .comma, .object keys _ :: outer => .ok (.object keys none :: outer)
  | .string literal, .object keys none :: outer => do
    checkString outer literal
    let key := match Json.parse literal with
      | .ok (.str s) => s
      | _ => literal
    if keys.contains key then .error { place := framesPlace outer, problem := .duplicateField key }
    else .ok (.object (keys.insert key) (some key) :: outer)
  | .string literal, _ => do
    checkString frames literal
    return frames
  | .number literal, _ =>
    if literal.all Char.isDigit then .ok frames
    else .error { place := framesPlace frames, problem := .notNatural literal }
  | _, _ => .ok frames

/-- The check that every number of a document consists of digits alone, that no string has an
unpaired surrogate escape, and that no object has a key twice. The argument `text` is the document.
The result is the first failure in the order of the document. -/
def checkLiterals (text : String) : Except DecodeError Unit := do
  let _ ← (tokens text).foldlM checkToken []

/-- The parser of a document. The argument `text` is the document. The result is an error when
`checkLiterals` fails or when the document is not JSON. -/
def parseDocument (text : String) : Except DecodeError Json := do
  checkLiterals text
  match Json.parse text with
  | .ok json => .ok json
  | .error message => .error { place := [], problem := .notJson message }

/-! ## Decoders of simple values -/

/-- A JSON value with its place in the document. -/
structure Value where
  /-- The place of the value. -/
  place : Place
  /-- The JSON value. -/
  json : Json

/-- A decoder of values of the type `α`: a function from a JSON value with its place to a value of
the type `α` or an error. -/
abbrev Decoder (α : Type) := Value → Except DecodeError α

/-- The error with the problem `problem` at the place of the value `v`. -/
def Value.fail {α : Type} (v : Value) (problem : Problem) : Except DecodeError α :=
  .error { place := v.place, problem := problem }

/-- The decoder of a natural number of any size. -/
def nat : Decoder Nat := fun v =>
  match v.json with
  | .num { mantissa := .ofNat n, exponent := 0 } => .ok n
  | _ => v.fail (.wrongType "a natural number")

/-- The decoder of a Boolean. -/
def bool : Decoder Bool := fun v =>
  match v.json with
  | .bool b => .ok b
  | _ => v.fail (.wrongType "true or false")

/-- The decoder of a string. -/
def string : Decoder String := fun v =>
  match v.json with
  | .str s => .ok s
  | _ => v.fail (.wrongType "a string")

/-- The decoder of an option. The argument `dec` is the decoder of the value. The result decodes
`null` as `none`, and every other JSON value with `dec`. -/
def option {α : Type} (dec : Decoder α) : Decoder (Option α) := fun v =>
  match v.json with
  | .null => .ok none
  | _ => some <$> dec v

/-- The decoder of a list. The argument `dec` is the decoder of an element. -/
def list {α : Type} (dec : Decoder α) : Decoder (List α) := fun v =>
  match v.json with
  | .arr elements => elements.toList.zipIdx.mapM fun (json, position) =>
      dec { place := .index position :: v.place, json := json }
  | _ => v.fail (.wrongType "an array")

/-- The decoder of a string that stands for a value. The argument `table` lists each string with its
value. -/
def choice {α : Type} (table : List (String × α)) : Decoder α := fun v => do
  let name ← string v
  match table.lookup name with
  | some a => .ok a
  | none => v.fail (.unknownName name (table.map Prod.fst))

/-- The decoder of a value with a condition. The argument `dec` decodes a value without the
condition, `make` returns the value with the condition or `none`, and `message` states the failure
for a value. -/
def checked {α β : Type} (dec : Decoder α) (make : α → Option β) (message : α → String) :
    Decoder β := fun v => do
  let a ← dec v
  match make a with
  | some b => .ok b
  | none => v.fail (.brokenCondition (message a))

/-! ## Decoders of objects -/

/-- A decoder of the fields of one object. The state is the fields that the decoder has not read,
and the value that it reads is the place of the object. -/
abbrev Fields := StateT (Std.TreeMap.Raw String Json) (ReaderT Place (Except DecodeError))

/-- The decoder of a field that an object can omit. The argument `key` is the key, and `dec` is the
decoder of its value. The result is `none` when the object does not have the key. -/
def optionalField {α : Type} (key : String) (dec : Decoder α) : Fields (Option α) := do
  match (← get)[key]? with
  | none => return none
  | some json =>
    modify (·.erase key)
    match dec { place := .key key :: (← read), json := json } with
    | .ok a => return some a
    | .error e => throw e

/-- The decoder of a required field. The argument `key` is the key, and `dec` is the decoder of its
value. -/
def field {α : Type} (key : String) (dec : Decoder α) : Fields α := do
  match ← optionalField key dec with
  | some a => return a
  | none => throw { place := ← read, problem := .missingField key }

/-- The decoder of an object. The argument `fields` decodes its fields. A key that `fields` does not
read is an error. -/
def object {α : Type} (fields : Fields α) : Decoder α := fun v =>
  match v.json with
  | .obj entries => do
    let (a, rest) ← (fields.run entries).run v.place
    match rest.minKey? with
    | none => .ok a
    | some key => v.fail (.unknownField key)
  | _ => v.fail (.wrongType "an object")

/-- The decoder of an inductive type with a constructor that takes an argument. The argument `table`
lists the name of each constructor with the decoder of the fields for its arguments. The key `type`
of the object holds the name of the constructor. -/
def variant {α : Type} (table : List (String × Fields α)) : Decoder α :=
  object do
    let fields ← field "type" (choice table)
    fields

/-! ## Functions on a finite domain -/

/-- A finite type as the domain of functions that are JSON objects: the key of each element, and the
decoder of the fields for all elements. -/
structure Domain (α : Type) where
  /-- The key of an element. -/
  key : α → String
  /-- The function whose value at each element `a` is the result of the decoder `f a`. The argument
  `f` is a decoder of fields for each element. -/
  collect : {β : Type} → (f : α → Fields β) → Fields (α → β)

/-- The decoder of a function on a finite domain. The argument `domain` is the domain, and `dec` is
the decoder of a value of the function. The object has one key for each element of the domain. -/
def function {α β : Type} (domain : Domain α) (dec : Decoder β) : Decoder (α → β) :=
  object (domain.collect fun a => field (domain.key a) dec)

/-- `Domain.collect` for the Booleans, `false` first. The argument `f` is a decoder of fields for
each Boolean. -/
def collectBool {β : Type} (f : Bool → Fields β) : Fields (Bool → β) := do
  let atFalse ← f false
  let atTrue ← f true
  return fun b => if b then atTrue else atFalse

/-- `Domain.collect` for the numbers less than `n`, in increasing order. The argument `f` is a
decoder of fields for each number. -/
def collectFin {β : Type} : {n : Nat} → (f : Fin n → Fields β) → Fields (Fin n → β)
  | 0, _ => return fun i => i.elim0
  | _ + 1, f => do
    let first ← f 0
    let rest ← collectFin fun i => f i.succ
    return Fin.cases first rest

end SelectionCases
