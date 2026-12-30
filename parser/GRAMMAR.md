# Parser Grammar

This document describes the currently supported Biscuit Datalog grammar (v3.0 through v3.3).

## Term

Represents a Datalog value: parameter, variable, integer, string, date, bytes, boolean, null, set, array, or map.

- parameter is delimited by curly brackets with no inner whitespace: `{param}`, where `param` starts with an ASCII letter followed by ASCII letters, digits, `_`, or `:` (excluding `true`, `false`, `null`, and `hex:...`, which parse as singleton sets). Parameters are replaced by values before evaluation.
- variable is prefixed with `$`, e.g. `$0` or `$variable1`
- integer is a signed base-10 int64 (`-9223372036854775808` to `9223372036854775807`, with no whitespace after `-`)
- string is a UTF-8 sequence in double quotes accepting only `\"`, `\\`, and `\n` escapes, e.g. `"/path/to/file.txt"`
- date is an RFC3339 timestamp at or after `1970-01-01T00:00:00Z`, e.g. `2006-01-02T15:04:05Z`
- bytes is a hexadecimal byte string prefixed with `hex:`, e.g. `hex:3df97fb5`
- boolean is `true` or `false`
- null is `null`
- set is a deduplicated homogeneous list of values (no variables or nested sets) in curly braces, e.g. `{"file1", "file2"}`, or `{,}` for an empty set
- array is an ordered list of values (no variables) in square brackets, e.g. `[1, "a", true]` or `[]`
- map is a key-value mapping (integer or string keys, no variables) in curly braces, e.g. `{"a": 1, 2: "b"}` or `{}`

## Predicate

A predicate is a list of terms grouped under a name in the form `name(term0, term1, ..., termN)`, e.g. `parent("a", "b")`.

## Constraints

Constraints evaluate boolean expressions over bound variables.

### Common operations

- Lenient equality / inequality: `$a == $b`, `$a != $b` (returns `false` / `true` on type mismatch)
- Strict equality / inequality: `$a === $b`, `$a !== $b` (errors on type mismatch)
- Type name: `$v.type()` (returns `"integer"`, `"string"`, `"date"`, `"bytes"`, `"bool"`, `"set"`, `"null"`, `"array"`, or `"map"`)
- Error fallback: `$expr.try_or($fallback)`
- External FFI calls: `$x.extern::name()`, `$x.extern::name($y)`

### Boolean

- Negation: `!$b`
- Lazy And / Or: `$b || $c && $d`

### Integer

- Comparisons: `$i < 1`, `$i <= 1`, `$i > 1`, `$i >= 1`
- Arithmetic: `*`, `/`, `+`, `-`
- Bitwise: `&`, `|`, `^`

### String

- Concatenation: `$a + $b`
- Starts with / ends with: `$s.starts_with("abc")`, `$s.ends_with("abc")`
- Regular expression: `$s.matches("^abc\\s+def$")`
- Contains: `$s.contains("abc")`
- Length (UTF-8 bytes): `$s.length()`

### Date

- Comparisons: `$date < 2006-01-02T15:04:05Z`, `<=`, `>`, `>=`

### Bytes

- Length: `$b.length()`

### Set

- Membership / subset: `$set.contains("a")`, `$set.contains({"a"})`
- Union / intersection: `$set.union({"a"})`, `$set.intersection({"a"})`
- Length: `$set.length()`
- Closures: `$set.all($p -> $p > 0)`, `$set.any($p -> $p == 1)`

### Array

- Index lookup: `$arr.get(0)` (returns `null` if out of bounds)
- Membership / prefix / suffix: `$arr.contains("a")`, `$arr.starts_with(["a"])`, `$arr.ends_with(["z"])`
- Length: `$arr.length()`
- Closures: `$arr.all($p -> $p > 0)`, `$arr.any($p -> $p == 1)`

### Map

- Key lookup: `$map.get("k")` (returns `null` if missing)
- Key membership: `$map.contains("k")`
- Length: `$map.length()`
- Closures: `$map.all($kv -> $kv.get(1) > 0)`, `$map.any($kv -> $kv.get(0) == "k")`

### Operator precedence

Highest to lowest:

| Operators | Associativity |
|---|---|
| `.method(...)`, `(expr)` | left-associative |
| `*`, `/` | left-associative |
| `+`, `-` | left-associative |
| `!` (prefix) | right-associative |
| `&` | left-associative |
| `\|` | left-associative |
| `^` | left-associative |
| `>`, `>=`, `<`, `<=`, `===`, `!==`, `==`, `!=` | not associative |
| `&&` | left-associative |
| `\|\|` | left-associative |

Parentheses can be used to force precedence.

## Fact

A fact is a single predicate that does not contain any variables, e.g. `right("file1.txt", "read")`.

## Trusting scopes

Blocks, rules, check queries, and policy queries can include a `trusting` clause listing `authority`, `previous`, or public keys (`ed25519/<hex>`, `secp256r1/<hex>`), e.g. `trusting authority, ed25519/0123...;`.

## Rule

A rule has the format `head <- body1, body2, ... [trusting ...]`. Variables present in the head and in expressions (outside parameters bound by an enclosing closure) must be bound by predicates in the body; the same variable-binding rule applies to check, policy, and standalone queries.

e.g. `right($file, "read") <- resource($file), owner($user, $file), $user == "username", $file.starts_with("/home/username")`

## Check

A check starts with `check if`, `check all`, or `reject if`, followed by one or more queries separated by `or` (each query may carry its own `trusting` clause).

## Policy

A policy starts with `allow if` or `deny if`, followed by one or more queries separated by `or` (each query may carry its own `trusting` clause).
