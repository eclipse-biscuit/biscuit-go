# Unreleased

## Features

- Add Biscuit Datalog v3.1 to v3.3 support: `trusting` scopes, `check all`, `reject if`, `!==`, bitwise `&`/`|`/`^`, `null`, lenient `==`/`!=`, `.type()`, closures (lazy `&&`/`||`, `.all()`, `.any()`, `.try_or()`), arrays, maps, `.get()`, and `extern::` FFI calls (#186) (Steve Sloan, Antonio Ojea)
- Add third-party blocks (`ThirdPartyBlockRequest`, `ThirdPartyBlockContents`, `NewThirdPartyBlockBuilder`, `AppendThirdPartyBlock`) and `secp256r1` (P-256) signing/verification support (`NewBuilderWithSigner`, `AuthorizerFrom`, `PublicKeyFrom`, `ParsePublicKey`) (#186) (Steve Sloan, Antonio Ojea)

## Breaking changes

- Raise minimum Go version to 1.25 (#186) (Steve Sloan, Antonio Ojea)
- Bump `MaxSchemaVersion` from 3 to 6 (#186) (Steve Sloan, Antonio Ojea)
- Update Datalog v3.3 syntax and expression semantics: sets now use `{a, b}` / `{,}` (arrays use `[a, b]`), `==`/`!=` emit lenient equality (use `===`/`!==` for strict equality), `&&`/`||` are lazy, parameters (`{param}`) must be ASCII identifiers starting with a letter with no inner whitespace (`true`, `false`, `null`, and `hex:...` now parse as singleton sets), string escaping is stricter (only `\"`, `\\`, and `\n` are accepted), unbound variables in rule heads and expressions outside closure parameters are rejected statically with `datalog.InvalidRuleError` across rules, checks, policies, and queries, invalid regular expressions evaluate to `false`, and expression execution errors return `ErrExecution` (#186) (Steve Sloan, Antonio Ojea)
- Enforce `World` run limits across the whole token in `Authorizer` instead of per block (#186) (Steve Sloan, Antonio Ojea)
- Add `AddAuthorityScope` to `Builder`, `AddScope` to `BlockBuilder` and `Authorizer`, and update `parser` AST types (`BlockElement`, `Check`, `CheckQuery`, `Rule`, `Term`, `Parameter`, `Expr*`, `OpExpr*`) for v3.1–v3.3 grammar (#186) (Steve Sloan, Antonio Ojea)
- Update protobuf schema to Biscuit spec v3.3 (`b3d3fe2`), removing the `V2` suffix from `pb` message and field names (`FactV2` -> `Fact`, `RuleV2` -> `Rule`, `CheckV2` -> `Check`, `PredicateV2` -> `Predicate`, `ExpressionV2` -> `Expression`, `TermV2` -> `Term`, `Block.{Facts,Rules,Checks}V2` -> `Block.{Facts,Rules,Checks}`, and `File_biscuit_proto` -> `File_schema_proto`). Wire format and root `biscuit` package API are unchanged (#206) (Antonio Ojea)

# `v2.2.3`

- Observe the datalog run deadline inside rules (#195) (Johann Queuniet)
- Fix parser grammar bugs, input validation, and add corpus tests (#202) (Antonio Ojea)
- Fix v3.0 conformance, runtime limits, proof/key validation, and authorizer bugs (#203) (Antonio Ojea)
- Linting, Go modernization, and CI improvements (#196, #197, #198, #199, #204) (Johann Queuniet, Clément Delafargue)

# `v2.2.2`

- Fix `Biscuit.Authorizer` silently dropping the options passed to it (#192) (Antonio Ojea)
- Fix the `datalog` world timeout not applying to a world without rules (#193) (Antonio Ojea)
- Retract `v2.2.1` from go modules because of the `Biscuit.Authorizer` options bug (Antonio Ojea)

# `v2.2.1`

- Change the repository organisation to `eclipse-biscuit` (#175) (Korbik)
- Support for root key ID (#151, #154) (Steven E. Harris)
- Add `SetContext` on `Builder` and `GetContext` on `Biscuit` (#153) (Benoit12345)
- Fix `deny` policy grammar (#157) (Collignon-Ducret Rémi)
- Fix panics on byte-array terms and `Set.Equal` in `datalog` (#185) (Antonio Ojea)
- Fix goroutine leak in `datalog` rule evaluation (#189) (Johann Queuniet)
- Mitigate `datalog` world timeout limitations (#181) (Johann Queuniet)
- CI and test improvements (#132, #133, #183, #184, #187) (Yaron Sheffer, Antonio Ojea)
