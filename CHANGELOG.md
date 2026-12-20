# Unreleased

## Breaking changes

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
