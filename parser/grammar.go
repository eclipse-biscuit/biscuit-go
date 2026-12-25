// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/alecthomas/participle/v2"
	"github.com/alecthomas/participle/v2/lexer"
	"github.com/eclipse-biscuit/biscuit-go/v2"
)

type Comment string

func (c *Comment) Capture(values []string) error {
	if len(values) != 1 {
		return errors.New("parser: invalid comment values")
	}
	if !strings.HasPrefix(values[0], "//") {
		return errors.New("parser: invalid comment prefix")
	}
	*c = Comment(strings.TrimSpace(strings.TrimPrefix(values[0], "//")))
	return nil
}

type Variable string

func (v *Variable) Capture(values []string) error {
	if len(values) != 1 {
		return errors.New("parser: invalid variable values")
	}
	if !strings.HasPrefix(values[0], "$") {
		return errors.New("parser: invalid variable prefix")
	}
	*v = Variable(strings.TrimPrefix(values[0], "$"))
	return nil
}

type Parameter string

// Parse matches `{name}` with no inner whitespace, where name is an identifier
// (not a literal singleton set like {true}, {false}, or {hex:...}).
func (p *Parameter) Parse(lex *lexer.PeekingLexer) error {
	cp := lex.MakeCheckpoint()
	open := lex.Next()
	if open.Value != "{" {
		lex.LoadCheckpoint(cp)
		return participle.NextMatch
	}
	name := lex.Next()
	closeTok := lex.Next()
	if closeTok.Value != "}" ||
		(name.Type != tokIdent && name.Type != tokUpperIdent) ||
		name.Value == "null" ||
		name.Pos.Offset != open.Pos.Offset+1 ||
		closeTok.Pos.Offset != name.Pos.Offset+len(name.Value) {
		lex.LoadCheckpoint(cp)
		return participle.NextMatch
	}
	*p = Parameter(name.Value)
	return nil
}

// StringLiteral unescapes a quoted Datalog string token (\", \\, \n).
type StringLiteral string

func (s *StringLiteral) Capture(values []string) error {
	if len(values) != 1 || len(values[0]) < 2 {
		return errors.New("parser: invalid string values")
	}
	*s = StringLiteral(stringUnescaper.Replace(values[0][1 : len(values[0])-1]))
	return nil
}

var stringUnescaper = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\n`, "\n")

// IntLiteral parses signed 64-bit integer literals including math.MinInt64,
// requiring `-` to be immediately adjacent to the digits (no whitespace).
type IntLiteral int64

func (n *IntLiteral) Parse(lex *lexer.PeekingLexer) error {
	cp := lex.MakeCheckpoint()
	tok := lex.Next()
	raw := tok.Value
	if tok.Value == "-" {
		num := lex.Next()
		if num.Type != tokInt || num.Pos.Offset != tok.Pos.Offset+1 {
			lex.LoadCheckpoint(cp)
			return participle.NextMatch
		}
		raw = "-" + num.Value
	} else if tok.Type != tokInt {
		lex.LoadCheckpoint(cp)
		return participle.NextMatch
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return err
	}
	*n = IntLiteral(v)
	return nil
}

// RuleArrow parses `<-` as two adjacent `<` and `-` tokens (no whitespace),
// so `<` followed by a negative integer literal (`$a<-2`) is not shadowed by
// a single lexer rule.
type RuleArrow struct{}

func (*RuleArrow) Parse(lex *lexer.PeekingLexer) error {
	cp := lex.MakeCheckpoint()
	lt := lex.Next()
	if lt.Value != "<" {
		lex.LoadCheckpoint(cp)
		return participle.NextMatch
	}
	minus := lex.Next()
	if minus.Value != "-" || minus.Pos.Offset != lt.Pos.Offset+1 {
		lex.LoadCheckpoint(cp)
		return participle.NextMatch
	}
	return nil
}

type RuleTail struct {
	Arrow RuleArrow      `@@`
	Body  []*RuleElement `@@ ("," @@)*`
}

type Bool bool

func (b *Bool) Capture(values []string) error {
	if len(values) != 1 {
		return errors.New("parser: invalid bool values")
	}
	v, err := strconv.ParseBool(values[0])
	if err != nil {
		return err
	}
	*b = Bool(v)
	return nil
}

type Block struct {
	Comments []*Comment      `@Comment*`
	Body     []*BlockElement `(@@ ";" Comment*)*`
}

type BlockElement struct {
	Scopes     *ScopeClause `@@`
	Check      *Check       `| @@`
	Predicate  *Predicate   `| @@`
	RuleTail   *RuleTail    `@@?`
	RuleScopes *ScopeClause `@@?`
}

type ParametersMap map[string]biscuit.Term

func (e *BlockElement) appendTo(out *biscuit.ParsedBlock, parameters ParametersMap) error {
	switch {
	case e.Scopes != nil:
		s, err := e.Scopes.ToBiscuit()
		if err != nil {
			return err
		}
		out.Scopes = append(out.Scopes, s...)
	case e.Check != nil:
		c, err := e.Check.ToBiscuit(parameters)
		if err != nil {
			return err
		}
		out.Checks = append(out.Checks, *c)
	case e.Predicate != nil && e.RuleTail != nil:
		rule := Rule{
			Head:   e.Predicate,
			Body:   e.RuleTail.Body,
			Scopes: e.RuleScopes,
		}
		r, err := rule.ToBiscuit(parameters)
		if err != nil {
			return err
		}
		out.Rules = append(out.Rules, *r)
	default:
		if e.RuleScopes != nil {
			return errors.New("parser: a fact cannot have a trusting clause")
		}
		f, err := e.Predicate.toFact(parameters)
		if err != nil {
			return err
		}
		out.Facts = append(out.Facts, f)
	}
	return nil
}

func (b *Block) ToBiscuit(parameters ParametersMap) (*biscuit.ParsedBlock, error) {
	out := &biscuit.ParsedBlock{
		Facts:  []biscuit.Fact{},
		Rules:  []biscuit.Rule{},
		Checks: []biscuit.Check{},
	}
	for _, e := range b.Body {
		if err := e.appendTo(out, parameters); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func containsVariable(t biscuit.Term) bool {
	switch v := t.(type) {
	case biscuit.Variable:
		return true
	case biscuit.Set:
		return slices.ContainsFunc(v, containsVariable)
	case biscuit.Array:
		return slices.ContainsFunc(v, containsVariable)
	case biscuit.Map:
		return slices.ContainsFunc(v, func(e biscuit.MapEntry) bool {
			return containsVariable(e.Key) || containsVariable(e.Value)
		})
	}
	return false
}

// toFact converts a predicate that stands alone. A fact cannot have a variable.
func (p *Predicate) toFact(parameters ParametersMap) (biscuit.Fact, error) {
	pred, err := p.ToBiscuit(parameters)
	if err != nil {
		return biscuit.Fact{}, err
	}
	for _, id := range pred.IDs {
		if containsVariable(id) {
			return biscuit.Fact{}, ErrVariableInFact
		}
	}
	return biscuit.Fact{Predicate: *pred}, nil
}

type Authorizer struct {
	Comments []*Comment           `@Comment*`
	Body     []*AuthorizerElement `(@@ ";" Comment*)*`
}

type AuthorizerElement struct {
	Policy       *Policy       `@@`
	BlockElement *BlockElement `|@@`
}

func (b *Authorizer) ToBiscuit(parameters ParametersMap) (*biscuit.ParsedAuthorizer, error) {
	out := &biscuit.ParsedAuthorizer{
		Policies: []biscuit.Policy{},
		Block: biscuit.ParsedBlock{
			Facts:  []biscuit.Fact{},
			Rules:  []biscuit.Rule{},
			Checks: []biscuit.Check{},
		},
	}
	for _, e := range b.Body {
		switch {
		case e.BlockElement != nil:
			if err := e.BlockElement.appendTo(&out.Block, parameters); err != nil {
				return nil, err
			}
		case e.Policy != nil:
			p, err := e.Policy.ToBiscuit(parameters)
			if err != nil {
				return nil, err
			}
			out.Policies = append(out.Policies, *p)
		}
	}
	return out, nil
}

type ScopeClause struct {
	Entries []*ScopeEntry `"trusting" @@ ("," @@)*`
}

type ScopeEntry struct {
	Authority bool    `@"authority"`
	Previous  bool    `| @"previous"`
	PublicKey *string `| @PublicKey`
}

func (sc *ScopeClause) ToBiscuit() ([]biscuit.Scope, error) {
	if sc == nil {
		return nil, nil
	}
	scopes := make([]biscuit.Scope, len(sc.Entries))
	for i, e := range sc.Entries {
		switch {
		case e.Authority:
			scopes[i] = biscuit.TrustingAuthority()
		case e.Previous:
			scopes[i] = biscuit.TrustingPrevious()
		case e.PublicKey != nil:
			pk, err := biscuit.ParsePublicKey(*e.PublicKey)
			if err != nil {
				return nil, err
			}
			scopes[i] = biscuit.TrustingPublicKey(pk)
		default:
			return nil, errors.New("parser: empty scope entry")
		}
	}
	return scopes, nil
}

type Rule struct {
	Comments []*Comment     `@Comment*`
	Head     *Predicate     `@@`
	Arrow    RuleArrow      `@@`
	Body     []*RuleElement `@@ ("," @@)*`
	Scopes   *ScopeClause   `@@?`
}

type RuleElement struct {
	Predicate  *Predicate  `@@`
	Expression *Expression `|@@`
}

type Predicate struct {
	Name *string `@Ident`
	IDs  []*Term `"(" (@@ ("," @@)*)? ")"`
}

type CheckKind biscuit.CheckKind

func (k *CheckKind) Capture(values []string) error {
	if len(values) != 1 {
		return errors.New("parser: invalid check kind")
	}
	switch values[0] {
	case "check if":
		*k = CheckKind(biscuit.CheckKindOne)
	case "check all":
		*k = CheckKind(biscuit.CheckKindAll)
	case "reject if":
		*k = CheckKind(biscuit.CheckKindReject)
	default:
		return fmt.Errorf("parser: unknown check kind %q", values[0])
	}
	return nil
}

type Check struct {
	Kind    CheckKind     `@("check if" | "check all" | "reject if")`
	Queries []*CheckQuery `@@ ( "or" @@ )*`
}

type CheckQuery struct {
	Body   []*RuleElement `@@ ("," @@)*`
	Scopes *ScopeClause   `@@?`
}

type Policy struct {
	Allow *Allow `@@`
	Deny  *Deny  `|@@`
}

type Allow struct {
	Queries []*CheckQuery `"allow if" @@ ( "or" @@ )*`
}

type Deny struct {
	Queries []*CheckQuery `"deny if" @@ ( "or" @@ )*`
}

type Term struct {
	Parameter  *Parameter     `@@`
	Variable   *Variable      `| @Variable`
	Bytes      *HexString     `| @@`
	String     *StringLiteral `| @String`
	Date       *string        `| @DateTime`
	Integer    *IntLiteral    `| @@`
	Bool       *Bool          `| @Bool`
	Null       bool           `| @"null"`
	Set        *SetLiteral    `| @@`
	EmptyArray bool           `| @("[" "]")`
	Array      []*Term        `| "[" @@ ("," @@)* "]"`
}

// SetLiteral parses `{,}` (empty set), `{}` (empty map), `{a, b}` (set),
// or `{k: v, ...}` (map).
type SetLiteral struct {
	Empty    bool          `"{" ( @("," "}")`
	EmptyMap bool          `| @"}"`
	Entries  []*BraceEntry `| @@ ("," @@)* "}" )`
}

type BraceEntry struct {
	Key   *Term `@@`
	Value *Term `(":" @@)?`
}

type Value struct {
	Number        *float64    `  @(Float|Int)`
	Variable      *string     `| @Ident`
	Parameter     *Parameter  `| @Parameter`
	Subexpression *Expression `| "(" @@ ")"`
}

type Operator int

const (
	OpMul Operator = iota
	OpDiv
	OpAdd
	OpSub
	OpAnd
	OpOr
	OpLessOrEqual
	OpGreaterOrEqual
	OpLessThan
	OpGreaterThan
	OpEqual
	OpContains
	OpPrefix
	OpSuffix
	OpMatches
	OpIntersection
	OpUnion
	OpLength
	OpNegate
	OpNotEqual
	OpBitwiseAnd
	OpBitwiseOr
	OpBitwiseXor
	OpTypeOf
	OpHeterogeneousEqual
	OpHeterogeneousNotEqual
	OpAll
	OpAny
	OpTryOr
	OpGet
)

var operatorMap = map[string]Operator{
	"+": OpAdd, "-": OpSub, "*": OpMul, "/": OpDiv,
	"&&": OpAnd, "||": OpOr,
	"<=": OpLessOrEqual, ">=": OpGreaterOrEqual, "<": OpLessThan, ">": OpGreaterThan,
	"==": OpHeterogeneousEqual, "===": OpEqual, "!=": OpHeterogeneousNotEqual, "!==": OpNotEqual,
	"&": OpBitwiseAnd, "|": OpBitwiseOr, "^": OpBitwiseXor,
}

func (o *Operator) Capture(s []string) error {
	*o = operatorMap[s[0]]
	return nil
}

type Expression struct {
	Left  *Expr1     `@@`
	Right []*OpExpr1 `@@*`
}

type OpExpr1 struct {
	Operator Operator `@("||")`
	Expr1    *Expr1   `@@`
}

type Expr1 struct {
	Left  *Expr2     `@@`
	Right []*OpExpr2 `@@*`
}

type OpExpr2 struct {
	Operator Operator `@("&&")`
	Expr2    *Expr2   `@@`
}

type Expr2 struct {
	Left  *ExprXor `@@`
	Right *OpExpr3 `@@?`
}

type OpExpr3 struct {
	Operator Operator `@("<=" | ">=" | "<" | ">" | "===" | "==" | "!==" | "!=")`
	Expr3    *ExprXor `@@`
}

// Bitwise precedence per spec: ^ binds loosest, then |, then &.
type ExprXor struct {
	Left  *ExprBitOr   `@@`
	Right []*OpExprXor `@@*`
}

type OpExprXor struct {
	Operator Operator   `@("^")`
	Expr     *ExprBitOr `@@`
}

type ExprBitOr struct {
	Left  *ExprBitAnd    `@@`
	Right []*OpExprBitOr `@@*`
}

type OpExprBitOr struct {
	Operator Operator    `@("|")`
	Expr     *ExprBitAnd `@@`
}

type ExprBitAnd struct {
	Left  *Expr3          `@@`
	Right []*OpExprBitAnd `@@*`
}

type OpExprBitAnd struct {
	Operator Operator `@("&")`
	Expr     *Expr3   `@@`
}

type Expr3 struct {
	Left  *Expr4     `@@`
	Right []*OpExpr4 `@@*`
}

type OpExpr4 struct {
	Operator Operator `@("+" | "-")`
	Expr4    *Expr4   `@@`
}

type Expr4 struct {
	Left  *Expr5     `@@`
	Right []*OpExpr5 `@@*`
}

type OpExpr5 struct {
	Operator Operator `@("*" | "/")`
	Expr5    *Expr5   `@@`
}

type Expr5 struct {
	Negated *Expr3 `"!" @@`
	Expr6   *Expr6 `| @@`
}

type Expr6 struct {
	Left  *ExprTerm  `@@`
	Right []*OpExpr7 `@@*`
}

type OpExpr7 struct {
	Method string     `Dot @Ident`
	Arg    *MethodArg `"(" @@? ")"`
}

type MethodArg struct {
	Closure    *ClosureArg `@@`
	Expression *Expression `| @@`
}

type ClosureArg struct {
	Param Variable    `@Variable "->"`
	Body  *Expression `@@`
}

type ExprTerm struct {
	Term       *Term       `@@`
	Expression *Expression `| "(" @@ ")"`
}

func (e *Expression) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *Expression) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if err := e.Left.toExpr(expr, parameters); err != nil {
		return err
	}

	for _, op := range e.Right {
		if err := op.toExpr(expr, parameters); err != nil {
			return err
		}
	}
	return nil
}

func (e *Expr1) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *Expr1) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if err := e.Left.toExpr(expr, parameters); err != nil {
		return err
	}

	for _, op := range e.Right {
		if err := op.toExpr(expr, parameters); err != nil {
			return err
		}
	}
	return nil
}

func (e *Expr2) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *Expr2) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if err := e.Left.toExpr(expr, parameters); err != nil {
		return err
	}
	if e.Right != nil {
		return e.Right.toExpr(expr, parameters)
	}
	return nil
}

func (e *ExprXor) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if err := e.Left.toExpr(expr, parameters); err != nil {
		return err
	}
	for _, op := range e.Right {
		if err := op.Expr.toExpr(expr, parameters); err != nil {
			return err
		}
		if err := op.Operator.toExpr(expr); err != nil {
			return err
		}
	}
	return nil
}

func (e *ExprBitOr) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if err := e.Left.toExpr(expr, parameters); err != nil {
		return err
	}
	for _, op := range e.Right {
		if err := op.Expr.toExpr(expr, parameters); err != nil {
			return err
		}
		if err := op.Operator.toExpr(expr); err != nil {
			return err
		}
	}
	return nil
}

func (e *ExprBitAnd) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if err := e.Left.toExpr(expr, parameters); err != nil {
		return err
	}
	for _, op := range e.Right {
		if err := op.Expr.toExpr(expr, parameters); err != nil {
			return err
		}
		if err := op.Operator.toExpr(expr); err != nil {
			return err
		}
	}
	return nil
}

func (e *Expr3) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *Expr3) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if err := e.Left.toExpr(expr, parameters); err != nil {
		return err
	}

	for _, op := range e.Right {
		if err := op.toExpr(expr, parameters); err != nil {
			return err
		}
	}
	return nil
}

func (e *Expr4) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *Expr4) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if err := e.Left.toExpr(expr, parameters); err != nil {
		return err
	}

	for _, op := range e.Right {
		if err := op.toExpr(expr, parameters); err != nil {
			return err
		}
	}
	return nil
}

func (e *Expr5) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *Expr5) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if e.Negated != nil {
		if err := e.Negated.toExpr(expr, parameters); err != nil {
			return err
		}
		*expr = append(*expr, biscuit.UnaryNegate)
		return nil
	}
	return e.Expr6.toExpr(expr, parameters)
}

func (e *Expr6) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *Expr6) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	start := len(*expr)
	if err := e.Left.toExpr(expr, parameters); err != nil {
		return err
	}
	for _, op := range e.Right {
		if op.Method == "try_or" {
			receiver := slices.Clone((*expr)[start:])
			*expr = append((*expr)[:start], biscuit.Closure{Body: receiver})
		}
		if err := op.toExpr(expr, parameters); err != nil {
			return err
		}
	}
	return nil
}

func (e *ExprTerm) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *ExprTerm) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	switch {
	case e.Term != nil:
		term, err := e.Term.ToBiscuit(parameters)
		if err != nil {
			return err
		}
		*expr = append(*expr, biscuit.Value{Term: term})
	case e.Expression != nil:
		if err := e.Expression.toExpr(expr, parameters); err != nil {
			return err
		}
		*expr = append(*expr, biscuit.UnaryParens)
	}
	return nil
}

func (e *OpExpr1) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *OpExpr1) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	var body biscuit.Expression
	if err := e.Expr1.toExpr(&body, parameters); err != nil {
		return err
	}
	*expr = append(*expr, biscuit.Closure{Body: body}, biscuit.BinaryLazyOr)
	return nil
}

func (e *OpExpr2) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *OpExpr2) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	var body biscuit.Expression
	if err := e.Expr2.toExpr(&body, parameters); err != nil {
		return err
	}
	*expr = append(*expr, biscuit.Closure{Body: body}, biscuit.BinaryLazyAnd)
	return nil
}

func (e *OpExpr3) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *OpExpr3) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if err := e.Expr3.toExpr(expr, parameters); err != nil {
		return err
	}
	return e.Operator.toExpr(expr)
}

func (e *OpExpr4) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *OpExpr4) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if err := e.Expr4.toExpr(expr, parameters); err != nil {
		return err
	}
	return e.Operator.toExpr(expr)
}

func (e *OpExpr5) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *OpExpr5) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if err := e.Expr5.toExpr(expr, parameters); err != nil {
		return err
	}
	return e.Operator.toExpr(expr)
}

func (e *OpExpr7) ToExpr(expr *biscuit.Expression, parameters ParametersMap) {
	_ = e.toExpr(expr, parameters)
}

func (e *OpExpr7) toExpr(expr *biscuit.Expression, parameters ParametersMap) error {
	if name, ok := strings.CutPrefix(e.Method, "extern::"); ok {
		if name == "" {
			return errors.New("parser: extern:: method requires a function name")
		}
		if e.Arg == nil {
			*expr = append(*expr, biscuit.ExternUnary{Name: name})
			return nil
		}
		if e.Arg.Expression == nil {
			return errors.New("parser: extern:: method does not accept a closure argument")
		}
		if err := e.Arg.Expression.toExpr(expr, parameters); err != nil {
			return err
		}
		*expr = append(*expr, biscuit.ExternBinary{Name: name})
		return nil
	}

	op, ok := methodOperators[e.Method]
	if !ok {
		return fmt.Errorf("parser: unknown method %q", e.Method)
	}
	switch op {
	case OpLength, OpTypeOf:
		if e.Arg != nil {
			return errors.New("parser: unary method takes no arguments")
		}
	case OpAll, OpAny:
		if e.Arg == nil || e.Arg.Closure == nil {
			return errors.New("parser: .all() and .any() require a closure argument ($p -> expr)")
		}
		var body biscuit.Expression
		if err := e.Arg.Closure.Body.toExpr(&body, parameters); err != nil {
			return err
		}
		*expr = append(*expr, biscuit.Closure{
			Params: []biscuit.Variable{biscuit.Variable(e.Arg.Closure.Param)},
			Body:   body,
		})
	default:
		if e.Arg == nil || e.Arg.Expression == nil {
			return errors.New("parser: method requires one expression argument")
		}
		if err := e.Arg.Expression.toExpr(expr, parameters); err != nil {
			return err
		}
	}
	return op.toExpr(expr)
}

var methodOperators = map[string]Operator{
	"matches":      OpMatches,
	"starts_with":  OpPrefix,
	"ends_with":    OpSuffix,
	"contains":     OpContains,
	"union":        OpUnion,
	"intersection": OpIntersection,
	"length":       OpLength,
	"type":         OpTypeOf,
	"all":          OpAll,
	"any":          OpAny,
	"try_or":       OpTryOr,
	"get":          OpGet,
}

func (op *Operator) ToExpr(expr *biscuit.Expression) {
	_ = op.toExpr(expr)
}

func (op *Operator) toExpr(expr *biscuit.Expression) error {
	var biscuit_op biscuit.Op
	switch *op {
	case OpAnd:
		biscuit_op = biscuit.BinaryAnd
	case OpOr:
		biscuit_op = biscuit.BinaryOr
	case OpMul:
		biscuit_op = biscuit.BinaryMul
	case OpDiv:
		biscuit_op = biscuit.BinaryDiv
	case OpAdd:
		biscuit_op = biscuit.BinaryAdd
	case OpSub:
		biscuit_op = biscuit.BinarySub
	case OpLessOrEqual:
		biscuit_op = biscuit.BinaryLessOrEqual
	case OpGreaterOrEqual:
		biscuit_op = biscuit.BinaryGreaterOrEqual
	case OpLessThan:
		biscuit_op = biscuit.BinaryLessThan
	case OpGreaterThan:
		biscuit_op = biscuit.BinaryGreaterThan
	case OpEqual:
		biscuit_op = biscuit.BinaryEqual
	case OpContains:
		biscuit_op = biscuit.BinaryContains
	case OpPrefix:
		biscuit_op = biscuit.BinaryPrefix
	case OpSuffix:
		biscuit_op = biscuit.BinarySuffix
	case OpMatches:
		biscuit_op = biscuit.BinaryRegex
	case OpLength:
		biscuit_op = biscuit.UnaryLength
	case OpIntersection:
		biscuit_op = biscuit.BinaryIntersection
	case OpUnion:
		biscuit_op = biscuit.BinaryUnion
	case OpNotEqual:
		biscuit_op = biscuit.BinaryNotEqual
	case OpBitwiseAnd:
		biscuit_op = biscuit.BinaryBitwiseAnd
	case OpBitwiseOr:
		biscuit_op = biscuit.BinaryBitwiseOr
	case OpBitwiseXor:
		biscuit_op = biscuit.BinaryBitwiseXor
	case OpTypeOf:
		biscuit_op = biscuit.UnaryTypeOf
	case OpHeterogeneousEqual:
		biscuit_op = biscuit.BinaryHeterogeneousEqual
	case OpHeterogeneousNotEqual:
		biscuit_op = biscuit.BinaryHeterogeneousNotEqual
	case OpAll:
		biscuit_op = biscuit.BinaryAll
	case OpAny:
		biscuit_op = biscuit.BinaryAny
	case OpTryOr:
		biscuit_op = biscuit.BinaryTryOr
	case OpGet:
		biscuit_op = biscuit.BinaryGet
	default:
		return fmt.Errorf("parser: unsupported operator %d", *op)
	}

	*expr = append(*expr, biscuit_op)
	return nil
}

type Set struct {
	Not    bool        `@"not"? "in"`
	Bytes  []HexString `("[" ( @@ ("," @@)*)+ "]"`
	String []string    `| "[" (@String ("," @String)*)+ "]"`
	Int    []int64     `| "[" (@Int ("," @Int)*)+ "]")`
}

type HexString string

func (h *HexString) Parse(lex *lexer.PeekingLexer) error {
	token := lex.Peek()
	if !strings.HasPrefix(token.Value, "hex:") {
		return participle.NextMatch
	}
	lex.Next()
	*h = HexString(token.Value[4:])
	return nil
}

func (h *HexString) Decode() ([]byte, error) {
	return hex.DecodeString(string(*h))
}

func (h *HexString) String() string {
	return string(*h)
}

func (p *Predicate) ToBiscuit(parameters ParametersMap) (*biscuit.Predicate, error) {
	terms := make([]biscuit.Term, 0, len(p.IDs))
	for _, a := range p.IDs {
		biscuitTerm, err := a.ToBiscuit(parameters)
		if err != nil {
			return nil, err
		}
		terms = append(terms, biscuitTerm)
	}

	return &biscuit.Predicate{
		Name: *p.Name,
		IDs:  terms,
	}, nil
}

func (a *Term) ToBiscuit(parameters ParametersMap) (biscuit.Term, error) {
	var biscuitTerm biscuit.Term
	switch {
	case a.Integer != nil:
		biscuitTerm = biscuit.Integer(int64(*a.Integer))
	case a.String != nil:
		biscuitTerm = biscuit.String(string(*a.String))
	case a.Variable != nil:
		biscuitTerm = biscuit.Variable(*a.Variable)
	case a.Date != nil:
		date, err := time.Parse(time.RFC3339, *a.Date)
		if err != nil {
			return nil, fmt.Errorf("parser: failed to decode date: %v", err)
		}
		if date.Unix() < 0 {
			return nil, fmt.Errorf("parser: date before unix epoch: %s", *a.Date)
		}

		biscuitTerm = biscuit.Date(date)
	case a.Bytes != nil:
		b, err := a.Bytes.Decode()
		if err != nil {
			return nil, fmt.Errorf("parser: failed to decode hex string: %v", err)
		}
		biscuitTerm = biscuit.Bytes(b)
	case a.Bool != nil:
		biscuitTerm = biscuit.Bool(*a.Bool)
	case a.Null:
		biscuitTerm = biscuit.Null{}
	case a.Set != nil:
		switch {
		case a.Set.Empty:
			biscuitTerm = biscuit.Set{}
		case a.Set.EmptyMap:
			biscuitTerm = biscuit.Map{}
		case len(a.Set.Entries) == 0:
			return nil, errors.New("parser: empty braces")
		case a.Set.Entries[0].Value != nil:
			m := make(biscuit.Map, 0, len(a.Set.Entries))
			for _, e := range a.Set.Entries {
				if e.Value == nil {
					return nil, errors.New("parser: map entry missing value")
				}
				k, err := e.Key.ToBiscuit(parameters)
				if err != nil {
					return nil, err
				}
				if k.Type() != biscuit.TermTypeInteger && k.Type() != biscuit.TermTypeString {
					return nil, fmt.Errorf("parser: map key must be integer or string, got %d", k.Type())
				}
				v, err := e.Value.ToBiscuit(parameters)
				if err != nil {
					return nil, err
				}
				if containsVariable(v) {
					return nil, errors.New("parser: a map cannot contain a variable")
				}
				if idx := slices.IndexFunc(m, func(existing biscuit.MapEntry) bool {
					return termsEqual(existing.Key, k)
				}); idx >= 0 {
					m[idx].Value = v
				} else {
					m = append(m, biscuit.MapEntry{Key: k, Value: v})
				}
			}
			biscuitTerm = m
		default:
			biscuitSet := make(biscuit.Set, 0, len(a.Set.Entries))
			for _, e := range a.Set.Entries {
				if e.Value != nil {
					return nil, errors.New("parser: unexpected map entry inside set")
				}
				setTerm, err := e.Key.ToBiscuit(parameters)
				if err != nil {
					return nil, err
				}
				if containsVariable(setTerm) {
					return nil, ErrVariableInSet
				}
				if setTerm.Type() == biscuit.TermTypeSet {
					return nil, errors.New("parser: a set cannot contain another set")
				}
				if len(biscuitSet) > 0 && setTerm.Type() != biscuitSet[0].Type() {
					return nil, fmt.Errorf("parser: set elements must have the same type (got %d, want %d)", setTerm.Type(), biscuitSet[0].Type())
				}
				if !slices.ContainsFunc(biscuitSet, func(existing biscuit.Term) bool {
					return termsEqual(existing, setTerm)
				}) {
					biscuitSet = append(biscuitSet, setTerm)
				}
			}
			biscuitTerm = biscuitSet
		}
	case a.EmptyArray:
		biscuitTerm = biscuit.Array{}
	case a.Array != nil:
		arr := make(biscuit.Array, 0, len(a.Array))
		for _, elem := range a.Array {
			t, err := elem.ToBiscuit(parameters)
			if err != nil {
				return nil, err
			}
			if containsVariable(t) {
				return nil, errors.New("parser: an array cannot contain a variable")
			}
			arr = append(arr, t)
		}
		biscuitTerm = arr
	case a.Parameter != nil:
		paramName := string(*(a.Parameter))
		paramValue := parameters[paramName]
		if paramValue == nil {
			return nil, fmt.Errorf("parser: unbound parameter: %s", paramName)
		}
		validated, err := validateParamTerm(paramValue)
		if err != nil {
			return nil, fmt.Errorf("parser: invalid parameter %s: %w", paramName, err)
		}
		biscuitTerm = validated

	default:
		return nil, errors.New("parser: unsupported predicate, must be one of integer, string, variable, or bytes")
	}

	return biscuitTerm, nil
}

func validateParamTerm(t biscuit.Term) (biscuit.Term, error) {
	if t == nil {
		return nil, errors.New("nil term")
	}
	switch v := t.(type) {
	case biscuit.Set:
		out := make(biscuit.Set, 0, len(v))
		for _, elem := range v {
			ve, err := validateParamTerm(elem)
			if err != nil {
				return nil, err
			}
			if containsVariable(ve) {
				return nil, ErrVariableInSet
			}
			if ve.Type() == biscuit.TermTypeSet {
				return nil, errors.New("a set cannot contain another set")
			}
			if len(out) > 0 && ve.Type() != out[0].Type() {
				return nil, fmt.Errorf("set elements must have the same type (got %d, want %d)", ve.Type(), out[0].Type())
			}
			if !slices.ContainsFunc(out, func(existing biscuit.Term) bool { return termsEqual(existing, ve) }) {
				out = append(out, ve)
			}
		}
		return out, nil
	case biscuit.Array:
		out := make(biscuit.Array, 0, len(v))
		for _, elem := range v {
			ve, err := validateParamTerm(elem)
			if err != nil {
				return nil, err
			}
			if containsVariable(ve) {
				return nil, errors.New("an array cannot contain a variable")
			}
			out = append(out, ve)
		}
		return out, nil
	case biscuit.Map:
		out := make(biscuit.Map, 0, len(v))
		for _, entry := range v {
			vk, err := validateParamTerm(entry.Key)
			if err != nil {
				return nil, err
			}
			if vk.Type() != biscuit.TermTypeInteger && vk.Type() != biscuit.TermTypeString {
				return nil, fmt.Errorf("map key must be integer or string, got %d", vk.Type())
			}
			vv, err := validateParamTerm(entry.Value)
			if err != nil {
				return nil, err
			}
			if containsVariable(vv) {
				return nil, errors.New("a map cannot contain a variable")
			}
			out = append(out, biscuit.MapEntry{Key: vk, Value: vv})
		}
		return normalizeMap(out), nil
	default:
		return t, nil
	}
}

func termsEqual(a, b biscuit.Term) bool {
	if a == nil || b == nil || a.Type() != b.Type() {
		return false
	}
	switch x := a.(type) {
	case biscuit.Integer:
		return x == b.(biscuit.Integer)
	case biscuit.String:
		return x == b.(biscuit.String)
	case biscuit.Variable:
		return x == b.(biscuit.Variable)
	case biscuit.Bool:
		return x == b.(biscuit.Bool)
	case biscuit.Null:
		return true
	case biscuit.Date:
		return time.Time(x).Unix() == time.Time(b.(biscuit.Date)).Unix()
	case biscuit.Bytes:
		return bytes.Equal(x, b.(biscuit.Bytes))
	case biscuit.Set:
		y := b.(biscuit.Set)
		for _, e := range x {
			if !slices.ContainsFunc(y, func(other biscuit.Term) bool { return termsEqual(e, other) }) {
				return false
			}
		}
		for _, e := range y {
			if !slices.ContainsFunc(x, func(other biscuit.Term) bool { return termsEqual(e, other) }) {
				return false
			}
		}
		return true
	case biscuit.Array:
		y := b.(biscuit.Array)
		if len(x) != len(y) {
			return false
		}
		for i := range x {
			if !termsEqual(x[i], y[i]) {
				return false
			}
		}
		return true
	case biscuit.Map:
		nx := normalizeMap(x)
		ny := normalizeMap(b.(biscuit.Map))
		if len(nx) != len(ny) {
			return false
		}
		for _, xe := range nx {
			if !slices.ContainsFunc(ny, func(ye biscuit.MapEntry) bool {
				return termsEqual(xe.Key, ye.Key) && termsEqual(xe.Value, ye.Value)
			}) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func normalizeMap(m biscuit.Map) biscuit.Map {
	out := make(biscuit.Map, 0, len(m))
	for _, e := range m {
		if idx := slices.IndexFunc(out, func(existing biscuit.MapEntry) bool {
			return termsEqual(existing.Key, e.Key)
		}); idx >= 0 {
			out[idx].Value = e.Value
		} else {
			out = append(out, e)
		}
	}
	return out
}

func (r *Rule) ToBiscuit(parameters ParametersMap) (*biscuit.Rule, error) {
	body := []biscuit.Predicate{}
	expressions := make([]biscuit.Expression, 0)

	for _, p := range r.Body {
		switch {
		case p.Predicate != nil:
			{
				predicate, err := (*p.Predicate).ToBiscuit(parameters)
				if err != nil {
					return nil, err
				}
				body = append(body, *predicate)
			}
		case p.Expression != nil:
			{
				var expr biscuit.Expression
				if err := (*p.Expression).toExpr(&expr, parameters); err != nil {
					return nil, err
				}

				expressions = append(expressions, expr)
			}
		}
	}

	head, err := r.Head.ToBiscuit(parameters)
	if err != nil {
		return nil, err
	}

	scopes, err := r.Scopes.ToBiscuit()
	if err != nil {
		return nil, err
	}

	return &biscuit.Rule{
		Head:        *head,
		Body:        body,
		Expressions: expressions,
		Scopes:      scopes,
	}, nil
}

func (c *Check) ToBiscuit(parameters ParametersMap) (*biscuit.Check, error) {
	queries := make([]biscuit.Rule, 0, len(c.Queries))
	for _, q := range c.Queries {
		r, err := q.ToBiscuit(parameters)
		if err != nil {
			return nil, err
		}
		queries = append(queries, *r)
	}

	return &biscuit.Check{
		Kind:    biscuit.CheckKind(c.Kind),
		Queries: queries,
	}, nil
}

func (r *CheckQuery) ToBiscuit(parameters ParametersMap) (*biscuit.Rule, error) {
	body := []biscuit.Predicate{}
	expressions := make([]biscuit.Expression, 0)

	for _, p := range r.Body {
		switch {
		case p.Predicate != nil:
			{
				predicate, err := (*p.Predicate).ToBiscuit(parameters)
				if err != nil {
					return nil, err
				}
				body = append(body, *predicate)
			}
		case p.Expression != nil:
			{
				var expr biscuit.Expression
				if err := (*p.Expression).toExpr(&expr, parameters); err != nil {
					return nil, err
				}

				expressions = append(expressions, expr)
			}
		}
	}

	head := &biscuit.Predicate{
		Name: "query",
		IDs:  []biscuit.Term{},
	}

	scopes, err := r.Scopes.ToBiscuit()
	if err != nil {
		return nil, err
	}

	return &biscuit.Rule{
		Head:        *head,
		Body:        body,
		Expressions: expressions,
		Scopes:      scopes,
	}, nil
}

func (p *Policy) ToBiscuit(parameters ParametersMap) (*biscuit.Policy, error) {
	var parsedQueries []*CheckQuery
	var kind biscuit.PolicyKind
	switch {
	case p.Allow != nil:
		parsedQueries = p.Allow.Queries
		kind = biscuit.PolicyKindAllow
	case p.Deny != nil:
		parsedQueries = p.Deny.Queries
		kind = biscuit.PolicyKindDeny
	}
	queries := make([]biscuit.Rule, 0, len(parsedQueries))
	for _, q := range parsedQueries {
		r, err := q.ToBiscuit(parameters)
		if err != nil {
			return nil, err
		}
		queries = append(queries, *r)
	}

	return &biscuit.Policy{
		Queries: queries,
		Kind:    kind,
	}, nil
}
