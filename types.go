// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
)

const (
	MinSchemaVersion          uint32 = 3
	MaxSchemaVersion          uint32 = 6
	minThirdPartyBlockVersion uint32 = 5
)

// defaultSymbolTable predefines some symbols available in every implementation, to avoid
// transmitting them with every token
var defaultSymbolTable = &datalog.SymbolTable{}

type Block struct {
	symbols           *datalog.SymbolTable
	facts             *datalog.FactSet
	rules             []datalog.Rule
	checks            []datalog.Check
	scopes            []datalog.Scope
	publicKeys        *datalog.PublicKeyTable
	externalKey       *datalog.PublicKey
	externalSignature *pb.ExternalSignature
	context           string
	version           uint32
	thirdParty        bool
}

func ruleMinVersion(r datalog.Rule) uint32 {
	ver := MinSchemaVersion
	if len(r.Scopes) > 0 {
		ver = max(ver, 4)
	}
	ver = max(ver, predMinVersion(r.Head))
	for _, p := range r.Body {
		ver = max(ver, predMinVersion(p))
	}
	for _, e := range r.Expressions {
		ver = max(ver, exprMinVersion(e))
	}
	return ver
}

func checkMinVersion(c datalog.Check) uint32 {
	ver := MinSchemaVersion
	switch c.Kind {
	case datalog.CheckKindAll:
		ver = max(ver, 4)
	case datalog.CheckKindReject:
		ver = max(ver, 6)
	}
	for _, q := range c.Queries {
		ver = max(ver, ruleMinVersion(q))
	}
	return ver
}

// blockMinVersion returns the lowest schema version that supports all
// features present in b.
func blockMinVersion(b *Block) uint32 {
	ver := MinSchemaVersion
	if len(b.scopes) > 0 {
		ver = max(ver, 4)
	}
	if b.facts != nil {
		for _, f := range *b.facts {
			ver = max(ver, predMinVersion(f.Predicate))
		}
	}
	for _, r := range b.rules {
		ver = max(ver, ruleMinVersion(r))
	}
	for _, c := range b.checks {
		ver = max(ver, checkMinVersion(c))
	}
	if b.externalSignature != nil || b.externalKey != nil {
		ver = max(ver, minThirdPartyBlockVersion)
	}
	return ver
}

func termMinVersion(t datalog.Term) uint32 {
	switch v := t.(type) {
	case datalog.Null, datalog.Array, datalog.Map:
		return 6
	case datalog.Set:
		ver := MinSchemaVersion
		for _, e := range v {
			ver = max(ver, termMinVersion(e))
		}
		return ver
	default:
		return MinSchemaVersion
	}
}

func predMinVersion(p datalog.Predicate) uint32 {
	ver := MinSchemaVersion
	for _, t := range p.Terms {
		ver = max(ver, termMinVersion(t))
	}
	return ver
}

func exprMinVersion(e datalog.Expression) uint32 {
	ver := MinSchemaVersion
	for _, op := range e {
		switch op := op.(type) {
		case datalog.Value:
			ver = max(ver, termMinVersion(op.ID))
		case datalog.UnaryOp:
			if t := op.UnaryOpFunc.Type(); t == datalog.UnaryTypeOf || t == datalog.UnaryFfi {
				ver = max(ver, 6)
			}
		case datalog.Closure:
			ver = max(ver, 6)
			ver = max(ver, exprMinVersion(op.Ops))
		case datalog.BinaryOp:
			switch op.BinaryOpFunc.Type() {
			case datalog.BinaryNotEqual, datalog.BinaryBitwiseAnd, datalog.BinaryBitwiseOr, datalog.BinaryBitwiseXor:
				ver = max(ver, 4)
			case datalog.BinaryHeterogeneousEqual, datalog.BinaryHeterogeneousNotEqual,
				datalog.BinaryLazyAnd, datalog.BinaryLazyOr, datalog.BinaryAll, datalog.BinaryAny, datalog.BinaryTryOr, datalog.BinaryGet, datalog.BinaryFfi:
				ver = max(ver, 6)
			}
		}
	}
	return ver
}

func (b *Block) Code(symbols *datalog.SymbolTable) string {
	return b.codeWithKeys(symbols, b.publicKeys)
}

func (b *Block) codeWithKeys(symbols *datalog.SymbolTable, publicKeys *datalog.PublicKeyTable) string {
	debug := &datalog.SymbolDebugger{
		SymbolTable: symbols,
	}
	facts := make([]string, len(*b.facts))
	for i, f := range *b.facts {
		facts[i] = debug.Predicate(f.Predicate)
	}
	rules := make([]string, len(b.rules))
	for i, r := range b.rules {
		rules[i] = debug.RuleWithKeys(r, publicKeys)
	}

	checks := make([]string, len(b.checks))
	for i, c := range b.checks {
		checks[i] = debug.CheckWithKeys(c, publicKeys)
	}

	if len(b.scopes) > 0 {
		return fmt.Sprintf(`Block {
		%s;
		%v
		%s
		%s
	}`,
			strings.TrimSpace(datalog.ScopesString(b.scopes, publicKeys)),
			strings.Join(facts, ";\n"),
			strings.Join(rules, ";\n"),
			strings.Join(checks, ";\n"),
		)
	}

	return fmt.Sprintf(`Block {
		%v
		%s
		%s
	}`,
		strings.Join(facts, ";\n"),
		strings.Join(rules, ";\n"),
		strings.Join(checks, ";\n"),
	)
}

func (b *Block) String(symbols *datalog.SymbolTable) string {
	debug := &datalog.SymbolDebugger{
		SymbolTable: symbols,
	}
	rules := make([]string, len(b.rules))
	for i, r := range b.rules {
		rules[i] = debug.RuleWithKeys(r, b.publicKeys)
	}

	checks := make([]string, len(b.checks))
	for i, c := range b.checks {
		checks[i] = debug.CheckWithKeys(c, b.publicKeys)
	}

	return fmt.Sprintf(`Block {
		symbols: %+q
		context: %q
		facts: %v
		rules: %v
		checks: [%s]
		version: %d
	}`,
		*b.symbols,
		b.context,
		debug.FactSet(b.facts),
		rules,
		strings.Join(checks, ", "),
		b.version,
	)
}

type FactSet []Fact

func (fs FactSet) String() string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.String())
	}

	var outStr string
	if len(out) > 0 {
		outStr = fmt.Sprintf("\n\t%s\n", strings.Join(out, ",\n\t"))
	}

	return fmt.Sprintf("[%s]", outStr)
}

type ParsedBlock struct {
	Facts  FactSet
	Rules  []Rule
	Checks []Check
	Scopes []Scope
}

type ParsedAuthorizer struct {
	Policies []Policy
	Block    ParsedBlock
}

type Fact struct {
	Predicate
}

func (f Fact) convert(symbols *datalog.SymbolTable) datalog.Fact {
	return datalog.Fact{
		Predicate: f.Predicate.convert(symbols),
	}
}
func (f Fact) String() string {
	return f.Predicate.String()
}

func fromDatalogFact(symbols *datalog.SymbolTable, f datalog.Fact) (*Fact, error) {
	pred, err := fromDatalogPredicate(symbols, f.Predicate)
	if err != nil {
		return nil, err
	}

	return &Fact{
		Predicate: *pred,
	}, nil
}

func lookupSymbol(symbols *datalog.SymbolTable, index uint64) (string, error) {
	s, ok := symbols.Lookup(index)
	if !ok {
		return "", fmt.Errorf("%w: %d", datalog.ErrUnknownSymbol, index)
	}
	return s, nil
}

func fromDatalogPredicate(symbols *datalog.SymbolTable, p datalog.Predicate) (*Predicate, error) {
	name, err := lookupSymbol(symbols, uint64(p.Name))
	if err != nil {
		return nil, err
	}
	terms := make([]Term, 0, len(p.Terms))
	for _, id := range p.Terms {
		a, err := fromDatalogID(symbols, id)
		if err != nil {
			return nil, err
		}
		terms = append(terms, a)
	}

	return &Predicate{
		Name: name,
		IDs:  terms,
	}, nil
}

func fromDatalogID(symbols *datalog.SymbolTable, id datalog.Term) (Term, error) {
	var a Term
	switch id.Type() {
	case datalog.TermTypeVariable:
		name, err := lookupSymbol(symbols, uint64(id.(datalog.Variable)))
		if err != nil {
			return nil, err
		}
		a = Variable(name)
	case datalog.TermTypeInteger:
		a = Integer(id.(datalog.Integer))
	case datalog.TermTypeString:
		name, err := lookupSymbol(symbols, uint64(id.(datalog.String)))
		if err != nil {
			return nil, err
		}
		a = String(name)
	case datalog.TermTypeDate:
		a = Date(time.Unix(int64(id.(datalog.Date)), 0))
	case datalog.TermTypeBytes:
		a = Bytes(id.(datalog.Bytes))
	case datalog.TermTypeBool:
		a = Bool(id.(datalog.Bool))
	case datalog.TermTypeSet:
		setIDs := id.(datalog.Set)
		set := make(Set, 0, len(setIDs))
		for _, i := range setIDs {
			setTerm, err := fromDatalogID(symbols, i)
			if err != nil {
				return nil, err
			}
			set = append(set, setTerm)
		}
		a = set
	case datalog.TermTypeNull:
		a = Null{}
	case datalog.TermTypeArray:
		dlArr := id.(datalog.Array)
		arr := make(Array, len(dlArr))
		for i, elt := range dlArr {
			term, err := fromDatalogID(symbols, elt)
			if err != nil {
				return nil, err
			}
			arr[i] = term
		}
		a = arr
	case datalog.TermTypeMap:
		dlMap := id.(datalog.Map)
		m := make(Map, len(dlMap))
		for i, entry := range dlMap {
			k, err := fromDatalogID(symbols, entry.Key)
			if err != nil {
				return nil, err
			}
			v, err := fromDatalogID(symbols, entry.Value)
			if err != nil {
				return nil, err
			}
			m[i] = MapEntry{Key: k, Value: v}
		}
		a = m
	default:
		return nil, fmt.Errorf("unsupported term type: %v", id.Type())
	}

	return a, nil
}

type Rule struct {
	Head        Predicate
	Body        []Predicate
	Expressions []Expression
	Scopes      []Scope
}

func (r Rule) convert(symbols *datalog.SymbolTable) datalog.Rule {
	return r.convertWithKeys(symbols, nil)
}

func (r Rule) convertWithKeys(symbols *datalog.SymbolTable, publicKeys *datalog.PublicKeyTable) datalog.Rule {
	dlBody := make([]datalog.Predicate, len(r.Body))
	for i, p := range r.Body {
		dlBody[i] = p.convert(symbols)
	}

	dlExpressions := make([]datalog.Expression, len(r.Expressions))
	for i, e := range r.Expressions {
		dlExpressions[i] = e.convert(symbols)
	}
	return datalog.Rule{
		Head:        r.Head.convert(symbols),
		Body:        dlBody,
		Expressions: dlExpressions,
		Scopes:      convertScopes(r.Scopes, publicKeys),
	}
}

func fromDatalogRuleWithKeys(symbols *datalog.SymbolTable, publicKeys *datalog.PublicKeyTable, dlRule datalog.Rule) (*Rule, error) {
	head, err := fromDatalogPredicate(symbols, dlRule.Head)
	if err != nil {
		return nil, fmt.Errorf("failed to convert datalog rule head: %w", err)
	}

	body := make([]Predicate, len(dlRule.Body))
	for i, dlPred := range dlRule.Body {
		pred, err := fromDatalogPredicate(symbols, dlPred)
		if err != nil {
			return nil, fmt.Errorf("failed to convert datalog rule body: %w", err)
		}
		body[i] = *pred
	}

	expressions := make([]Expression, len(dlRule.Expressions))
	for i, dlExpr := range dlRule.Expressions {
		expr, err := fromDatalogExpression(symbols, dlExpr)
		if err != nil {
			return nil, fmt.Errorf("failed to convert datalog rule expression: %w", err)
		}
		expressions[i] = expr
	}

	scopes, err := fromDatalogScopes(publicKeys, dlRule.Scopes)
	if err != nil {
		return nil, fmt.Errorf("failed to convert datalog rule scopes: %w", err)
	}

	return &Rule{
		Head:        *head,
		Body:        body,
		Expressions: expressions,
		Scopes:      scopes,
	}, nil
}

type Expression []Op

func (e Expression) convert(symbols *datalog.SymbolTable) datalog.Expression {
	expr := make(datalog.Expression, len(e))
	for i, elt := range e {
		expr[i] = elt.convert(symbols)
	}
	return expr
}

func fromDatalogExpression(symbols *datalog.SymbolTable, dlExpr datalog.Expression) (Expression, error) {
	expr := make(Expression, len(dlExpr))
	for i, dlOP := range dlExpr {
		switch dlOP.Type() {
		case datalog.OpTypeValue:
			v, err := fromDatalogValueOp(symbols, dlOP.(datalog.Value))
			if err != nil {
				return nil, fmt.Errorf("failed to convert datalog expression value: %w", err)
			}
			expr[i] = v
		case datalog.OpTypeUnary:
			u, err := fromDatalogUnaryOp(symbols, dlOP.(datalog.UnaryOp))
			if err != nil {
				return nil, fmt.Errorf("failed to convert datalog unary expression: %w", err)
			}
			expr[i] = u
		case datalog.OpTypeBinary:
			b, err := fromDatalogBinaryOp(symbols, dlOP.(datalog.BinaryOp))
			if err != nil {
				return nil, fmt.Errorf("failed to convert datalog binary expression: %w", err)
			}
			expr[i] = b
		case datalog.OpTypeClosure:
			c, err := fromDatalogClosureOp(symbols, dlOP.(datalog.Closure))
			if err != nil {
				return nil, fmt.Errorf("failed to convert datalog closure expression: %w", err)
			}
			expr[i] = c
		default:
			return nil, fmt.Errorf("unsupported datalog expression type: %v", dlOP.Type())
		}
	}
	return expr, nil
}

type Op interface {
	Type() OpType
	convert(symbols *datalog.SymbolTable) datalog.Op
}

type OpType byte

const (
	OpTypeValue OpType = iota
	OpTypeUnary
	OpTypeBinary
	OpTypeClosure
)

type Closure struct {
	Params []Variable
	Body   Expression
}

func (Closure) Type() OpType { return OpTypeClosure }

func (c Closure) convert(symbols *datalog.SymbolTable) datalog.Op {
	params := make([]datalog.Variable, len(c.Params))
	for i, p := range c.Params {
		params[i] = datalog.Variable(symbols.Insert(string(p)))
	}
	return datalog.Closure{
		Params: params,
		Ops:    c.Body.convert(symbols),
	}
}

func fromDatalogClosureOp(symbols *datalog.SymbolTable, dlClosure datalog.Closure) (Op, error) {
	params := make([]Variable, len(dlClosure.Params))
	for i, p := range dlClosure.Params {
		name, err := lookupSymbol(symbols, uint64(p))
		if err != nil {
			return nil, err
		}
		params[i] = Variable(name)
	}
	body, err := fromDatalogExpression(symbols, dlClosure.Ops)
	if err != nil {
		return nil, err
	}
	return Closure{Params: params, Body: body}, nil
}

type Value struct {
	Term Term
}

func (v Value) Type() OpType {
	return OpTypeValue
}
func (v Value) convert(symbols *datalog.SymbolTable) datalog.Op {
	return datalog.Value{ID: v.Term.convert(symbols)}
}
func fromDatalogValueOp(symbols *datalog.SymbolTable, dlValue datalog.Value) (Op, error) {
	term, err := fromDatalogID(symbols, dlValue.ID)
	if err != nil {
		return nil, fmt.Errorf("failed to convert datalog expression value: %w", err)
	}
	return Value{Term: term}, nil
}

type unaryOpType byte

type UnaryOp unaryOpType

const (
	UnaryUndefined UnaryOp = iota
	UnaryNegate
	UnaryParens
	UnaryLength
	UnaryTypeOf
)

func (UnaryOp) Type() OpType {
	return OpTypeUnary
}
func (op UnaryOp) convert(symbols *datalog.SymbolTable) datalog.Op {
	switch op {
	case UnaryNegate:
		return datalog.UnaryOp{UnaryOpFunc: datalog.Negate{}}
	case UnaryParens:
		return datalog.UnaryOp{UnaryOpFunc: datalog.Parens{}}
	case UnaryLength:
		return datalog.UnaryOp{UnaryOpFunc: datalog.Length{}}
	case UnaryTypeOf:
		return datalog.UnaryOp{UnaryOpFunc: datalog.TypeOf{}}
	default:
		panic(fmt.Sprintf("biscuit: cannot convert invalid unary op type: %v", op))
	}
}

func fromDatalogUnaryOp(symbols *datalog.SymbolTable, dlUnary datalog.UnaryOp) (Op, error) {
	switch dlUnary.UnaryOpFunc.Type() {
	case datalog.UnaryNegate:
		return UnaryNegate, nil
	case datalog.UnaryParens:
		return UnaryParens, nil
	case datalog.UnaryLength:
		return UnaryLength, nil
	case datalog.UnaryTypeOf:
		return UnaryTypeOf, nil
	case datalog.UnaryFfi:
		ffi := dlUnary.UnaryOpFunc.(datalog.Ffi)
		name, err := lookupSymbol(symbols, uint64(ffi.Name))
		if err != nil {
			return UnaryUndefined, err
		}
		return ExternUnary{Name: name}, nil
	default:
		return UnaryUndefined, fmt.Errorf("unsupported datalog unary op: %v", dlUnary.UnaryOpFunc.Type())
	}
}

type binaryOpType byte

type BinaryOp binaryOpType

const (
	BinaryUndefined BinaryOp = iota
	BinaryLessThan
	BinaryLessOrEqual
	BinaryGreaterThan
	BinaryGreaterOrEqual
	BinaryEqual
	BinaryContains
	BinaryPrefix
	BinarySuffix
	BinaryRegex
	BinaryAdd
	BinarySub
	BinaryMul
	BinaryDiv
	BinaryAnd
	BinaryOr
	BinaryIntersection
	BinaryUnion
	BinaryNotEqual
	BinaryBitwiseAnd
	BinaryBitwiseOr
	BinaryBitwiseXor
	BinaryHeterogeneousEqual
	BinaryHeterogeneousNotEqual
	BinaryLazyAnd
	BinaryLazyOr
	BinaryAll
	BinaryAny
	BinaryTryOr
	BinaryGet
)

func (BinaryOp) Type() OpType {
	return OpTypeBinary
}
func (op BinaryOp) convert(symbols *datalog.SymbolTable) datalog.Op {
	switch op {
	case BinaryLessThan:
		return datalog.BinaryOp{BinaryOpFunc: datalog.LessThan{}}
	case BinaryLessOrEqual:
		return datalog.BinaryOp{BinaryOpFunc: datalog.LessOrEqual{}}
	case BinaryGreaterThan:
		return datalog.BinaryOp{BinaryOpFunc: datalog.GreaterThan{}}
	case BinaryGreaterOrEqual:
		return datalog.BinaryOp{BinaryOpFunc: datalog.GreaterOrEqual{}}
	case BinaryEqual:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Equal{}}
	case BinaryContains:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Contains{}}
	case BinaryPrefix:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Prefix{}}
	case BinarySuffix:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Suffix{}}
	case BinaryRegex:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Regex{}}
	case BinaryAdd:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Add{}}
	case BinarySub:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Sub{}}
	case BinaryMul:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Mul{}}
	case BinaryDiv:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Div{}}
	case BinaryAnd:
		return datalog.BinaryOp{BinaryOpFunc: datalog.And{}}
	case BinaryOr:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Or{}}
	case BinaryIntersection:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Intersection{}}
	case BinaryUnion:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Union{}}
	case BinaryNotEqual:
		return datalog.BinaryOp{BinaryOpFunc: datalog.NotEqual{}}
	case BinaryBitwiseAnd:
		return datalog.BinaryOp{BinaryOpFunc: datalog.BitwiseAnd{}}
	case BinaryBitwiseOr:
		return datalog.BinaryOp{BinaryOpFunc: datalog.BitwiseOr{}}
	case BinaryBitwiseXor:
		return datalog.BinaryOp{BinaryOpFunc: datalog.BitwiseXor{}}
	case BinaryHeterogeneousEqual:
		return datalog.BinaryOp{BinaryOpFunc: datalog.HeterogeneousEqual{}}
	case BinaryHeterogeneousNotEqual:
		return datalog.BinaryOp{BinaryOpFunc: datalog.HeterogeneousNotEqual{}}
	case BinaryLazyAnd:
		return datalog.BinaryOp{BinaryOpFunc: datalog.LazyAnd{}}
	case BinaryLazyOr:
		return datalog.BinaryOp{BinaryOpFunc: datalog.LazyOr{}}
	case BinaryAll:
		return datalog.BinaryOp{BinaryOpFunc: datalog.All{}}
	case BinaryAny:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Any{}}
	case BinaryTryOr:
		return datalog.BinaryOp{BinaryOpFunc: datalog.TryOr{}}
	case BinaryGet:
		return datalog.BinaryOp{BinaryOpFunc: datalog.Get{}}
	default:
		panic(fmt.Sprintf("biscuit: cannot convert invalid binary op type: %v", op))
	}
}

func fromDatalogBinaryOp(symbols *datalog.SymbolTable, dbBinary datalog.BinaryOp) (Op, error) {
	switch dbBinary.BinaryOpFunc.Type() {
	case datalog.BinaryLessThan:
		return BinaryLessThan, nil
	case datalog.BinaryLessOrEqual:
		return BinaryLessOrEqual, nil
	case datalog.BinaryGreaterThan:
		return BinaryGreaterThan, nil
	case datalog.BinaryGreaterOrEqual:
		return BinaryGreaterOrEqual, nil
	case datalog.BinaryEqual:
		return BinaryEqual, nil
	case datalog.BinaryContains:
		return BinaryContains, nil
	case datalog.BinaryPrefix:
		return BinaryPrefix, nil
	case datalog.BinarySuffix:
		return BinarySuffix, nil
	case datalog.BinaryRegex:
		return BinaryRegex, nil
	case datalog.BinaryAdd:
		return BinaryAdd, nil
	case datalog.BinarySub:
		return BinarySub, nil
	case datalog.BinaryMul:
		return BinaryMul, nil
	case datalog.BinaryDiv:
		return BinaryDiv, nil
	case datalog.BinaryAnd:
		return BinaryAnd, nil
	case datalog.BinaryOr:
		return BinaryOr, nil
	case datalog.BinaryIntersection:
		return BinaryIntersection, nil
	case datalog.BinaryUnion:
		return BinaryUnion, nil
	case datalog.BinaryNotEqual:
		return BinaryNotEqual, nil
	case datalog.BinaryBitwiseAnd:
		return BinaryBitwiseAnd, nil
	case datalog.BinaryBitwiseOr:
		return BinaryBitwiseOr, nil
	case datalog.BinaryBitwiseXor:
		return BinaryBitwiseXor, nil
	case datalog.BinaryHeterogeneousEqual:
		return BinaryHeterogeneousEqual, nil
	case datalog.BinaryHeterogeneousNotEqual:
		return BinaryHeterogeneousNotEqual, nil
	case datalog.BinaryLazyAnd:
		return BinaryLazyAnd, nil
	case datalog.BinaryLazyOr:
		return BinaryLazyOr, nil
	case datalog.BinaryAll:
		return BinaryAll, nil
	case datalog.BinaryAny:
		return BinaryAny, nil
	case datalog.BinaryTryOr:
		return BinaryTryOr, nil
	case datalog.BinaryGet:
		return BinaryGet, nil
	case datalog.BinaryFfi:
		ffi := dbBinary.BinaryOpFunc.(datalog.FfiBinary)
		name, err := lookupSymbol(symbols, uint64(ffi.Name))
		if err != nil {
			return BinaryUndefined, err
		}
		return ExternBinary{Name: name}, nil
	default:
		return BinaryUndefined, fmt.Errorf("unsupported datalog binary op: %v", dbBinary.BinaryOpFunc.Type())
	}
}

// ExternUnary calls a unary host extern:: function (`x.extern::name()`).
type ExternUnary struct {
	Name string
}

func (ExternUnary) Type() OpType { return OpTypeUnary }
func (e ExternUnary) convert(symbols *datalog.SymbolTable) datalog.Op {
	return datalog.UnaryOp{UnaryOpFunc: datalog.Ffi{Name: symbols.Insert(e.Name)}}
}

// ExternBinary calls a binary host extern:: function (`x.extern::name(y)`).
type ExternBinary struct {
	Name string
}

func (ExternBinary) Type() OpType { return OpTypeBinary }
func (e ExternBinary) convert(symbols *datalog.SymbolTable) datalog.Op {
	return datalog.BinaryOp{BinaryOpFunc: datalog.FfiBinary{Name: symbols.Insert(e.Name)}}
}

type Check struct {
	Kind    CheckKind
	Queries []Rule
}

func (c Check) convertWithKeys(symbols *datalog.SymbolTable, publicKeys *datalog.PublicKeyTable) datalog.Check {
	queries := make([]datalog.Rule, len(c.Queries))
	for i, q := range c.Queries {
		queries[i] = q.convertWithKeys(symbols, publicKeys)
	}

	return datalog.Check{
		Kind:    c.Kind,
		Queries: queries,
	}
}

func fromDatalogCheckWithKeys(symbols *datalog.SymbolTable, publicKeys *datalog.PublicKeyTable, dlCheck datalog.Check) (*Check, error) {
	queries := make([]Rule, len(dlCheck.Queries))
	for i, q := range dlCheck.Queries {
		query, err := fromDatalogRuleWithKeys(symbols, publicKeys, q)
		if err != nil {
			return nil, fmt.Errorf("failed to convert datalog check query: %w", err)
		}
		queries[i] = *query
	}

	return &Check{
		Kind:    dlCheck.Kind,
		Queries: queries,
	}, nil
}

type Predicate struct {
	Name string
	IDs  []Term
}

func (p Predicate) convert(symbols *datalog.SymbolTable) datalog.Predicate {
	var ids []datalog.Term
	for _, a := range p.IDs {
		ids = append(ids, a.convert(symbols))
	}

	return datalog.Predicate{
		Name:  symbols.Insert(p.Name),
		Terms: ids,
	}
}
func (p Predicate) String() string {
	terms := make([]string, 0, len(p.IDs))
	for _, a := range p.IDs {
		terms = append(terms, a.String())
	}
	return fmt.Sprintf("%s(%s)", p.Name, strings.Join(terms, ", "))
}

type TermType byte

const (
	TermTypeSymbol TermType = iota
	TermTypeVariable
	TermTypeInteger
	TermTypeString
	TermTypeDate
	TermTypeBytes
	TermTypeBool
	TermTypeSet
	TermTypeNull
	TermTypeArray
	TermTypeMap
)

type Term interface {
	Type() TermType
	String() string
	convert(symbols *datalog.SymbolTable) datalog.Term
}

type Variable string

func (a Variable) Type() TermType { return TermTypeVariable }
func (a Variable) convert(symbols *datalog.SymbolTable) datalog.Term {
	return datalog.Variable(symbols.Insert(string(a)))
}
func (a Variable) String() string { return fmt.Sprintf("$%s", string(a)) }

type Integer int64

func (a Integer) Type() TermType { return TermTypeInteger }
func (a Integer) convert(symbols *datalog.SymbolTable) datalog.Term {
	return datalog.Integer(a)
}
func (a Integer) String() string { return fmt.Sprintf("%d", a) }

type String string

func (a String) Type() TermType { return TermTypeString }
func (a String) convert(symbols *datalog.SymbolTable) datalog.Term {
	return datalog.String(symbols.Insert(string(a)))
}
func (a String) String() string { return datalog.Quote(string(a)) }

type Date time.Time

func (a Date) Type() TermType { return TermTypeDate }
func (a Date) convert(symbols *datalog.SymbolTable) datalog.Term {
	return datalog.Date(time.Time(a).Unix())
}
func (a Date) String() string { return time.Time(a).UTC().Format(time.RFC3339) }

type Bytes []byte

func (a Bytes) Type() TermType { return TermTypeBytes }
func (a Bytes) convert(symbols *datalog.SymbolTable) datalog.Term {
	return datalog.Bytes(a)
}
func (a Bytes) String() string { return fmt.Sprintf("hex:%s", hex.EncodeToString(a)) }

type Bool bool

func (b Bool) Type() TermType { return TermTypeBool }
func (b Bool) convert(symbols *datalog.SymbolTable) datalog.Term {
	return datalog.Bool(b)
}
func (b Bool) String() string { return fmt.Sprintf("%t", b) }

type Set []Term

func (a Set) Type() TermType { return TermTypeSet }
func (a Set) convert(symbols *datalog.SymbolTable) datalog.Term {
	datalogSet := make([]datalog.Term, 0, len(a))
	for _, e := range a {
		datalogSet = append(datalogSet, e.convert(symbols))
	}
	return datalog.NewSet(datalogSet...)
}
func (a Set) String() string {
	if len(a) == 0 {
		return "{,}"
	}
	elts := make([]string, 0, len(a))
	for _, e := range a {
		elts = append(elts, e.String())
	}
	sort.Strings(elts)
	return fmt.Sprintf("{%s}", strings.Join(elts, ", "))
}

type Null struct{}

func (Null) Type() TermType                              { return TermTypeNull }
func (Null) convert(_ *datalog.SymbolTable) datalog.Term { return datalog.Null{} }
func (Null) String() string                              { return "null" }

type Array []Term

func (Array) Type() TermType { return TermTypeArray }
func (a Array) convert(symbols *datalog.SymbolTable) datalog.Term {
	out := make(datalog.Array, len(a))
	for i, e := range a {
		out[i] = e.convert(symbols)
	}
	return out
}
func (a Array) String() string {
	elts := make([]string, len(a))
	for i, e := range a {
		elts[i] = e.String()
	}
	return fmt.Sprintf("[%s]", strings.Join(elts, ", "))
}

type MapEntry struct {
	Key   Term
	Value Term
}

type Map []MapEntry

func (Map) Type() TermType { return TermTypeMap }
func (m Map) convert(symbols *datalog.SymbolTable) datalog.Term {
	entries := make([]datalog.MapEntry, len(m))
	for i, e := range m {
		entries[i] = datalog.MapEntry{
			Key:   e.Key.convert(symbols),
			Value: e.Value.convert(symbols),
		}
	}
	return datalog.NewMap(entries...)
}
func (m Map) String() string {
	parts := make([]string, len(m))
	for i, e := range m {
		parts[i] = fmt.Sprintf("%s: %s", e.Key.String(), e.Value.String())
	}
	sort.Strings(parts)
	return fmt.Sprintf("{%s}", strings.Join(parts, ", "))
}

type PolicyKind byte

const (
	PolicyKindAllow = iota
	PolicyKindDeny
)

var (
	// DefaultAllowPolicy allows the biscuit to verify sucessfully as long as all its checks generate some facts.
	DefaultAllowPolicy = Policy{Kind: PolicyKindAllow, Queries: []Rule{{Head: Predicate{Name: "allow"}}}}
	// DefaultDenyPolicy makes the biscuit verification fail in all cases.
	DefaultDenyPolicy = Policy{Kind: PolicyKindDeny, Queries: []Rule{{Head: Predicate{Name: "deny"}}}}
)

type Policy struct {
	Queries []Rule
	Kind    PolicyKind
}
