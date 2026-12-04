// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"errors"
	"sync"
	"unicode/utf8"

	"github.com/alecthomas/participle/v2"
	"github.com/alecthomas/participle/v2/lexer"
	"github.com/eclipse-biscuit/biscuit-go/v2"
)

var (
	ErrVariableInFact = errors.New("parser: a fact cannot contain any variables")
	ErrVariableInSet  = errors.New("parser: a set cannot contain any variables")
	// ErrUnboundVariable is returned for a rule that has a variable, in its
	// head or in an expression, that no predicate of its body binds.
	ErrUnboundVariable = errors.New("parser: the rule contains variables that are not bound by predicates in the rule's body")
	// ErrNestingTooDeep is returned for a source with more levels of
	// parentheses, brackets, braces and `!` than the parser accepts.
	ErrNestingTooDeep = errors.New("parser: the source is nested too deep")
	// ErrInvalidUTF8 is returned for a source that is not valid UTF-8. A
	// token cannot have a string that is not UTF-8.
	ErrInvalidUTF8 = errors.New("parser: the source is not valid UTF-8")
)

// Rules are tried in order and the first match wins. Word-like rules need \b
// so that they do not split an identifier such as `truename` or `checkpoint`.
// Method names (length, contains, ...) lex as Ident; the grammar matches them
// by value after a Dot.
var BiscuitLexerRules = []lexer.SimpleRule{
	{Name: "Keyword", Pattern: `\b(check if|check all|reject if|allow if|deny if)\b`},
	{Name: "Hex", Pattern: `hex:([0-9a-fA-F]{2})*`},
	{Name: "PublicKey", Pattern: `\b(ed25519|secp256r1)/[0-9a-fA-F]+`},
	{Name: "Dot", Pattern: `\.`},
	{Name: "Arrow", Pattern: `<-`},
	{Name: "ClosureArrow", Pattern: `->`},
	{Name: "Or", Pattern: `\|\|`},
	{Name: "And", Pattern: `&&`},
	{Name: "Operator", Pattern: `===|==|!==|!=|>=|<=|>|<|\+|-|\*`},
	{Name: "Comment", Pattern: `//[^\n]*`},
	// A string has three escapes. A string with another escape is a token
	// of its own, which the parser refuses with a message about the escape.
	{Name: "String", Pattern: `"(\\["\\n]|[^"\\])*"`},
	{Name: "InvalidString", Pattern: `"(\\.|[^"\\])*"`},
	{Name: "Variable", Pattern: `\$[a-zA-Z0-9_:]+`},
	{Name: "DateTime", Pattern: `\d\d\d\d-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|([-+]\d\d:\d\d))?`},
	{Name: "Int", Pattern: `[0-9]+`},
	{Name: "Bool", Pattern: `\b(true|false)\b`},
	{Name: "Ident", Pattern: `[a-z][a-zA-Z0-9_:]*`},
	{Name: "Whitespace", Pattern: `[ \t]+`},
	{Name: "EOL", Pattern: `[\n\r]+`},
	{Name: "Punct", Pattern: `[-[!@%^&#$*()+_={}\|:;"'<,>.?/]|]`},
}

var DefaultParserOptions = []participle.Option{
	participle.Lexer(lexer.MustSimple(BiscuitLexerRules)),
	// A method argument may be `$p -> body` or an expression starting with a
	// variable; the second token decides.
	participle.UseLookahead(2),
	participle.Elide("Whitespace", "EOL"),
	// A String token keeps its quotes, and StringLiteral removes them. The
	// grammar compares the text of a token with its literals: without the
	// quotes, the string "," would be a comma and "hex:00" would be bytes.
	participle.Map(refuseInvalidString, "InvalidString"),
}

// refuseInvalidString reports a string with an escape that is not valid.
// The error comes from the lexer, and not from the capture of the string:
// the parser would take that one as an alternative that does not match, and
// would report the token that it expected in place of the string.
func refuseInvalidString(token lexer.Token) (lexer.Token, error) {
	return token, participle.Errorf(token.Pos, `invalid escape in the string %s: only \", \\ and \n are valid`, token.Value)
}

type Parser interface {
	Fact(fact string, parameters ParametersMap) (biscuit.Fact, error)
	Rule(rule string, parameters ParametersMap) (biscuit.Rule, error)
	Check(check string, parameters ParametersMap) (biscuit.Check, error)
	Policy(policy string, parameters ParametersMap) (biscuit.Policy, error)
	Block(block string, parameters ParametersMap) (biscuit.ParsedBlock, error)
	Authorizer(authorizer string, parameters ParametersMap) (biscuit.ParsedAuthorizer, error)

	Must() MustParser
}

type MustParser interface {
	Fact(fact string, parameters ParametersMap) biscuit.Fact
	Rule(rule string, parameters ParametersMap) biscuit.Rule
	Check(check string, parameters ParametersMap) biscuit.Check
	Policy(policy string, parameters ParametersMap) biscuit.Policy
	Block(block string, parameters ParametersMap) biscuit.ParsedBlock
	Authorizer(authorizer string, parameters ParametersMap) biscuit.ParsedAuthorizer
}

type parser struct {
	factParser       *participle.Parser[Predicate]
	ruleParser       *participle.Parser[Rule]
	checkParser      *participle.Parser[Check]
	policyParser     *participle.Parser[Policy]
	blockParser      *participle.Parser[Block]
	authorizerParser *participle.Parser[Authorizer]
}

var _ Parser = (*parser)(nil)

type mustParser struct {
	parser Parser
}

var _ MustParser = (*mustParser)(nil)

func New() Parser {
	return &parser{
		factParser:       participle.MustBuild[Predicate](DefaultParserOptions...),
		ruleParser:       participle.MustBuild[Rule](DefaultParserOptions...),
		checkParser:      participle.MustBuild[Check](DefaultParserOptions...),
		policyParser:     participle.MustBuild[Policy](DefaultParserOptions...),
		blockParser:      participle.MustBuild[Block](DefaultParserOptions...),
		authorizerParser: participle.MustBuild[Authorizer](DefaultParserOptions...),
	}
}

// maxNesting is the deepest nesting that the parser accepts in a source.
// The parser calls itself for each level, and each level needs some
// kilobytes of stack: without a limit, a source of 50 kB of `(` needs a
// gigabyte of memory, and a longer one stops the process with a stack
// overflow, which is not a panic that the caller can recover.
const maxNesting = 256

// checkNesting returns ErrNestingTooDeep for a source that the parser
// cannot read in a bounded stack. The levels are the parentheses, brackets
// and braces that are open, plus the `!` operators of the statement, each
// of which can hold the expression after it.
func checkNesting(source string) error {
	open, negations := 0, 0
	for i := 0; i < len(source); i++ {
		switch source[i] {
		case '"':
			for i++; i < len(source) && source[i] != '"'; i++ {
				if source[i] == '\\' {
					i++
				}
			}
		case '/':
			if i+1 < len(source) && source[i+1] == '/' {
				for i < len(source) && source[i] != '\n' {
					i++
				}
			}
		case '(', '[', '{':
			open++
		case ')', ']', '}':
			if open > 0 {
				open--
			}
		case ';':
			negations = 0
		case ',':
			if open == 0 {
				negations = 0
			}
		case '!':
			if i+1 < len(source) && source[i+1] == '=' {
				continue
			}
			negations++
		}
		if open+negations > maxNesting {
			return ErrNestingTooDeep
		}
	}
	return nil
}

// parse reads a source with one of the parsers of the grammar.
func parse[T any](parser *participle.Parser[T], name string, source string) (*T, error) {
	if !utf8.ValidString(source) {
		return nil, ErrInvalidUTF8
	}
	if err := checkNesting(source); err != nil {
		return nil, err
	}
	return parser.ParseString(name, source)
}

func (p *parser) Fact(fact string, parameters ParametersMap) (biscuit.Fact, error) {
	parsed, err := parse(p.factParser, "fact", fact)
	if err != nil {
		return biscuit.Fact{}, err
	}

	return parsed.toFact(parameters)
}

func (p *parser) Rule(rule string, parameters ParametersMap) (biscuit.Rule, error) {
	parsed, err := parse(p.ruleParser, "rule", rule)
	if err != nil {
		return biscuit.Rule{}, err
	}

	r, err := parsed.ToBiscuit(parameters)
	if err != nil {
		return biscuit.Rule{}, err
	}

	return *r, nil
}

func (p *parser) Check(check string, parameters ParametersMap) (biscuit.Check, error) {
	parsed, err := parse(p.checkParser, "check", check)
	if err != nil {
		return biscuit.Check{}, err
	}

	c, err := parsed.ToBiscuit(parameters)
	if err != nil {
		return biscuit.Check{}, err
	}

	return *c, nil
}

func (p *parser) Policy(policy string, parameters ParametersMap) (biscuit.Policy, error) {
	parsed, err := parse(p.policyParser, "policy", policy)
	if err != nil {
		return biscuit.Policy{}, err
	}

	var parsedQueries []*CheckQuery
	var kind biscuit.PolicyKind
	switch {
	case parsed.Allow != nil:
		{
			parsedQueries = parsed.Allow.Queries
			kind = biscuit.PolicyKindAllow
			break
		}
	case parsed.Deny != nil:
		{
			parsedQueries = parsed.Deny.Queries
			kind = biscuit.PolicyKindDeny
			break
		}
	}

	queries := make([]biscuit.Rule, len(parsedQueries))
	for i, q := range parsedQueries {
		query, err := q.ToBiscuit(parameters)
		if err != nil {
			return biscuit.Policy{}, err
		}

		queries[i] = *query
	}

	return biscuit.Policy{
		Kind:    kind,
		Queries: queries,
	}, nil
}

func (p *parser) Block(block string, parameters ParametersMap) (biscuit.ParsedBlock, error) {
	parsed, err := parse(p.blockParser, "block", block)
	if err != nil {
		return biscuit.ParsedBlock{}, err
	}
	b, err := parsed.ToBiscuit(parameters)

	if err != nil {
		return biscuit.ParsedBlock{}, err
	}
	return *b, nil
}

func (p *parser) Authorizer(authorizer string, parameters ParametersMap) (biscuit.ParsedAuthorizer, error) {
	parsed, err := parse(p.authorizerParser, "authorizer", authorizer)
	if err != nil {
		return biscuit.ParsedAuthorizer{}, err
	}
	a, err := parsed.ToBiscuit(parameters)

	if err != nil {
		return biscuit.ParsedAuthorizer{}, err
	}
	return *a, nil
}

func (p *parser) Must() MustParser {
	return &mustParser{parser: p}
}

var (
	sharedParser     Parser
	sharedParserOnce sync.Once
)

// Building a parser costs milliseconds; a built parser is stateless and safe for concurrent use.
func shared() Parser {
	sharedParserOnce.Do(func() { sharedParser = New() })
	return sharedParser
}

func (m *mustParser) Fact(fact string, parameters ParametersMap) biscuit.Fact {
	f, err := m.parser.Fact(fact, parameters)
	if err != nil {
		panic(err)
	}

	return f
}

func (m *mustParser) Rule(rule string, parameters ParametersMap) biscuit.Rule {
	r, err := m.parser.Rule(rule, parameters)
	if err != nil {
		panic(err)
	}

	return r
}

func (m *mustParser) Check(check string, parameters ParametersMap) biscuit.Check {
	c, err := m.parser.Check(check, parameters)
	if err != nil {
		panic(err)
	}

	return c
}

func (m *mustParser) Policy(policy string, parameters ParametersMap) biscuit.Policy {
	c, err := m.parser.Policy(policy, parameters)
	if err != nil {
		panic(err)
	}

	return c
}

func (m *mustParser) Block(block string, parameters ParametersMap) biscuit.ParsedBlock {
	c, err := m.parser.Block(block, parameters)
	if err != nil {
		panic(err)
	}

	return c
}

func (m *mustParser) Authorizer(authorizer string, parameters ParametersMap) biscuit.ParsedAuthorizer {
	c, err := m.parser.Authorizer(authorizer, parameters)
	if err != nil {
		panic(err)
	}

	return c
}

func FromStringFact(input string) (biscuit.Fact, error) {
	return FromStringFactWithParams(input, nil)
}

func FromStringRule(input string) (biscuit.Rule, error) {
	return FromStringRuleWithParams(input, nil)
}

func FromStringCheck(input string) (biscuit.Check, error) {
	return FromStringCheckWithParams(input, nil)
}

func FromStringPolicy(input string) (biscuit.Policy, error) {
	return FromStringPolicyWithParams(input, nil)
}

func FromStringBlock(input string) (biscuit.ParsedBlock, error) {
	return FromStringBlockWithParams(input, nil)
}

func FromStringAuthorizer(input string) (biscuit.ParsedAuthorizer, error) {
	return FromStringAuthorizerWithParams(input, nil)
}

func FromStringFactWithParams(input string, parameters ParametersMap) (biscuit.Fact, error) {
	return shared().Fact(input, parameters)
}

func FromStringRuleWithParams(input string, parameters ParametersMap) (biscuit.Rule, error) {
	return shared().Rule(input, parameters)
}

func FromStringCheckWithParams(input string, parameters ParametersMap) (biscuit.Check, error) {
	return shared().Check(input, parameters)
}

func FromStringPolicyWithParams(input string, parameters ParametersMap) (biscuit.Policy, error) {
	return shared().Policy(input, parameters)
}

func FromStringBlockWithParams(input string, parameters ParametersMap) (biscuit.ParsedBlock, error) {
	return shared().Block(input, parameters)
}

func FromStringAuthorizerWithParams(input string, parameters ParametersMap) (biscuit.ParsedAuthorizer, error) {
	return shared().Authorizer(input, parameters)
}
