// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	stdcrypto "crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/internal/crypto"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"

	//"github.com/eclipse-biscuit/biscuit-go/sig"
	"google.golang.org/protobuf/proto"
)

var (
	// ErrDuplicateFact is no longer returned: a block can have the same
	// fact more than once, as in biscuit-rust.
	//
	// Deprecated: the builders do not return this error.
	ErrDuplicateFact     = errors.New("biscuit: fact already exists")
	ErrInvalidBlockIndex = errors.New("biscuit: invalid block index")
)

type Builder interface {
	AddBlock(block ParsedBlock) error
	AddAuthorityFact(fact Fact) error
	AddAuthorityRule(rule Rule) error
	AddAuthorityCheck(check Check) error
	// AddAuthorityScope sets the default scope of the authority block's
	// rules and checks; see Scope.
	AddAuthorityScope(scope Scope)
	SetContext(string)
	Build() (*Biscuit, error)
}

type builderOptions struct {
	rng        io.Reader
	rootKey    crypto.Signer
	rootKeyErr error
	rootKeyID  *uint32

	symbolsStart int
	symbols      *datalog.SymbolTable
	facts        *datalog.FactSet
	rules        []datalog.Rule
	checks       []datalog.Check
	scopes       []datalog.Scope
	context      string
}

type builderOption interface {
	applyToBuilder(b *builderOptions)
}

type symbolsOption struct {
	*datalog.SymbolTable
}

func (o symbolsOption) applyToBuilder(b *builderOptions) {
	b.symbolsStart = o.Len()
	b.symbols = o.Clone()
}

// WithSymbols supplies a symbol table to use when composing biscuits.
func WithSymbols(symbols *datalog.SymbolTable) builderOption {
	return symbolsOption{symbols}
}

// NewBuilder creates a Builder signing the authority block with an Ed25519
// root key. Use NewBuilderWithSigner for other algorithms.
func NewBuilder(root ed25519.PrivateKey, opts ...builderOption) Builder {
	return NewBuilderWithSigner(root, opts...)
}

// NewBuilderWithSigner creates a Builder signing the authority block with the
// given root key: an ed25519.PrivateKey or an *ecdsa.PrivateKey on the P-256
// curve. An unsupported or invalid key makes Build return the key error.
func NewBuilderWithSigner(root stdcrypto.Signer, opts ...builderOption) Builder {
	signer, err := crypto.NewSigner(root)
	return newBuilder(signer, err, opts...)
}

func newBuilder(root crypto.Signer, rootErr error, opts ...builderOption) Builder {
	b := &builderOptions{
		rootKey:      root,
		rootKeyErr:   rootErr,
		symbols:      defaultSymbolTable.Clone(),
		symbolsStart: defaultSymbolTable.Len(),
		facts:        new(datalog.FactSet),
	}

	for _, o := range opts {
		o.applyToBuilder(b)
	}

	return b
}

func (b *builderOptions) AddBlock(block ParsedBlock) error {
	for _, f := range block.Facts {
		if err := b.AddAuthorityFact(f); err != nil {
			return err
		}
	}
	for _, r := range block.Rules {
		err := b.AddAuthorityRule(r)
		if err != nil {
			return err
		}
	}
	for _, c := range block.Checks {
		err := b.AddAuthorityCheck(c)
		if err != nil {
			return err
		}
	}
	for _, s := range block.Scopes {
		b.AddAuthorityScope(s)
	}

	return nil
}

func (b *builderOptions) AddAuthorityFact(fact Fact) error {
	*b.facts = append(*b.facts, fact.convert(b.symbols))
	return nil
}

func (b *builderOptions) AddAuthorityRule(rule Rule) error {
	if err := rule.validate(); err != nil {
		return err
	}
	b.rules = append(b.rules, rule.convert(b.symbols))
	return nil
}

func (b *builderOptions) AddAuthorityCheck(check Check) error {
	b.checks = append(b.checks, check.convert(b.symbols))
	return nil
}

func (b *builderOptions) AddAuthorityScope(scope Scope) {
	b.scopes = append(b.scopes, scope)
}

func (b *builderOptions) SetContext(context string) {
	b.context = context
}

func (b *builderOptions) Build() (*Biscuit, error) {
	if b.rootKeyErr != nil {
		return nil, b.rootKeyErr
	}
	if b.rootKey == nil {
		return nil, ErrUnsupportedAlgorithm
	}
	opts := make([]biscuitOption, 0, 2)
	if v := b.rng; v != nil {
		opts = append(opts, WithRNG(b.rng))
	}
	if v := b.rootKeyID; v != nil {
		opts = append(opts, WithRootKeyID(*v))
	}
	// Build does not change the builder, and the token does not share its
	// content: Build can be called again, also after an error or after
	// more content is added.
	symbols := b.symbols.Clone()
	facts := slices.Clone(*b.facts)
	rules := slices.Clone(b.rules)
	checks := slices.Clone(b.checks)
	scopes := slices.Clone(b.scopes)
	return newBiscuit(
		b.rootKey,
		symbols,
		&Block{
			symbols:    symbols.SplitOff(b.symbolsStart),
			facts:      &facts,
			rules:      rules,
			checks:     checks,
			scopes:     scopes,
			publicKeys: scopeKeys(scopes, rules, checks),
			context:    b.context,
			version:    schemaVersion(facts, scopes, rules, checks),
		},
		opts...)
}

type Unmarshaler struct {
	Symbols *datalog.SymbolTable
}

func Unmarshal(serialized []byte) (*Biscuit, error) {
	return (&Unmarshaler{Symbols: defaultSymbolTable.Clone()}).Unmarshal(serialized)
}

func (u *Unmarshaler) Unmarshal(serialized []byte) (*Biscuit, error) {
	if u.Symbols == nil {
		return nil, errors.New("biscuit: unmarshaler requires a symbol table")
	}

	symbols := u.Symbols.Clone()

	container := new(pb.Biscuit)
	if err := proto.Unmarshal(serialized, container); err != nil {
		return nil, err
	}

	if err := checkSignedBlockFormat(container.Authority, nil); err != nil {
		return nil, err
	}

	pbAuthority := new(pb.Block)
	if err := proto.Unmarshal(container.Authority.Block, pbAuthority); err != nil {
		return nil, err
	}

	var publicKeys publicKeyTable
	authority, err := protoBlockToTokenBlock(pbAuthority, publicKeys)
	if err != nil {
		return nil, err
	}

	if err := authority.checkNewSymbols(symbols); err != nil {
		return nil, err
	}
	appendSymbols(symbols, authority.symbols)
	if err := authority.checkSymbols(symbols); err != nil {
		return nil, err
	}
	if publicKeys, err = publicKeys.extend(authority.publicKeys...); err != nil {
		return nil, err
	}

	blocks := make([]*Block, len(container.Blocks))
	signedBy := container.Authority.GetNextKey()
	for i, sb := range container.Blocks {
		if err := checkSignedBlockFormat(sb, signedBy); err != nil {
			return nil, err
		}
		signedBy = sb.GetNextKey()

		pbBlock := new(pb.Block)
		if err := proto.Unmarshal(sb.Block, pbBlock); err != nil {
			return nil, err
		}

		if sb.ExternalSignature == nil {
			block, err := protoBlockToTokenBlock(pbBlock, publicKeys)
			if err != nil {
				return nil, err
			}
			blocks[i] = block
			if publicKeys, err = publicKeys.extend(block.publicKeys...); err != nil {
				return nil, err
			}
			if err := block.checkNewSymbols(symbols); err != nil {
				return nil, err
			}
			appendSymbols(symbols, block.symbols)
			if err := block.checkSymbols(symbols); err != nil {
				return nil, err
			}
			continue
		}

		// A third-party block has its own tables and leaves the token's alone.
		block, err := thirdPartyBlock(pbBlock, sb.ExternalSignature)
		if err != nil {
			return nil, err
		}
		blocks[i] = block
	}

	if err := checkProofFormat(container.GetProof(), signedBy); err != nil {
		return nil, err
	}

	return &Biscuit{
		authority:  authority,
		symbols:    symbols,
		publicKeys: publicKeys,
		blocks:     blocks,
		container:  container,
	}, nil
}

type BlockBuilder interface {
	AddBlock(block ParsedBlock) error
	AddFact(fact Fact) error
	AddRule(rule Rule) error
	AddCheck(check Check) error
	// AddScope sets the default scope of the block's rules and checks; see
	// Scope.
	AddScope(scope Scope)
	SetContext(string)
	Build() *Block
}

type blockBuilder struct {
	symbolsStart int
	symbols      *datalog.SymbolTable
	// publicKeys is the key table of the token the block is appended to.
	publicKeys publicKeyTable
	facts      *datalog.FactSet
	rules      []datalog.Rule
	checks     []datalog.Check
	scopes     []datalog.Scope
	context    string
}

var _ BlockBuilder = (*blockBuilder)(nil)

func NewBlockBuilder(baseSymbols *datalog.SymbolTable) BlockBuilder {
	return newBlockBuilder(baseSymbols, nil)
}

func newBlockBuilder(baseSymbols *datalog.SymbolTable, publicKeys publicKeyTable) BlockBuilder {
	return &blockBuilder{
		symbolsStart: baseSymbols.Len(),
		symbols:      baseSymbols.Clone(),
		publicKeys:   publicKeys,
		facts:        new(datalog.FactSet),
	}
}

func (b *blockBuilder) AddBlock(block ParsedBlock) error {
	for _, f := range block.Facts {
		err := b.AddFact(f)
		if err != nil {
			return err
		}
	}
	for _, r := range block.Rules {
		err := b.AddRule(r)
		if err != nil {
			return err
		}
	}
	for _, c := range block.Checks {
		err := b.AddCheck(c)
		if err != nil {
			return err
		}
	}
	for _, s := range block.Scopes {
		b.AddScope(s)
	}

	return nil
}

func (b *blockBuilder) AddFact(fact Fact) error {
	*b.facts = append(*b.facts, fact.convert(b.symbols))
	return nil
}

func (b *blockBuilder) AddRule(rule Rule) error {
	if err := rule.validate(); err != nil {
		return err
	}
	dlRule := rule.convert(b.symbols)
	b.rules = append(b.rules, dlRule)

	return nil
}

func (b *blockBuilder) AddCheck(check Check) error {
	dlCheck := check.convert(b.symbols)
	b.checks = append(b.checks, dlCheck)

	return nil
}

func (b *blockBuilder) AddScope(scope Scope) {
	b.scopes = append(b.scopes, scope)
}

func (b *blockBuilder) SetContext(context string) {
	b.context = context
}

func (b *blockBuilder) Build() *Block {
	// Build does not change the builder: it can be called again, also
	// after Append returned an error.
	symbols := b.symbols.Clone().SplitOff(b.symbolsStart)

	facts := make(datalog.FactSet, len(*b.facts))
	copy(facts, *b.facts)

	rules := make([]datalog.Rule, len(b.rules))
	copy(rules, b.rules)

	checks := make([]datalog.Check, len(b.checks))
	copy(checks, b.checks)

	// Only the keys the token does not have yet are carried by the block.
	var publicKeys []datalog.PublicKey
	for _, k := range scopeKeys(b.scopes, rules, checks) {
		if _, known := b.publicKeys.index(k); !known {
			publicKeys = append(publicKeys, k)
		}
	}

	return &Block{
		symbols:    symbols,
		facts:      &facts,
		rules:      rules,
		checks:     checks,
		scopes:     slices.Clone(b.scopes),
		publicKeys: publicKeys,
		context:    b.context,
		version:    schemaVersion(facts, b.scopes, rules, checks),
	}
}

// checkSignedBlockFormat rejects a block that no key can make valid, before
// any verification: a next key that cannot be the encoding of its algorithm,
// a signature that signedBy cannot have made (an Ed25519 signature has a
// fixed size; an ECDSA signature is DER and is not checked here), an unknown
// signature payload version, or an external signature where the spec does
// not allow one.
//
// signedBy is the key that signs the block: the next key of the block before
// it. It is nil for the authority block, which the root key signs: that key
// is only known when the token is verified.
func checkSignedBlockFormat(sb *pb.SignedBlock, signedBy *pb.PublicKey) error {
	if _, err := crypto.ParseVerifier(sb.GetNextKey().GetAlgorithm(), sb.GetNextKey().GetKey()); err != nil {
		return err
	}
	if signedBy != nil && signedBy.GetAlgorithm() == pb.PublicKey_Ed25519 && len(sb.GetSignature()) != ed25519.SignatureSize {
		return ErrInvalidSignatureSize
	}
	switch sb.GetVersion() {
	case signatureVersionV0, signatureVersionV1:
	default:
		return fmt.Errorf("biscuit: unsupported block signature version: %d", sb.GetVersion())
	}
	if sb.GetExternalSignature() != nil {
		// The spec binds an external signature to its token through the
		// signature of the previous block: the authority block has none,
		// and only version 1 payloads include it.
		if signedBy == nil {
			return errors.New("biscuit: the authority block cannot carry an external signature")
		}
		if sb.GetVersion() != signatureVersionV1 {
			return fmt.Errorf("biscuit: third-party blocks require block signature version %d, got %d", signatureVersionV1, sb.GetVersion())
		}
	}
	return nil
}

// checkProofFormat rejects a proof that cannot match the last block's next
// key: a missing proof, a next secret that is not a valid private key for the
// key's algorithm, or an Ed25519 final signature of the wrong size.
func checkProofFormat(proof *pb.Proof, lastNextKey *pb.PublicKey) error {
	switch p := proof.GetContent().(type) {
	case *pb.Proof_NextSecret:
		if _, err := crypto.ParseSigner(lastNextKey.GetAlgorithm(), p.NextSecret); err != nil {
			return err
		}
	case *pb.Proof_FinalSignature:
		if lastNextKey.GetAlgorithm() == pb.PublicKey_Ed25519 && len(p.FinalSignature) != ed25519.SignatureSize {
			return ErrInvalidSignatureSize
		}
	default:
		return errors.New("biscuit: cannot find proof")
	}
	return nil
}

// thirdPartyBlock converts a block signed by a third party: its scopes refer
// to its own key table, and its version must be at least datalog v3.2.
func thirdPartyBlock(pbBlock *pb.Block, ext *pb.ExternalSignature) (*Block, error) {
	if pbBlock.GetVersion() < blockVersion3_2 {
		return nil, fmt.Errorf("biscuit: failed to convert proto block to token block: third-party blocks require block version %d, got %d", blockVersion3_2, pbBlock.GetVersion())
	}
	block, err := protoBlockToTokenBlock(pbBlock, nil)
	if err != nil {
		return nil, err
	}
	externalKey, err := protoPublicKeyToTokenPublicKey(ext.GetPublicKey())
	if err != nil {
		return nil, err
	}
	block.externalKey = &externalKey
	if err := block.checkNewSymbols(defaultSymbolTable); err != nil {
		return nil, err
	}
	if err := block.checkSymbols(block.symbolTable(nil)); err != nil {
		return nil, err
	}
	return block, nil
}
