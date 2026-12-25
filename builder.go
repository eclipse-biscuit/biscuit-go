// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	biscuitcrypto "github.com/eclipse-biscuit/biscuit-go/v2/internal/crypto"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

var (
	ErrDuplicateFact     = errors.New("biscuit: fact already exists")
	ErrInvalidBlockIndex = errors.New("biscuit: invalid block index")
)

type Builder interface {
	AddBlock(block ParsedBlock) error
	AddAuthorityFact(fact Fact) error
	AddAuthorityRule(rule Rule) error
	AddAuthorityCheck(check Check) error
	AddAuthorityScope(scope Scope)
	SetContext(string)
	Build() (*Biscuit, error)
}

type builderOptions struct {
	rng       io.Reader
	rootKey   crypto.Signer
	rootKeyID *uint32

	symbolsStart int
	symbols      *datalog.SymbolTable
	publicKeys   *datalog.PublicKeyTable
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

func NewBuilder(root ed25519.PrivateKey, opts ...builderOption) Builder {
	return NewBuilderWithSigner(root, opts...)
}

// NewBuilderWithSigner creates a Builder backed by any supported crypto.Signer
// (ed25519.PrivateKey or P-256 *ecdsa.PrivateKey).
func NewBuilderWithSigner(root crypto.Signer, opts ...builderOption) Builder {
	b := &builderOptions{
		rootKey:      root,
		symbols:      defaultSymbolTable.Clone(),
		symbolsStart: defaultSymbolTable.Len(),
		publicKeys:   datalog.NewPublicKeyTable(),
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
		if err := b.AddAuthorityRule(r); err != nil {
			return err
		}
	}
	for _, c := range block.Checks {
		if err := b.AddAuthorityCheck(c); err != nil {
			return err
		}
	}
	for _, s := range block.Scopes {
		b.AddAuthorityScope(s)
	}
	return nil
}

func (b *builderOptions) AddAuthorityFact(fact Fact) error {
	dlFact := fact.convert(b.symbols)
	if !b.facts.Insert(dlFact) {
		return ErrDuplicateFact
	}
	return nil
}

func (b *builderOptions) AddAuthorityRule(rule Rule) error {
	dlRule := rule.convertWithKeys(b.symbols, b.publicKeys)
	b.rules = append(b.rules, dlRule)
	return nil
}

func (b *builderOptions) AddAuthorityCheck(check Check) error {
	b.checks = append(b.checks, check.convertWithKeys(b.symbols, b.publicKeys))
	return nil
}

func (b *builderOptions) AddAuthorityScope(scope Scope) {
	b.scopes = append(b.scopes, scope.convert(b.publicKeys))
}

func (b *builderOptions) SetContext(context string) {
	b.context = context
}

func (b *builderOptions) Build() (*Biscuit, error) {
	opts := make([]biscuitOption, 0, 2)
	if b.rng != nil {
		opts = append(opts, WithRNG(b.rng))
	}
	if b.rootKeyID != nil {
		opts = append(opts, WithRootKeyID(*b.rootKeyID))
	}
	// Build does not change the builder, and the token does not share its
	// content: Build can be called again, also after an error or after
	// more content is added.
	symbols := b.symbols.Clone()
	facts := slices.Clone(*b.facts)
	rules := slices.Clone(b.rules)
	checks := slices.Clone(b.checks)
	scopes := slices.Clone(b.scopes)
	publicKeys := b.publicKeys.Clone()
	blk := &Block{
		symbols:    symbols.SplitOff(b.symbolsStart),
		facts:      &facts,
		rules:      rules,
		checks:     checks,
		scopes:     scopes,
		publicKeys: publicKeys,
		context:    b.context,
	}
	blk.version = blockMinVersion(blk)
	return newBiscuit(b.rootKey, symbols, blk, opts...)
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
	publicKeys := datalog.NewPublicKeyTable()

	container := new(pb.Biscuit)
	if err := proto.Unmarshal(serialized, container); err != nil {
		return nil, err
	}
	if container.Authority == nil || container.Authority.NextKey == nil {
		return nil, errors.New("biscuit: missing authority block")
	}

	if err := checkSignedBlockFormat(container.Authority, container.Authority.NextKey.GetAlgorithm(), true); err != nil {
		return nil, err
	}

	pbAuthority := new(pb.Block)
	if err := proto.Unmarshal(container.Authority.Block, pbAuthority); err != nil {
		return nil, err
	}

	authority, err := protoBlockToTokenBlock(pbAuthority)
	if err != nil {
		return nil, err
	}
	if !symbols.IsDisjoint(authority.symbols) {
		return nil, ErrSymbolTableOverlap
	}
	*symbols = append(*symbols, *authority.symbols...)
	publicKeys.Extend(authority.publicKeys)

	blocks := make([]*Block, len(container.Blocks))
	prevAlg := container.Authority.NextKey.GetAlgorithm()
	for i, sb := range container.Blocks {
		if sb == nil || sb.NextKey == nil {
			return nil, errors.New("biscuit: missing signed block")
		}
		if err := checkSignedBlockFormat(sb, prevAlg, false); err != nil {
			return nil, err
		}

		pbBlock := new(pb.Block)
		if err := proto.Unmarshal(sb.Block, pbBlock); err != nil {
			return nil, err
		}

		block, err := protoBlockToTokenBlock(pbBlock)
		if err != nil {
			return nil, err
		}

		if sb.ExternalSignature != nil {
			if block.version < minThirdPartyBlockVersion {
				return nil, fmt.Errorf("biscuit: third-party blocks require block version >= %d, got %d", minThirdPartyBlockVersion, block.version)
			}
			if _, err := validateExternalSignatureFormat(sb); err != nil {
				return nil, err
			}
			extPK, err := protoPublicKeyToTokenPublicKey(sb.ExternalSignature.GetPublicKey())
			if err != nil {
				return nil, err
			}
			block.externalSignature = sb.ExternalSignature
			block.externalKey = &extPK
		} else {
			if !symbols.IsDisjoint(block.symbols) {
				return nil, ErrSymbolTableOverlap
			}
			if !publicKeys.IsDisjoint(block.publicKeys) {
				return nil, ErrPublicKeyTableOverlap
			}
			*symbols = append(*symbols, *block.symbols...)
			publicKeys.Extend(block.publicKeys)
		}

		blocks[i] = block
		prevAlg = sb.NextKey.GetAlgorithm()
	}

	if err := checkProofFormat(container.Proof, prevAlg); err != nil {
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

func checkSignedBlockFormat(sb *pb.SignedBlock, sigAlg pb.PublicKey_Algorithm, isAuthority bool) error {
	if isAuthority && sb.ExternalSignature != nil {
		return errors.New("biscuit: authority block cannot have an external signature")
	}
	nextAlg := sb.NextKey.GetAlgorithm()
	if _, err := biscuitcrypto.NewVerifierFromPB(nextAlg, sb.NextKey.GetKey()); err != nil {
		return err
	}
	if len(sb.Signature) == 0 {
		return ErrInvalidSignatureSize
	}
	// For non-authority blocks, the signing algorithm is known from the previous block's NextKey.
	// For the authority block, the root key algorithm is unknown at Unmarshal time: accept either
	// a 64-byte Ed25519 signature or a valid DER-encoded ECDSA P-256 signature on v0 blocks.
	if !isAuthority && sigAlg == pb.PublicKey_Ed25519 {
		if len(sb.Signature) != ed25519.SignatureSize {
			return ErrInvalidSignatureSize
		}
	} else if isAuthority && nextAlg == pb.PublicKey_Ed25519 && sb.GetVersion() == signatureVersionV0 {
		if len(sb.Signature) != ed25519.SignatureSize {
			if _, ok := malleatedP256Signature(sb.Signature); !ok {
				return ErrInvalidSignatureSize
			}
		}
	}
	return nil
}

func checkProofFormat(proof *pb.Proof, lastAlg pb.PublicKey_Algorithm) error {
	switch p := proof.GetContent().(type) {
	case *pb.Proof_NextSecret:
		if _, err := biscuitcrypto.NewSignerFromPB(lastAlg, p.NextSecret); err != nil {
			return err
		}
		return nil
	case *pb.Proof_FinalSignature:
		if lastAlg == pb.PublicKey_Ed25519 {
			if len(p.FinalSignature) != ed25519.SignatureSize {
				return ErrInvalidSignatureSize
			}
		} else if len(p.FinalSignature) == 0 {
			return ErrInvalidSignatureSize
		}
		return nil
	default:
		return errors.New("biscuit: cannot find proof")
	}
}

type BlockBuilder interface {
	AddBlock(block ParsedBlock) error
	AddFact(fact Fact) error
	AddRule(rule Rule) error
	AddCheck(check Check) error
	AddScope(scope Scope)
	SetContext(string)
	Build() *Block
}

type blockBuilder struct {
	symbolsStart    int
	symbols         *datalog.SymbolTable
	publicKeysStart int
	publicKeys      *datalog.PublicKeyTable
	facts           *datalog.FactSet
	rules           []datalog.Rule
	checks          []datalog.Check
	scopes          []datalog.Scope
	context         string
	thirdParty      bool
}

var _ BlockBuilder = (*blockBuilder)(nil)

func NewBlockBuilder(baseSymbols *datalog.SymbolTable) BlockBuilder {
	return newBlockBuilderWithKeys(baseSymbols, datalog.NewPublicKeyTable())
}

func newBlockBuilderWithKeys(baseSymbols *datalog.SymbolTable, basePublicKeys *datalog.PublicKeyTable) BlockBuilder {
	if basePublicKeys == nil {
		basePublicKeys = datalog.NewPublicKeyTable()
	}
	return &blockBuilder{
		symbolsStart:    baseSymbols.Len(),
		symbols:         baseSymbols.Clone(),
		publicKeysStart: len(*basePublicKeys),
		publicKeys:      basePublicKeys.Clone(),
		facts:           new(datalog.FactSet),
	}
}

func (b *blockBuilder) AddBlock(block ParsedBlock) error {
	for _, f := range block.Facts {
		if err := b.AddFact(f); err != nil {
			return err
		}
	}
	for _, r := range block.Rules {
		if err := b.AddRule(r); err != nil {
			return err
		}
	}
	for _, c := range block.Checks {
		if err := b.AddCheck(c); err != nil {
			return err
		}
	}
	for _, s := range block.Scopes {
		b.AddScope(s)
	}
	return nil
}

func (b *blockBuilder) AddFact(fact Fact) error {
	dlFact := fact.convert(b.symbols)
	if !b.facts.Insert(dlFact) {
		return ErrDuplicateFact
	}
	return nil
}

func (b *blockBuilder) AddRule(rule Rule) error {
	dlRule := rule.convertWithKeys(b.symbols, b.publicKeys)
	b.rules = append(b.rules, dlRule)
	return nil
}

func (b *blockBuilder) AddCheck(check Check) error {
	dlCheck := check.convertWithKeys(b.symbols, b.publicKeys)
	b.checks = append(b.checks, dlCheck)
	return nil
}

func (b *blockBuilder) AddScope(scope Scope) {
	b.scopes = append(b.scopes, scope.convert(b.publicKeys))
}

func (b *blockBuilder) SetContext(context string) {
	b.context = context
}

func (b *blockBuilder) Build() *Block {
	// Build does not change the builder: it can be called again, also
	// after Append returned an error.
	symbols := b.symbols.Clone().SplitOff(b.symbolsStart)
	publicKeys := b.publicKeys.Clone().SplitOff(b.publicKeysStart)

	facts := make(datalog.FactSet, len(*b.facts))
	copy(facts, *b.facts)

	rules := make([]datalog.Rule, len(b.rules))
	copy(rules, b.rules)

	checks := make([]datalog.Check, len(b.checks))
	copy(checks, b.checks)

	scopes := slices.Clone(b.scopes)

	blk := &Block{
		symbols:    symbols,
		publicKeys: publicKeys,
		facts:      &facts,
		rules:      rules,
		checks:     checks,
		scopes:     scopes,
		context:    b.context,
		thirdParty: b.thirdParty,
	}
	blk.version = blockMinVersion(blk)
	return blk
}
