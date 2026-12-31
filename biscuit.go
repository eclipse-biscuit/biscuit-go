// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	biscuitcrypto "github.com/eclipse-biscuit/biscuit-go/v2/internal/crypto"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

// Biscuit represents a valid Biscuit token.
// It contains multiple `Block` elements, the associated symbol table,
// public key table, and a serialized version of this data.
type Biscuit struct {
	authority  *Block
	blocks     []*Block
	symbols    *datalog.SymbolTable
	publicKeys *datalog.PublicKeyTable
	container  *pb.Biscuit
}

var (
	// ErrSymbolTableOverlap is returned when multiple blocks declare the same symbols
	ErrSymbolTableOverlap = errors.New("biscuit: symbol table overlap")
	// ErrPublicKeyTableOverlap is returned when multiple blocks declare the same public keys
	ErrPublicKeyTableOverlap = errors.New("biscuit: public key table overlap")
	// ErrInvalidAuthorityIndex occurs when an authority block index is not 0
	ErrInvalidAuthorityIndex = errors.New("biscuit: invalid authority index")
	// ErrInvalidAuthorityFact occurs when an authority fact is an ambient fact
	ErrInvalidAuthorityFact = errors.New("biscuit: invalid authority fact")
	// ErrInvalidBlockFact occurs when a block fact provides an authority or ambient fact
	ErrInvalidBlockFact = errors.New("biscuit: invalid block fact")
	// ErrInvalidBlockRule occurs when a block rule generate an authority or ambient fact
	ErrInvalidBlockRule = errors.New("biscuit: invalid block rule")
	// ErrEmptyKeys is returned when verifying a biscuit having no keys
	ErrEmptyKeys = errors.New("biscuit: empty keys")
	// ErrNoPublicKeyAvailable is returned when no public root key is available to verify the
	// signatures on a biscuit's blocks.
	ErrNoPublicKeyAvailable = errors.New("biscuit: no public key available")
	// ErrUnknownPublicKey is returned when verifying a biscuit with the wrong public key
	ErrUnknownPublicKey = errors.New("biscuit: unknown public key")

	ErrInvalidSignature = biscuitcrypto.ErrInvalidSignature

	ErrInvalidSignatureSize = errors.New("biscuit: invalid signature size")

	ErrInvalidKeySize = biscuitcrypto.ErrInvalidKeySize

	ErrUnsupportedAlgorithm = biscuitcrypto.ErrUnsupportedAlgorithm

	// Deprecated: use ErrUnsupportedAlgorithm.
	UnsupportedAlgorithm = ErrUnsupportedAlgorithm
)

type biscuitOptions struct {
	rng       io.Reader
	rootKeyID *uint32
}

type biscuitOption interface {
	applyToBiscuit(*biscuitOptions) error
}

func newBiscuit(root crypto.Signer, baseSymbols *datalog.SymbolTable, authority *Block, opts ...biscuitOption) (*Biscuit, error) {
	options := biscuitOptions{
		rng: rand.Reader,
	}
	for _, opt := range opts {
		if err := opt.applyToBiscuit(&options); err != nil {
			return nil, err
		}
	}

	signer, err := biscuitcrypto.NewSigner(root)
	if err != nil {
		return nil, err
	}

	symbols := baseSymbols.Clone()
	if !symbols.IsDisjoint(authority.symbols) {
		return nil, ErrSymbolTableOverlap
	}
	symbols.Extend(authority.symbols)

	publicKeys := datalog.NewPublicKeyTable()
	publicKeys.Extend(authority.publicKeys)

	alg := signer.Algorithm()
	nextPublicKey, nextPrivateKey, err := biscuitcrypto.GenerateKey(alg, options.rng)
	if err != nil {
		return nil, err
	}

	protoAuthority, err := tokenBlockToProtoBlock(authority)
	if err != nil {
		return nil, err
	}
	marshalledAuthority, err := proto.Marshal(protoAuthority)
	if err != nil {
		return nil, err
	}

	nextKey := &pb.PublicKey{
		Algorithm: &alg,
		Key:       nextPublicKey,
	}
	signedBlock := &pb.SignedBlock{
		Block:   marshalledAuthority,
		NextKey: nextKey,
	}
	if alg != pb.PublicKey_Ed25519 || authority.version >= v33SchemaVersion {
		signedBlock.Version = proto.Uint32(signatureVersionV1)
	}

	toSign, err := blockSignaturePayload(signedBlock, nil)
	if err != nil {
		return nil, err
	}
	signature, err := signer.Sign(toSign)
	if err != nil {
		return nil, err
	}
	signedBlock.Signature = signature

	proof := &pb.Proof{
		Content: &pb.Proof_NextSecret{
			NextSecret: nextPrivateKey,
		},
	}

	container := &pb.Biscuit{
		RootKeyId: options.rootKeyID,
		Authority: signedBlock,
		Proof:     proof,
	}

	return &Biscuit{
		authority:  authority,
		symbols:    symbols,
		publicKeys: publicKeys,
		container:  container,
	}, nil
}

func New(rng io.Reader, root ed25519.PrivateKey, baseSymbols *datalog.SymbolTable, authority *Block) (*Biscuit, error) {
	var opts []biscuitOption
	if rng != nil {
		opts = []biscuitOption{WithRNG(rng)}
	}
	return newBiscuit(root, baseSymbols, authority, opts...)
}

func (b *Biscuit) CreateBlock() BlockBuilder {
	return newBlockBuilderWithKeys(b.symbols.Clone(), b.publicKeys.Clone())
}

func (b *Biscuit) Append(rng io.Reader, block *Block) (*Biscuit, error) {
	return b.appendBlock(rng, block, nil, nil)
}

func (b *Biscuit) appendBlock(rng io.Reader, block *Block, rawPayload []byte, extSig *pb.ExternalSignature) (*Biscuit, error) {
	if b == nil || b.container == nil {
		return nil, errors.New("biscuit: append failed, token is sealed")
	}
	if block == nil || block.symbols == nil {
		return nil, errors.New("biscuit: append failed, nil block")
	}
	if extSig == nil && block.thirdParty {
		return nil, errors.New("biscuit: cannot append third-party block with Append; use SignRequest and AppendThirdPartyBlock")
	}

	nextSecret := b.container.Proof.GetNextSecret()
	if nextSecret == nil {
		return nil, errors.New("biscuit: append failed, token is sealed")
	}

	lastBlock := b.lastSignedBlock()
	alg := lastBlock.GetNextKey().GetAlgorithm()
	signer, err := biscuitcrypto.NewSignerFromPB(alg, nextSecret)
	if err != nil {
		return nil, err
	}

	if extSig == nil {
		if !b.symbols.IsDisjoint(block.symbols) {
			return nil, ErrSymbolTableOverlap
		}
		if !b.publicKeys.IsDisjoint(block.publicKeys) {
			return nil, ErrPublicKeyTableOverlap
		}
	}

	// Clone biscuit fields and append the new block.
	authority := new(Block)
	*authority = *b.authority

	blocks := make([]*Block, len(b.blocks)+1)
	for i, oldBlock := range b.blocks {
		blocks[i] = new(Block)
		*blocks[i] = *oldBlock
	}
	blocks[len(b.blocks)] = block

	symbols := b.symbols.Clone()
	if extSig == nil {
		symbols.Extend(block.symbols)
	}

	publicKeys := b.publicKeys.Clone()
	if publicKeys == nil {
		publicKeys = datalog.NewPublicKeyTable()
	}
	if extSig == nil {
		publicKeys.Extend(block.publicKeys)
	}

	if rng == nil {
		rng = rand.Reader
	}
	nextPublicKey, nextPrivateKey, err := biscuitcrypto.GenerateKey(alg, rng)
	if err != nil {
		return nil, err
	}

	marshalledBlock := rawPayload
	if marshalledBlock == nil {
		protoBlock, err := tokenBlockToProtoBlock(block)
		if err != nil {
			return nil, err
		}
		marshalledBlock, err = proto.Marshal(protoBlock)
		if err != nil {
			return nil, err
		}
	}

	nextKey := &pb.PublicKey{
		Algorithm: &alg,
		Key:       nextPublicKey,
	}
	signedBlock := &pb.SignedBlock{
		Block:             marshalledBlock,
		NextKey:           nextKey,
		ExternalSignature: extSig,
	}
	if extSig != nil || alg != pb.PublicKey_Ed25519 || block.version >= v33SchemaVersion || b.hasSignatureVersionV1() {
		signedBlock.Version = proto.Uint32(signatureVersionV1)
	}

	toSign, err := blockSignaturePayload(signedBlock, lastBlock)
	if err != nil {
		return nil, err
	}
	signature, err := signer.Sign(toSign)
	if err != nil {
		return nil, err
	}
	signedBlock.Signature = signature

	proof := &pb.Proof{
		Content: &pb.Proof_NextSecret{
			NextSecret: nextPrivateKey,
		},
	}

	container := &pb.Biscuit{
		RootKeyId: b.container.RootKeyId,
		Authority: b.container.Authority,
		Blocks:    append(slices.Clone(b.container.Blocks), signedBlock),
		Proof:     proof,
	}

	return &Biscuit{
		authority:  authority,
		blocks:     blocks,
		symbols:    symbols,
		publicKeys: publicKeys,
		container:  container,
	}, nil
}

const v33SchemaVersion uint32 = 6

func (b *Biscuit) hasSignatureVersionV1() bool {
	if b.container.Authority.GetVersion() >= signatureVersionV1 {
		return true
	}
	for _, blk := range b.container.Blocks {
		if blk.GetVersion() >= signatureVersionV1 {
			return true
		}
	}
	return false
}

func (b *Biscuit) lastSignedBlock() *pb.SignedBlock {
	if len(b.container.Blocks) == 0 {
		return b.container.Authority
	}
	return b.container.Blocks[len(b.container.Blocks)-1]
}

func (b *Biscuit) Seal(rng io.Reader) (*Biscuit, error) {
	if b == nil || b.container == nil {
		return nil, errors.New("biscuit: token is already sealed")
	}

	nextSecret := b.container.Proof.GetNextSecret()
	if nextSecret == nil {
		return nil, errors.New("biscuit: token is already sealed")
	}

	lastBlock := b.lastSignedBlock()
	alg := lastBlock.GetNextKey().GetAlgorithm()
	signer, err := biscuitcrypto.NewSignerFromPB(alg, nextSecret)
	if err != nil {
		return nil, err
	}

	authority := new(Block)
	*authority = *b.authority

	blocks := make([]*Block, len(b.blocks))
	for i, oldBlock := range b.blocks {
		blocks[i] = new(Block)
		*blocks[i] = *oldBlock
	}

	signature, err := signer.Sign(sealSignaturePayload(lastBlock))
	if err != nil {
		return nil, err
	}

	proof := &pb.Proof{
		Content: &pb.Proof_FinalSignature{
			FinalSignature: signature,
		},
	}

	container := &pb.Biscuit{
		RootKeyId: b.container.RootKeyId,
		Authority: b.container.Authority,
		Blocks:    slices.Clone(b.container.Blocks),
		Proof:     proof,
	}

	return &Biscuit{
		authority:  authority,
		blocks:     blocks,
		symbols:    b.symbols.Clone(),
		publicKeys: b.publicKeys.Clone(),
		container:  container,
	}, nil
}

func (b *Biscuit) Lookup(factName string) []string {
	symbols := b.symbols.Clone()
	datalogFactName := symbols.Sym(factName)

	if b.authority.facts == nil {
		return nil
	}

	for _, f := range *b.authority.facts {
		if f.Name != datalogFactName {
			continue
		}

		terms := make([]string, len(f.Terms))
		for i, term := range f.Terms {
			switch t := term.(type) {
			case datalog.String:
				terms[i] = symbols.Str(t)
			case datalog.Variable:
				terms[i] = symbols.Var(t)
			default:
				terms[i] = t.String()
			}
		}

		return terms
	}

	return nil
}

type (
	// A PublickKeyByIDProjection inspects an optional ID for a public key and returns the
	// corresponding public key, if any. If it doesn't recognize the ID or can't find the public
	// key, or no ID is supplied and there is no default public key available, it should return an
	// error satisfying errors.Is(err, ErrNoPublicKeyAvailable).
	PublickKeyByIDProjection func(*uint32) (ed25519.PublicKey, error)
)

// WithSingularRootPublicKey supplies one public key to use as the root key with which to verify the
// signatures on a biscuit's blocks.
func WithSingularRootPublicKey(key ed25519.PublicKey) PublickKeyByIDProjection {
	return func(*uint32) (ed25519.PublicKey, error) {
		return key, nil
	}
}

// WithRootPublicKeys supplies a mapping to public keys from their corresponding IDs, used to select
// which public key to use to verify the signatures on a biscuit's blocks based on the key ID
// embedded within the biscuit when it was created. If the biscuit has no key ID available, this
// function selects the optional default key instead. If no public key is available—whether for the
// biscuit's embedded key ID or a default key when no such ID is present—it returns
// [ErrNoPublicKeyAvailable].
func WithRootPublicKeys(keysByID map[uint32]ed25519.PublicKey, defaultKey *ed25519.PublicKey) PublickKeyByIDProjection {
	return func(id *uint32) (ed25519.PublicKey, error) {
		if id == nil {
			if defaultKey != nil {
				return *defaultKey, nil
			}
		} else if key, ok := keysByID[*id]; ok {
			return key, nil
		}
		return nil, ErrNoPublicKeyAvailable
	}
}

func (b *Biscuit) authorizerWithVerifier(currentVerifier biscuitcrypto.Verifier, opts ...AuthorizerOption) (Authorizer, error) {
	if b == nil || b.container == nil || b.container.Authority == nil {
		return nil, errors.New("biscuit: missing authority block")
	}

	authBlock := b.container.Authority
	if authBlock.ExternalSignature != nil {
		return nil, errors.New("biscuit: authority block cannot have an external signature")
	}
	toVerify, err := blockSignaturePayload(authBlock, nil)
	if err != nil {
		return nil, err
	}
	if err := currentVerifier.Verify(toVerify, authBlock.Signature); err != nil {
		return nil, ErrInvalidSignature
	}

	currentAlg := authBlock.GetNextKey().GetAlgorithm()
	currentVerifier, err = biscuitcrypto.NewVerifierFromPB(currentAlg, authBlock.GetNextKey().GetKey())
	if err != nil {
		return nil, err
	}

	prev := authBlock
	for i, block := range b.container.Blocks {
		if block.ExternalSignature != nil && i < len(b.blocks) && b.blocks[i].version < minThirdPartyBlockVersion {
			return nil, fmt.Errorf("biscuit: third-party blocks require block version >= %d, got %d", minThirdPartyBlockVersion, b.blocks[i].version)
		}
		if err := verifyExternalSignature(block, prev.Signature); err != nil {
			return nil, err
		}

		toVerify, err := blockSignaturePayload(block, prev)
		if err != nil {
			return nil, err
		}
		if err := currentVerifier.Verify(toVerify, block.Signature); err != nil {
			return nil, ErrInvalidSignature
		}

		currentAlg = block.GetNextKey().GetAlgorithm()
		currentVerifier, err = biscuitcrypto.NewVerifierFromPB(currentAlg, block.GetNextKey().GetKey())
		if err != nil {
			return nil, err
		}
		prev = block
	}

	switch {
	case b.container.Proof.GetNextSecret() != nil:
		nextSigner, err := biscuitcrypto.NewSignerFromPB(currentAlg, b.container.Proof.GetNextSecret())
		if err != nil {
			return nil, err
		}
		if err := currentVerifier.Matches(nextSigner); err != nil {
			return nil, errors.New("biscuit: invalid last signature")
		}
	case b.container.Proof.GetFinalSignature() != nil:
		lastBlock := b.lastSignedBlock()
		if err := currentVerifier.Verify(sealSignaturePayload(lastBlock), b.container.Proof.GetFinalSignature()); err != nil {
			return nil, errors.New("biscuit: invalid last signature")
		}
	default:
		return nil, errors.New("biscuit: cannot find proof")
	}

	return NewVerifier(b, opts...)
}

// AuthorizerFor selects from the supplied source a root public key to use to verify the signatures
// on the biscuit's blocks, returning an error satisfying errors.Is(err, ErrNoPublicKeyAvailable) if
// no such public key is available. If the signatures are valid, it creates an [Authorizer], which
// can then test the authorization policies and accept or refuse the request.
func (b *Biscuit) AuthorizerFor(keySource PublickKeyByIDProjection, opts ...AuthorizerOption) (Authorizer, error) {
	if b == nil || b.container == nil {
		return nil, errors.New("biscuit: missing authority block")
	}
	if keySource == nil {
		return nil, errors.New("root public key source must not be nil")
	}
	rootPublicKey, err := keySource(b.RootKeyID())
	if err != nil {
		return nil, fmt.Errorf("choosing root public key: %w", err)
	}
	if len(rootPublicKey) == 0 {
		return nil, ErrNoPublicKeyAvailable
	}
	return b.Authorizer(rootPublicKey, opts...)
}

// Authorizer checks the signature using an Ed25519 root public key and creates an [Authorizer].
func (b *Biscuit) Authorizer(root ed25519.PublicKey, opts ...AuthorizerOption) (Authorizer, error) {
	if len(root) != ed25519.PublicKeySize {
		return nil, ErrInvalidKeySize
	}
	return b.AuthorizerFrom(root, opts...)
}

// AuthorizerFrom checks the signature using any supported root public key
// (ed25519.PublicKey, P-256 *ecdsa.PublicKey, or PublicKey) and creates an [Authorizer].
func (b *Biscuit) AuthorizerFrom(root crypto.PublicKey, opts ...AuthorizerOption) (Authorizer, error) {
	verifier, err := verifierFromPublicKey(root)
	if err != nil {
		return nil, err
	}
	return b.authorizerWithVerifier(verifier, opts...)
}

func (b *Biscuit) Checks() [][]datalog.Check {
	result := make([][]datalog.Check, 0, len(b.blocks)+1)
	result = append(result, b.authority.checks)
	for _, block := range b.blocks {
		result = append(result, block.checks)
	}
	return result
}

func (b *Biscuit) GetContext() string {
	if b == nil || b.authority == nil {
		return ""
	}
	return b.authority.context
}

func (b *Biscuit) Serialize() ([]byte, error) {
	return proto.Marshal(b.container)
}

var ErrFactNotFound = errors.New("biscuit: fact not found")

// GetBlockID returns the first block index containing a fact
// starting from the authority block and then each block in the order they were added.
// ErrFactNotFound is returned when no block contains the fact.
func (b *Biscuit) GetBlockID(fact Fact) (int, error) {
	// don't store symbols from searched fact in the verifier table
	symbols := b.symbols.Clone()
	datalogFact := fact.Predicate.convert(symbols)

	for _, f := range *b.authority.facts {
		if f.Equal(datalogFact) {
			return 0, nil
		}
	}

	for i, blk := range b.blocks {
		var blkFact datalog.Predicate
		if blk.externalSignature != nil {
			blkSyms := blk.symbols.Clone()
			blkFact = fact.Predicate.convert(blkSyms)
		} else {
			blkFact = datalogFact
		}
		for _, f := range *blk.facts {
			if f.Equal(blkFact) {
				return i + 1, nil
			}
		}
	}

	return 0, ErrFactNotFound
}

func (b *Biscuit) BlockCount() int {
	return len(b.container.Blocks)
}

func (b *Biscuit) RootKeyID() *uint32 {
	return b.container.RootKeyId
}

func (b *Biscuit) String() string {
	blocks := make([]string, len(b.blocks))
	for i, block := range b.blocks {
		syms := b.symbols
		if block.externalSignature != nil {
			syms = block.symbols
		}
		blocks[i] = block.String(syms)
	}

	return fmt.Sprintf(`
Biscuit {
	symbols: %+q
	authority: %s
	blocks: %v
}`,
		*b.symbols,
		b.authority.String(b.symbols),
		blocks,
	)
}

func (b *Biscuit) Code() []string {
	blocks := make([]string, len(b.blocks))
	for i, block := range b.blocks {
		syms := b.symbols
		pks := b.publicKeys
		if block.externalSignature != nil {
			syms = block.symbols
			pks = block.publicKeys
		}
		blocks[i] = block.codeWithKeys(syms, pks)
	}
	return blocks
}

func (b *Biscuit) generateWorld(symbols *datalog.SymbolTable) (*datalog.World, error) {
	world := datalog.NewWorld()

	for _, fact := range *b.authority.facts {
		world.AddFact(fact)
	}

	for _, rule := range b.authority.rules {
		world.AddRule(rule)
	}

	for _, block := range b.blocks {
		for _, fact := range *block.facts {
			world.AddFact(fact)
		}

		for _, rule := range block.rules {
			world.AddRule(rule)
		}
	}

	if err := world.Run(symbols); err != nil {
		return nil, err
	}

	return world, nil
}

// RevocationIds returns the revocation identifier(s) for each block in the
// token. Per SPECIFICATIONS.md, all block signatures are returned first in
// block order, followed by the malleated (r, n - s) form of any ECDSA P-256
// block signature in block order.
func (b *Biscuit) RevocationIds() [][]byte {
	if b == nil || b.container == nil || b.container.Authority == nil {
		return nil
	}
	result := make([][]byte, 0, len(b.container.Blocks)+1)
	result = append(result, slices.Clone(b.container.Authority.Signature))
	for _, block := range b.container.Blocks {
		result = append(result, slices.Clone(block.Signature))
	}

	if alt, ok := malleatedP256Signature(b.container.Authority.Signature); ok {
		result = append(result, alt)
	}
	prevAlg := b.container.Authority.GetNextKey().GetAlgorithm()
	for _, block := range b.container.Blocks {
		if prevAlg == pb.PublicKey_SECP256R1 {
			if alt, ok := malleatedP256Signature(block.Signature); ok {
				result = append(result, alt)
			}
		}
		prevAlg = block.GetNextKey().GetAlgorithm()
	}
	return result
}

var ed25519SmallOrderY = biscuitcrypto.Ed25519SmallOrderY

func verifyEd25519(publicKey ed25519.PublicKey, payload, signature []byte) bool {
	return biscuitcrypto.VerifyEd25519(publicKey, payload, signature)
}
