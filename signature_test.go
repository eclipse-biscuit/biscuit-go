// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

func TestBlockSignaturePayload(t *testing.T) {
	edAlg := pb.PublicKey_Ed25519
	prev := &pb.SignedBlock{Signature: []byte("prev-sig")}

	tests := []struct {
		name    string
		block   *pb.SignedBlock
		prev    *pb.SignedBlock
		wantErr bool
	}{
		{
			name: "v0 authority",
			block: &pb.SignedBlock{
				Block:   []byte("payload"),
				NextKey: &pb.PublicKey{Algorithm: &edAlg, Key: []byte("nextkey")},
			},
		},
		{
			name: "v1 authority",
			block: &pb.SignedBlock{
				Block:   []byte("payload"),
				NextKey: &pb.PublicKey{Algorithm: &edAlg, Key: []byte("nextkey")},
				Version: proto.Uint32(signatureVersionV1),
			},
		},
		{
			name: "v1 with prev and external sig",
			block: &pb.SignedBlock{
				Block:             []byte("payload"),
				NextKey:           &pb.PublicKey{Algorithm: &edAlg, Key: []byte("nextkey")},
				ExternalSignature: &pb.ExternalSignature{Signature: []byte("ext")},
				Version:           proto.Uint32(signatureVersionV1),
			},
			prev: prev,
		},
		{
			name: "unsupported version",
			block: &pb.SignedBlock{
				Block:   []byte("payload"),
				NextKey: &pb.PublicKey{Algorithm: &edAlg, Key: []byte("nextkey")},
				Version: proto.Uint32(99),
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := blockSignaturePayload(tc.block, tc.prev)
			if (err != nil) != tc.wantErr {
				t.Fatalf("blockSignaturePayload() err = %v, wantErr %v", err, tc.wantErr)
			}
			if !tc.wantErr && len(got) == 0 {
				t.Fatal("blockSignaturePayload() returned empty slice")
			}
		})
	}
}

func TestMalleatedP256Signature(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("hello"))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	alt, ok := malleatedP256Signature(sig)
	if !ok {
		t.Fatal("malleatedP256Signature returned false for valid signature")
	}
	if bytes.Equal(sig, alt) {
		t.Fatal("malleated signature equals original")
	}
	if !ecdsa.VerifyASN1(&priv.PublicKey, digest[:], alt) {
		t.Fatal("malleated signature failed verification")
	}
	back, ok := malleatedP256Signature(alt)
	if !ok || !bytes.Equal(back, sig) {
		t.Fatal("double malleation did not return original signature")
	}

	if _, ok := malleatedP256Signature([]byte("not-der")); ok {
		t.Fatal("accepted invalid DER bytes")
	}
}

func TestParsePublicKeyAndPublicKeyFrom(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	edPK, err := PublicKeyFrom(edPub)
	if err != nil {
		t.Fatalf("PublicKeyFrom(ed25519): %v", err)
	}
	p256PK, err := PublicKeyFrom(&p256Priv.PublicKey)
	if err != nil {
		t.Fatalf("PublicKeyFrom(p256): %v", err)
	}

	tests := []struct {
		name    string
		input   string
		want    PublicKey
		wantErr bool
	}{
		{name: "ed25519 roundtrip", input: edPK.String(), want: edPK},
		{name: "secp256r1 roundtrip", input: p256PK.String(), want: p256PK},
		{name: "missing slash", input: "ed25519", wantErr: true},
		{name: "unknown algorithm", input: "rsa/" + hex.EncodeToString(edPub), wantErr: true},
		{name: "bad hex", input: "ed25519/zzzz", wantErr: true},
		{name: "short ed25519", input: "ed25519/0011", wantErr: true},
		{name: "bad secp256r1 point", input: "secp256r1/0011", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePublicKey(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ParsePublicKey(%q) err = %v, wantErr %v", tc.input, err, tc.wantErr)
			}
			if !tc.wantErr && !got.Equal(tc.want) {
				t.Fatalf("ParsePublicKey(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestSecp256r1TokenLifecycleAndRevocationIds(t *testing.T) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	builder := NewBuilderWithSigner(rootKey)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "right", IDs: []Term{String("file1"), String("read")}}}); err != nil {
		t.Fatal(err)
	}
	tok, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	bb := tok.CreateBlock()
	if err := bb.AddCheck(Check{
		Kind: CheckKindOne,
		Queries: []Rule{{
			Body: []Predicate{{Name: "right", IDs: []Term{String("file1"), String("read")}}},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	tok, err = tok.Append(rand.Reader, bb.Build())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	// RevocationIds returns all original signatures first in block order,
	// followed by the malleated (r, n - s) ECDSA forms in block order.
	revIDs := tok.RevocationIds()
	if len(revIDs) != 4 {
		t.Fatalf("len(RevocationIds) = %d, want 4", len(revIDs))
	}
	sig0 := tok.container.Authority.Signature
	sig1 := tok.container.Blocks[0].Signature
	alt0, ok0 := malleatedP256Signature(sig0)
	alt1, ok1 := malleatedP256Signature(sig1)
	if !ok0 || !ok1 {
		t.Fatal("expected valid malleated P-256 signatures")
	}
	wantIDs := [][]byte{sig0, sig1, alt0, alt1}
	for i, want := range wantIDs {
		if !bytes.Equal(revIDs[i], want) {
			t.Fatalf("RevocationIds()[%d] = %x, want %x", i, revIDs[i], want)
		}
	}

	sealed, err := tok.Seal(rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	raw, err := sealed.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	parsed, err := Unmarshal(raw)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	auth, err := parsed.AuthorizerFrom(&rootKey.PublicKey)
	if err != nil {
		t.Fatalf("AuthorizerFrom: %v", err)
	}
	auth.AddPolicy(DefaultAllowPolicy)
	if err := auth.Authorize(); err != nil {
		t.Fatalf("Authorize: %v", err)
	}

	// AuthorizerFrom also accepts a parsed biscuit.PublicKey directly.
	rootPK, err := PublicKeyFrom(&rootKey.PublicKey)
	if err != nil {
		t.Fatalf("PublicKeyFrom: %v", err)
	}
	authFromPK, err := parsed.AuthorizerFrom(rootPK)
	if err != nil {
		t.Fatalf("AuthorizerFrom(biscuit.PublicKey): %v", err)
	}
	authFromPK.AddPolicy(DefaultAllowPolicy)
	if err := authFromPK.Authorize(); err != nil {
		t.Fatalf("Authorize(biscuit.PublicKey): %v", err)
	}

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.AuthorizerFrom(&otherKey.PublicKey); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("AuthorizerFrom(wrong key) err = %v, want %v", err, ErrInvalidSignature)
	}
}

func TestPublicKeyFromValidation(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		pub       crypto.PublicKey
		wantErrIs error
	}{
		{name: "nil interface", pub: nil, wantErrIs: ErrUnsupportedAlgorithm},
		{name: "short ed25519", pub: ed25519.PublicKey{1, 2, 3}, wantErrIs: ErrInvalidKeySize},
		{name: "nil ecdsa pointer", pub: (*ecdsa.PublicKey)(nil), wantErrIs: ErrInvalidKeySize},
		{name: "p384 unsupported", pub: &p384.PublicKey, wantErrIs: ErrUnsupportedAlgorithm},
		{name: "nil coordinates", pub: &ecdsa.PublicKey{Curve: elliptic.P256()}, wantErrIs: ErrInvalidKeySize},
		{name: "infinity point", pub: &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(0), Y: big.NewInt(0)}, wantErrIs: ErrInvalidKeySize},
		{name: "off-curve point", pub: &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, wantErrIs: ErrInvalidKeySize},
		{name: "nil PublicKey pointer", pub: (*PublicKey)(nil), wantErrIs: ErrInvalidKeySize},
		{name: "short biscuit.PublicKey", pub: PublicKey{Algorithm: pb.PublicKey_Ed25519, Key: []byte{1, 2}}, wantErrIs: ErrInvalidKeySize},
		{name: "bad P-256 biscuit.PublicKey", pub: PublicKey{Algorithm: pb.PublicKey_SECP256R1, Key: []byte{0x02, 0x01}}, wantErrIs: ErrInvalidKeySize},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := PublicKeyFrom(tc.pub); !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("PublicKeyFrom() err = %v, want errors.Is %v", err, tc.wantErrIs)
			}
		})
	}

	// Valid biscuit.PublicKey value and pointer round-trip cleanly.
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPK, err := PublicKeyFrom(edPub)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []crypto.PublicKey{edPK, &edPK} {
		got, err := PublicKeyFrom(candidate)
		if err != nil || !got.Equal(edPK) {
			t.Fatalf("PublicKeyFrom(%T) = (%v, %v), want (%v, nil)", candidate, got, err, edPK)
		}
	}
}

func TestFromDatalogScopeOutOfRange(t *testing.T) {
	tbl := datalog.NewPublicKeyTable()
	tbl.Insert(datalog.PublicKey{Algorithm: pb.PublicKey_Ed25519, Key: make([]byte, ed25519.PublicKeySize)})

	if _, err := fromDatalogScope(tbl, datalog.Scope{
		Type:                datalog.ScopePublicKey,
		PublicKeyTableIndex: 1 << 63,
	}); err == nil {
		t.Fatal("fromDatalogScope accepted high-bit out-of-range index")
	}
}

func TestAuthorityExternalSignatureRejected(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := NewBuilder(priv).Build()
	if err != nil {
		t.Fatal(err)
	}
	edAlg := pb.PublicKey_Ed25519
	tok.container.Authority.ExternalSignature = &pb.ExternalSignature{
		Signature: make([]byte, ed25519.SignatureSize),
		PublicKey: &pb.PublicKey{Algorithm: &edAlg, Key: pub},
	}

	if _, err := tok.Authorizer(pub); err == nil {
		t.Fatal("Authorizer accepted authority block with ExternalSignature")
	}
	raw, err := tok.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unmarshal(raw); err == nil {
		t.Fatal("Unmarshal accepted authority block with ExternalSignature")
	}
}

func TestPublicKeyTableOverlapRejected(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := PublicKeyFrom(pub)
	if err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(priv)
	b.AddAuthorityScope(TrustingPublicKey(pk))
	tok, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}

	// Manually craft a block that re-declares the same public key.
	dupBlock := NewBlockBuilder(defaultSymbolTable).(*blockBuilder)
	dupBlock.AddScope(TrustingPublicKey(pk))
	if _, err := tok.Append(rand.Reader, dupBlock.Build()); !errors.Is(err, ErrPublicKeyTableOverlap) {
		t.Fatalf("Append overlapping public key err = %v, want %v", err, ErrPublicKeyTableOverlap)
	}

	// Duplicate public key inside a single serialized block must fail Unmarshal.
	edAlg := pb.PublicKey_Ed25519
	pbBlk := &pb.Block{
		Version: proto.Uint32(MinSchemaVersion),
		PublicKeys: []*pb.PublicKey{
			{Algorithm: &edAlg, Key: pub},
			{Algorithm: &edAlg, Key: pub},
		},
	}
	if _, err := protoBlockToTokenBlock(pbBlk); !errors.Is(err, ErrPublicKeyTableOverlap) {
		t.Fatalf("protoBlockToTokenBlock duplicate key err = %v, want %v", err, ErrPublicKeyTableOverlap)
	}
}

func TestScopeBuilderAndAuthorizerMethods(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(priv)
	b.AddAuthorityScope(TrustingAuthority())
	if err := b.AddAuthorityFact(Fact{Predicate{Name: "a", IDs: []Term{Integer(1)}}}); err != nil {
		t.Fatal(err)
	}
	tok, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}

	bb := tok.CreateBlock()
	bb.AddScope(TrustingPrevious())
	if err := bb.AddFact(Fact{Predicate{Name: "b", IDs: []Term{Integer(2)}}}); err != nil {
		t.Fatal(err)
	}
	if err := bb.AddCheck(Check{
		Kind: CheckKindOne,
		Queries: []Rule{{
			Body: []Predicate{
				{Name: "a", IDs: []Term{Integer(1)}},
				{Name: "b", IDs: []Term{Integer(2)}},
			},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	tok, err = tok.Append(rand.Reader, bb.Build())
	if err != nil {
		t.Fatal(err)
	}

	auth, err := tok.Authorizer(pub)
	if err != nil {
		t.Fatal(err)
	}
	auth.AddScope(TrustingAuthority())
	auth.AddRule(Rule{
		Head: Predicate{Name: "derived", IDs: []Term{Variable("x")}},
		Body: []Predicate{{Name: "a", IDs: []Term{Variable("x")}}},
	})
	auth.AddPolicy(Policy{
		Kind: PolicyKindAllow,
		Queries: []Rule{{
			Body: []Predicate{{Name: "derived", IDs: []Term{Integer(1)}}},
		}},
	})

	// PrintWorld must not mutate authorizer symbols or publicKeys.
	a := auth.(*authorizer)
	symsBefore := slices.Clone(*a.symbols)
	pksBefore := slices.Clone(*a.publicKeys)
	if world := auth.PrintWorld(); world == "" {
		t.Fatal("PrintWorld returned empty string")
	}
	if !slices.Equal(symsBefore, *a.symbols) {
		t.Fatalf("PrintWorld mutated symbols: got %v, want %v", *a.symbols, symsBefore)
	}
	if !slices.EqualFunc(pksBefore, *a.publicKeys, datalog.PublicKey.Equal) {
		t.Fatalf("PrintWorld mutated publicKeys: got %v, want %v", *a.publicKeys, pksBefore)
	}

	if err := auth.Authorize(); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
}

func TestRevocationIdsMixedAlgorithms(t *testing.T) {
	// Simulate an Ed25519-signed authority block whose NextKey is P-256, followed
	// by a P-256-signed block 1 (same shape as test036_secp256r1.bc).
	edSig := make([]byte, ed25519.SignatureSize)
	for i := range edSig {
		edSig[i] = byte(i + 1)
	}
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("block1"))
	p256Sig, err := ecdsa.SignASN1(rand.Reader, p256Priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	alt1, ok := malleatedP256Signature(p256Sig)
	if !ok {
		t.Fatal("malleatedP256Signature failed")
	}

	p256Alg := pb.PublicKey_SECP256R1
	edAlg := pb.PublicKey_Ed25519
	b := &Biscuit{
		container: &pb.Biscuit{
			Authority: &pb.SignedBlock{
				Signature: edSig,
				NextKey:   &pb.PublicKey{Algorithm: &p256Alg},
			},
			Blocks: []*pb.SignedBlock{
				{
					Signature: p256Sig,
					NextKey:   &pb.PublicKey{Algorithm: &edAlg},
				},
			},
		},
	}

	revIDs := b.RevocationIds()
	want := [][]byte{edSig, p256Sig, alt1}
	if len(revIDs) != len(want) {
		t.Fatalf("len(RevocationIds) = %d, want %d", len(revIDs), len(want))
	}
	for i := range want {
		if !bytes.Equal(revIDs[i], want[i]) {
			t.Fatalf("RevocationIds()[%d] = %x, want %x", i, revIDs[i], want[i])
		}
	}
}

func TestAuthorizerReuseDirtyAndScopesSerialization(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPK, err := PublicKeyFrom(otherPub)
	if err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(priv)
	if err := b.AddAuthorityFact(Fact{Predicate: Predicate{Name: "secret", IDs: []Term{String("yes")}}}); err != nil {
		t.Fatal(err)
	}
	tok, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("run limit cannot be bypassed on reuse and failed run marks dirty", func(t *testing.T) {
		a, err := tok.Authorizer(pub, WithWorldOptions(datalog.WithMaxFacts(1)))
		if err != nil {
			t.Fatal(err)
		}
		a.AddRule(Rule{
			Head: Predicate{Name: "leaked", IDs: []Term{Variable("x")}},
			Body: []Predicate{{Name: "secret", IDs: []Term{Variable("x")}}},
		})
		a.AddPolicy(DefaultAllowPolicy)

		if err := a.Authorize(); !errors.Is(err, datalog.ErrWorldRunLimitMaxFacts) {
			t.Fatalf("1st Authorize() err = %v, want ErrWorldRunLimitMaxFacts", err)
		}
		if err := a.Authorize(); !errors.Is(err, datalog.ErrWorldRunLimitMaxFacts) {
			t.Fatalf("2nd Authorize() err = %v, want ErrWorldRunLimitMaxFacts", err)
		}
		if _, err := a.SerializePolicies(); err == nil {
			t.Fatal("SerializePolicies() succeeded after failed Authorize(), want error")
		}
	})

	t.Run("AddScope after Query does not leak earlier derived facts", func(t *testing.T) {
		a, err := tok.Authorizer(pub)
		if err != nil {
			t.Fatal(err)
		}
		a.AddRule(Rule{
			Head: Predicate{Name: "leaked", IDs: []Term{Variable("x")}},
			Body: []Predicate{{Name: "secret", IDs: []Term{Variable("x")}}},
		})
		a.AddPolicy(Policy{
			Kind: PolicyKindAllow,
			Queries: []Rule{{
				Body: []Predicate{{Name: "leaked", IDs: []Term{String("yes")}}},
			}},
		})

		facts, err := a.Query(Rule{
			Head: Predicate{Name: "leaked", IDs: []Term{Variable("x")}},
			Body: []Predicate{{Name: "leaked", IDs: []Term{Variable("x")}}},
		})
		if err != nil || len(facts) != 1 {
			t.Fatalf("Query() = (%v, %v), want 1 fact", facts, err)
		}

		// Restrict authorizer to only trust otherPK (not authority).
		a.AddScope(TrustingPublicKey(otherPK))
		if err := a.Authorize(); !errors.Is(err, ErrNoMatchingPolicy) {
			t.Fatalf("Authorize() after AddScope err = %v, want ErrNoMatchingPolicy", err)
		}
	})

	t.Run("SerializePolicies rejects scopes and public key scopes", func(t *testing.T) {
		cases := []struct {
			name  string
			setup func(a Authorizer)
		}{
			{
				name: "authorizer scope",
				setup: func(a Authorizer) {
					a.AddScope(TrustingPublicKey(otherPK))
				},
			},
			{
				name: "check public key scope",
				setup: func(a Authorizer) {
					a.AddCheck(Check{Queries: []Rule{{
						Body:   []Predicate{{Name: "secret", IDs: []Term{String("yes")}}},
						Scopes: []Scope{TrustingPublicKey(otherPK)},
					}}})
				},
			},
			{
				name: "policy public key scope",
				setup: func(a Authorizer) {
					a.AddPolicy(Policy{
						Kind: PolicyKindAllow,
						Queries: []Rule{{
							Body:   []Predicate{{Name: "secret", IDs: []Term{String("yes")}}},
							Scopes: []Scope{TrustingPublicKey(otherPK)},
						}},
					})
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				a, err := NewVerifier(nil)
				if err != nil {
					t.Fatal(err)
				}
				tc.setup(a)
				if _, err := a.SerializePolicies(); err == nil {
					t.Fatalf("SerializePolicies() succeeded for %s, want error", tc.name)
				}
			})
		}
	})
}

func TestProtoBlockValidationAndSetDedup(t *testing.T) {
	v3 := uint32(3)
	v5 := uint32(5)
	authScope := pb.Scope_Authority
	checkAll := pb.Check_All
	checkReject := pb.Check_Reject

	tests := []struct {
		name    string
		block   *pb.Block
		wantErr error
	}{
		{
			name:    "default symbol overlap",
			block:   &pb.Block{Version: &v3, Symbols: []string{"read"}},
			wantErr: ErrSymbolTableOverlap,
		},
		{
			name: "v3 block rejects scopes",
			block: &pb.Block{
				Version: &v3,
				Scope:   []*pb.Scope{{Content: &pb.Scope_ScopeType_{ScopeType: authScope}}},
			},
		},
		{
			name: "v3 block rejects explicit check kind",
			block: &pb.Block{
				Version: &v3,
				Checks:  []*pb.Check{{Kind: &checkAll}},
			},
		},
		{
			name: "v5 block rejects reject if",
			block: &pb.Block{
				Version: &v5,
				Checks:  []*pb.Check{{Kind: &checkReject}},
			},
		},
		{
			name: "v3 block rejects v3.1 bitwise op",
			block: &pb.Block{
				Version: &v3,
				Checks: []*pb.Check{{
					Queries: []*pb.Rule{{
						Head: &pb.Predicate{Name: proto.Uint64(0)},
						Expressions: []*pb.Expression{{
							Ops: []*pb.Op{{
								Content: &pb.Op_Binary{Binary: &pb.OpBinary{Kind: pb.OpBinary_BitwiseAnd.Enum()}},
							}},
						}},
					}},
				}},
			},
		},
		{
			name: "v5 block rejects v3.3 null term",
			block: &pb.Block{
				Version: &v5,
				Facts: []*pb.Fact{{
					Predicate: &pb.Predicate{
						Name:  proto.Uint64(0),
						Terms: []*pb.Term{{Content: &pb.Term_Null{Null: &pb.Empty{}}}},
					},
				}},
			},
		},
		{
			name: "v5 block rejects v3.3 typeof op",
			block: &pb.Block{
				Version: &v5,
				Checks: []*pb.Check{{
					Queries: []*pb.Rule{{
						Head: &pb.Predicate{Name: proto.Uint64(0)},
						Expressions: []*pb.Expression{{
							Ops: []*pb.Op{{
								Content: &pb.Op_Unary{Unary: &pb.OpUnary{Kind: pb.OpUnary_TypeOf.Enum()}},
							}},
						}},
					}},
				}},
			},
		},
		{
			name: "v5 block rejects v3.3 closure op",
			block: &pb.Block{
				Version: &v5,
				Checks: []*pb.Check{{
					Queries: []*pb.Rule{{
						Head: &pb.Predicate{Name: proto.Uint64(0)},
						Expressions: []*pb.Expression{{
							Ops: []*pb.Op{{
								Content: &pb.Op_Closure{Closure: &pb.OpClosure{}},
							}},
						}},
					}},
				}},
			},
		},
		{
			name: "v5 block rejects v3.3 ffi op",
			block: &pb.Block{
				Version: &v5,
				Checks: []*pb.Check{{
					Queries: []*pb.Rule{{
						Head: &pb.Predicate{Name: proto.Uint64(0)},
						Expressions: []*pb.Expression{{
							Ops: []*pb.Op{{
								Content: &pb.Op_Unary{Unary: &pb.OpUnary{Kind: pb.OpUnary_Ffi.Enum(), FfiName: proto.Uint64(0)}},
							}},
						}},
					}},
				}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := protoBlockToTokenBlock(tc.block)
			if err == nil {
				t.Fatalf("protoBlockToTokenBlock(%s) succeeded, want error", tc.name)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}

	// Cross-block symbol overlap on Unmarshal.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := NewBuilder(priv).Build()
	if err != nil {
		t.Fatal(err)
	}
	dupBlockRaw, err := proto.Marshal(&pb.Block{Version: &v3, Symbols: []string{"dup"}})
	if err != nil {
		t.Fatal(err)
	}
	// Build a raw two-block container with overlapping symbols.
	b1 := NewBuilder(priv)
	if err := b1.AddAuthorityFact(Fact{Predicate: Predicate{Name: "dup"}}); err != nil {
		t.Fatal(err)
	}
	tokWithDup, err := b1.Build()
	if err != nil {
		t.Fatal(err)
	}
	c := proto.Clone(tokWithDup.container).(*pb.Biscuit)
	edAlg := pb.PublicKey_Ed25519
	c.Blocks = []*pb.SignedBlock{{
		Block:     dupBlockRaw,
		NextKey:   &pb.PublicKey{Algorithm: &edAlg, Key: pub},
		Signature: make([]byte, ed25519.SignatureSize),
	}}
	rawDup, err := proto.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unmarshal(rawDup); !errors.Is(err, ErrSymbolTableOverlap) {
		t.Fatalf("Unmarshal(overlapping symbols) err = %v, want ErrSymbolTableOverlap", err)
	}

	// Out-of-range symbol indices return wrapped ErrUnknownSymbol across facts, rules, and checks.
	unknownCases := []struct {
		name  string
		setup func(b *Block)
	}{
		{
			name: "fact predicate",
			setup: func(b *Block) {
				fs := datalog.FactSet{{Predicate: datalog.Predicate{Name: datalog.String(99999)}}}
				b.facts = &fs
			},
		},
		{
			name: "rule expression value",
			setup: func(b *Block) {
				b.rules = []datalog.Rule{{
					Head:        datalog.Predicate{Name: 0},
					Expressions: []datalog.Expression{{datalog.Value{ID: datalog.String(99999)}}},
				}}
			},
		},
		{
			name: "check body",
			setup: func(b *Block) {
				b.checks = []datalog.Check{{
					Queries: []datalog.Rule{{
						Head: datalog.Predicate{Name: 0},
						Body: []datalog.Predicate{{Name: datalog.String(99999)}},
					}},
				}}
			},
		},
	}
	for _, tc := range unknownCases {
		t.Run("unknown symbol in "+tc.name, func(t *testing.T) {
			badTok := *tok
			badAuth := *tok.authority
			tc.setup(&badAuth)
			badTok.authority = &badAuth
			a, err := NewVerifier(&badTok)
			if err != nil {
				t.Fatal(err)
			}
			if err := a.Authorize(); !errors.Is(err, datalog.ErrUnknownSymbol) {
				t.Fatalf("Authorize(unknown symbol in %s) err = %v, want ErrUnknownSymbol", tc.name, err)
			}
		})
	}

	// Term_Set deduplicates on wire decode and Set.convert.
	one := int64(1)
	pbSet := &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{
		{Content: &pb.Term_Integer{Integer: one}},
		{Content: &pb.Term_Integer{Integer: one}},
	}}}}
	gotID, err := protoIDToTokenIDV2(pbSet)
	if err != nil {
		t.Fatal(err)
	}
	if set, ok := (*gotID).(datalog.Set); !ok || len(set) != 1 {
		t.Fatalf("protoIDToTokenIDV2(dup set) = %#v, want len 1", *gotID)
	}
	conv := Set{Integer(1), Integer(1)}.convert(&datalog.SymbolTable{})
	if set, ok := conv.(datalog.Set); !ok || len(set) != 1 {
		t.Fatalf("Set.convert(dup) = %#v, want len 1", conv)
	}
}

func TestNilBiscuitAndBlockGuards(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var nilB *Biscuit
	if _, err := nilB.Authorizer(pub); err == nil {
		t.Fatal("nil.Authorizer() succeeded, want error")
	}
	if _, err := nilB.AuthorizerFrom(pub); err == nil {
		t.Fatal("nil.AuthorizerFrom() succeeded, want error")
	}
	if _, err := nilB.AuthorizerFor(WithSingularRootPublicKey(pub)); err == nil {
		t.Fatal("nil.AuthorizerFor() succeeded, want error")
	}
	if _, err := nilB.Append(rand.Reader, nil); err == nil {
		t.Fatal("nil.Append() succeeded, want error")
	}
	if _, err := nilB.Seal(rand.Reader); err == nil {
		t.Fatal("nil.Seal() succeeded, want error")
	}
	if got := nilB.RevocationIds(); got != nil {
		t.Fatalf("nil.RevocationIds() = %v, want nil", got)
	}

	tok, err := NewBuilder(priv).Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tok.Append(rand.Reader, nil); err == nil {
		t.Fatal("tok.Append(nil) succeeded, want error")
	}
}

type opaqueTestSigner struct {
	inner crypto.Signer
}

func (o opaqueTestSigner) Public() crypto.PublicKey { return o.inner.Public() }
func (o opaqueTestSigner) Sign(rng io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return o.inner.Sign(rng, digest, opts)
}

func TestQueryScopesSigV1V0P256AndBlockPrinting(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPK, err := PublicKeyFrom(otherPub)
	if err != nil {
		t.Fatal(err)
	}

	// R1: Authorizer.Query defaults to authority + authorizer origins even when AddScope is set.
	b := NewBuilder(priv)
	if err := b.AddAuthorityFact(Fact{Predicate: Predicate{Name: "secret", IDs: []Term{String("yes")}}}); err != nil {
		t.Fatal(err)
	}
	tok, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	a, err := tok.Authorizer(pub)
	if err != nil {
		t.Fatal(err)
	}
	a.AddScope(TrustingPublicKey(otherPK))
	facts, err := a.Query(Rule{
		Head: Predicate{Name: "secret", IDs: []Term{Variable("x")}},
		Body: []Predicate{{Name: "secret", IDs: []Term{Variable("x")}}},
	})
	if err != nil || len(facts) != 1 {
		t.Fatalf("Query() after AddScope = (%v, %v), want 1 authority fact", facts, err)
	}
	// Explicit rule scope on Query still restricts origins.
	factsScoped, err := a.Query(Rule{
		Head:   Predicate{Name: "secret", IDs: []Term{Variable("x")}},
		Body:   []Predicate{{Name: "secret", IDs: []Term{Variable("x")}}},
		Scopes: []Scope{TrustingPublicKey(otherPK)},
	})
	if err != nil || len(factsScoped) != 0 {
		t.Fatalf("scoped Query() = (%v, %v), want 0 facts", factsScoped, err)
	}

	// N6: Invalid ScopeType(99) rejected across AddScope, policy, and Query.
	badScope := Scope{Type: ScopeType(99)}
	aBad, err := tok.Authorizer(pub)
	if err != nil {
		t.Fatal(err)
	}
	aBad.AddScope(badScope)
	aBad.AddPolicy(DefaultAllowPolicy)
	if err := aBad.Authorize(); err == nil {
		t.Fatal("Authorize(ScopeType(99)) succeeded, want error")
	}
	aBadQ, err := tok.Authorizer(pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aBadQ.Query(Rule{
		Head:   Predicate{Name: "secret"},
		Body:   []Predicate{{Name: "secret", IDs: []Term{Variable("x")}}},
		Scopes: []Scope{badScope},
	}); err == nil {
		t.Fatal("Query(ScopeType(99)) succeeded, want error")
	}

	// N1: Ed25519 block with v6 feature (CheckKindReject) emits signature version 1.
	bV6 := NewBuilder(priv)
	if err := bV6.AddAuthorityCheck(Check{
		Kind:    CheckKindReject,
		Queries: []Rule{{Body: []Predicate{{Name: "revoked"}}}},
	}); err != nil {
		t.Fatal(err)
	}
	tokV6, err := bV6.Build()
	if err != nil {
		t.Fatal(err)
	}
	if got := tokV6.container.Authority.GetVersion(); got != signatureVersionV1 {
		t.Fatalf("v6 Ed25519 authority signature version = %d, want %d", got, signatureVersionV1)
	}
	bb := tokV6.CreateBlock()
	tokV6Appended, err := tokV6.Append(rand.Reader, bb.Build())
	if err != nil {
		t.Fatal(err)
	}
	if got := tokV6Appended.container.Blocks[0].GetVersion(); got != signatureVersionV1 {
		t.Fatalf("appended block signature version = %d, want %d", got, signatureVersionV1)
	}

	// N2 (safe half): LoadPolicies enforces version gating against pbPolicies.Version.
	v3 := uint32(3)
	checkAll := pb.Check_All
	rawBadPol, err := proto.Marshal(&pb.AuthorizerPolicies{
		Version: &v3,
		Checks:  []*pb.Check{{Kind: &checkAll}},
	})
	if err != nil {
		t.Fatal(err)
	}
	aPol, err := NewVerifier(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := aPol.LoadPolicies(rawBadPol); err == nil {
		t.Fatal("LoadPolicies(v3 with Check_All) succeeded, want error")
	}

	// N3: v0 authority signed with P-256 root + Ed25519 NextKey passes checkSignedBlockFormat,
	// while a 16-byte bogus signature still fails with ErrInvalidSignatureSize.
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("auth-v0"))
	derSig, err := ecdsa.SignASN1(rand.Reader, p256Key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	edAlg := pb.PublicKey_Ed25519
	if err := checkSignedBlockFormat(&pb.SignedBlock{
		Signature: derSig,
		NextKey:   &pb.PublicKey{Algorithm: &edAlg, Key: pub},
	}, edAlg, true); err != nil {
		t.Fatalf("checkSignedBlockFormat(v0 P-256 root + Ed25519 NextKey) err = %v", err)
	}
	if err := checkSignedBlockFormat(&pb.SignedBlock{
		Signature: make([]byte, 16),
		NextKey:   &pb.PublicKey{Algorithm: &edAlg, Key: pub},
	}, edAlg, true); !errors.Is(err, ErrInvalidSignatureSize) {
		t.Fatalf("checkSignedBlockFormat(16-byte sig) err = %v, want ErrInvalidSignatureSize", err)
	}

	// N4: NewBuilderWithSigner works with an opaque crypto.Signer.
	bOpaque := NewBuilderWithSigner(opaqueTestSigner{p256Key})
	tokOpaque, err := bOpaque.Build()
	if err != nil {
		t.Fatal(err)
	}
	aOpaque, err := tokOpaque.AuthorizerFrom(&p256Key.PublicKey)
	if err != nil {
		t.Fatalf("AuthorizerFrom(opaque P-256) err = %v", err)
	}
	aOpaque.AddPolicy(DefaultAllowPolicy)
	if err := aOpaque.Authorize(); err != nil {
		t.Fatalf("Authorize(opaque P-256) err = %v", err)
	}

	// N8: Block.Code includes block-level scopes and Block.String resolves public keys.
	bScope := NewBuilder(priv)
	bScope.AddAuthorityScope(TrustingPublicKey(otherPK))
	if err := bScope.AddAuthorityCheck(Check{Queries: []Rule{{
		Body:   []Predicate{{Name: "secret", IDs: []Term{String("yes")}}},
		Scopes: []Scope{TrustingPublicKey(otherPK)},
	}}}); err != nil {
		t.Fatal(err)
	}
	tokScope, err := bScope.Build()
	if err != nil {
		t.Fatal(err)
	}
	wantKeyStr := otherPK.String()
	if code := tokScope.authority.Code(tokScope.symbols); !strings.Contains(code, "trusting "+wantKeyStr) {
		t.Fatalf("Block.Code() = %q, want block scope %q", code, wantKeyStr)
	}
	if str := tokScope.authority.String(tokScope.symbols); !strings.Contains(str, wantKeyStr) {
		t.Fatalf("Block.String() = %q, want resolved public key %q", str, wantKeyStr)
	}
}
