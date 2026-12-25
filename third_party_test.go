// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

func TestThirdPartyBlocks(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		extSigner crypto.Signer
		extPub    crypto.PublicKey
	}{
		{name: "ed25519 external signer", extSigner: edPriv, extPub: edPub},
		{name: "secp256r1 external signer", extSigner: p256Priv, extPub: &p256Priv.PublicKey},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			extPK, err := biscuit.PublicKeyFrom(tc.extPub)
			if err != nil {
				t.Fatal(err)
			}

			// Authority trusts a check signed by the third-party key.
			builder := biscuit.NewBuilder(rootPriv)
			authBlk, err := parser.FromStringBlock(`right("read"); check if group("admin") trusting ` + extPK.String() + `;`)
			if err != nil {
				t.Fatalf("parse authority: %v", err)
			}
			if err := builder.AddBlock(authBlk); err != nil {
				t.Fatal(err)
			}
			tok, err := builder.Build()
			if err != nil {
				t.Fatal(err)
			}

			// Without the third-party block, authorization fails.
			authBefore, err := tok.Authorizer(rootPub)
			if err != nil {
				t.Fatal(err)
			}
			authBefore.AddPolicy(biscuit.DefaultAllowPolicy)
			if err := authBefore.Authorize(); err == nil {
				t.Fatal("Authorize succeeded without third-party block")
			}

			// Build, serialize, and unmarshal the third-party request.
			req, err := tok.ThirdPartyBlockRequest()
			if err != nil {
				t.Fatalf("ThirdPartyBlockRequest: %v", err)
			}
			reqBytes, err := req.Serialize()
			if err != nil {
				t.Fatalf("req.Serialize: %v", err)
			}
			req2, err := biscuit.UnmarshalThirdPartyBlockRequest(reqBytes)
			if err != nil {
				t.Fatalf("UnmarshalThirdPartyBlockRequest: %v", err)
			}

			// Third party creates an isolated block and signs the request.
			tpBuilder := biscuit.NewThirdPartyBlockBuilder()
			tpParsed, err := parser.FromStringBlock(`group("admin"); check if right("read");`)
			if err != nil {
				t.Fatalf("parse third-party block: %v", err)
			}
			if err := tpBuilder.AddBlock(tpParsed); err != nil {
				t.Fatal(err)
			}

			contents, err := req2.SignRequest(tc.extSigner, tpBuilder)
			if err != nil {
				t.Fatalf("SignRequest: %v", err)
			}
			contentsBytes, err := contents.Serialize()
			if err != nil {
				t.Fatalf("contents.Serialize: %v", err)
			}
			contents2, err := biscuit.UnmarshalThirdPartyBlockContents(contentsBytes)
			if err != nil {
				t.Fatalf("UnmarshalThirdPartyBlockContents: %v", err)
			}
			gotPK, err := contents2.PublicKey()
			if err != nil {
				t.Fatalf("contents2.PublicKey: %v", err)
			}
			if !gotPK.Equal(extPK) {
				t.Fatalf("contents2.PublicKey() = %v, want %v", gotPK, extPK)
			}

			// Mismatched expectedKey must be rejected before appending.
			otherPub, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tok.AppendThirdPartyBlock(rand.Reader, otherPub, contents2); !errors.Is(err, biscuit.ErrUnknownPublicKey) {
				t.Fatalf("AppendThirdPartyBlock(wrong key) err = %v, want %v", err, biscuit.ErrUnknownPublicKey)
			}

			// Holder appends the third-party block, serializes, and re-parses.
			// Also verify AppendThirdPartyBlock accepts a biscuit.PublicKey directly.
			if _, err := tok.AppendThirdPartyBlock(rand.Reader, gotPK, contents2); err != nil {
				t.Fatalf("AppendThirdPartyBlock(biscuit.PublicKey): %v", err)
			}
			tok2, err := tok.AppendThirdPartyBlock(rand.Reader, tc.extPub, contents2)
			if err != nil {
				t.Fatalf("AppendThirdPartyBlock: %v", err)
			}
			raw, err := tok2.Serialize()
			if err != nil {
				t.Fatalf("Serialize: %v", err)
			}
			parsed, err := biscuit.Unmarshal(raw)
			if err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}

			auth, err := parsed.Authorizer(rootPub)
			if err != nil {
				t.Fatalf("Authorizer: %v", err)
			}
			auth.AddPolicy(biscuit.DefaultAllowPolicy)
			if err := auth.Authorize(); err != nil {
				t.Fatalf("Authorize with third-party block failed: %v", err)
			}

			// Sealed token rejects ThirdPartyBlockRequest and AppendThirdPartyBlock.
			sealed, err := tok2.Seal(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sealed.ThirdPartyBlockRequest(); err == nil {
				t.Fatal("sealed token allowed ThirdPartyBlockRequest")
			}
			if _, err := sealed.AppendThirdPartyBlock(rand.Reader, tc.extPub, contents2); err == nil {
				t.Fatal("sealed token allowed AppendThirdPartyBlock")
			}
		})
	}
}

func TestThirdPartyDoesNotPollutePublicKeys(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	attackerPub, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trustedPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trustedPK, err := biscuit.PublicKeyFrom(trustedPub)
	if err != nil {
		t.Fatal(err)
	}

	// Authority block declares no public keys.
	builder := biscuit.NewBuilder(rootPriv)
	if err := builder.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "right", IDs: []biscuit.Term{biscuit.String("read")}}}); err != nil {
		t.Fatal(err)
	}
	tok, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}

	// Block 1: third-party block signed by attackerPub providing admin("alice").
	req, err := tok.ThirdPartyBlockRequest()
	if err != nil {
		t.Fatal(err)
	}
	tpBuilder := biscuit.NewThirdPartyBlockBuilder()
	if err := tpBuilder.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "admin", IDs: []biscuit.Term{biscuit.String("alice")}}}); err != nil {
		t.Fatal(err)
	}
	contents, err := req.SignRequest(attackerPriv, tpBuilder)
	if err != nil {
		t.Fatal(err)
	}
	tokWithTP, err := tok.AppendThirdPartyBlock(rand.Reader, attackerPub, contents)
	if err != nil {
		t.Fatal(err)
	}

	// Block 2: first-party block trusting ONLY trustedPK (wire index 0).
	bb := tokWithTP.CreateBlock()
	blkParsed, err := parser.FromStringBlock(`check if admin("alice") trusting ` + trustedPK.String() + `;`)
	if err != nil {
		t.Fatal(err)
	}
	if err := bb.AddBlock(blkParsed); err != nil {
		t.Fatal(err)
	}
	tokFinal, err := tokWithTP.Append(rand.Reader, bb.Build())
	if err != nil {
		t.Fatal(err)
	}

	// Both the in-memory token and a freshly unmarshaled token must reject:
	// attackerPub must never shift or alias trustedPK's public key table index.
	raw, err := tokFinal.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	unmarshaled, err := biscuit.Unmarshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, candidate := range map[string]*biscuit.Biscuit{"in-memory": tokFinal, "unmarshaled": unmarshaled} {
		auth, err := candidate.Authorizer(rootPub)
		if err != nil {
			t.Fatalf("%s Authorizer: %v", name, err)
		}
		auth.AddPolicy(biscuit.DefaultAllowPolicy)
		if err := auth.Authorize(); err == nil {
			t.Fatalf("%s Authorize succeeded despite third-party key mismatch", name)
		}
	}
}

func TestThirdPartyUnmarshalValidation(t *testing.T) {
	_, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	extPub, extPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := biscuit.NewBuilder(rootPriv).Build()
	if err != nil {
		t.Fatal(err)
	}
	req, err := tok.ThirdPartyBlockRequest()
	if err != nil {
		t.Fatal(err)
	}
	tpBuilder := biscuit.NewThirdPartyBlockBuilder()
	if err := tpBuilder.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "a", IDs: []biscuit.Term{biscuit.Integer(1)}}}); err != nil {
		t.Fatal(err)
	}
	contents, err := req.SignRequest(extPriv, tpBuilder)
	if err != nil {
		t.Fatal(err)
	}
	tokWithTP, err := tok.AppendThirdPartyBlock(rand.Reader, extPub, contents)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tokWithTP.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*pb.Biscuit)
	}{
		{
			name: "block version below 5",
			mutate: func(b *pb.Biscuit) {
				var blk pb.Block
				if err := proto.Unmarshal(b.Blocks[0].Block, &blk); err != nil {
					t.Fatal(err)
				}
				blk.Version = proto.Uint32(4)
				b.Blocks[0].Block, err = proto.Marshal(&blk)
				if err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "signed block version 0",
			mutate: func(b *pb.Biscuit) {
				b.Blocks[0].Version = proto.Uint32(0)
			},
		},
		{
			name: "short ed25519 external signature",
			mutate: func(b *pb.Biscuit) {
				b.Blocks[0].ExternalSignature.Signature = []byte{1, 2, 3}
			},
		},
		{
			name: "short ed25519 external public key",
			mutate: func(b *pb.Biscuit) {
				b.Blocks[0].ExternalSignature.PublicKey.Key = []byte{1, 2, 3}
			},
		},
		{
			name: "missing external public key",
			mutate: func(b *pb.Biscuit) {
				b.Blocks[0].ExternalSignature.PublicKey = nil
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var container pb.Biscuit
			if err := proto.Unmarshal(raw, &container); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&container)
			bad, err := proto.MarshalOptions{AllowPartial: true}.Marshal(&container)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := biscuit.Unmarshal(bad); err == nil {
				t.Fatalf("Unmarshal succeeded for %s, want error", tc.name)
			}
		})
	}
}

type opaqueTPSigner struct {
	inner crypto.Signer
}

func (o opaqueTPSigner) Public() crypto.PublicKey { return o.inner.Public() }
func (o opaqueTPSigner) Sign(rng io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return o.inner.Sign(rng, digest, opts)
}

func TestThirdPartyBlockBuilderCrossUseRejectedAndOpaqueSigner(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	extPub, extPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	extPK, err := biscuit.PublicKeyFrom(extPub)
	if err != nil {
		t.Fatal(err)
	}

	b := biscuit.NewBuilder(rootPriv)
	if err := b.AddAuthorityFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "resource", IDs: []biscuit.Term{biscuit.String("file1")}}}); err != nil {
		t.Fatal(err)
	}
	tok, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}

	// Passing a third-party block to Biscuit.Append must fail.
	tpBuilder := biscuit.NewThirdPartyBlockBuilder()
	if err := tpBuilder.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "resource", IDs: []biscuit.Term{biscuit.String("file2")}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := tok.Append(rand.Reader, tpBuilder.Build()); err == nil {
		t.Fatal("Biscuit.Append accepted third-party block, want error")
	}

	// Passing a first-party block builder to SignRequest must fail.
	req, err := tok.ThirdPartyBlockRequest()
	if err != nil {
		t.Fatal(err)
	}
	fpBuilder := tok.CreateBlock()
	if err := fpBuilder.AddFact(biscuit.Fact{Predicate: biscuit.Predicate{Name: "resource", IDs: []biscuit.Term{biscuit.String("file2")}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := req.SignRequest(extPriv, fpBuilder); err == nil {
		t.Fatal("SignRequest accepted first-party builder, want error")
	}

	// Opaque crypto.Signer works with SignRequest + AppendThirdPartyBlock.
	contents, err := req.SignRequest(opaqueTPSigner{extPriv}, tpBuilder)
	if err != nil {
		t.Fatalf("SignRequest(opaque signer) err = %v", err)
	}
	tok2, err := tok.AppendThirdPartyBlock(rand.Reader, extPK, contents)
	if err != nil {
		t.Fatalf("AppendThirdPartyBlock err = %v", err)
	}
	auth, err := tok2.Authorizer(rootPub)
	if err != nil {
		t.Fatalf("Authorizer err = %v", err)
	}
	auth.AddPolicy(biscuit.DefaultAllowPolicy)
	if err := auth.Authorize(); err != nil {
		t.Fatalf("Authorize err = %v", err)
	}
}
