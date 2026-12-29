// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"

	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
)

func parseEd25519PrivateKey(priv ed25519.PrivateKey) (ed25519.PrivateKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, ErrInvalidKeySize
	}
	derived := ed25519.NewKeyFromSeed(priv.Seed())
	if subtle.ConstantTimeCompare(priv[ed25519.SeedSize:], derived[ed25519.SeedSize:]) != 1 {
		return nil, fmt.Errorf("%w: public key does not match private key", ErrInvalidKeySize)
	}
	return derived, nil
}

type ED25519Signer struct {
	private ed25519.PrivateKey
}

func NewED25519Signer(private ed25519.PrivateKey) *ED25519Signer {
	return &ED25519Signer{private: slices.Clone(private)}
}

func (e ED25519Signer) Algorithm() pb.PublicKey_Algorithm {
	return pb.PublicKey_Ed25519
}

func (e ED25519Signer) PublicKeyProto() (*pb.PublicKey, error) {
	pub, ok := e.private.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("ed25519 public key missing")
	}
	return &pb.PublicKey{
		Algorithm: pb.PublicKey_Ed25519.Enum(),
		Key:       pub,
	}, nil
}

func (e ED25519Signer) Sign(payload []byte) ([]byte, error) {
	return ed25519.Sign(e.private, payload), nil
}

type ED25519Verifier struct {
	public ed25519.PublicKey
}

func NewED25519Verifier(public ed25519.PublicKey) *ED25519Verifier {
	return &ED25519Verifier{public: slices.Clone(public)}
}

func (e ED25519Verifier) Algorithm() pb.PublicKey_Algorithm {
	return pb.PublicKey_Ed25519
}

func (e ED25519Verifier) PublicKeyBytes() []byte {
	return slices.Clone(e.public)
}

func (e ED25519Verifier) Verify(payload, signature []byte) error {
	if !VerifyEd25519(e.public, payload, signature) {
		return ErrInvalidSignature
	}
	return nil
}

func (e ED25519Verifier) Matches(signer Signer) error {
	if signer == nil || signer.Algorithm() != pb.PublicKey_Ed25519 {
		return errors.New("signer is not ED25519")
	}
	pk, err := signer.PublicKeyProto()
	if err != nil {
		return err
	}
	if !bytes.Equal(e.public, pk.GetKey()) {
		return errors.New("signer public key mismatch")
	}
	return nil
}

// VerifyEd25519 verifies an Ed25519 signature while rejecting small-order
// public keys and signature R points.
func VerifyEd25519(publicKey ed25519.PublicKey, payload, signature []byte) bool {
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return false
	}
	if ed25519SmallOrder(publicKey) || ed25519SmallOrder(signature[:32]) {
		return false
	}
	return ed25519.Verify(publicKey, payload, signature)
}

// Ed25519SmallOrderY holds the 32-byte y-coordinate encodings of the small-order
// Curve25519 points rejected by VerifyEd25519.
var Ed25519SmallOrderY = [...][32]byte{
	{},     // 0, order 4
	{0x01}, // 1, order 1
	{ // order 8
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
	},
	{ // order 8
		0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
	},
	{ // p-1, order 2
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{ // p, which is 0
		0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{ // p+1, which is 1
		0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
}

func ed25519SmallOrder(point []byte) bool {
	if len(point) != 32 {
		return false
	}
	var y [32]byte
	copy(y[:], point)
	y[31] &= 0x7f
	for i := range Ed25519SmallOrderY {
		if y == Ed25519SmallOrderY[i] {
			return true
		}
	}
	return false
}
