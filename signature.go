// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	biscuitcrypto "github.com/eclipse-biscuit/biscuit-go/v2/internal/crypto"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
)

const (
	signatureVersionV0 uint32 = 0
	signatureVersionV1 uint32 = 1
)

var (
	sigTagBlock       = []byte("\x00BLOCK\x00")
	sigTagExternal    = []byte("\x00EXTERNAL\x00")
	sigTagVersion     = []byte("\x00VERSION\x00")
	sigTagPayload     = []byte("\x00PAYLOAD\x00")
	sigTagAlgorithm   = []byte("\x00ALGORITHM\x00")
	sigTagNextKey     = []byte("\x00NEXTKEY\x00")
	sigTagPrevSig     = []byte("\x00PREVSIG\x00")
	sigTagExternalSig = []byte("\x00EXTERNALSIG\x00")
)

// blockSignaturePayload builds the signed bytes for a block per SPECIFICATIONS.md.
// prev is nil for the authority block and the immediately preceding block otherwise.
func blockSignaturePayload(block, prev *pb.SignedBlock) ([]byte, error) {
	var alg [4]byte
	binary.LittleEndian.PutUint32(alg[:], uint32(block.GetNextKey().GetAlgorithm().Number()))
	nextKey := block.GetNextKey().GetKey()
	extSig := block.GetExternalSignature().GetSignature()

	switch block.GetVersion() {
	case signatureVersionV0:
		out := make([]byte, 0, len(block.Block)+len(extSig)+len(alg)+len(nextKey))
		out = append(out, block.Block...)
		if block.GetExternalSignature() != nil {
			out = append(out, extSig...)
		}
		out = append(out, alg[:]...)
		out = append(out, nextKey...)
		return out, nil

	case signatureVersionV1:
		var ver [4]byte
		binary.LittleEndian.PutUint32(ver[:], signatureVersionV1)
		n := len(sigTagBlock) + len(sigTagVersion) + len(ver) +
			len(sigTagPayload) + len(block.Block) +
			len(sigTagAlgorithm) + len(alg) +
			len(sigTagNextKey) + len(nextKey)
		if prev != nil {
			n += len(sigTagPrevSig) + len(prev.GetSignature())
		}
		if block.GetExternalSignature() != nil {
			n += len(sigTagExternalSig) + len(extSig)
		}
		out := make([]byte, 0, n)
		out = append(out, sigTagBlock...)
		out = append(out, sigTagVersion...)
		out = append(out, ver[:]...)
		out = append(out, sigTagPayload...)
		out = append(out, block.Block...)
		out = append(out, sigTagAlgorithm...)
		out = append(out, alg[:]...)
		out = append(out, sigTagNextKey...)
		out = append(out, nextKey...)
		if prev != nil {
			out = append(out, sigTagPrevSig...)
			out = append(out, prev.GetSignature()...)
		}
		if block.GetExternalSignature() != nil {
			out = append(out, sigTagExternalSig...)
			out = append(out, extSig...)
		}
		return out, nil

	default:
		return nil, fmt.Errorf("biscuit: unsupported signature payload version %d", block.GetVersion())
	}
}

// externalSignaturePayload builds the bytes signed by a third party for a
// third-party block (version 1).
func externalSignaturePayload(payload, previousSignature []byte, version uint32) []byte {
	var ver [4]byte
	binary.LittleEndian.PutUint32(ver[:], version)
	n := len(sigTagExternal) + len(sigTagVersion) + len(ver) +
		len(sigTagPayload) + len(payload) +
		len(sigTagPrevSig) + len(previousSignature)
	out := make([]byte, 0, n)
	out = append(out, sigTagExternal...)
	out = append(out, sigTagVersion...)
	out = append(out, ver[:]...)
	out = append(out, sigTagPayload...)
	out = append(out, payload...)
	out = append(out, sigTagPrevSig...)
	out = append(out, previousSignature...)
	return out
}

// validateExternalSignatureFormat checks a third-party block's external
// signature metadata (version, public key, and signature size) and returns its
// Verifier.
func validateExternalSignatureFormat(block *pb.SignedBlock) (biscuitcrypto.Verifier, error) {
	if block.GetVersion() != signatureVersionV1 {
		return nil, fmt.Errorf("biscuit: third-party blocks require block signature version 1, got %d", block.GetVersion())
	}
	ext := block.GetExternalSignature()
	pk := ext.GetPublicKey()
	if pk == nil || pk.Algorithm == nil {
		return nil, errors.New("biscuit: third-party block missing external public key")
	}
	verifier, err := biscuitcrypto.NewVerifierFromPB(pk.GetAlgorithm(), pk.GetKey())
	if err != nil {
		return nil, err
	}
	if len(ext.GetSignature()) == 0 || (pk.GetAlgorithm() == pb.PublicKey_Ed25519 && len(ext.GetSignature()) != ed25519.SignatureSize) {
		return nil, ErrInvalidSignatureSize
	}
	return verifier, nil
}

// verifyExternalSignature checks a third-party block's external signature
// against previousSignature.
func verifyExternalSignature(block *pb.SignedBlock, previousSignature []byte) error {
	ext := block.GetExternalSignature()
	if ext == nil {
		return nil
	}
	verifier, err := validateExternalSignatureFormat(block)
	if err != nil {
		return err
	}
	payload := externalSignaturePayload(block.GetBlock(), previousSignature, signatureVersionV1)
	if err := verifier.Verify(payload, ext.GetSignature()); err != nil {
		return fmt.Errorf("biscuit: invalid external signature: %w", err)
	}
	return nil
}

// sealSignaturePayload builds the signed bytes for pb.Proof.FinalSignature.
func sealSignaturePayload(last *pb.SignedBlock) []byte {
	var alg [4]byte
	binary.LittleEndian.PutUint32(alg[:], uint32(last.GetNextKey().GetAlgorithm().Number()))
	nextKey := last.GetNextKey().GetKey()
	out := make([]byte, 0, len(last.Block)+len(alg)+len(nextKey)+len(last.Signature))
	out = append(out, last.Block...)
	out = append(out, alg[:]...)
	out = append(out, nextKey...)
	out = append(out, last.Signature...)
	return out
}

// malleatedP256Signature returns the alternate canonical ASN.1 DER signature
// (r, n - s) for a P-256 ECDSA signature, per SPECIFICATIONS.md ("Revocation
// identifiers").
func malleatedP256Signature(sig []byte) ([]byte, bool) {
	var parsed struct {
		R, S *big.Int
	}
	rest, err := asn1.Unmarshal(sig, &parsed)
	if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
		return nil, false
	}
	n := elliptic.P256().Params().N
	if parsed.R.Sign() <= 0 || parsed.R.Cmp(n) >= 0 || parsed.S.Sign() <= 0 || parsed.S.Cmp(n) >= 0 {
		return nil, false
	}
	canonical, err := asn1.Marshal(parsed)
	if err != nil || !bytes.Equal(canonical, sig) {
		return nil, false
	}
	malleated, err := asn1.Marshal(struct {
		R, S *big.Int
	}{
		R: parsed.R,
		S: new(big.Int).Sub(n, parsed.S),
	})
	if err != nil {
		return nil, false
	}
	return malleated, true
}
