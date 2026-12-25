// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	biscuitcrypto "github.com/eclipse-biscuit/biscuit-go/v2/internal/crypto"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

// ThirdPartyBlockRequest carries the preceding block's signature so an
// external party can sign a third-party block without seeing the token.
type ThirdPartyBlockRequest struct {
	previousSignature []byte
}

// ThirdPartyBlockContents holds a marshalled third-party block payload and
// its external signature.
type ThirdPartyBlockContents struct {
	payload           []byte
	externalSignature *pb.ExternalSignature
}

// ThirdPartyBlockRequest builds a request from the token's last block signature.
func (b *Biscuit) ThirdPartyBlockRequest() (ThirdPartyBlockRequest, error) {
	if b == nil || b.container == nil || b.container.Authority == nil {
		return ThirdPartyBlockRequest{}, errors.New("biscuit: invalid token")
	}
	if b.container.Proof.GetNextSecret() == nil {
		return ThirdPartyBlockRequest{}, errors.New("biscuit: token is sealed")
	}
	return ThirdPartyBlockRequest{
		previousSignature: slices.Clone(b.lastSignedBlock().GetSignature()),
	}, nil
}

// NewThirdPartyBlockBuilder creates an isolated BlockBuilder for a third-party
// block with its own empty symbol and public key tables.
func NewThirdPartyBlockBuilder() BlockBuilder {
	bb := newBlockBuilderWithKeys(defaultSymbolTable.Clone(), datalog.NewPublicKeyTable()).(*blockBuilder)
	bb.thirdParty = true
	return bb
}

// Serialize encodes the third-party request to protobuf bytes.
func (req ThirdPartyBlockRequest) Serialize() ([]byte, error) {
	if len(req.previousSignature) == 0 {
		return nil, errors.New("biscuit: empty third-party block request")
	}
	return proto.Marshal(&pb.ThirdPartyBlockRequest{
		PreviousSignature: req.previousSignature,
	})
}

// UnmarshalThirdPartyBlockRequest decodes a protobuf ThirdPartyBlockRequest.
func UnmarshalThirdPartyBlockRequest(data []byte) (ThirdPartyBlockRequest, error) {
	var pbReq pb.ThirdPartyBlockRequest
	if err := proto.Unmarshal(data, &pbReq); err != nil {
		return ThirdPartyBlockRequest{}, err
	}
	if len(pbReq.LegacyPublicKeys) != 0 {
		return ThirdPartyBlockRequest{}, errors.New("biscuit: unsupported legacy public keys in third-party request")
	}
	if pbReq.LegacyPreviousKey != nil {
		return ThirdPartyBlockRequest{}, errors.New("biscuit: unsupported legacy previous key in third-party request")
	}
	if len(pbReq.PreviousSignature) == 0 {
		return ThirdPartyBlockRequest{}, errors.New("biscuit: missing previous signature in third-party request")
	}
	return ThirdPartyBlockRequest{
		previousSignature: slices.Clone(pbReq.PreviousSignature),
	}, nil
}

// SignRequest builds and signs a third-party block bound to req using signer.
func (req ThirdPartyBlockRequest) SignRequest(signer crypto.Signer, blockBuilder BlockBuilder) (ThirdPartyBlockContents, error) {
	if len(req.previousSignature) == 0 {
		return ThirdPartyBlockContents{}, errors.New("biscuit: empty third-party block request")
	}
	if blockBuilder == nil {
		return ThirdPartyBlockContents{}, errors.New("biscuit: nil block builder")
	}
	biscuitSigner, err := biscuitcrypto.NewSigner(signer)
	if err != nil {
		return ThirdPartyBlockContents{}, fmt.Errorf("biscuit: third-party signer: %w", err)
	}

	block := blockBuilder.Build()
	if !block.thirdParty {
		return ThirdPartyBlockContents{}, errors.New("biscuit: SignRequest requires a builder from NewThirdPartyBlockBuilder")
	}
	if block.version < minThirdPartyBlockVersion {
		block.version = minThirdPartyBlockVersion
	}

	protoBlock, err := tokenBlockToProtoBlock(block)
	if err != nil {
		return ThirdPartyBlockContents{}, fmt.Errorf("biscuit: third-party block conversion: %w", err)
	}
	payload, err := proto.Marshal(protoBlock)
	if err != nil {
		return ThirdPartyBlockContents{}, fmt.Errorf("biscuit: third-party block serialization: %w", err)
	}

	toSign := externalSignaturePayload(payload, req.previousSignature, signatureVersionV1)
	signature, err := biscuitSigner.Sign(toSign)
	if err != nil {
		return ThirdPartyBlockContents{}, fmt.Errorf("biscuit: third-party sign: %w", err)
	}
	pubKey, err := biscuitSigner.PublicKeyProto()
	if err != nil {
		return ThirdPartyBlockContents{}, fmt.Errorf("biscuit: third-party public key: %w", err)
	}

	return ThirdPartyBlockContents{
		payload: payload,
		externalSignature: &pb.ExternalSignature{
			Signature: signature,
			PublicKey: pubKey,
		},
	}, nil
}

// PublicKey returns the external signing public key embedded in c.
func (c ThirdPartyBlockContents) PublicKey() (PublicKey, error) {
	if c.externalSignature == nil {
		return PublicKey{}, errors.New("biscuit: incomplete third-party block contents")
	}
	pkProto := c.externalSignature.GetPublicKey()
	if pkProto == nil || pkProto.Algorithm == nil {
		return PublicKey{}, errors.New("biscuit: third-party block missing external public key")
	}
	if _, err := biscuitcrypto.NewVerifierFromPB(pkProto.GetAlgorithm(), pkProto.GetKey()); err != nil {
		return PublicKey{}, err
	}
	return PublicKey{
		Algorithm: pkProto.GetAlgorithm(),
		Key:       slices.Clone(pkProto.GetKey()),
	}, nil
}

// Serialize encodes ThirdPartyBlockContents to protobuf bytes.
func (c ThirdPartyBlockContents) Serialize() ([]byte, error) {
	if len(c.payload) == 0 || c.externalSignature == nil {
		return nil, errors.New("biscuit: incomplete third-party block contents")
	}
	return proto.Marshal(&pb.ThirdPartyBlockContents{
		Payload:           c.payload,
		ExternalSignature: c.externalSignature,
	})
}

// UnmarshalThirdPartyBlockContents decodes protobuf ThirdPartyBlockContents.
func UnmarshalThirdPartyBlockContents(data []byte) (ThirdPartyBlockContents, error) {
	var pbContents pb.ThirdPartyBlockContents
	if err := proto.Unmarshal(data, &pbContents); err != nil {
		return ThirdPartyBlockContents{}, fmt.Errorf("biscuit: unmarshal third-party block contents: %w", err)
	}
	if len(pbContents.GetPayload()) == 0 {
		return ThirdPartyBlockContents{}, errors.New("biscuit: empty third-party block payload")
	}
	ext := pbContents.GetExternalSignature()
	if ext == nil || len(ext.GetSignature()) == 0 || len(ext.GetPublicKey().GetKey()) == 0 {
		return ThirdPartyBlockContents{}, errors.New("biscuit: incomplete third-party external signature")
	}
	return ThirdPartyBlockContents{
		payload:           pbContents.GetPayload(),
		externalSignature: ext,
	}, nil
}

// AppendThirdPartyBlock verifies contents against expectedKey (ed25519.PublicKey,
// P-256 *ecdsa.PublicKey, or PublicKey) and the token's last signature, then
// appends it as a third-party block.
func (b *Biscuit) AppendThirdPartyBlock(rng io.Reader, expectedKey crypto.PublicKey, contents ThirdPartyBlockContents) (*Biscuit, error) {
	if b == nil || b.container == nil || b.container.Authority == nil {
		return nil, errors.New("biscuit: invalid token")
	}
	if b.container.Proof.GetNextSecret() == nil {
		return nil, errors.New("biscuit: append failed, token is sealed")
	}
	expectedPK, err := PublicKeyFrom(expectedKey)
	if err != nil {
		return nil, err
	}
	if len(contents.payload) == 0 || contents.externalSignature == nil {
		return nil, errors.New("biscuit: incomplete third-party block contents")
	}

	var protoBlock pb.Block
	if err := proto.Unmarshal(contents.payload, &protoBlock); err != nil {
		return nil, fmt.Errorf("biscuit: unmarshal third-party block: %w", err)
	}
	block, err := protoBlockToTokenBlock(&protoBlock)
	if err != nil {
		return nil, fmt.Errorf("biscuit: convert third-party block: %w", err)
	}
	if block.version < minThirdPartyBlockVersion {
		return nil, fmt.Errorf("biscuit: third-party block version %d < %d", block.version, minThirdPartyBlockVersion)
	}

	extPK, err := protoPublicKeyToTokenPublicKey(contents.externalSignature.GetPublicKey())
	if err != nil {
		return nil, err
	}
	if !extPK.Equal(expectedPK.toDatalog()) {
		return nil, fmt.Errorf("%w: third-party block public key mismatch", ErrUnknownPublicKey)
	}
	block.externalSignature = proto.Clone(contents.externalSignature).(*pb.ExternalSignature)
	block.externalKey = &extPK

	// Verify the external signature before appending.
	candidate := &pb.SignedBlock{
		Block:             contents.payload,
		ExternalSignature: block.externalSignature,
		Version:           proto.Uint32(signatureVersionV1),
	}
	if err := verifyExternalSignature(candidate, b.lastSignedBlock().GetSignature()); err != nil {
		return nil, err
	}

	return b.appendBlock(rng, block, slices.Clone(contents.payload), block.externalSignature)
}
