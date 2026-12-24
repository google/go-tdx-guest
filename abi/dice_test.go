// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package abi

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	test "github.com/google/go-tdx-guest/testing/testdata"
	"github.com/veraison/go-cose"
	"google.golang.org/protobuf/proto"
)

// DER-encoded OID bytes (without tag/length) for "2.16.840.1.113741.1.16.1".
var testEatProfileDEROID = []byte{0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x4d, 0x01, 0x10, 0x01}

func buildTestDiceQuoteCBOR(t testing.TB, protected map[any]any, unprotected map[any]any, payload any, sig []byte, wrapTag61 bool) []byte {
	t.Helper()
	protectedBytes := []byte{}
	if len(protected) > 0 {
		var err error
		protectedBytes, err = diceCBOREncMode.Marshal(protected)
		if err != nil {
			t.Fatalf("failed to marshal protected header map: %v", err)
		}
	}
	rawProtected, err := diceCBOREncMode.Marshal(protectedBytes)
	if err != nil {
		t.Fatalf("failed to marshal protected header bstr: %v", err)
	}
	rawUnprotected, err := diceCBOREncMode.Marshal(unprotected)
	if err != nil {
		t.Fatalf("failed to marshal unprotected header map: %v", err)
	}
	var payloadBytes []byte
	if b, ok := payload.([]byte); ok {
		payloadBytes = b
	} else {
		payloadBytes, err = diceCBOREncMode.Marshal(payload)
		if err != nil {
			t.Fatalf("failed to marshal payload: %v", err)
		}
	}
	coseArray := []any{
		cbor.RawMessage(rawProtected),
		cbor.RawMessage(rawUnprotected),
		payloadBytes,
		sig,
	}
	coseArrayBytes, err := diceCBOREncMode.Marshal(coseArray)
	if err != nil {
		t.Fatalf("failed to marshal COSE_Sign1 array: %v", err)
	}
	coseTagged, err := cbor.RawTag{
		Number:  cose.CBORTagSign1Message,
		Content: coseArrayBytes,
	}.MarshalCBOR()
	if err != nil {
		t.Fatalf("failed to marshal Tag 18: %v", err)
	}
	if !wrapTag61 {
		return coseTagged
	}
	out, err := cbor.RawTag{
		Number:  cborTagCWT,
		Content: coseTagged,
	}.MarshalCBOR()
	if err != nil {
		t.Fatalf("failed to marshal Tag 61: %v", err)
	}
	return out
}

func TestIsDiceQuoteBytes(t *testing.T) {
	syntheticQuote := buildTestDiceQuoteCBOR(
		t,
		map[any]any{cose.HeaderLabelAlgorithm: cose.AlgorithmES384},
		map[any]any{cose.HeaderLabelX5Bag: [][]byte{{0x30, 0x82, 0x01, 0x00}}},
		map[any]any{
			cwtClaimEatProfile: testEatProfileDEROID,
			cwtClaimReportData: make([]byte, ReportDataSize),
		},
		make([]byte, diceSignatureSize),
		true,
	)
	if !isDiceQuoteBytes(syntheticQuote) {
		t.Errorf("isDiceQuoteBytes(synthetic Tag 61 quote) = false, want true")
	}
	if !isDiceQuoteBytes(syntheticQuote[2:]) {
		t.Errorf("isDiceQuoteBytes(bare COSE_Sign1) = false, want true")
	}
	if isDiceQuoteBytes(test.RawQuote) {
		t.Errorf("isDiceQuoteBytes(RawQuote V4) = true, want false")
	}
	if isDiceQuoteBytes([]byte{0xd8}) {
		t.Errorf("isDiceQuoteBytes(1 byte) = true, want false")
	}
}

func TestParseAndEncodeDiceQuoteEnvelope(t *testing.T) {
	const (
		testIssuer  = "Test DICE Issuer"
		testSubject = "Test DICE Subject"
	)

	validReportData := bytes.Repeat([]byte{0xab}, ReportDataSize)
	altReportData := bytes.Repeat([]byte{0x12}, ReportDataSize)
	validSig := bytes.Repeat([]byte{0xcd}, diceSignatureSize)
	altSig := bytes.Repeat([]byte{0x34}, diceSignatureSize)
	x5bagKeyID := []byte{0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}
	x5bagCerts := [][]byte{
		{0x30, 0x82, 0x01, 0x01},
		{0x30, 0x82, 0x01, 0x02},
		{0x30, 0x82, 0x01, 0x03},
	}

	x5bagPayload, err := diceCBOREncMode.Marshal(map[any]any{
		cwtClaimIss:        testIssuer,
		cwtClaimSub:        testSubject,
		cwtClaimEatProfile: diceEatProfileOID,
		cwtClaimReportData: altReportData,
	})
	if err != nil {
		t.Fatalf("failed to marshal x5bag test payload: %v", err)
	}

	cwtX5BagQuote := buildTestDiceQuoteCBOR(
		t,
		map[any]any{
			cose.HeaderLabelAlgorithm: cose.AlgorithmES384,
		},
		map[any]any{
			cose.HeaderLabelContentType: diceContentType,
			cose.HeaderLabelKeyID:       x5bagKeyID,
			cose.HeaderLabelX5Bag:       x5bagCerts,
		},
		x5bagPayload,
		altSig,
		true,
	)

	derOIDPayload, err := diceCBOREncMode.Marshal(map[any]any{
		cwtClaimIss:        testIssuer,
		cwtClaimSub:        testSubject,
		cwtClaimEatProfile: testEatProfileDEROID,
		cwtClaimReportData: validReportData,
	})
	if err != nil {
		t.Fatalf("failed to marshal DER OID test payload: %v", err)
	}

	derOIDX5ChainQuote := buildTestDiceQuoteCBOR(
		t,
		map[any]any{
			cose.HeaderLabelAlgorithm: cose.AlgorithmES384,
			cose.HeaderLabelCritical:  []any{cose.HeaderLabelAlgorithm},
		},
		map[any]any{
			cose.HeaderLabelContentType: diceContentType,
			cose.HeaderLabelKeyID:       []byte{0x01, 0x02, 0x03, 0x04},
			cose.HeaderLabelX5Chain:     []byte{0x30, 0x82, 0x01, 0x00},
		},
		derOIDPayload,
		validSig,
		true,
	)

	es384ProtectedHeader := []byte{0xa1, 0x01, 0x38, 0x22}
	es384WithCritProtectedHeader := []byte{0xa2, 0x01, 0x38, 0x22, 0x02, 0x81, 0x01}

	tcs := []struct {
		name                string
		rawQuote            []byte
		wantProtectedHeader []byte
		wantKeyID           []byte
		wantCertCount       int
		wantFirstCertPrefix []byte
		wantPayload         []byte
		wantReportData      []byte
		wantSigPrefix       []byte
		wantExactCBOR       bool
	}{
		{
			name:                "CWT quote with multi-cert x5bag and text-string eat_profile",
			rawQuote:            cwtX5BagQuote,
			wantProtectedHeader: es384ProtectedHeader,
			wantKeyID:           x5bagKeyID,
			wantCertCount:       len(x5bagCerts),
			wantFirstCertPrefix: []byte{0x30, 0x82, 0x01, 0x01},
			wantPayload:         x5bagPayload,
			wantReportData:      altReportData,
			wantSigPrefix:       altSig[:8],
			wantExactCBOR:       true,
		},
		{
			name:                "bare COSE_Sign1 without outer Tag 61",
			rawQuote:            cwtX5BagQuote[2:],
			wantProtectedHeader: es384ProtectedHeader,
			wantKeyID:           x5bagKeyID,
			wantCertCount:       len(x5bagCerts),
			wantFirstCertPrefix: []byte{0x30, 0x82, 0x01, 0x01},
			wantPayload:         x5bagPayload,
			wantReportData:      altReportData,
			wantSigPrefix:       altSig[:8],
		},
		{
			name:                "CWT quote with DER OID eat_profile, crit, and single-cert x5chain",
			rawQuote:            derOIDX5ChainQuote,
			wantProtectedHeader: es384WithCritProtectedHeader,
			wantKeyID:           []byte{0x01, 0x02, 0x03, 0x04},
			wantCertCount:       1,
			wantFirstCertPrefix: []byte{0x30, 0x82, 0x01, 0x00},
			wantPayload:         derOIDPayload,
			wantReportData:      validReportData,
			wantSigPrefix:       validSig[:8],
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			quote, err := DiceQuoteToProto(tc.rawQuote)
			if err != nil {
				t.Fatalf("DiceQuoteToProto() failed: %v", err)
			}
			if err := checkDiceQuoteEnvelope(quote); err != nil {
				t.Fatalf("checkDiceQuoteEnvelope() failed: %v", err)
			}
			if !bytes.Equal(quote.GetProtectedHeader(), tc.wantProtectedHeader) {
				t.Errorf("quote.GetProtectedHeader() = %x, want %x", quote.GetProtectedHeader(), tc.wantProtectedHeader)
			}
			if quote.GetAlgorithm() != int64(cose.AlgorithmES384) {
				t.Errorf("quote.GetAlgorithm() = %d, want %d", quote.GetAlgorithm(), cose.AlgorithmES384)
			}
			if !bytes.Equal(quote.GetKeyId(), tc.wantKeyID) {
				t.Errorf("quote.GetKeyId() = %x, want %x", quote.GetKeyId(), tc.wantKeyID)
			}
			if quote.GetContentType() != diceContentType {
				t.Errorf("quote.GetContentType() = %q, want %q", quote.GetContentType(), diceContentType)
			}
			if len(quote.GetCertChain()) != tc.wantCertCount {
				t.Fatalf("len(quote.GetCertChain()) = %d, want %d", len(quote.GetCertChain()), tc.wantCertCount)
			}
			if !bytes.HasPrefix(quote.GetCertChain()[0], tc.wantFirstCertPrefix) {
				t.Errorf("quote.GetCertChain()[0] prefix = %x, want prefix %x", quote.GetCertChain()[0], tc.wantFirstCertPrefix)
			}
			if !bytes.Equal(quote.GetRawPayload(), tc.wantPayload) {
				t.Errorf("quote.GetRawPayload() = %x, want %x", quote.GetRawPayload(), tc.wantPayload)
			}
			if quote.GetIssuer() != testIssuer {
				t.Errorf("quote.GetIssuer() = %q, want %q", quote.GetIssuer(), testIssuer)
			}
			if quote.GetSubject() != testSubject {
				t.Errorf("quote.GetSubject() = %q, want %q", quote.GetSubject(), testSubject)
			}
			if quote.GetEatProfile() != diceEatProfileOID {
				t.Errorf("quote.GetEatProfile() = %q, want %q", quote.GetEatProfile(), diceEatProfileOID)
			}
			if !bytes.Equal(quote.GetTdQuoteBody().GetReportData(), tc.wantReportData) {
				t.Errorf("quote.GetTdQuoteBody().GetReportData() = %x, want %x", quote.GetTdQuoteBody().GetReportData(), tc.wantReportData)
			}
			if len(quote.GetSignature()) != diceSignatureSize {
				t.Errorf("len(quote.GetSignature()) = %d, want %d", len(quote.GetSignature()), diceSignatureSize)
			}
			if !bytes.HasPrefix(quote.GetSignature(), tc.wantSigPrefix) {
				t.Errorf("quote.GetSignature() prefix = %x, want prefix %x", quote.GetSignature()[:8], tc.wantSigPrefix)
			}

			encoded, err := DiceQuoteToBytes(quote)
			if err != nil {
				t.Fatalf("DiceQuoteToBytes() failed: %v", err)
			}
			if tc.wantExactCBOR && !bytes.Equal(encoded, tc.rawQuote) {
				t.Errorf("DiceQuoteToBytes() did not produce exact canonical CBOR bytes")
			}
			reparsed, err := DiceQuoteToProto(encoded)
			if err != nil {
				t.Fatalf("DiceQuoteToProto(encoded) failed: %v", err)
			}
			if !proto.Equal(quote, reparsed) {
				t.Errorf("reparsed DiceQuote does not match original")
			}
		})
	}
}

func TestCheckAndEncodeDiceQuoteEnvelopeNegative(t *testing.T) {
	baseRaw := buildTestDiceQuoteCBOR(
		t,
		map[any]any{cose.HeaderLabelAlgorithm: cose.AlgorithmES384},
		map[any]any{
			cose.HeaderLabelContentType: diceContentType,
			cose.HeaderLabelKeyID:       []byte{0x01, 0x02, 0x03, 0x04},
			cose.HeaderLabelX5Bag:       [][]byte{{0x30, 0x82, 0x01, 0x00}},
		},
		map[any]any{
			cwtClaimIss:        "Test DICE Issuer",
			cwtClaimSub:        "Test DICE Subject",
			cwtClaimEatProfile: testEatProfileDEROID,
			cwtClaimReportData: bytes.Repeat([]byte{0xab}, ReportDataSize),
		},
		bytes.Repeat([]byte{0xcd}, diceSignatureSize),
		true,
	)
	baseQuote, err := DiceQuoteToProto(baseRaw)
	if err != nil {
		t.Fatalf("DiceQuoteToProto(synthetic base quote) failed: %v", err)
	}

	mutate := func(fn func(*pb.DiceQuote)) *pb.DiceQuote {
		q := proto.Clone(baseQuote).(*pb.DiceQuote)
		fn(q)
		return q
	}

	es256ProtectedBytes, err := diceCBOREncMode.Marshal(map[any]any{
		cose.HeaderLabelAlgorithm: cose.AlgorithmES256,
	})
	if err != nil {
		t.Fatalf("failed to marshal ES256 protected header: %v", err)
	}
	missingAlgProtectedBytes, err := diceCBOREncMode.Marshal(map[any]any{
		int64(99): 1,
	})
	if err != nil {
		t.Fatalf("failed to marshal protected header without algorithm: %v", err)
	}
	unsupportedCritProtectedBytes, err := diceCBOREncMode.Marshal(map[any]any{
		cose.HeaderLabelAlgorithm: cose.AlgorithmES384,
		cose.HeaderLabelCritical:  []any{cose.HeaderLabelKeyID},
		cose.HeaderLabelKeyID:     []byte{0x01},
	})
	if err != nil {
		t.Fatalf("failed to marshal protected header with unsupported crit label: %v", err)
	}
	missingCritTargetProtectedBytes, err := diceCBOREncMode.Marshal(map[any]any{
		cose.HeaderLabelAlgorithm: cose.AlgorithmES384,
		cose.HeaderLabelCritical:  []any{cose.HeaderLabelKeyID},
	})
	if err != nil {
		t.Fatalf("failed to marshal protected header with missing crit target: %v", err)
	}

	tcs := []struct {
		name    string
		quote   *pb.DiceQuote
		wantErr error
	}{
		{
			name:    "nil quote",
			quote:   nil,
			wantErr: errDiceQuoteNil,
		},
		{
			name:    "empty protected header",
			quote:   mutate(func(q *pb.DiceQuote) { q.ProtectedHeader = nil }),
			wantErr: errDiceProtectedHeaderEmpty,
		},
		{
			name:    "invalid protected header CBOR bytes",
			quote:   mutate(func(q *pb.DiceQuote) { q.ProtectedHeader = []byte{0xff} }),
			wantErr: errDiceProtectedHeaderInvalid,
		},
		{
			name:    "missing algorithm in protected header CBOR bytes",
			quote:   mutate(func(q *pb.DiceQuote) { q.ProtectedHeader = missingAlgProtectedBytes }),
			wantErr: errDiceAlgorithmInvalid,
		},
		{
			name:    "unsupported algorithm",
			quote:   mutate(func(q *pb.DiceQuote) { q.Algorithm = int64(cose.AlgorithmES256) }),
			wantErr: errDiceAlgorithmUnsupported,
		},
		{
			name:    "protected header algorithm mismatch with quote algorithm",
			quote:   mutate(func(q *pb.DiceQuote) { q.ProtectedHeader = es256ProtectedBytes }),
			wantErr: errDiceAlgorithmMismatch,
		},
		{
			name:    "unsupported crit label in protected header",
			quote:   mutate(func(q *pb.DiceQuote) { q.ProtectedHeader = unsupportedCritProtectedBytes }),
			wantErr: errDiceCritLabelUnsupported,
		},
		{
			name:    "missing crit target header in protected header",
			quote:   mutate(func(q *pb.DiceQuote) { q.ProtectedHeader = missingCritTargetProtectedBytes }),
			wantErr: errDiceProtectedHeaderInvalid,
		},
		{
			name:    "unsupported content type",
			quote:   mutate(func(q *pb.DiceQuote) { q.ContentType = "application/json" }),
			wantErr: errDiceContentTypeUnsupported,
		},
		{
			name:    "empty cert chain",
			quote:   mutate(func(q *pb.DiceQuote) { q.CertChain = nil }),
			wantErr: errDiceCertChainEmpty,
		},
		{
			name:    "empty cert element",
			quote:   mutate(func(q *pb.DiceQuote) { q.CertChain = [][]byte{{}} }),
			wantErr: errDiceCertEmpty,
		},
		{
			name:    "empty raw payload",
			quote:   mutate(func(q *pb.DiceQuote) { q.RawPayload = nil }),
			wantErr: errDicePayloadEmpty,
		},
		{
			name:    "non-map raw payload",
			quote:   mutate(func(q *pb.DiceQuote) { q.RawPayload = []byte{0x01} }),
			wantErr: errDicePayloadNotMap,
		},
		{
			name:    "invalid eat profile",
			quote:   mutate(func(q *pb.DiceQuote) { q.EatProfile = "1.2.3.4" }),
			wantErr: errDiceEatProfileUnsupported,
		},
		{
			name:    "nil TDQuoteBody",
			quote:   mutate(func(q *pb.DiceQuote) { q.TdQuoteBody = nil }),
			wantErr: ErrTDQuoteBodyNil,
		},
		{
			name:    "invalid reportData size",
			quote:   mutate(func(q *pb.DiceQuote) { q.TdQuoteBody.ReportData = []byte{0x01} }),
			wantErr: errDiceReportDataSize,
		},
		{
			name:    "invalid signature size",
			quote:   mutate(func(q *pb.DiceQuote) { q.Signature = []byte{0x01, 0x02} }),
			wantErr: errDiceSignatureSize,
		},
		{
			name:    "report_data mismatch with raw_payload",
			quote:   mutate(func(q *pb.DiceQuote) { q.TdQuoteBody.ReportData[0] ^= 0xff }),
			wantErr: errDicePayloadMismatch,
		},
		{
			name:    "issuer mismatch with raw_payload",
			quote:   mutate(func(q *pb.DiceQuote) { q.Issuer = "Forged Issuer" }),
			wantErr: errDicePayloadMismatch,
		},
		{
			name:    "subject mismatch with raw_payload",
			quote:   mutate(func(q *pb.DiceQuote) { q.Subject = "Forged Subject" }),
			wantErr: errDicePayloadMismatch,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkDiceQuoteEnvelope(tc.quote); !errors.Is(err, tc.wantErr) {
				t.Errorf("checkDiceQuoteEnvelope() error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
			if _, err := DiceQuoteToCOSESign1(tc.quote); !errors.Is(err, tc.wantErr) {
				t.Errorf("DiceQuoteToCOSESign1() error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
			if _, err := DiceQuoteToBytes(tc.quote); !errors.Is(err, tc.wantErr) {
				t.Errorf("DiceQuoteToBytes() error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

func TestDiceQuoteToProtoNegative(t *testing.T) {
	validProtected := map[any]any{cose.HeaderLabelAlgorithm: cose.AlgorithmES384}
	validUnprotected := map[any]any{
		cose.HeaderLabelContentType: diceContentType,
		cose.HeaderLabelX5Bag:       [][]byte{{0x01}},
	}
	validPayload := map[any]any{
		cwtClaimEatProfile: testEatProfileDEROID,
		cwtClaimReportData: make([]byte, ReportDataSize),
	}
	validSig := make([]byte, diceSignatureSize)
	validQuote := buildTestDiceQuoteCBOR(t, validProtected, validUnprotected, validPayload, validSig, true)

	tcs := []struct {
		name       string
		raw        []byte
		wantErr    error
		wantErrSub string
	}{
		{
			name:    "empty input",
			raw:     nil,
			wantErr: ErrRawQuoteEmpty,
		},
		{
			name:       "truncated CBOR",
			raw:        validQuote[:len(validQuote)/2],
			wantErrSub: "parsing DICE quote CBOR failed",
		},
		{
			name:       "trailing bytes after CBOR root",
			raw:        append(append([]byte{}, validQuote...), 0x00),
			wantErrSub: "parsing DICE quote CBOR failed",
		},
		{
			name: "exceed max CBOR nesting depth",
			raw: func() []byte {
				b := []byte{0xd8, 0x3d}
				for i := 0; i < maxCBORDepth+2; i++ {
					b = append(b, 0xd2)
				}
				return append(b, 0x00)
			}(),
			wantErrSub: "parsing DICE quote CBOR failed",
		},
		{
			name:    "unexpected outer CBOR tag",
			raw:     []byte{0xd8, 0x63, 0x84, 0x40, 0xa0, 0x40, 0x40},
			wantErr: errDiceCBORTagInvalid,
		},
		{
			name:    "empty protected header",
			raw:     buildTestDiceQuoteCBOR(t, nil, validUnprotected, validPayload, validSig, true),
			wantErr: errDiceProtectedHeaderEmpty,
		},
		{
			name:    "missing algorithm in protected header",
			raw:     buildTestDiceQuoteCBOR(t, map[any]any{int64(99): 1}, validUnprotected, validPayload, validSig, true),
			wantErr: errDiceAlgorithmInvalid,
		},
		{
			name:    "unsupported algorithm ES256 in protected header",
			raw:     buildTestDiceQuoteCBOR(t, map[any]any{cose.HeaderLabelAlgorithm: cose.AlgorithmES256}, validUnprotected, validPayload, validSig, true),
			wantErr: errDiceAlgorithmUnsupported,
		},
		{
			name: "unsupported critical header label in protected header",
			raw: buildTestDiceQuoteCBOR(
				t,
				map[any]any{
					cose.HeaderLabelAlgorithm: cose.AlgorithmES384,
					cose.HeaderLabelKeyID:     []byte{0x01},
					cose.HeaderLabelCritical:  []any{cose.HeaderLabelKeyID},
				},
				validUnprotected,
				validPayload,
				validSig,
				true,
			),
			wantErr: errDiceCritLabelUnsupported,
		},
		{
			name: "crit header present in unprotected header",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				map[any]any{
					cose.HeaderLabelCritical: []any{cose.HeaderLabelAlgorithm},
					cose.HeaderLabelX5Bag:    [][]byte{{0x01}},
				},
				validPayload,
				validSig,
				true,
			),
			wantErrSub: "crit: not allowed",
		},
		{
			name: "invalid kid type in unprotected header",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				map[any]any{
					cose.HeaderLabelKeyID: "not-a-byte-string",
					cose.HeaderLabelX5Bag: [][]byte{{0x01}},
				},
				validPayload,
				validSig,
				true,
			),
			wantErrSub: "kid: require bstr type",
		},
		{
			name: "invalid content-type type in unprotected header",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				map[any]any{
					cose.HeaderLabelContentType: 12345,
					cose.HeaderLabelX5Bag:       [][]byte{{0x01}},
				},
				validPayload,
				validSig,
				true,
			),
			wantErr: errDiceContentTypeInvalid,
		},
		{
			name: "both x5bag and x5chain in unprotected header",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				map[any]any{
					cose.HeaderLabelX5Bag:   [][]byte{{0x01}},
					cose.HeaderLabelX5Chain: [][]byte{{0x01}},
				},
				validPayload,
				validSig,
				true,
			),
			wantErr: errDiceCertChainConflict,
		},
		{
			name:    "missing certificate chain in unprotected header",
			raw:     buildTestDiceQuoteCBOR(t, validProtected, map[any]any{cose.HeaderLabelContentType: diceContentType}, validPayload, validSig, true),
			wantErr: errDiceCertChainMissing,
		},
		{
			name:    "empty certificate chain array in unprotected header",
			raw:     buildTestDiceQuoteCBOR(t, validProtected, map[any]any{cose.HeaderLabelX5Bag: []any{}}, validPayload, validSig, true),
			wantErr: errDiceCertChainEmpty,
		},
		{
			name:    "invalid certificate chain type in unprotected header",
			raw:     buildTestDiceQuoteCBOR(t, validProtected, map[any]any{cose.HeaderLabelX5Bag: "not-bytes-or-array"}, validPayload, validSig, true),
			wantErr: errDiceCertChainInvalid,
		},
		{
			name:    "invalid certificate element type in x5bag",
			raw:     buildTestDiceQuoteCBOR(t, validProtected, map[any]any{cose.HeaderLabelX5Bag: []any{"not-bytes"}}, validPayload, validSig, true),
			wantErr: errDiceCertInvalid,
		},
		{
			name:    "empty single certificate bstr in x5chain",
			raw:     buildTestDiceQuoteCBOR(t, validProtected, map[any]any{cose.HeaderLabelX5Chain: []byte{}}, validPayload, validSig, true),
			wantErr: errDiceCertEmpty,
		},
		{
			name:    "empty certificate bytes in x5bag",
			raw:     buildTestDiceQuoteCBOR(t, validProtected, map[any]any{cose.HeaderLabelX5Bag: [][]byte{{}}}, validPayload, validSig, true),
			wantErr: errDiceCertEmpty,
		},
		{
			name: "unsupported content-type in unprotected header",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				map[any]any{
					cose.HeaderLabelContentType: "application/cwt",
					cose.HeaderLabelX5Bag:       [][]byte{{0x01}},
				},
				validPayload,
				validSig,
				true,
			),
			wantErr: errDiceContentTypeUnsupported,
		},
		{
			name:    "empty CWT payload",
			raw:     buildTestDiceQuoteCBOR(t, validProtected, validUnprotected, []byte{}, validSig, true),
			wantErr: errDicePayloadEmpty,
		},
		{
			name:    "CWT payload is not a CBOR map",
			raw:     buildTestDiceQuoteCBOR(t, validProtected, validUnprotected, []byte{0x81, 0x01}, validSig, true),
			wantErr: errDicePayloadNotMap,
		},
		{
			name: "invalid issuer type in CWT payload",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				validUnprotected,
				map[any]any{
					cwtClaimIss:        12345,
					cwtClaimEatProfile: testEatProfileDEROID,
					cwtClaimReportData: make([]byte, ReportDataSize),
				},
				validSig,
				true,
			),
			wantErr: errDiceIssuerInvalid,
		},
		{
			name: "invalid subject type in CWT payload",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				validUnprotected,
				map[any]any{
					cwtClaimSub:        12345,
					cwtClaimEatProfile: testEatProfileDEROID,
					cwtClaimReportData: make([]byte, ReportDataSize),
				},
				validSig,
				true,
			),
			wantErr: errDiceSubjectInvalid,
		},
		{
			name:    "missing eat_profile in CWT payload",
			raw:     buildTestDiceQuoteCBOR(t, validProtected, validUnprotected, map[any]any{cwtClaimReportData: make([]byte, ReportDataSize)}, validSig, true),
			wantErr: errDiceEatProfileMissing,
		},
		{
			name: "invalid eat_profile type in CWT payload",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				validUnprotected,
				map[any]any{
					cwtClaimEatProfile: 12345,
					cwtClaimReportData: make([]byte, ReportDataSize),
				},
				validSig,
				true,
			),
			wantErr: errDiceEatProfileInvalid,
		},
		{
			name: "empty DER OID eat_profile in CWT payload",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				validUnprotected,
				map[any]any{
					cwtClaimEatProfile: []byte{},
					cwtClaimReportData: make([]byte, ReportDataSize),
				},
				validSig,
				true,
			),
			wantErr: errDiceDEROIDEmpty,
		},
		{
			name: "invalid DER OID eat_profile in CWT payload",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				validUnprotected,
				map[any]any{
					cwtClaimEatProfile: []byte{0xff, 0xff},
					cwtClaimReportData: make([]byte, ReportDataSize),
				},
				validSig,
				true,
			),
			wantErr: errDiceDEROIDInvalid,
		},
		{
			name: "wrong eat_profile OID in CWT payload",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				validUnprotected,
				map[any]any{
					cwtClaimEatProfile: "1.2.840.113549",
					cwtClaimReportData: make([]byte, ReportDataSize),
				},
				validSig,
				true,
			),
			wantErr: errDiceEatProfileUnsupported,
		},
		{
			name: "missing report_data in CWT payload",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				validUnprotected,
				map[any]any{cwtClaimEatProfile: testEatProfileDEROID},
				validSig,
				true,
			),
			wantErr: errDiceReportDataMissing,
		},
		{
			name: "invalid report_data type in CWT payload",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				validUnprotected,
				map[any]any{
					cwtClaimEatProfile: testEatProfileDEROID,
					cwtClaimReportData: "not-bytes",
				},
				validSig,
				true,
			),
			wantErr: errDiceReportDataInvalid,
		},
		{
			name: "wrong report_data size in CWT payload",
			raw: buildTestDiceQuoteCBOR(
				t,
				validProtected,
				validUnprotected,
				map[any]any{
					cwtClaimEatProfile: testEatProfileDEROID,
					cwtClaimReportData: []byte{0x01, 0x02},
				},
				validSig,
				true,
			),
			wantErr: errDiceReportDataSize,
		},
		{
			name:    "wrong signature size",
			raw:     buildTestDiceQuoteCBOR(t, validProtected, validUnprotected, validPayload, []byte{0x01, 0x02}, true),
			wantErr: errDiceSignatureSize,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DiceQuoteToProto(tc.raw)
			if err == nil {
				t.Fatalf("DiceQuoteToProto() succeeded, want error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("DiceQuoteToProto() error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
			if tc.wantErrSub != "" && !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Errorf("DiceQuoteToProto() error = %v, want substring %q", err, tc.wantErrSub)
			}
		})
	}

	if _, _, _, err := parseDiceUnprotectedHeader(cose.UnprotectedHeader{
		cose.HeaderLabelKeyID: "not-a-byte-string",
		cose.HeaderLabelX5Bag: [][]byte{{0x01}},
	}); !errors.Is(err, errDiceKeyIDInvalid) {
		t.Errorf("parseDiceUnprotectedHeader() error = %v, want errors.Is(_, %v)", err, errDiceKeyIDInvalid)
	}
}

func diceQuoteFuzzSeeds(f *testing.F) [][]byte {
	f.Helper()
	reportData := bytes.Repeat([]byte{0xab}, ReportDataSize)
	sig := bytes.Repeat([]byte{0xcd}, diceSignatureSize)
	return [][]byte{
		// Tag 61 (CWT) wrapping Tag 18 (COSE_Sign1) with x5bag array, crit, and DER OID eat_profile.
		buildTestDiceQuoteCBOR(
			f,
			map[any]any{
				cose.HeaderLabelAlgorithm: cose.AlgorithmES384,
				cose.HeaderLabelCritical:  []any{cose.HeaderLabelAlgorithm},
			},
			map[any]any{
				cose.HeaderLabelContentType: diceContentType,
				cose.HeaderLabelKeyID:       []byte{0x01, 0x02, 0x03, 0x04},
				cose.HeaderLabelX5Bag:       [][]byte{{0x30, 0x82, 0x01, 0x01}, {0x30, 0x82, 0x01, 0x02}},
			},
			map[any]any{
				cwtClaimIss:        "Test DICE Issuer",
				cwtClaimSub:        "Test DICE Subject",
				cwtClaimEatProfile: testEatProfileDEROID,
				cwtClaimReportData: reportData,
			},
			sig,
			true,
		),
		// Bare Tag 18 (COSE_Sign1) with single-cert bstr x5chain and text-string eat_profile.
		buildTestDiceQuoteCBOR(
			f,
			map[any]any{cose.HeaderLabelAlgorithm: cose.AlgorithmES384},
			map[any]any{cose.HeaderLabelX5Chain: []byte{0x30, 0x82, 0x01, 0x00}},
			map[any]any{
				cwtClaimEatProfile: diceEatProfileOID,
				cwtClaimReportData: reportData,
			},
			sig,
			false,
		),
		// Tag 61 with single-cert bstr x5bag and an extra unparsed CWT claim.
		buildTestDiceQuoteCBOR(
			f,
			map[any]any{cose.HeaderLabelAlgorithm: cose.AlgorithmES384},
			map[any]any{cose.HeaderLabelX5Bag: []byte{0x30, 0x82, 0x01, 0x03}},
			map[any]any{
				cwtClaimEatProfile: testEatProfileDEROID,
				cwtClaimReportData: reportData,
				int64(999):         []byte{0xde, 0xad},
			},
			sig,
			true,
		),
	}
}

func FuzzDiceQuoteToProto(f *testing.F) {
	for _, seed := range diceQuoteFuzzSeeds(f) {
		if _, err := DiceQuoteToProto(seed); err != nil {
			f.Fatalf("DiceQuoteToProto() failed on seed: %v", err)
		}
		f.Add(seed)
	}
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		quote, err := DiceQuoteToProto(data)
		if err != nil {
			if quote != nil {
				t.Errorf("DiceQuoteToProto() returned non-nil quote on error: %v", err)
			}
			return
		}
		if quote == nil {
			t.Fatal("DiceQuoteToProto() returned nil quote without error")
		}
		// DiceQuoteToProto accepts bare Tag 18, x5chain, single-cert bstr, and
		// non-canonical CBOR, while DiceQuoteToBytes normalizes to Tag 61 with an
		// x5bag array, so check semantic round-trip equality and canonical
		// re-encoding stability rather than byte equality with data.
		encoded, err := DiceQuoteToBytes(quote)
		if err != nil {
			t.Fatalf("DiceQuoteToBytes() failed on quote parsed by DiceQuoteToProto: %v", err)
		}
		if !isDiceQuoteBytes(encoded) {
			t.Errorf("isDiceQuoteBytes() = false on DiceQuoteToBytes() output")
		}
		reparsed, err := DiceQuoteToProto(encoded)
		if err != nil {
			t.Fatalf("DiceQuoteToProto() failed on DiceQuoteToBytes() output: %v", err)
		}
		if !proto.Equal(quote, reparsed) {
			t.Errorf("DiceQuoteToProto() re-parse differs from original")
		}
		reencoded, err := DiceQuoteToBytes(reparsed)
		if err != nil {
			t.Fatalf("DiceQuoteToBytes() failed on re-parsed quote: %v", err)
		}
		if !bytes.Equal(encoded, reencoded) {
			t.Errorf("DiceQuoteToBytes() is not deterministic: got %d bytes, want %d bytes; first difference at offset %d", len(reencoded), len(encoded), firstDiff(encoded, reencoded))
		}
	})
}

func FuzzDiceQuoteToBytes(f *testing.F) {
	for _, seed := range diceQuoteFuzzSeeds(f) {
		quote, err := DiceQuoteToProto(seed)
		if err != nil {
			f.Fatalf("DiceQuoteToProto() failed on seed: %v", err)
		}
		raw, err := proto.Marshal(quote)
		if err != nil {
			f.Fatalf("proto.Marshal() failed on seed: %v", err)
		}
		f.Add(raw)
	}
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		quote := &pb.DiceQuote{}
		if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(data, quote); err != nil {
			return
		}
		if err := checkDiceQuoteEnvelope(quote); err != nil {
			return
		}
		encoded, err := DiceQuoteToBytes(quote)
		if err != nil {
			t.Fatalf("DiceQuoteToBytes() failed on quote accepted by checkDiceQuoteEnvelope: %v", err)
		}
		reparsed, err := DiceQuoteToProto(encoded)
		if err != nil {
			t.Fatalf("DiceQuoteToProto() failed on DiceQuoteToBytes() output: %v", err)
		}
		// DiceQuoteToProto currently populates only ReportData in TdQuoteBody;
		// compare the full quote once measurement parsing and consistency checks
		// are implemented.
		want := proto.Clone(quote).(*pb.DiceQuote)
		want.TdQuoteBody = &pb.TDQuoteBodyV5{
			ReportData: quote.GetTdQuoteBody().GetReportData(),
		}
		if !proto.Equal(want, reparsed) {
			t.Errorf("DiceQuoteToProto(DiceQuoteToBytes(quote)) differs from quote:\ngot:  %v\nwant: %v", reparsed, want)
		}
	})
}
