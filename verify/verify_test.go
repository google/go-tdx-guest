// Copyright 2023 Google LLC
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

package verify

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	testcases "github.com/google/go-tdx-guest/testing"
	"github.com/google/go-tdx-guest/testing/testdata"
	"github.com/google/logger"
)

var (
	// Adjust currentTime to compare against so that the validity with respect to time is always true.
	currentTime = time.Date(2023, time.July, 1, 1, 0, 0, 0, time.UTC)

	// Adjust futureTime to compare against so that the validity with respect to time fails.
	futureTime = time.Date(2053, time.July, 1, 1, 0, 0, 0, time.UTC)
)

func testTimeSet(timestamp time.Time) *TimeSet {
	return &TimeSet{
		PckCertChain: timestamp,
		TcbInfo:      timestamp,
		QeIdentity:   timestamp,
		PckCrl:       timestamp,
		RootCaCrl:    timestamp,
	}
}

func setTcbSvnValues(sgxSvn byte, tdxSvn byte, tdxTcbcomponents *[]pcs.TcbComponent, sgxTcbcomponents *[]pcs.TcbComponent) {
	sgxComponents := *sgxTcbcomponents
	tdxComponents := *tdxTcbcomponents
	for i := 0; i < len(sgxComponents); i++ {
		sgxComponents[i].Svn = sgxSvn
		tdxComponents[i].Svn = tdxSvn
	}
}

func TestMain(m *testing.M) {
	logger.Init("VerifyTestLog", false, false, os.Stderr)
	os.Exit(m.Run())
}

func TestParsePckChain(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractChainFromQuote(quote); err != nil {
		t.Fatal(err)
	}

	certChain := quote.(*pb.QuoteV4).SignedData.CertificationData.QeReportCertificationData.PckCertificateChainData.PckCertChain
	certChain = append(certChain, 0)
	quote.(*pb.QuoteV4).SignedData.CertificationData.QeReportCertificationData.PckCertificateChainData.PckCertChain = certChain
	if _, err := ExtractChainFromQuote(quote); err != nil {
		t.Error(err)
	}

	certChain[len(certChain)-1] = 1
	quote.(*pb.QuoteV4).SignedData.CertificationData.QeReportCertificationData.PckCertificateChainData.PckCertChain = certChain
	if _, err := ExtractChainFromQuote(quote); err == nil {
		t.Error("Expected error but got none")
	}
}

func TestPckCertificateExtensions(t *testing.T) {
	testcases := []struct {
		name       string
		rawQuote   []byte
		ppidBytes  []byte
		fmspcBytes []byte
		pceIDBytes []byte
		piidBytes  []byte
		tcb        *pcs.PckCertTCB
	}{
		{
			name:       "TDX Prod Quote",
			rawQuote:   testdata.RawQuote,
			ppidBytes:  []byte{8, 157, 223, 219, 156, 3, 89, 200, 42, 59, 199, 113, 146, 57, 87, 78},
			fmspcBytes: []byte{80, 128, 111, 0, 0, 0},
			pceIDBytes: []byte{0, 0},
			piidBytes:  []byte{140, 49, 77, 23, 210, 5, 223, 175, 203, 236, 187, 0, 252, 135, 239, 247},
			tcb: &pcs.PckCertTCB{
				PCESvn:           11,
				CPUSvn:           []byte{3, 3, 2, 2, 2, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0},
				CPUSvnComponents: []byte{3, 3, 2, 2, 2, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0},
			},
		},
		{
			name:       "TDX Prod Quote V5",
			rawQuote:   testdata.RawQuoteV5,
			ppidBytes:  []byte{39, 52, 182, 84, 245, 83, 89, 104, 151, 234, 173, 251, 86, 103, 169, 84},
			fmspcBytes: []byte{144, 192, 111, 0, 0, 0},
			pceIDBytes: []byte{0, 0},
			piidBytes:  []byte{5, 109, 3, 80, 37, 9, 136, 128, 138, 157, 9, 16, 63, 62, 84, 213},
			tcb: &pcs.PckCertTCB{
				PCESvn:           13,
				CPUSvn:           []byte{4, 4, 2, 2, 4, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0},
				CPUSvnComponents: []byte{4, 4, 2, 2, 4, 1, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0},
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			quote, err := abi.QuoteToProto(tc.rawQuote)
			if err != nil {
				t.Fatal(err)
			}
			chain, err := ExtractChainFromQuote(quote)
			if err != nil {
				t.Fatal(err)
			}
			pckExt := &pcs.PckExtensions{}
			pckExt.PPID = hex.EncodeToString(tc.ppidBytes)
			pckExt.FMSPC = hex.EncodeToString(tc.fmspcBytes)
			pckExt.PCEID = hex.EncodeToString(tc.pceIDBytes)
			pckExt.PIID = hex.EncodeToString(tc.piidBytes)
			pckExt.TCB = *tc.tcb
			ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
			if err != nil {
				t.Fatal(err)
			}

			if !cmp.Equal(ext, pckExt) {
				t.Errorf("PCK certificate's extension(%v), does not match with expected extension(%v)", ext, pckExt)
			}
		})
	}
}

func TestVerifyPckChainWithoutRevocation(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	pckChain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyEvidence(quote, &Options{CheckRevocations: false, GetCollateral: false, chain: pckChain, Now: testTimeSet(currentTime)}); err != nil {
		t.Error(err)
	}
}

func TestNegativeVerifyPckChainWithoutRevocation(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	pckChain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	wantErr := "error verifying PCK Certificate: x509: certificate has expired or is not yet valid: current time 2053-07-01T01:00:00Z is after 2029-09-20T13:20:31Z (true)"
	if err := verifyEvidence(quote, &Options{CheckRevocations: false, GetCollateral: false, chain: pckChain, Now: testTimeSet(futureTime)}); err == nil || err.Error() != wantErr {
		t.Errorf("Certificates Expired: verifyEvidence() = %v. Want error: %v.", err, wantErr)
	}
}

func TestVerifyPckLeafCertificate(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	pckChain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	pckLeafCert := pckChain.PCKCertificate
	opts := &Options{CheckRevocations: false, GetCollateral: false, TrustedRoots: nil, chain: pckChain}
	chains, err := pckLeafCert.Verify(x509Options(opts.TrustedRoots, pckChain.IntermediateCertificate, currentTime))

	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 1 {
		t.Fatalf("x509 verification returned %d chains, want 1", len(chains))
	}
	if len(chains[0]) != 3 {
		t.Fatalf("x509 verification returned a chain of length %d, want length 3", len(chains[0]))
	}
	if !chains[0][0].Equal(pckChain.PCKCertificate) {
		t.Errorf("PCK verification chain did not start with the PCK Leaf certificate: %v", chains[0][0])
	}
	if !chains[0][1].Equal(pckChain.IntermediateCertificate) {
		t.Errorf("PCK verification chain did not step to with the Intermediate CA certificate: %v", chains[0][1])
	}
	if !chains[0][2].Equal(trustedRootCertificate) {
		t.Errorf("PCK verification chain did not end with the Trusted Root certificate: %v", chains[0][2])
	}
}

func TestValidateX509Certificate(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	pckChain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateX509Cert(pckChain.PCKCertificate, 3, x509.ECDSAWithSHA256, x509.ECDSA, "P-256"); err != nil {
		t.Error(err)
	}
}

func TestNegativeValidateX509Certificate(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	pckChain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}

	type input struct {
		cert               *x509.Certificate
		version            int
		signatureAlgorithm x509.SignatureAlgorithm
		publicKeyAlgorithm x509.PublicKeyAlgorithm
		curve              string
	}
	tests := []struct {
		name    string
		input   input
		wantErr string
	}{
		{
			name: "Version Invalid",
			input: input{
				cert:               pckChain.PCKCertificate,
				version:            4,
				signatureAlgorithm: x509.ECDSAWithSHA256,
				publicKeyAlgorithm: x509.ECDSA,
				curve:              "P-256",
			},
			wantErr: "certificate's version found 3. Expected 4",
		},
		{
			name: "Signature Algorithm Invalid",
			input: input{
				cert:               pckChain.PCKCertificate,
				version:            3,
				signatureAlgorithm: x509.ECDSAWithSHA1,
				publicKeyAlgorithm: x509.ECDSA,
				curve:              "P-256",
			},
			wantErr: "certificate's signature algorithm found ECDSA-SHA256. Expected ECDSA-SHA1",
		},
		{
			name: "Public Key Algorithm Invalid",
			input: input{
				cert:               pckChain.PCKCertificate,
				version:            3,
				signatureAlgorithm: x509.ECDSAWithSHA256,
				publicKeyAlgorithm: x509.Ed25519,
				curve:              "P-256",
			},
			wantErr: "certificate's public Key algorithm found ECDSA. Expected Ed25519",
		},
		{
			name: "Public Key Curve Invalid",
			input: input{
				cert:               pckChain.PCKCertificate,
				version:            3,
				signatureAlgorithm: x509.ECDSAWithSHA256,
				publicKeyAlgorithm: x509.ECDSA,
				curve:              "P-300",
			},
			wantErr: `certificate's public key curve is "P-256". Expected "P-300"`,
		},
	}

	for _, tc := range tests {
		if err := validateX509Cert(tc.input.cert, tc.input.version, tc.input.signatureAlgorithm, tc.input.publicKeyAlgorithm, tc.input.curve); err == nil || err.Error() != tc.wantErr {
			t.Errorf("%s: validateX509Cert() = %v. Want error %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestRawQuoteVerifyWithoutCollateral(t *testing.T) {
	options := &Options{CheckRevocations: false, GetCollateral: false, Now: testTimeSet(currentTime)}
	for name, rawTdxQuote := range rawTdxQuoteFuncs {
		t.Run(name, func(t *testing.T) {
			if err := rawTdxQuote(testdata.RawQuote, options); err != nil {
				t.Errorf("%s() returned unexpected error: %v", name, err)
			}
		})
	}
}

func TestRawQuoteV5VerifyWithoutCollateral(t *testing.T) {
	currentTime := time.Date(2026, time.February, 3, 1, 0, 0, 0, time.UTC)
	options := &Options{CheckRevocations: false, GetCollateral: false, Now: testTimeSet(currentTime)}
	for name, rawTdxQuote := range rawTdxQuoteFuncs {
		t.Run(name, func(t *testing.T) {
			if err := rawTdxQuote(testdata.RawQuoteV5, options); err != nil {
				t.Errorf("%s() returned unexpected error: %v", name, err)
			}
		})
	}
}

func TestRawQuoteVerifyWithoutCollateralAndCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	options := &Options{CheckRevocations: false, GetCollateral: false, Now: testTimeSet(currentTime)}
	if err := RawTdxQuoteContext(ctx, testdata.RawQuote, options); err != nil {
		t.Errorf("cancelled context caused error even though GetCollateral=false: %v", err)
	}
}

func TestVerifyQuoteV4(t *testing.T) {
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("Quote is not a QuoteV4")
	}
	pckChain, err := ExtractChainFromQuote(anyQuote)
	if err != nil {
		t.Fatal(err)
	}
	options := &Options{CheckRevocations: false, GetCollateral: false, chain: pckChain, Now: testTimeSet(currentTime)}
	if err := verifyQuote(quote, options); err != nil {
		t.Error(err)
	}
}

func TestVerifyQuoteV5(t *testing.T) {
	anyQuote, err := abi.QuoteToProto(testdata.RawQuoteV5)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV5)
	if !ok {
		t.Fatal("Quote is not a QuoteV5")
	}
	pckChain, err := ExtractChainFromQuote(anyQuote)
	if err != nil {
		t.Fatal(err)
	}
	currentTime := time.Date(2026, time.February, 3, 1, 0, 0, 0, time.UTC)
	options := &Options{CheckRevocations: false, GetCollateral: false, chain: pckChain, Now: testTimeSet(currentTime)}
	if err := verifyQuote(quote, options); err != nil {
		t.Error(err)
	}
}

func TestNegativeVerification(t *testing.T) {
	tests := []struct {
		name        string
		changeIndex int
		changeValue byte
		wantErr     string
	}{
		{
			name:        "Version byte Changed",
			changeIndex: 0x00,
			changeValue: 3,
			wantErr:     "could not convert raw bytes to Quote: quote format not supported",
		},
		{
			name:        "Signed data size byte Changed",
			changeIndex: 0x278,
			changeValue: 0x10,
			wantErr:     "could not convert raw bytes to Quote: size of certificate data is 0xf8a. Expected size 0x1045",
		},
		{
			name:        "Certificate chain byte Changed",
			changeIndex: 0x1343,
			changeValue: 0x32,
			wantErr:     ErrPCKCertChainInvalid.Error(),
		},
		{
			name:        "Root Certificate byte Changed",
			changeIndex: 0x1329,
			changeValue: 0x32,
			wantErr:     "unable to validate root cert: certificate signature verification using parent certificate failed: x509: ECDSA verification failure",
		},
		{
			name:        "Intermediate Certificate byte Changed",
			changeIndex: 0xF5F,
			changeValue: 0x32,
			wantErr:     `unable to validate Intermediate CA certificate: certificate signature verification using parent certificate failed: x509: ECDSA verification failure`,
		},
		{
			name:        "PCK Certificate byte Changed",
			changeIndex: 0xB77,
			changeValue: 0x32,
			wantErr:     `unable to validate PCK leaf certificate: certificate signature verification using parent certificate failed: x509: ECDSA verification failure`,
		},
		{
			name:        "Header Byte Changed",
			changeIndex: 0x1E,
			changeValue: 0x32,
			wantErr:     "unable to verify message digest using quote's signature and ecdsa attestation key",
		},
		{
			name:        "TD Quote Body Changed",
			changeIndex: 0x3C,
			changeValue: 0x32,
			wantErr:     "unable to verify message digest using quote's signature and ecdsa attestation key",
		},
	}
	options := &Options{CheckRevocations: false, GetCollateral: false, TrustedRoots: nil, Now: testTimeSet(currentTime)}
	rawQuote := make([]byte, len(testdata.RawQuote))

	for _, tc := range tests {
		copy(rawQuote, testdata.RawQuote)
		rawQuote[tc.changeIndex] = tc.changeValue
		if err := RawTdxQuote(rawQuote, options); err == nil || err.Error() != tc.wantErr {
			t.Errorf("%s: RawTdxQuote() = %v. Want error %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestGetPckCrl(t *testing.T) {
	getter := testcases.TestGetter
	ca := platformIssuerID
	collateral := &Collateral{}
	if err := getPckCrl(context.Background(), ca, getter, collateral); err != nil {
		t.Error(err)
	}
}

func TestGetTcbInfo(t *testing.T) {
	getter := testcases.TestGetter
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	collateral := &Collateral{}
	if err := getTcbInfo(context.Background(), fmspc, getter, collateral); err != nil {
		t.Error(err)
	}
}

func TestGetQeIdentity(t *testing.T) {
	getter := testcases.TestGetter
	collateral := &Collateral{}
	if err := getQeIdentity(context.Background(), getter, collateral); err != nil {
		t.Error(err)
	}
}

// signedResponseFields returns the raw bytes of the name field and of the signature field of a PCS response body.
func signedResponseFields(t *testing.T, name string, body []byte) (signedBody, signature json.RawMessage) {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatalf("json.Unmarshal() of the %s response failed: %v", name, err)
	}
	signedBody, signature = fields[name], fields["signature"]
	if signedBody == nil || signature == nil {
		t.Fatalf("the %s response does not have the %q and \"signature\" fields", name, name)
	}
	return signedBody, signature
}

func TestGetTcbInfoDecodesSignedBody(t *testing.T) {
	const (
		fmspc = "50806f000000"
		// otherTcbInfo differs from the TCB info of the sample response in every field that it sets.
		otherTcbInfo = `{"id":"other","fmspc":"ffffffffffff","tdxModuleIdentities":[{"id":"other"}],"tcbLevels":[]}`
	)
	signedBody, signature := signedResponseFields(t, tcbInfoPhrase, testdata.TcbInfoBody)
	// The signature of the response covers signedBody, so getTcbInfo must decode the TCB info from these bytes.
	var want pcs.TdxTcbInfo
	if err := json.Unmarshal(signedBody, &want.TcbInfo); err != nil {
		t.Fatalf("json.Unmarshal() of the signed TCB info failed: %v", err)
	}
	if err := json.Unmarshal(signature, &want.Signature); err != nil {
		t.Fatalf("json.Unmarshal() of the TCB info signature failed: %v", err)
	}

	tests := []struct {
		name string
		body string
	}{
		{
			name: "sample_response",
			body: string(testdata.TcbInfoBody),
		},
		{
			name: "field_with_other_case_after_tcb_info",
			body: fmt.Sprintf(`{"tcbInfo":%s,"signature":%s,"tcbinfo":%s}`, signedBody, signature, otherTcbInfo),
		},
		{
			name: "field_with_other_case_before_tcb_info",
			body: fmt.Sprintf(`{"TCBINFO":%s,"tcbInfo":%s,"signature":%s}`, otherTcbInfo, signedBody, signature),
		},
		{
			name: "field_with_same_name_before_tcb_info",
			body: fmt.Sprintf(`{"tcbInfo":%s,"tcbInfo":%s,"signature":%s}`, otherTcbInfo, signedBody, signature),
		},
		{
			name: "signature_with_other_case",
			body: fmt.Sprintf(`{"tcbInfo":%s,"signature":%s,"SIGNATURE":"00"}`, signedBody, signature),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			getter := &testcases.Getter{
				Responses: map[string]testcases.HTTPResponse{
					pcs.TcbInfoURL(fmspc): {Header: testcases.TcbInfoHeader, Body: []byte(tc.body)},
				},
			}
			collateral := &Collateral{}
			if err := getTcbInfo(context.Background(), fmspc, getter, collateral); err != nil {
				t.Fatalf("getTcbInfo() failed: %v", err)
			}
			if !bytes.Equal(collateral.TcbInfoBody, signedBody) {
				t.Errorf("getTcbInfo() set TcbInfoBody to %s, want %s", collateral.TcbInfoBody, signedBody)
			}
			if diff := cmp.Diff(want, collateral.TdxTcbInfo); diff != "" {
				t.Errorf("getTcbInfo() set a TdxTcbInfo that differs from the signed TCB info (-want +got):\n%s", diff)
			}
		})
	}
}

func TestGetTcbInfoMissingSignature(t *testing.T) {
	const fmspc = "50806f000000"
	signedBody, _ := signedResponseFields(t, tcbInfoPhrase, testdata.TcbInfoBody)
	getter := &testcases.Getter{
		Responses: map[string]testcases.HTTPResponse{
			pcs.TcbInfoURL(fmspc): {Header: testcases.TcbInfoHeader, Body: []byte(fmt.Sprintf(`{"tcbInfo":%s}`, signedBody))},
		},
	}
	wantErr := `"signature" field is missing in the response received`
	if err := getTcbInfo(context.Background(), fmspc, getter, &Collateral{}); err == nil || err.Error() != wantErr {
		t.Errorf("getTcbInfo() = %v. Want error %v", err, wantErr)
	}
}

func TestGetQeIdentityDecodesSignedBody(t *testing.T) {
	// otherQeIdentity differs from the QE identity of the sample response in every field that it sets. Its TCB level
	// sets advisoryIDs, which the TCB level of the sample response does not set.
	const otherQeIdentity = `{"id":"other","isvprodid":65535,"tcbLevels":[{"advisoryIDs":["other"]}]}`
	signedBody, signature := signedResponseFields(t, enclaveIdentityPhrase, testdata.QeIdentityBody)
	// The signature of the response covers signedBody, so getQeIdentity must decode the QE identity from these bytes.
	var want pcs.QeIdentity
	if err := json.Unmarshal(signedBody, &want.EnclaveIdentity); err != nil {
		t.Fatalf("json.Unmarshal() of the signed QE identity failed: %v", err)
	}
	if err := json.Unmarshal(signature, &want.Signature); err != nil {
		t.Fatalf("json.Unmarshal() of the QE identity signature failed: %v", err)
	}

	tests := []struct {
		name string
		body string
	}{
		{
			name: "sample_response",
			body: string(testdata.QeIdentityBody),
		},
		{
			name: "field_with_other_case_after_enclave_identity",
			body: fmt.Sprintf(`{"enclaveIdentity":%s,"signature":%s,"enclaveidentity":%s}`, signedBody, signature, otherQeIdentity),
		},
		{
			name: "field_with_other_case_before_enclave_identity",
			body: fmt.Sprintf(`{"ENCLAVEIDENTITY":%s,"enclaveIdentity":%s,"signature":%s}`, otherQeIdentity, signedBody, signature),
		},
		{
			name: "field_with_same_name_before_enclave_identity",
			body: fmt.Sprintf(`{"enclaveIdentity":%s,"enclaveIdentity":%s,"signature":%s}`, otherQeIdentity, signedBody, signature),
		},
		{
			name: "signature_with_other_case",
			body: fmt.Sprintf(`{"enclaveIdentity":%s,"signature":%s,"SIGNATURE":"00"}`, signedBody, signature),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			getter := &testcases.Getter{
				Responses: map[string]testcases.HTTPResponse{
					pcs.QeIdentityURL(): {Header: testcases.QeIdentityHeader, Body: []byte(tc.body)},
				},
			}
			collateral := &Collateral{}
			if err := getQeIdentity(context.Background(), getter, collateral); err != nil {
				t.Fatalf("getQeIdentity() failed: %v", err)
			}
			if !bytes.Equal(collateral.EnclaveIdentityBody, signedBody) {
				t.Errorf("getQeIdentity() set EnclaveIdentityBody to %s, want %s", collateral.EnclaveIdentityBody, signedBody)
			}
			if diff := cmp.Diff(want, collateral.QeIdentity); diff != "" {
				t.Errorf("getQeIdentity() set a QeIdentity that differs from the signed QE identity (-want +got):\n%s", diff)
			}
		})
	}
}

func TestGetQeIdentityMissingSignature(t *testing.T) {
	signedBody, _ := signedResponseFields(t, enclaveIdentityPhrase, testdata.QeIdentityBody)
	getter := &testcases.Getter{
		Responses: map[string]testcases.HTTPResponse{
			pcs.QeIdentityURL(): {Header: testcases.QeIdentityHeader, Body: []byte(fmt.Sprintf(`{"enclaveIdentity":%s}`, signedBody))},
		},
	}
	wantErr := `"signature" field is missing in the response received`
	if err := getQeIdentity(context.Background(), getter, &Collateral{}); err == nil || err.Error() != wantErr {
		t.Errorf("getQeIdentity() = %v. Want error %v", err, wantErr)
	}
}

func TestGetRootCRL(t *testing.T) {
	getter := testcases.TestGetter
	collateral := &Collateral{}
	if err := getQeIdentity(context.Background(), getter, collateral); err != nil {
		t.Fatal(err)
	}

	if err := getRootCrl(context.Background(), getter, collateral); err != nil {
		t.Error(err)
	}
}

func TestExtractFmspcAndCaFromPckCert(t *testing.T) {
	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := extractCaFromPckCert(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}
	if ca != platformIssuerID {
		t.Errorf("ca extracted from PCK certificate (%q), does not match with expected ca (%q)", ca, platformIssuerID)
	}
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	exts, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}
	if exts.FMSPC != fmspc {
		t.Errorf("fmspc extracted from PCK cert(%v), does not match with expected fmspc(%v)", exts.FMSPC, fmspc)
	}
}

func TestObtainAndVerifyCollateral(t *testing.T) {
	getter := testcases.TestGetter

	ca := platformIssuerID
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)
	options := &Options{GetCollateral: true, CheckRevocations: true, Getter: getter, Now: testTimeSet(currentTime)}
	collateral, err := obtainCollateral(context.Background(), fmspc, ca, options)
	if err != nil {
		t.Fatal(err)
	}
	options.collateral = collateral
	if err := verifyCollateral(options); err != nil {
		t.Error(err)
	}
}

func TestNegativeObtainAndVerifyCollateral(t *testing.T) {
	getter := testcases.TestGetter
	ca := platformIssuerID
	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	options := &Options{GetCollateral: true, CheckRevocations: true, Getter: getter, Now: testTimeSet(futureTime)}
	collateral, err := obtainCollateral(context.Background(), fmspc, ca, options)
	if err != nil {
		t.Fatal(err)
	}
	options.collateral = collateral
	wantErr := "tcbInfo has expired"
	if err := verifyCollateral(options); err == nil || err.Error() != wantErr {
		t.Errorf("Collaterals Expired: verifyCollateral() = %v. Want error %v", err, wantErr)
	}
}

func TestVerifyUsingTcbInfoV4(t *testing.T) {
	getter := testcases.TestGetter

	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	collateral := &Collateral{}
	if err := getTcbInfo(context.Background(), fmspc, getter, collateral); err != nil {
		t.Fatal(err)
	}
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ExtractChainFromQuote(anyQuote)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}

	tcbInfo := collateral.TdxTcbInfo.TcbInfo

	// Due to updated SVN values in the sample response, it will result in TCB status failure,
	// when compared to the TD Quote Body's TeeTcbSvn value.
	// For the purpose of testing, converting all SVNs value to 0
	setTcbSvnValues(0, 0, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}

	testCases := []struct {
		name         string
		fmspcMutator func(string) string
	}{
		{
			name:         "as is",
			fmspcMutator: func(s string) string { return s },
		},
		{
			name:         "uppercase",
			fmspcMutator: strings.ToUpper,
		},
		{
			name:         "lowercase",
			fmspcMutator: strings.ToLower,
		},
	}
	originalFmspc := tcbInfo.Fmspc
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tcbInfo.Fmspc = tc.fmspcMutator(originalFmspc)
			if err := verifyTdQuoteBody(quote.GetTdQuoteBody(), &tdQuoteBodyOptions{tcbInfo: tcbInfo, pckCertExtensions: ext}); err != nil {
				t.Errorf("verifyTdQuoteBody() failed with %s FMSPC value: %v", tc.name, err)
			}
		})
	}
}

func TestVerifyUsingTcbInfoV5(t *testing.T) {
	getter := testcases.TestGetter

	anyQuote, err := abi.QuoteToProto(testdata.RawQuoteV5)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ExtractChainFromQuote(anyQuote)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}
	fmspc := ext.FMSPC
	collateral := &Collateral{}

	if err := getTcbInfo(context.Background(), fmspc, getter, collateral); err != nil {
		t.Fatal(err)
	}
	tcbInfo := collateral.TdxTcbInfo.TcbInfo

	quote, ok := anyQuote.(*pb.QuoteV5)
	if !ok {
		t.Fatal("quote is not a QuoteV5")
	}
	tdQuoteBody := quote.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5()

	testCases := []struct {
		name         string
		fmspcMutator func(string) string
	}{
		{
			name:         "as is",
			fmspcMutator: func(s string) string { return s },
		},
		{
			name:         "uppercase",
			fmspcMutator: strings.ToUpper,
		},
		{
			name:         "lowercase",
			fmspcMutator: strings.ToLower,
		},
	}
	originalFmspc := tcbInfo.Fmspc
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tcbInfo.Fmspc = tc.fmspcMutator(originalFmspc)
			if err := verifyTdQuoteBody(tdQuoteBody, &tdQuoteBodyOptions{tcbInfo: tcbInfo, pckCertExtensions: ext}); err != nil {
				t.Errorf("verifyTdQuoteBody() failed with %s FMSPC value: %v", tc.name, err)
			}
		})
	}
}

func TestNegativeVerifyUsingTcbInfoV4(t *testing.T) {
	getter := testcases.TestGetter

	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	collateral := &Collateral{}
	if err := getTcbInfo(context.Background(), fmspc, getter, collateral); err != nil {
		t.Fatal(err)
	}
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}
	chain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}

	tcbInfo := collateral.TdxTcbInfo.TcbInfo
	var sampleTcbInfo pcs.TdxTcbInfo

	sampleTcbInfo.TcbInfo = tcbInfo
	sampleTcbInfo.TcbInfo.Fmspc = "11111f000000"
	wantErr := `FMSPC from PCK Certificate("50806f000000") is not equal to FMSPC value from Intel PCS's reported TDX TCB info("11111f000000")`
	if err := verifyTdQuoteBody(quote.GetTdQuoteBody(), &tdQuoteBodyOptions{tcbInfo: sampleTcbInfo.TcbInfo, pckCertExtensions: ext}); err == nil || err.Error() != wantErr {
		t.Errorf("FMSPC value changed: VerifyTdQuoteBody() = %v. Want error %v", err, wantErr)
	}

	sampleTcbInfo.TcbInfo = tcbInfo
	sampleTcbInfo.TcbInfo.PceID = "1111"
	wantErr = `PCEID from PCK Certificate("0000") is not equal to PCEID from Intel PCS's reported TDX TCB info("1111")`
	if err := verifyTdQuoteBody(quote.GetTdQuoteBody(), &tdQuoteBodyOptions{tcbInfo: sampleTcbInfo.TcbInfo, pckCertExtensions: ext}); err == nil || err.Error() != wantErr {
		t.Errorf("PCEID value changed: verifyUsingTcbInfo() = %v. Want error %v", err, wantErr)
	}

	sampleTcbInfo.TcbInfo = tcbInfo
	sampleTcbInfo.TcbInfo.TdxModule.Mrsigner.Bytes = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	wantErr = `MRSIGNERSEAM value from TD Quote Body("000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000") is not equal to TdxModule.Mrsigner field in Intel PCS's reported TDX TCB info("0102030405060708090a")`
	if err := verifyTdQuoteBody(quote.GetTdQuoteBody(), &tdQuoteBodyOptions{tcbInfo: sampleTcbInfo.TcbInfo, pckCertExtensions: ext}); err == nil || err.Error() != wantErr {
		t.Errorf("Mrsigner value changed: verifyUsingTcbInfo() = %v. Want error %v", err, wantErr)
	}

	sampleTcbInfo.TcbInfo = tcbInfo
	sampleTcbInfo.TcbInfo.TdxModule.Attributes.Bytes = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	wantErr = `AttributesMask value("0000000000000000") is not equal to TdxModule.Attributes field in Intel PCS's reported TDX TCB info("0102030405060708090a")`
	if err := verifyTdQuoteBody(quote.GetTdQuoteBody(), &tdQuoteBodyOptions{tcbInfo: sampleTcbInfo.TcbInfo, pckCertExtensions: ext}); err == nil || err.Error() != wantErr {
		t.Errorf("Attributes value changed: verifyUsingTcbInfo() = %v. Want error %v", err, wantErr)
	}
}

func TestVerifyUsingQeIdentityV4(t *testing.T) {
	getter := testcases.TestGetter

	collateral := &Collateral{}
	if err := getQeIdentity(context.Background(), getter, collateral); err != nil {
		t.Fatal(err)
	}
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("Quote is not a QuoteV4")
	}

	qeIdentity := collateral.QeIdentity.EnclaveIdentity
	qeReport := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetQeReport()

	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &qeIdentity}); err != nil {
		t.Error(err)
	}
}

func TestVerifyUsingQeIdentityV5(t *testing.T) {
	getter := testcases.TestGetter

	collateral := &Collateral{}
	if err := getQeIdentity(context.Background(), getter, collateral); err != nil {
		t.Fatal(err)
	}

	anyQuote, err := abi.QuoteToProto(testdata.RawQuoteV5)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV5)
	if !ok {
		t.Fatal("quote is not a QuoteV5")
	}

	qeIdentity := collateral.QeIdentity.EnclaveIdentity
	qeReport := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetQeReport()

	// There is no specific URL for getting QE Identity response from testdata in order to create a separate response for v5,
	// hence to utilise existing response for testing, we are updating the ISVSVN value in the response to match the ISVSVN value in the quote.
	qeIdentity.TcbLevels[0].Tcb.Isvsvn = 1
	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &qeIdentity}); err != nil {
		t.Error(err)
	}
}

func TestNegativeVerifyUsingQeIdentityV4(t *testing.T) {
	getter := testcases.TestGetter

	collateral := &Collateral{}
	if err := getQeIdentity(context.Background(), getter, collateral); err != nil {
		t.Fatal(err)
	}
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}

	qeIdentity := collateral.QeIdentity.EnclaveIdentity
	qeReport := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetQeReport()

	var sampleQeIdentity pcs.QeIdentity

	sampleQeIdentity.EnclaveIdentity = qeIdentity
	sampleQeIdentity.EnclaveIdentity.Miscselect.Bytes = []byte{1, 2, 3, 4}
	wantErr := "MISCSELECT value(67305985) from Intel PCS's reported QE Identity is not equal to MISCSELECTMask value(0)"
	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &sampleQeIdentity.EnclaveIdentity}); err == nil || err.Error() != wantErr {
		t.Errorf("Miscselect value changed: verifyUsingQeIdentity() = %v. Want error %v", err, wantErr)
	}

	sampleQeIdentity.EnclaveIdentity = qeIdentity
	sampleQeIdentity.EnclaveIdentity.Attributes.Bytes = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	wantErr = "AttributesMask value([17 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0]) is not equal to Attributes value({[1 2 3 4 5 6 7 8 9 10]}) in Intel PCS's reported QE Identity"
	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &sampleQeIdentity.EnclaveIdentity}); err == nil || err.Error() != wantErr {
		t.Errorf("Attributes value changed: verifyUsingQeIdentity() = %v. Want error %v", err, wantErr)
	}

	sampleQeIdentity.EnclaveIdentity = qeIdentity
	sampleQeIdentity.EnclaveIdentity.Mrsigner.Bytes = []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	wantErr = `MRSIGNER value("dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5") in QE Report is not equal to MRSIGNER value({"\x01\x02\x03\x04\x05\x06\a\b\t\n"}) in Intel PCS's reported QE Identity`
	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &sampleQeIdentity.EnclaveIdentity}); err == nil || err.Error() != wantErr {
		t.Errorf("Mrsigner value changed: verifyUsingQeIdentity() = %v. Want error %v", err, wantErr)
	}

	sampleQeIdentity.EnclaveIdentity = qeIdentity
	sampleQeIdentity.EnclaveIdentity.IsvProdID = 5
	wantErr = "ISV PRODID value(2) in QE Report is not equal to ISV PRODID value(5) in Intel PCS's reported QE Identity"
	if err := verifyQeReport(qeReport, &qeReportOptions{qeIdentity: &sampleQeIdentity.EnclaveIdentity}); err == nil || err.Error() != wantErr {
		t.Errorf("IsvProdID value changed: verifyUsingQeIdentity() = %v. Want error %v", err, wantErr)
	}
}

func TestNegativeTcbInfoTcbStatusV4(t *testing.T) {
	getter := testcases.TestGetter

	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	collateral := &Collateral{}
	if err := getTcbInfo(context.Background(), fmspc, getter, collateral); err != nil {
		t.Fatal(err)
	}
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}
	chain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}
	tcbInfo := collateral.TdxTcbInfo.TcbInfo

	setTcbSvnValues(10, 0, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)
	wantErr := "no matching TCB level found"
	if err := checkTcbInfoTcbStatus(tcbInfo, quote.GetTdQuoteBody(), ext); err == nil || err.Error() != wantErr {
		t.Errorf("SgxTcbComponents values greater: checkTcbInfoTcbStatus() = %v. Want error %v", err, wantErr)
	}

	setTcbSvnValues(0, 10, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)
	if err := checkTcbInfoTcbStatus(tcbInfo, quote.GetTdQuoteBody(), ext); err == nil || err.Error() != wantErr {
		t.Errorf("TdxTcbComponents values greater: checkTcbInfoTcbStatus() = %v. Want error %v", err, wantErr)
	}

	tcbInfo.TcbLevels[0].Tcb.Pcesvn = 20
	setTcbSvnValues(0, 0, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)
	if err := checkTcbInfoTcbStatus(tcbInfo, quote.GetTdQuoteBody(), ext); err == nil || err.Error() != wantErr {
		t.Errorf("PCESvn value greater: checkTcbInfoTcbStatus() = %v. Want error %v", err, wantErr)
	}

	tcbInfo.TcbLevels[0].Tcb.Pcesvn = 0
	tcbInfo.TcbLevels[0].TcbStatus = "OutOfDate"
	if gotErr, wantErr := checkTcbInfoTcbStatus(tcbInfo, quote.GetTdQuoteBody(), ext), ErrTdxTcbStatus; gotErr == nil || !errors.Is(gotErr, wantErr) {
		t.Errorf("TCB status expired: checkTcbInfoTcbStatus() = %v. Want error %v", gotErr, wantErr)
	}
}

func TestNegativeCheckQeStatusV4(t *testing.T) {
	getter := testcases.TestGetter

	collateral := &Collateral{}
	if err := getQeIdentity(context.Background(), getter, collateral); err != nil {
		t.Fatal(err)
	}
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}

	qeIdentity := collateral.QeIdentity.EnclaveIdentity
	qeReport := quote.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetQeReport()

	qeIdentity.TcbLevels[0].Tcb.Isvsvn = 10
	wantErr := "no matching QE TCB level found"
	if err := checkQeTcbStatus(qeIdentity.TcbLevels, qeReport.GetIsvSvn()); err == nil || err.Error() != wantErr {
		t.Errorf("No matching TCB level: checkQeTcbStatus() = %v. Want error %v", err, wantErr)
	}

	qeIdentity.TcbLevels[0].Tcb.Isvsvn = 0
	qeIdentity.TcbLevels[0].TcbStatus = "OutOfDate"
	if gotErr, wantErr := checkQeTcbStatus(qeIdentity.TcbLevels, qeReport.GetIsvSvn()), ErrEnclaveTcbStatus; gotErr == nil || !errors.Is(gotErr, wantErr) {
		t.Errorf("TCB status expired: checkQeTcbStatus() = %v. Want error %v", gotErr, wantErr)
	}
}

func TestValidateCRL(t *testing.T) {
	getter := testcases.TestGetter

	quote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	ca := platformIssuerID
	collateral := &Collateral{}
	if err := getPckCrl(context.Background(), ca, getter, collateral); err != nil {
		t.Fatal(err)
	}
	if err := getQeIdentity(context.Background(), getter, collateral); err != nil {
		t.Fatal(err)
	}
	if err := getRootCrl(context.Background(), getter, collateral); err != nil {
		t.Fatal(err)
	}

	if err := validateCRL(collateral.RootCaCrl, chain.RootCertificate); err != nil {
		t.Error(err)
	}

	if err := validateCRL(collateral.PckCrl, chain.IntermediateCertificate); err != nil {
		t.Error(err)
	}
}

func TestNegativeRawQuoteVerifyWithCollateral(t *testing.T) {
	getter := testcases.TestGetter
	options := &Options{CheckRevocations: true, GetCollateral: true, Getter: getter, Now: testTimeSet(currentTime), DisableTcbStatusCheck: false}
	wantErr := "TDX TCB info reported by Intel PCS failed TCB status check: no matching TCB level found"
	// Due to updated SVN values in the sample response, it will result in TCB status failure,
	// when compared to the TD Quote Body's TeeTcbSvn value.
	for name, rawTdxQuote := range rawTdxQuoteFuncs {
		t.Run(name, func(t *testing.T) {
			if err := rawTdxQuote(testdata.RawQuote, options); err == nil || err.Error() != wantErr {
				t.Errorf("No matching TCB: %s() = %v. Want error %v", name, err, wantErr)
			}
		})
	}
}

func TestNegativeCheckRevocation(t *testing.T) {
	getter := testcases.TestGetter
	options := &Options{CheckRevocations: true, GetCollateral: false, Getter: getter}
	wantErr := "unable to check for certificate revocation as GetCollateral parameter in the options is set to false"
	for name, rawTdxQuote := range rawTdxQuoteFuncs {
		t.Run(name, func(t *testing.T) {
			if err := rawTdxQuote(testdata.RawQuote, options); err == nil || err.Error() != wantErr {
				t.Errorf("Check Revocation Without GetCollateral: %s() = %v. Want error %v", name, err, wantErr)
			}
		})
	}
}

func TestSupportedTcbLevelsFromCollateral(t *testing.T) {
	getter := testcases.TestGetter

	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	ca := platformIssuerID
	collateral, err := obtainCollateral(context.Background(), fmspc, ca, &Options{Getter: getter})
	if err != nil {
		t.Fatal(err)
	}
	tcbInfo := collateral.TdxTcbInfo.TcbInfo
	// Due to updated SVN values in the sample response, it will result in TCB status failure,
	// when compared to the TD Quote Body's TeeTcbSvn value.
	// For the purpose of testing, converting all SVNs value to 0
	setTcbSvnValues(0, 0, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)

	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}

	chain, err := ExtractChainFromQuote(anyQuote)
	if err != nil {
		t.Fatal(err)
	}

	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}

	testCases := []struct {
		name     string
		options  *Options
		wantPass bool
	}{
		{
			name: "success",
			options: &Options{
				GetCollateral:     true,
				Now:               testTimeSet(currentTime),
				chain:             chain,
				collateral:        collateral,
				pckCertExtensions: ext,
			},
			wantPass: true,
		},
		{
			name:     "failed with nil options",
			options:  nil,
			wantPass: false,
		},
		{
			name: "failed with wrong collateral",
			options: &Options{
				GetCollateral:     true,
				Now:               testTimeSet(currentTime),
				chain:             chain,
				collateral:        &Collateral{},
				pckCertExtensions: ext,
			},
			wantPass: false,
		},
		{
			name: "failed with nil pckCertExtensions",
			options: &Options{
				GetCollateral:     true,
				Now:               testTimeSet(currentTime),
				chain:             chain,
				collateral:        &Collateral{},
				pckCertExtensions: nil,
			},
			wantPass: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tdx, qe, err := SupportedTcbLevelsFromCollateral(quote, tc.options)
			if gotPass := err == nil; gotPass != tc.wantPass {
				t.Errorf("SupportedTcbLevelsFromCollateral() failed, got pass %v, but want %v", gotPass, tc.wantPass)
			}
			if tc.wantPass {
				if got, want := tdx.TcbStatus, pcs.TcbComponentStatusUpToDate; got != want {
					t.Errorf("SupportedTcbLevelsFromCollateral() didn't return expected TDX TCB status, got: %v, but want: %v", got, want)
				}
				if _, err := time.Parse(time.RFC3339, tdx.TcbDate); err != nil {
					t.Errorf("SupportedTcbLevelsFromCollateral() didn't return expected TDX TCB Date format, got: %v, but want RFC3339 format", tdx.TcbDate)
				}
				if got, want := qe.TcbStatus, pcs.TcbComponentStatusUpToDate; got != want {
					t.Errorf("SupportedTcbLevelsFromCollateral() didn't return expected QE TCB status, got: %v, but want: %v", got, want)
				}
				if _, err := time.Parse(time.RFC3339, qe.TcbDate); err != nil {
					t.Errorf("SupportedTcbLevelsFromCollateral() didn't return expected QE TCB Date format, got: %v, but want RFC3339 format", qe.TcbDate)
				}
			}
		})
	}

	t.Run("regression test no TCB level", func(t *testing.T) {
		collateral, err := obtainCollateral(context.Background(), fmspc, ca, &Options{Getter: getter})
		if err != nil {
			t.Fatal(err)
		}
		collateral.QeIdentity.EnclaveIdentity.TcbLevels = nil
		_, _, err = SupportedTcbLevelsFromCollateral(quote, &Options{
			GetCollateral:     true,
			Now:               testTimeSet(currentTime),
			chain:             chain,
			collateral:        collateral,
			pckCertExtensions: ext,
		})
		if err == nil {
			t.Fatal("SupportedTcbLevelsFromCollateral() didn't return an error when TcbLevels were missing")
		}
	})
}

func TestDetermineRelaunchAdvised(t *testing.T) {
	tcbInfo := pcs.TcbInfo{
		TcbLevels: []pcs.TcbLevel{
			{
				Tcb: pcs.Tcb{
					TdxTcbcomponents: []pcs.TcbComponent{
						{Svn: 1},
						{Svn: 2},
						{Svn: 3},
					},
				},
			},
		},
		TdxModuleIdentities: []pcs.TdxModuleIdentity{
			{
				ID: "TDX_01",
				TcbLevels: []pcs.TcbLevel{
					{
						Tcb: pcs.Tcb{Isvsvn: 5},
					},
				},
			},
		},
	}

	tests := []struct {
		name                  string
		teeTcbSvn2            []byte
		matchedTCbLevelStatus pcs.TcbComponentStatus
		tdxModuleTcbStatus    pcs.TcbComponentStatus
		tcbInfo               pcs.TcbInfo
		wantErr               string
	}{
		{
			name:                  "Nil teeTcbSvn2",
			teeTcbSvn2:            nil,
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               "",
		},
		{
			name:                  "TcbComponentStatus UpToDate",
			teeTcbSvn2:            []byte{1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusUpToDate,
			tcbInfo:               tcbInfo,
			wantErr:               "",
		},
		{
			name:                  "teeTcbSvn2[1]=0 relaunch advised without config",
			teeTcbSvn2:            []byte{1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               ErrTcbTdRelaunchAdvised.Error(),
		},
		{
			name:                  "teeTcbSvn2[1]=0 relaunch with config changes",
			teeTcbSvn2:            []byte{1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			matchedTCbLevelStatus: pcs.TcbComponentStatusConfigurationNeeded,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               ErrTcbTdRelaunchAdvicedConfiguratonNeeded.Error(),
		},
		{
			name:                  "teeTcbSvn2[1]=0 relaunch with config from tdxModule",
			teeTcbSvn2:            []byte{1, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDateConfigurationNeeded,
			tcbInfo:               tcbInfo,
			wantErr:               ErrTcbTdRelaunchAdvicedConfiguratonNeeded.Error(),
		},
		{
			name:                  "teeTcbSvn2[1]=0 no relaunch conditions should succeed",
			teeTcbSvn2:            []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               "",
		},
		{
			name:                  "teeTcbSvn2[1]!=0 relaunch advised",
			teeTcbSvn2:            []byte{5, 1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // ID matching will look for TDX_01
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               ErrTcbTdRelaunchAdvised.Error(),
		},
		{
			name:                  "teeTcbSvn2[1]!=0 relaunch with config changes advised",
			teeTcbSvn2:            []byte{5, 1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // ID matching will look for TDX_01
			matchedTCbLevelStatus: pcs.TcbComponentStatusConfigurationNeeded,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               ErrTcbTdRelaunchAdvicedConfiguratonNeeded.Error(),
		},
		{
			name:                  "teeTcbSvn2[1]!=0 module id mismatch ",
			teeTcbSvn2:            []byte{5, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // ID matching will look for TDX_02
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               "could not find a TDX Module Identity (\"TDX_02\") matching the given TEE TDX version (\"\\x02\")",
		},
		{
			name:                  "teeTcbSvn2[1]!=0 no relaunch conditions met",
			teeTcbSvn2:            []byte{5, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, // teeTcbSvn2[2] (2) < latestTcbLevel.Tcb.TdxTcbcomponents[2].Svn (3)
			matchedTCbLevelStatus: pcs.TcbComponentStatusUpToDate,
			tdxModuleTcbStatus:    pcs.TcbComponentStatusOutOfDate,
			tcbInfo:               tcbInfo,
			wantErr:               "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := determineRelaunchAdvised(tc.teeTcbSvn2, tc.matchedTCbLevelStatus, tc.tdxModuleTcbStatus, tc.tcbInfo)
			if err == nil {
				if tc.wantErr != "" {
					t.Errorf("determineRelaunchAdvised() = nil, want %v", tc.wantErr)
				}
			} else {
				if err.Error() != tc.wantErr {
					t.Errorf("determineRelaunchAdvised() = %v, want %v", err, tc.wantErr)
				}
			}
		})
	}
}

func TestCheckTcbInfoTcbStatusTdxModule(t *testing.T) {
	const (
		svnSize = 16
		// ISVSVNs of the TDX Module Identity TCB levels in the TCB info below.
		latestModuleSvn = 4
		olderModuleSvn  = 2
		// SVN that the TCB level in the TCB info below requires at index 2 of the TDX TCB components.
		tdxComponentSvn = 3
	)
	// newTeeTcbSvn returns a TEE TCB SVN with the given TDX Module ISVSVN (index 0),
	// TDX Module version (index 1) and TDX TCB component SVN at index 2.
	newTeeTcbSvn := func(moduleSvn, moduleVersion, componentSvn byte) []byte {
		svn := make([]byte, svnSize)
		svn[0], svn[1], svn[2] = moduleSvn, moduleVersion, componentSvn
		return svn
	}
	// The PCK certificate SVNs satisfy the only TCB level in the TCB info below,
	// so the status of that level is always the matching TCB level status.
	ext := &pcs.PckExtensions{TCB: pcs.PckCertTCB{CPUSvnComponents: make([]byte, svnSize)}}
	newTcbInfo := func(tcbLevelStatus, olderModuleStatus pcs.TcbComponentStatus) pcs.TcbInfo {
		tdxTcbComponents := make([]pcs.TcbComponent, svnSize)
		tdxTcbComponents[2].Svn = tdxComponentSvn
		return pcs.TcbInfo{
			TcbLevels: []pcs.TcbLevel{
				{
					Tcb: pcs.Tcb{
						SgxTcbcomponents: make([]pcs.TcbComponent, svnSize),
						TdxTcbcomponents: tdxTcbComponents,
					},
					TcbStatus: tcbLevelStatus,
				},
			},
			TdxModuleIdentities: []pcs.TdxModuleIdentity{
				{
					ID: "TDX_01",
					TcbLevels: []pcs.TcbLevel{
						{Tcb: pcs.Tcb{Isvsvn: latestModuleSvn}, TcbStatus: pcs.TcbComponentStatusUpToDate},
						{Tcb: pcs.Tcb{Isvsvn: olderModuleSvn}, TcbStatus: olderModuleStatus},
					},
				},
			},
		}
	}

	tests := []struct {
		name        string
		tdQuoteBody any
		// tcbLevelStatus is the status of the matching TCB level.
		tcbLevelStatus pcs.TcbComponentStatus
		// olderModuleStatus is the status of the TDX Module Identity TCB level with ISVSVN olderModuleSvn.
		olderModuleStatus pcs.TcbComponentStatus
		wantErr           string
	}{
		{
			// The TDX Module Identity TCB levels are not consulted when the TDX Module version is 0.
			name:              "v4_module_version_0",
			tdQuoteBody:       &pb.TDQuoteBody{TeeTcbSvn: newTeeTcbSvn(0, 0, tdxComponentSvn)},
			tcbLevelStatus:    pcs.TcbComponentStatusUpToDate,
			olderModuleStatus: pcs.TcbComponentStatusOutOfDate,
			wantErr:           "",
		},
		{
			name:              "v4_module_up_to_date",
			tdQuoteBody:       &pb.TDQuoteBody{TeeTcbSvn: newTeeTcbSvn(latestModuleSvn, 1, tdxComponentSvn)},
			tcbLevelStatus:    pcs.TcbComponentStatusUpToDate,
			olderModuleStatus: pcs.TcbComponentStatusOutOfDate,
			wantErr:           "",
		},
		{
			name:              "v4_module_out_of_date",
			tdQuoteBody:       &pb.TDQuoteBody{TeeTcbSvn: newTeeTcbSvn(olderModuleSvn, 1, tdxComponentSvn)},
			tcbLevelStatus:    pcs.TcbComponentStatusUpToDate,
			olderModuleStatus: pcs.TcbComponentStatusOutOfDate,
			wantErr:           ErrTdxTcbStatus.Error(),
		},
		{
			name:              "v4_module_revoked",
			tdQuoteBody:       &pb.TDQuoteBody{TeeTcbSvn: newTeeTcbSvn(olderModuleSvn, 1, tdxComponentSvn)},
			tcbLevelStatus:    pcs.TcbComponentStatusUpToDate,
			olderModuleStatus: pcs.TcbComponentStatusRevoked,
			wantErr:           `TDX Module TCB Status is not "UpToDate", found "Revoked"`,
		},
		{
			name:              "v4_tcb_level_out_of_date",
			tdQuoteBody:       &pb.TDQuoteBody{TeeTcbSvn: newTeeTcbSvn(latestModuleSvn, 1, tdxComponentSvn)},
			tcbLevelStatus:    pcs.TcbComponentStatusOutOfDate,
			olderModuleStatus: pcs.TcbComponentStatusOutOfDate,
			wantErr:           ErrTdxTcbStatus.Error(),
		},
		{
			name:              "v4_tcb_level_revoked",
			tdQuoteBody:       &pb.TDQuoteBody{TeeTcbSvn: newTeeTcbSvn(latestModuleSvn, 1, tdxComponentSvn)},
			tcbLevelStatus:    pcs.TcbComponentStatusRevoked,
			olderModuleStatus: pcs.TcbComponentStatusOutOfDate,
			wantErr:           `TDX TCB Status is not "UpToDate", found "Revoked"`,
		},
		{
			name: "v5_module_up_to_date",
			tdQuoteBody: &pb.TDQuoteBodyV5{
				TeeTcbSvn:  newTeeTcbSvn(latestModuleSvn, 1, tdxComponentSvn),
				TeeTcbSvn2: newTeeTcbSvn(latestModuleSvn, 1, tdxComponentSvn),
			},
			tcbLevelStatus:    pcs.TcbComponentStatusUpToDate,
			olderModuleStatus: pcs.TcbComponentStatusOutOfDate,
			wantErr:           "",
		},
		{
			name: "v5_module_out_of_date_relaunch_advised",
			tdQuoteBody: &pb.TDQuoteBodyV5{
				TeeTcbSvn:  newTeeTcbSvn(olderModuleSvn, 1, tdxComponentSvn),
				TeeTcbSvn2: newTeeTcbSvn(latestModuleSvn, 1, tdxComponentSvn),
			},
			tcbLevelStatus:    pcs.TcbComponentStatusUpToDate,
			olderModuleStatus: pcs.TcbComponentStatusOutOfDate,
			wantErr:           ErrTcbTdRelaunchAdvised.Error(),
		},
		{
			name: "v5_module_out_of_date_relaunch_not_advised",
			tdQuoteBody: &pb.TDQuoteBodyV5{
				TeeTcbSvn: newTeeTcbSvn(olderModuleSvn, 1, tdxComponentSvn),
				// teeTcbSvn2[2] is lower than the SVN the latest TCB level requires, so a relaunch is not advised.
				TeeTcbSvn2: newTeeTcbSvn(latestModuleSvn, 1, tdxComponentSvn-1),
			},
			tcbLevelStatus:    pcs.TcbComponentStatusUpToDate,
			olderModuleStatus: pcs.TcbComponentStatusOutOfDate,
			wantErr:           ErrTdxTcbStatus.Error(),
		},
		{
			name: "v5_module_revoked",
			tdQuoteBody: &pb.TDQuoteBodyV5{
				TeeTcbSvn:  newTeeTcbSvn(olderModuleSvn, 1, tdxComponentSvn),
				TeeTcbSvn2: newTeeTcbSvn(latestModuleSvn, 1, tdxComponentSvn),
			},
			tcbLevelStatus:    pcs.TcbComponentStatusUpToDate,
			olderModuleStatus: pcs.TcbComponentStatusRevoked,
			wantErr:           `TDX Module TCB Status is not "UpToDate", found "Revoked"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var gotErr string
			if err := checkTcbInfoTcbStatus(newTcbInfo(tc.tcbLevelStatus, tc.olderModuleStatus), tc.tdQuoteBody, ext); err != nil {
				gotErr = err.Error()
			}
			if gotErr != tc.wantErr {
				t.Errorf("checkTcbInfoTcbStatus() = %q, want %q", gotErr, tc.wantErr)
			}
		})
	}
}

var rawTdxQuoteFuncs = map[string]func([]byte, *Options) error{
	"RawTdxQuote": RawTdxQuote,
	"RawTdxQuoteContext": func(quote []byte, options *Options) error {
		return RawTdxQuoteContext(context.Background(), quote, options)
	},
}

func TestDisableTcbStatusCheckOption(t *testing.T) {
	getter := testcases.TestGetter

	fmspcBytes := []byte{80, 128, 111, 0, 0, 0}
	fmspc := hex.EncodeToString(fmspcBytes)

	collateral := &Collateral{}
	if err := getTcbInfo(context.Background(), fmspc, getter, collateral); err != nil {
		t.Fatal(err)
	}
	if err := getQeIdentity(context.Background(), getter, collateral); err != nil {
		t.Fatal(err)
	}
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatal(err)
	}
	quote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		t.Fatal("quote is not a QuoteV4")
	}
	chain, err := ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}

	tcbInfo := &collateral.TdxTcbInfo.TcbInfo
	qeIdentity := &collateral.QeIdentity.EnclaveIdentity

	// Align SVNs and fields so that both TCB Info and QE Identity matching succeeds
	setTcbSvnValues(0, 0, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)
	tcbInfo.TcbLevels[0].Tcb.Pcesvn = 0
	qeIdentity.TcbLevels[0].Tcb.Isvsvn = 0

	// Set MrSigner and SeamAttributes in collateral to match the quote
	tcbInfo.TdxModule.Mrsigner.Bytes = quote.GetTdQuoteBody().GetMrSignerSeam()
	seamAttributes := quote.GetTdQuoteBody().GetSeamAttributes()
	tcbInfo.TdxModule.AttributesMask.Bytes = make([]byte, len(seamAttributes))
	tcbInfo.TdxModule.Attributes.Bytes = make([]byte, len(seamAttributes))
	for i := range seamAttributes {
		tcbInfo.TdxModule.AttributesMask.Bytes[i] = 0xff
		tcbInfo.TdxModule.Attributes.Bytes[i] = seamAttributes[i]
	}

	tcbInfo.TcbLevels[0].TcbStatus = "OutOfDate"

	optsFalse := Options{
		GetCollateral:         true,
		Now:                   defaultTimeSet(),
		chain:                 chain,
		collateral:            collateral,
		pckCertExtensions:     ext,
		DisableTcbStatusCheck: true,
	}
	if err := verifyQuote(quote, &optsFalse); err != nil {
		t.Errorf("verifyQuote() with DisableTcbStatusCheck=true got error %v, want nil", err)
	}

	optsTrue := Options{
		GetCollateral:         true,
		Now:                   defaultTimeSet(),
		chain:                 chain,
		collateral:            collateral,
		pckCertExtensions:     ext,
		DisableTcbStatusCheck: false,
	}
	if err := verifyQuote(quote, &optsTrue); err == nil || !strings.Contains(err.Error(), ErrTdxTcbStatus.Error()) {
		t.Errorf("verifyQuote() with DisableTcbStatusCheck=false got %v, want error containing %v", err, ErrTdxTcbStatus)
	}
}

func TestCheckTcbLevelMinDate(t *testing.T) {
	threshold := time.Date(2025, time.May, 14, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name    string
		level   pcs.TcbLevel
		wantErr string
	}{
		{
			name: "up_to_date_equal_threshold",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusUpToDate,
				TcbDate:   "2025-05-14T00:00:00Z",
			},
		},
		{
			name: "out_of_date_newer_than_threshold",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusOutOfDate,
				TcbDate:   "2025-08-12T00:00:00Z",
			},
		},
		{
			name: "sw_hardening_needed_equal_threshold",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusSwHardeningNeeded,
				TcbDate:   "2025-05-14T00:00:00Z",
			},
		},
		{
			name: "out_of_date_older_than_threshold",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusOutOfDate,
				TcbDate:   "2024-03-13T00:00:00Z",
			},
			wantErr: "older than minimum required",
		},
		{
			name: "up_to_date_older_than_threshold",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusUpToDate,
				TcbDate:   "2024-03-13T00:00:00Z",
			},
			wantErr: "older than minimum required",
		},
		{
			name: "revoked_rejected_even_if_newer",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusRevoked,
				TcbDate:   "2026-01-01T00:00:00Z",
			},
			wantErr: "not allowed",
		},
		{
			name: "configuration_needed_rejected",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusConfigurationNeeded,
				TcbDate:   "2026-01-01T00:00:00Z",
			},
			wantErr: "not allowed",
		},
		{
			name: "out_of_date_configuration_needed_rejected",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusOutOfDateConfigurationNeeded,
				TcbDate:   "2026-01-01T00:00:00Z",
			},
			wantErr: "not allowed",
		},
		{
			name: "configuration_and_sw_hardening_needed_rejected",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusConfigurationAndSWHardeningNeeded,
				TcbDate:   "2026-01-01T00:00:00Z",
			},
			wantErr: "not allowed",
		},
		{
			name: "relaunch_advised_configuration_needed_rejected",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusRelaunchAdvisedConfigurationNeeded,
				TcbDate:   "2026-01-01T00:00:00Z",
			},
			wantErr: "not allowed",
		},
		{
			name: "empty_status_rejected",
			level: pcs.TcbLevel{
				TcbStatus: "",
				TcbDate:   "2026-01-01T00:00:00Z",
			},
			wantErr: "not allowed",
		},
		{
			name: "missing_tcb_date",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusOutOfDate,
				TcbDate:   "",
			},
			wantErr: "missing TcbDate",
		},
		{
			name: "unparseable_tcb_date",
			level: pcs.TcbLevel{
				TcbStatus: pcs.TcbComponentStatusOutOfDate,
				TcbDate:   "not-a-date",
			},
			wantErr: "parsing TDX platform TCB date",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkTcbLevelMinDate("TDX platform", tc.level, threshold)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("checkTcbLevelMinDate(%+v, %v) = %v, want nil", tc.level, threshold, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("checkTcbLevelMinDate(%+v, %v) = %v, want error containing %q", tc.level, threshold, err, tc.wantErr)
			}
		})
	}
}

func TestCheckQeMinTcbDate(t *testing.T) {
	threshold := time.Date(2025, time.May, 14, 0, 0, 0, 0, time.UTC)

	levels := []pcs.TcbLevel{
		{
			Tcb:       pcs.Tcb{Isvsvn: 6},
			TcbDate:   "2024-03-13T00:00:00Z", // older than threshold, but UpToDate
			TcbStatus: pcs.TcbComponentStatusUpToDate,
		},
		{
			Tcb:       pcs.Tcb{Isvsvn: 4},
			TcbDate:   "2025-05-14T00:00:00Z",
			TcbStatus: pcs.TcbComponentStatusOutOfDate,
		},
		{
			Tcb:       pcs.Tcb{Isvsvn: 3},
			TcbDate:   "2024-03-13T00:00:00Z",
			TcbStatus: pcs.TcbComponentStatusOutOfDate,
		},
		{
			Tcb:       pcs.Tcb{Isvsvn: 2},
			TcbDate:   "2026-01-01T00:00:00Z",
			TcbStatus: pcs.TcbComponentStatusRevoked,
		},
	}

	tests := []struct {
		name    string
		isvsvn  uint32
		wantErr string
	}{
		{
			name:   "up_to_date_passes_even_with_older_tcb_date",
			isvsvn: 6,
		},
		{
			name:   "out_of_date_meets_threshold",
			isvsvn: 4,
		},
		{
			name:    "out_of_date_below_threshold_fails",
			isvsvn:  3,
			wantErr: "older than minimum required",
		},
		{
			name:    "revoked_fails_even_if_newer_than_threshold",
			isvsvn:  2,
			wantErr: "not allowed",
		},
		{
			name:    "unmatched_isvsvn_fails",
			isvsvn:  1,
			wantErr: "no matching QE TCB level found",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkQeMinTcbDate(levels, tc.isvsvn, threshold)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("checkQeMinTcbDate(isvsvn=%d) = %v, want nil", tc.isvsvn, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("checkQeMinTcbDate(isvsvn=%d) = %v, want error containing %q", tc.isvsvn, err, tc.wantErr)
			}
		})
	}
}

func TestCheckTcbInfoMinTcbDate(t *testing.T) {
	threshold := time.Date(2025, time.May, 14, 0, 0, 0, 0, time.UTC)

	makeComponents := func(svn byte) []pcs.TcbComponent {
		comps := make([]pcs.TcbComponent, 16)
		for i := range comps {
			comps[i].Svn = svn
		}
		return comps
	}
	makePckExt := func(cpuSvn byte, pceSvn uint16) *pcs.PckExtensions {
		comps := make([]byte, 16)
		for i := range comps {
			comps[i] = cpuSvn
		}
		return &pcs.PckExtensions{
			TCB: pcs.PckCertTCB{
				CPUSvnComponents: comps,
				PCESvn:           pceSvn,
			},
		}
	}
	makeQuoteBody := func(moduleSvn, moduleVersion byte) *pb.TDQuoteBody {
		teeTcbSvn := make([]byte, 16)
		teeTcbSvn[0] = moduleSvn
		teeTcbSvn[1] = moduleVersion
		return &pb.TDQuoteBody{TeeTcbSvn: teeTcbSvn}
	}

	makeQuoteBodyV5 := func(launchSvn, launchVer, currentSvn, currentVer byte) *pb.TDQuoteBodyV5 {
		teeTcbSvn := make([]byte, 16)
		teeTcbSvn[0] = launchSvn
		teeTcbSvn[1] = launchVer
		teeTcbSvn2 := make([]byte, 16)
		teeTcbSvn2[0] = currentSvn
		teeTcbSvn2[1] = currentVer
		return &pb.TDQuoteBodyV5{TeeTcbSvn: teeTcbSvn, TeeTcbSvn2: teeTcbSvn2}
	}

	tcbInfo := pcs.TcbInfo{
		TcbLevels: []pcs.TcbLevel{
			{
				Tcb: pcs.Tcb{
					SgxTcbcomponents: makeComponents(5),
					TdxTcbcomponents: makeComponents(0),
					Pcesvn:           10,
				},
				TcbDate:   "2025-05-14T00:00:00Z",
				TcbStatus: pcs.TcbComponentStatusOutOfDate,
			},
			{
				Tcb: pcs.Tcb{
					SgxTcbcomponents: makeComponents(2),
					TdxTcbcomponents: makeComponents(0),
					Pcesvn:           5,
				},
				TcbDate:   "2024-03-13T00:00:00Z",
				TcbStatus: pcs.TcbComponentStatusOutOfDate,
			},
		},
		TdxModuleIdentities: []pcs.TdxModuleIdentity{
			{
				ID: "TDX_01",
				TcbLevels: []pcs.TcbLevel{
					{
						Tcb:       pcs.Tcb{Isvsvn: 6},
						TcbDate:   "2025-08-12T00:00:00Z",
						TcbStatus: pcs.TcbComponentStatusUpToDate,
					},
					{
						Tcb:       pcs.Tcb{Isvsvn: 3},
						TcbDate:   "2024-03-13T00:00:00Z",
						TcbStatus: pcs.TcbComponentStatusOutOfDate,
					},
					{
						Tcb:       pcs.Tcb{Isvsvn: 1},
						TcbDate:   "2026-01-01T00:00:00Z",
						TcbStatus: pcs.TcbComponentStatusRevoked,
					},
				},
			},
		},
	}

	tests := []struct {
		name      string
		quoteBody any
		pckExt    *pcs.PckExtensions
		wantErr   string
	}{
		{
			name:      "tdx10_platform_meets_threshold",
			quoteBody: makeQuoteBody(0, 0),
			pckExt:    makePckExt(5, 10),
		},
		{
			name:      "tdx10_platform_below_threshold",
			quoteBody: makeQuoteBody(0, 0),
			pckExt:    makePckExt(2, 5),
			wantErr:   "TDX platform TCB date",
		},
		{
			name:      "tdx15_both_platform_and_module_meet_threshold",
			quoteBody: makeQuoteBody(6, 1),
			pckExt:    makePckExt(5, 10),
		},
		{
			name:      "tdx15_newer_module_cannot_mask_older_platform",
			quoteBody: makeQuoteBody(6, 1),
			pckExt:    makePckExt(2, 5),
			wantErr:   "TDX platform TCB date",
		},
		{
			name:      "tdx15_newer_platform_cannot_mask_older_module",
			quoteBody: makeQuoteBody(3, 1),
			pckExt:    makePckExt(5, 10),
			wantErr:   "TDX module TCB date",
		},
		{
			name:      "tdx15_revoked_module_rejected",
			quoteBody: makeQuoteBody(1, 1),
			pckExt:    makePckExt(5, 10),
			wantErr:   "TDX module TCB level status",
		},
		{
			name:      "quote_v5_meets_threshold",
			quoteBody: makeQuoteBodyV5(6, 1, 6, 1),
			pckExt:    makePckExt(5, 10),
		},
		{
			name:      "quote_v5_patched_host_tee_tcb_svn2_cannot_mask_old_launch_module",
			quoteBody: makeQuoteBodyV5(3, 1, 6, 1),
			pckExt:    makePckExt(5, 10),
			wantErr:   "TDX module TCB date",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkTcbInfoMinTcbDate(tcbInfo, tc.quoteBody, tc.pckExt, threshold)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("checkTcbInfoMinTcbDate(case=%s, minTcbDate=%v) = %v, want nil", tc.name, threshold, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("checkTcbInfoMinTcbDate(case=%s, minTcbDate=%v) = %v, want error containing %q", tc.name, threshold, err, tc.wantErr)
			}
		})
	}
}

func TestMinTcbDateOption(t *testing.T) {
	getter := testcases.TestGetter
	fmspc := hex.EncodeToString([]byte{80, 128, 111, 0, 0, 0})

	setup := func(t *testing.T) (*pb.QuoteV4, *PCKCertificateChain, *pcs.PckExtensions, *Collateral) {
		t.Helper()
		collateral := &Collateral{}
		if err := getTcbInfo(context.Background(), fmspc, getter, collateral); err != nil {
			t.Fatalf("getTcbInfo(%q) failed: %v", fmspc, err)
		}
		if err := getQeIdentity(context.Background(), getter, collateral); err != nil {
			t.Fatalf("getQeIdentity() failed: %v", err)
		}
		anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
		if err != nil {
			t.Fatal(err)
		}
		quote, ok := anyQuote.(*pb.QuoteV4)
		if !ok {
			t.Fatal("quote is not a QuoteV4")
		}
		chain, err := ExtractChainFromQuote(quote)
		if err != nil {
			t.Fatal(err)
		}
		ext, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
		if err != nil {
			t.Fatal(err)
		}

		tcbInfo := &collateral.TdxTcbInfo.TcbInfo
		qeIdentity := &collateral.QeIdentity.EnclaveIdentity
		setTcbSvnValues(0, 0, &tcbInfo.TcbLevels[0].Tcb.TdxTcbcomponents, &tcbInfo.TcbLevels[0].Tcb.SgxTcbcomponents)
		tcbInfo.TcbLevels[0].Tcb.Pcesvn = 0
		qeIdentity.TcbLevels[0].Tcb.Isvsvn = 0

		tcbInfo.TdxModule.Mrsigner.Bytes = quote.GetTdQuoteBody().GetMrSignerSeam()
		seamAttributes := quote.GetTdQuoteBody().GetSeamAttributes()
		tcbInfo.TdxModule.AttributesMask.Bytes = make([]byte, len(seamAttributes))
		tcbInfo.TdxModule.Attributes.Bytes = make([]byte, len(seamAttributes))
		for i := range seamAttributes {
			tcbInfo.TdxModule.AttributesMask.Bytes[i] = 0xff
			tcbInfo.TdxModule.Attributes.Bytes[i] = seamAttributes[i]
		}

		tcbInfo.TcbLevels[0].TcbStatus = pcs.TcbComponentStatusOutOfDate
		tcbInfo.TcbLevels[0].TcbDate = "2025-05-14T00:00:00Z"
		qeIdentity.TcbLevels[0].TcbStatus = pcs.TcbComponentStatusUpToDate
		qeIdentity.TcbLevels[0].TcbDate = "2024-03-13T00:00:00Z"
		return quote, chain, ext, collateral
	}

	tests := []struct {
		name                  string
		disableTcbStatusCheck bool
		minTcbDate            time.Time
		mutateCollateral      func(*Collateral)
		wantErr               string
	}{
		{
			name:                  "out_of_date_passes_when_tcb_date_meets_min_date_and_up_to_date_qe_older",
			disableTcbStatusCheck: true,
			minTcbDate:            time.Date(2025, time.May, 14, 0, 0, 0, 0, time.UTC),
		},
		{
			name:                  "out_of_date_fails_when_tcb_date_below_min_date",
			disableTcbStatusCheck: true,
			minTcbDate:            time.Date(2025, time.August, 12, 0, 0, 0, 0, time.UTC),
			wantErr:               "failed minimum TCB date check",
		},
		{
			name:                  "independent_flags_still_fail_status_check_when_not_disabled",
			disableTcbStatusCheck: false,
			minTcbDate:            time.Date(2025, time.May, 14, 0, 0, 0, 0, time.UTC),
			wantErr:               ErrTdxTcbStatus.Error(),
		},
		{
			name:                  "zero_min_tcb_date_with_status_disabled_passes",
			disableTcbStatusCheck: true,
			minTcbDate:            time.Time{},
		},
		{
			name:                  "out_of_date_qe_below_min_date_fails",
			disableTcbStatusCheck: true,
			minTcbDate:            time.Date(2025, time.May, 14, 0, 0, 0, 0, time.UTC),
			mutateCollateral: func(c *Collateral) {
				c.QeIdentity.EnclaveIdentity.TcbLevels[0].TcbStatus = pcs.TcbComponentStatusOutOfDate
				c.QeIdentity.EnclaveIdentity.TcbLevels[0].TcbDate = "2024-03-13T00:00:00Z"
			},
			wantErr: "QE Identity reported by Intel PCS failed minimum TCB date check",
		},
		{
			name:                  "revoked_qe_fails_min_tcb_date_check",
			disableTcbStatusCheck: true,
			minTcbDate:            time.Date(2025, time.May, 14, 0, 0, 0, 0, time.UTC),
			mutateCollateral: func(c *Collateral) {
				c.QeIdentity.EnclaveIdentity.TcbLevels[0].TcbStatus = pcs.TcbComponentStatusRevoked
				c.QeIdentity.EnclaveIdentity.TcbLevels[0].TcbDate = "2026-01-01T00:00:00Z"
			},
			wantErr: "QE Identity reported by Intel PCS failed minimum TCB date check",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			quote, chain, ext, collateral := setup(t)
			if tc.mutateCollateral != nil {
				tc.mutateCollateral(collateral)
			}
			opts := Options{
				GetCollateral:         true,
				Now:                   defaultTimeSet(),
				chain:                 chain,
				collateral:            collateral,
				pckCertExtensions:     ext,
				DisableTcbStatusCheck: tc.disableTcbStatusCheck,
				MinTcbDate:            tc.minTcbDate,
			}
			err := verifyQuote(quote, &opts)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("verifyQuote(disableTcbStatusCheck=%v, minTcbDate=%v) = %v, want nil", tc.disableTcbStatusCheck, tc.minTcbDate, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("verifyQuote(disableTcbStatusCheck=%v, minTcbDate=%v) = %v, want error containing %q", tc.disableTcbStatusCheck, tc.minTcbDate, err, tc.wantErr)
			}
		})
	}
}

func TestMinTcbDateRequiresCollateral(t *testing.T) {
	now := time.Date(2026, time.February, 3, 1, 0, 0, 0, time.UTC)
	opts := &Options{
		GetCollateral: false,
		Now:           testTimeSet(now),
		MinTcbDate:    time.Date(2025, time.May, 14, 0, 0, 0, 0, time.UTC),
	}
	err := RawTdxQuote(testdata.RawQuote, opts)
	if !errors.Is(err, ErrMinTcbDateRequiresCollateral) {
		t.Errorf("RawTdxQuote(GetCollateral=false, MinTcbDate=%v) = %v, want %v", opts.MinTcbDate, err, ErrMinTcbDateRequiresCollateral)
	}
}

func FuzzRawTdxQuote(f *testing.F) {
	// Both sample quotes' PCK chains are valid on this date.
	now := time.Date(2026, time.February, 3, 1, 0, 0, 0, time.UTC)
	// tdxQuote writes into Options, so each call needs its own.
	opts := func() *Options {
		return &Options{
			GetCollateral: false,
			Now:           testTimeSet(now),
		}
	}
	for _, raw := range [][]byte{testdata.RawQuote, testdata.RawQuoteV5} {
		if err := RawTdxQuote(raw, opts()); err != nil {
			f.Fatalf("RawTdxQuote() failed on seed: %v", err)
		}
		f.Add(raw)
	}
	f.Add([]byte{})

	f.Fuzz(func(_ *testing.T, data []byte) {
		RawTdxQuote(data, opts())
	})
}
