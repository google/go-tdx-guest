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

package testing_test

import (
	"bytes"
	"crypto/x509"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	tdxtest "github.com/google/go-tdx-guest/testing"
	"github.com/google/go-tdx-guest/testing/testdata"
	"github.com/google/go-tdx-guest/validate"
	"github.com/google/go-tdx-guest/verify"
	"google.golang.org/protobuf/testing/protocmp"
)

var historical = time.Date(2023, time.July, 1, 1, 0, 0, 0, time.UTC)

func newSigner(t *testing.T) *tdxtest.QuoteSigner {
	t.Helper()
	signer, err := tdxtest.NewQuoteSigner()
	if err != nil {
		t.Fatalf("NewQuoteSigner() failed: %v", err)
	}
	return signer
}

func verifyOpts(signer *tdxtest.QuoteSigner) *verify.Options {
	return &verify.Options{GetCollateral: false, TrustedRoots: signer.TrustedRoots()}
}

func customRtmrs() [][]byte {
	return [][]byte{
		bytes.Repeat([]byte{0x10}, abi.RtmrSize),
		bytes.Repeat([]byte{0x20}, abi.RtmrSize),
		bytes.Repeat([]byte{0x30}, abi.RtmrSize),
		bytes.Repeat([]byte{0x40}, abi.RtmrSize),
	}
}

func setBody(rtmrs [][]byte, reportData []byte) func(*pb.TDQuoteBody) {
	return func(body *pb.TDQuoteBody) {
		body.Rtmrs = rtmrs
		body.ReportData = reportData
	}
}

func validateOpts(rtmrs [][]byte, reportData []byte) *validate.Options {
	return &validate.Options{
		TdQuoteBodyOptions: validate.TdQuoteBodyOptions{
			Rtmrs:                   rtmrs,
			ReportData:              reportData,
			EnableTdDebugCheck:      true,
			EnableTdMigratableCheck: true,
		},
	}
}

func TestQuoteSignerVerifyAndValidate(t *testing.T) {
	signer := newSigner(t)
	rtmrs := customRtmrs()
	reportData := bytes.Repeat([]byte{0xab}, abi.ReportDataSize)

	quote, err := signer.SignQuoteV4(setBody(rtmrs, reportData))
	if err != nil {
		t.Fatalf("SignQuoteV4() failed: %v", err)
	}
	if err := verify.TdxQuote(quote, verifyOpts(signer)); err != nil {
		t.Fatalf("verify.TdxQuote() failed: %v", err)
	}
	opts := verifyOpts(signer)
	opts.Now = &verify.TimeSet{PckCertChain: historical}
	if err := verify.TdxQuote(quote, opts); err != nil {
		t.Fatalf("verify.TdxQuote() failed at %v: %v", historical, err)
	}
	if err := validate.TdxQuote(quote, validateOpts(rtmrs, reportData)); err != nil {
		t.Fatalf("validate.TdxQuote() failed: %v", err)
	}
}

func TestQuoteSignerRawMatchesProto(t *testing.T) {
	signer := newSigner(t)
	rtmrs := customRtmrs()
	reportData := bytes.Repeat([]byte{0x5a}, abi.ReportDataSize)
	mutate := setBody(rtmrs, reportData)

	quote, err := signer.SignQuoteV4(mutate)
	if err != nil {
		t.Fatalf("SignQuoteV4() failed: %v", err)
	}
	raw, err := signer.SignQuoteV4Raw(mutate)
	if err != nil {
		t.Fatalf("SignQuoteV4Raw() failed: %v", err)
	}
	if err := verify.RawTdxQuote(raw, verifyOpts(signer)); err != nil {
		t.Fatalf("verify.RawTdxQuote() failed: %v", err)
	}
	if err := validate.RawTdxQuote(raw, validateOpts(rtmrs, reportData)); err != nil {
		t.Fatalf("validate.RawTdxQuote() failed: %v", err)
	}
	fromRaw, err := abi.QuoteToProto(raw)
	if err != nil {
		t.Fatalf("abi.QuoteToProto() failed: %v", err)
	}
	ignoreSig := protocmp.IgnoreFields(&pb.Ecdsa256BitQuoteV4AuthData{}, "signature")
	if diff := cmp.Diff(quote, fromRaw, protocmp.Transform(), ignoreSig); diff != "" {
		t.Errorf("SignQuoteV4Raw() and SignQuoteV4() differ beyond signature (-proto +raw):\n%s", diff)
	}
}

func TestQuoteSignerPreservesSGXExtensions(t *testing.T) {
	signer := newSigner(t)
	origQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatalf("abi.QuoteToProto() failed: %v", err)
	}
	origChain, err := verify.ExtractChainFromQuote(origQuote)
	if err != nil {
		t.Fatalf("verify.ExtractChainFromQuote(orig) failed: %v", err)
	}
	wantExts, err := pcs.PckCertificateExtensions(origChain.PCKCertificate)
	if err != nil {
		t.Fatalf("pcs.PckCertificateExtensions(orig) failed: %v", err)
	}

	signedQuote, err := signer.SignQuoteV4(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4(nil) failed: %v", err)
	}
	signedChain, err := verify.ExtractChainFromQuote(signedQuote)
	if err != nil {
		t.Fatalf("verify.ExtractChainFromQuote(signed) failed: %v", err)
	}
	gotExts, err := pcs.PckCertificateExtensions(signedChain.PCKCertificate)
	if err != nil {
		t.Fatalf("pcs.PckCertificateExtensions(signed) failed: %v", err)
	}
	if diff := cmp.Diff(wantExts, gotExts); diff != "" {
		t.Errorf("SGX extensions mismatch (-want +got):\n%s", diff)
	}
	for _, c := range []struct {
		name      string
		got, orig *x509.Certificate
	}{
		{"leaf", signedChain.PCKCertificate, origChain.PCKCertificate},
		{"intermediate", signedChain.IntermediateCertificate, origChain.IntermediateCertificate},
		{"root", signedChain.RootCertificate, origChain.RootCertificate},
	} {
		if got, want := c.got.Subject.String(), c.orig.Subject.String(); got != want {
			t.Errorf("%s subject = %q, want %q", c.name, got, want)
		}
		if diff := cmp.Diff(c.orig.CRLDistributionPoints, c.got.CRLDistributionPoints); diff != "" {
			t.Errorf("%s CRLDistributionPoints mismatch (-want +got):\n%s", c.name, diff)
		}
		if bytes.Equal(c.got.Raw, c.orig.Raw) {
			t.Errorf("%s certificate was not re-signed", c.name)
		}
	}
}

func TestQuoteSignerIsolatesCalls(t *testing.T) {
	signer := newSigner(t)
	origQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		t.Fatalf("abi.QuoteToProto() failed: %v", err)
	}
	origBody := origQuote.(*pb.QuoteV4).GetTdQuoteBody()

	first, err := signer.SignQuoteV4(func(body *pb.TDQuoteBody) {
		body.GetReportData()[0] ^= 0xff
		body.GetRtmrs()[0][0] ^= 0xff
	})
	if err != nil {
		t.Fatalf("SignQuoteV4() failed: %v", err)
	}
	first.GetTdQuoteBody().GetRtmrs()[0][0] ^= 0xff
	first.GetSignedData().GetEcdsaAttestationKey()[0] ^= 0xff
	first.GetSignedData().GetCertificationData().GetQeReportCertificationData().GetPckCertificateChainData().GetPckCertChain()[0] ^= 0xff

	second, err := signer.SignQuoteV4(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4(nil) failed: %v", err)
	}
	if diff := cmp.Diff(origBody, second.GetTdQuoteBody(), protocmp.Transform()); diff != "" {
		t.Errorf("SignQuoteV4(nil) body drifted from sample (-want +got):\n%s", diff)
	}
	if err := verify.TdxQuote(second, verifyOpts(signer)); err != nil {
		t.Fatalf("verify.TdxQuote(second) failed after mutating first quote: %v", err)
	}

	reportData := bytes.Repeat([]byte{0xcd}, abi.ReportDataSize)
	raw, err := signer.SignQuoteV4Raw(setBody(customRtmrs(), reportData))
	if err != nil {
		t.Fatalf("SignQuoteV4Raw() failed: %v", err)
	}
	reportData[0] ^= 0xff
	if err := verify.RawTdxQuote(raw, verifyOpts(signer)); err != nil {
		t.Fatalf("verify.RawTdxQuote() failed after mutating caller input: %v", err)
	}
	for i := range raw {
		raw[i] ^= 0xff
	}
	nextRaw, err := signer.SignQuoteV4Raw(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4Raw(nil) failed: %v", err)
	}
	if err := verify.RawTdxQuote(nextRaw, verifyOpts(signer)); err != nil {
		t.Fatalf("verify.RawTdxQuote(nextRaw) failed after mutating prior output: %v", err)
	}
}

func TestQuoteSignerRejectsWrongRootAndTampering(t *testing.T) {
	signer := newSigner(t)
	quote, err := signer.SignQuoteV4(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4(nil) failed: %v", err)
	}
	if err := verify.TdxQuote(quote, &verify.Options{GetCollateral: false}); err == nil {
		t.Error("verify.TdxQuote() accepted ephemeral quote under default Intel root")
	}
	if err := verify.TdxQuote(quote, verifyOpts(newSigner(t))); err == nil {
		t.Error("verify.TdxQuote() accepted quote under another signer's root")
	}
	opts := verifyOpts(signer)
	opts.Now = &verify.TimeSet{PckCertChain: historical}
	if err := verify.RawTdxQuote(testdata.RawQuote, opts); err == nil {
		t.Error("TrustedRoots() accepted the sample Intel quote")
	}

	quote.GetTdQuoteBody().GetRtmrs()[0][0] ^= 0xff
	if err := verify.TdxQuote(quote, verifyOpts(signer)); err == nil {
		t.Error("verify.TdxQuote() accepted quote tampered after signing")
	}
}

func TestQuoteSignerRejectsInvalidMutation(t *testing.T) {
	signer := newSigner(t)
	bad := func(body *pb.TDQuoteBody) {
		body.ReportData = []byte{0x01}
	}
	if _, err := signer.SignQuoteV4(bad); err == nil {
		t.Error("SignQuoteV4() accepted short ReportData")
	}
	if raw, err := signer.SignQuoteV4Raw(bad); err == nil {
		t.Error("SignQuoteV4Raw() accepted short ReportData")
	} else if raw != nil {
		t.Errorf("SignQuoteV4Raw() returned %d bytes with error %v", len(raw), err)
	}
	quote, err := signer.SignQuoteV4(nil)
	if err != nil {
		t.Fatalf("SignQuoteV4(nil) failed after invalid mutation: %v", err)
	}
	if err := verify.TdxQuote(quote, verifyOpts(signer)); err != nil {
		t.Errorf("verify.TdxQuote() failed after invalid mutation: %v", err)
	}
}

func TestQuoteSignerConcurrent(t *testing.T) {
	signer := newSigner(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		i := byte(i)
		wg.Add(2)
		go func() {
			defer wg.Done()
			q, err := signer.SignQuoteV4(func(body *pb.TDQuoteBody) {
				body.ReportData = bytes.Repeat([]byte{i}, abi.ReportDataSize)
			})
			if err != nil {
				t.Errorf("SignQuoteV4(%d) failed: %v", i, err)
				return
			}
			if err := verify.TdxQuote(q, verifyOpts(signer)); err != nil {
				t.Errorf("verify.TdxQuote(%d) failed: %v", i, err)
			}
		}()
		go func() {
			defer wg.Done()
			raw, err := signer.SignQuoteV4Raw(func(body *pb.TDQuoteBody) {
				body.ReportData = bytes.Repeat([]byte{i}, abi.ReportDataSize)
			})
			if err != nil {
				t.Errorf("SignQuoteV4Raw(%d) failed: %v", i, err)
				return
			}
			if err := verify.RawTdxQuote(raw, verifyOpts(signer)); err != nil {
				t.Errorf("verify.RawTdxQuote(%d) failed: %v", i, err)
			}
		}()
	}
	wg.Wait()
}
