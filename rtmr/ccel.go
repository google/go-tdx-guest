// Copyright 2024 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not
// use this file except in compliance with the License. You may obtain a copy of
// the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
// License for the specific language governing permissions and limitations under
// the License.

// Package rtmr provides the library functions:
// 1. extend and read TDX rtmr registers and their tcg maps.
// 2. replay the event log with the TDX quote.
package rtmr

import (
	"context"
	"fmt"

	"github.com/google/go-eventlog/ccel"
	"github.com/google/go-eventlog/extract"
	"github.com/google/go-eventlog/proto/state"
	"github.com/google/go-eventlog/register"
	"github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/validate"
	"github.com/google/go-tdx-guest/verify"
)

// ParseTdxCcelOpts allows for customizing the functionality of VerifyAttestation's TDX verification.
type ParseTdxCcelOpts struct {
	Validation   *validate.Options
	Verification *verify.Options
	ExtractOpt   extract.Opts
}

// rtmrCount is the number of RTMRs in a TDX quote (V4 and V5).
const rtmrCount = 4

func rtmrBankFromTdQuote(rtmrs [][]byte) (*register.RTMRBank, error) {
	if len(rtmrs) != rtmrCount {
		return nil, fmt.Errorf("unexpected number of RTMRs in quote: got %d, want %d", len(rtmrs), rtmrCount)
	}
	bank := register.RTMRBank{}
	for index, rtmr := range rtmrs {
		if len(rtmr) != abi.RtmrSize {
			return nil, fmt.Errorf("RTMR[%d] has unexpected size: got %d bytes, want %d", index, len(rtmr), abi.RtmrSize)
		}
		bank.RTMRs = append(bank.RTMRs, register.RTMR{
			Index:  index,
			Digest: rtmr,
		})
	}
	return &bank, nil
}

// GetRtmrsFromTdQuote extracts the RTMRs from a TDX attestation quote.
// Supported quote types are *tdxpb.QuoteV4 and *tdxpb.QuoteV5.
// It is the caller's responsibility to verify the quote before calling this function.
func GetRtmrsFromTdQuote(quote interface{}) (*register.RTMRBank, error) {
	switch q := quote.(type) {
	case *tdxpb.QuoteV4:
		return rtmrBankFromTdQuote(q.GetTdQuoteBody().GetRtmrs())
	case *tdxpb.QuoteV5:
		return rtmrBankFromTdQuote(q.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5().GetRtmrs())
	default:
		return nil, fmt.Errorf("unsupported quote type: %T", quote)
	}
}

// TdxDefaultOpts returns a default validation policy and verification options for TDX
// attestation quote on GCE.
func TdxDefaultOpts(tdxNonce []byte) ParseTdxCcelOpts {
	policy := &validate.Options{HeaderOptions: validate.HeaderOptions{},
		TdQuoteBodyOptions: validate.TdQuoteBodyOptions{}}
	policy.TdQuoteBodyOptions.ReportData = make([]byte, abi.ReportDataSize)
	copy(policy.TdQuoteBodyOptions.ReportData, tdxNonce)
	return ParseTdxCcelOpts{
		Validation:   policy,
		Verification: verify.DefaultOptions(),
		ExtractOpt:   extract.Opts{Loader: extract.GRUB},
	}
}

// ParseCcelWithTdQuote verify the TD quote, parses the CCEL, and replays the
// events against the RTMR values from the TD quote..
// It returns the corresponding FirmwareLogState containing the events verified
// by particular RTMR indexes/digests.
// It returns an error on failing to replay the events against the RTMR bank or
// on failing to parse malformed events.
func ParseCcelWithTdQuote(ccelBytes []byte, tableBytes []byte, tdxAttestationQuote any, opts *ParseTdxCcelOpts) (*state.FirmwareLogState, error) {
	return ParseCcelWithTdQuoteContext(context.TODO(), ccelBytes, tableBytes, tdxAttestationQuote, opts)
}

// ParseCcelWithTdQuoteContext behaves like ParseCcelWithTdQuote but passes the context.
func ParseCcelWithTdQuoteContext(ctx context.Context, ccelBytes []byte, tableBytes []byte, tdxAttestationQuote any, opts *ParseTdxCcelOpts) (*state.FirmwareLogState, error) {
	// Check that the quote contains valid signature and certificates.
	if err := verify.TdxQuoteContext(ctx, tdxAttestationQuote, opts.Verification); err != nil {
		return nil, err
	}
	// Check that the fields of the quote are acceptable.
	if err := validate.TdxQuote(tdxAttestationQuote, opts.Validation); err != nil {
		return nil, err
	}
	// Read the RTMRs from the quote.
	rtmrBank, err := GetRtmrsFromTdQuote(tdxAttestationQuote)
	if err != nil {
		return nil, err
	}
	// Parse the event log and replay the event log with the RTMR values.
	return ccel.ReplayAndExtract(tableBytes, ccelBytes, *rtmrBank, opts.ExtractOpt)
}
