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

package validate

import (
	"bytes"
	"testing"

	"github.com/google/go-tdx-guest/abi"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/testing/testdata"
	"google.golang.org/protobuf/proto"
)

func parseQuote[T any](tb testing.TB, raw []byte) T {
	tb.Helper()
	got, err := abi.QuoteToProto(raw)
	if err != nil {
		tb.Fatalf("abi.QuoteToProto() failed: %v", err)
	}
	typed, ok := got.(T)
	if !ok {
		var zero T
		tb.Fatalf("abi.QuoteToProto() returned %T, want %T", got, zero)
	}
	return typed
}

// rawQuoteV5TDX10 derives a V5 TDX 1.0 quote from v5 because testdata only has a V5 TDX 1.5 sample.
func rawQuoteV5TDX10(tb testing.TB, v5 *pb.QuoteV5) []byte {
	tb.Helper()
	// Match abi's unexported TDX 1.0 body type (2) and size (584) without TeeTcbSvn2 or MrServiceTd.
	cloned := proto.Clone(v5).(*pb.QuoteV5)
	desc := cloned.GetTdQuoteBodyDescriptor()
	desc.TdQuoteBodyType = 2
	desc.TdQuoteBodySize = 584
	desc.GetTdQuoteBodyV5().TeeTcbSvn2 = nil
	desc.GetTdQuoteBodyV5().MrServiceTd = nil
	raw, err := abi.QuoteToAbiBytes(cloned)
	if err != nil {
		tb.Fatalf("abi.QuoteToAbiBytes() failed: %v", err)
	}
	return raw
}

func TestRawQuoteV5TDX10(t *testing.T) {
	q5 := parseQuote[*pb.QuoteV5](t, testdata.RawQuoteV5)
	v5TDX10 := rawQuoteV5TDX10(t, q5)
	opts := &Options{
		TdQuoteBodyOptions: TdQuoteBodyOptions{
			MinimumTeeTcbSvn2: bytes.Repeat([]byte{0xff}, abi.TeeTcbSvn2SizeV5),
			MrServiceTd:       bytes.Repeat([]byte{1}, abi.MrServiceTdSizeV5),
		},
	}
	if err := RawTdxQuote(testdata.RawQuoteV5, opts); err == nil {
		t.Fatal("RawTdxQuote(RawQuoteV5) accepted mismatched TDX 1.5 fields")
	}
	if err := RawTdxQuote(v5TDX10, opts); err != nil {
		t.Fatalf("RawTdxQuote(v5TDX10) failed on TDX 1.5-only options: %v", err)
	}
}

func FuzzRawTdxQuote(f *testing.F) {
	q4 := parseQuote[*pb.QuoteV4](f, testdata.RawQuote)
	q5 := parseQuote[*pb.QuoteV5](f, testdata.RawQuoteV5)
	ccel := parseQuote[*pb.QuoteV4](f, testdata.RawQuoteCCEL)

	ccelBody := ccel.GetTdQuoteBody()
	// Set non-zero minimums so mutations can reach both rejection and acceptance branches.
	minTeeTcbSvn := make([]byte, abi.TeeTcbSvnSize)
	minTeeTcbSvn[0] = 1
	opts := &Options{
		HeaderOptions: HeaderOptions{
			MinimumQeSvn:  1,
			MinimumPceSvn: 1,
			QeVendorID:    q4.GetHeader().GetQeVendorId(),
		},
		TdQuoteBodyOptions: TdQuoteBodyOptions{
			MinimumTeeTcbSvn:  minTeeTcbSvn,
			MinimumTeeTcbSvn2: q5.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5().GetTeeTcbSvn2(),
			MrSeam:            ccelBody.GetMrSeam(),
			TdAttributes:      ccelBody.GetTdAttributes(),
			Xfam:              ccelBody.GetXfam(),
			MrTd:              ccelBody.GetMrTd(),
			MrConfigID:        make([]byte, abi.MrConfigIDSize),
			MrOwner:           make([]byte, abi.MrOwnerSize),
			MrOwnerConfig:     make([]byte, abi.MrOwnerConfigSize),
			MrServiceTd:       make([]byte, abi.MrServiceTdSizeV5),
			AnyMrTd: [][]byte{
				q4.GetTdQuoteBody().GetMrTd(),
				q5.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5().GetMrTd(),
				ccelBody.GetMrTd(),
			},
			Rtmrs:                   ccelBody.GetRtmrs(),
			ReportData:              make([]byte, abi.ReportDataSize),
			EnableTdDebugCheck:      true,
			EnableTdMigratableCheck: true,
		},
	}

	// Confirm the CCEL seed satisfies every policy check except the zero header SVNs.
	seedOpts := *opts
	seedOpts.HeaderOptions.MinimumQeSvn = 0
	seedOpts.HeaderOptions.MinimumPceSvn = 0
	if err := RawTdxQuote(testdata.RawQuoteCCEL, &seedOpts); err != nil {
		f.Fatalf("RawTdxQuote(RawQuoteCCEL) failed: %v", err)
	}

	for _, seed := range [][]byte{testdata.RawQuote, testdata.RawQuoteV5, rawQuoteV5TDX10(f, q5), testdata.RawQuoteCCEL, {}} {
		f.Add(seed)
	}

	f.Fuzz(func(_ *testing.T, data []byte) {
		_ = RawTdxQuote(data, opts)
	})
}
