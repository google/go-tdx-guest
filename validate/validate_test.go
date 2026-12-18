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

package validate

import (
	"strings"
	"testing"

	"github.com/google/go-tdx-guest/abi"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/testing/testdata"
	vr "github.com/google/go-tdx-guest/verify"
	"google.golang.org/protobuf/proto"
)

func TestTdxQuoteV5(t *testing.T) {

	// retrieved from quote_sample_v5.
	qeSvn := uint16(0)
	pceSvn := uint16(0)
	qeVendorID := []byte{147, 154, 114, 51, 247, 156, 76, 169, 148, 10, 13, 179, 149, 127, 6, 7}
	teeTcbSvn := []byte{11, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	mrSeam := []byte{123, 240, 99, 40, 14, 148, 251, 5, 31, 93, 215, 177, 252, 89, 206, 154, 172, 66, 187, 150, 29, 248, 212, 75, 112, 156, 155, 15, 248, 122, 123, 77, 246, 72, 101, 123, 166, 209, 24, 149, 137, 254, 171, 29, 90, 60, 154, 157}
	tdAttributes := []byte{0, 0, 0, 16, 0, 0, 0, 0}
	xfam := []byte{231, 2, 6, 0, 0, 0, 0, 0}
	mrTd := []byte{115, 72, 101, 26, 52, 178, 210, 211, 70, 40, 34, 227, 167, 80, 236, 97, 16, 18, 95, 54, 117, 124, 120, 72, 11, 191, 198, 156, 192, 210, 31, 176, 1, 161, 206, 211, 238, 25, 116, 125, 218, 143, 117, 12, 59, 200, 248, 118}
	mrConfigID := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	mrOwner := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	mrOwnerConfig := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	rtmr0 := []byte{92, 141, 175, 118, 6, 58, 113, 172, 143, 206, 244, 6, 117, 100, 102, 31, 198, 130, 237, 121, 68, 199, 165, 210, 29, 187, 206, 208, 47, 97, 206, 255, 75, 160, 103, 140, 106, 239, 59, 218, 232, 203, 198, 20, 206, 194, 70, 25}
	rtmr1 := []byte{70, 58, 202, 172, 225, 182, 233, 124, 118, 233, 46, 65, 254, 49, 42, 166, 111, 63, 212, 218, 214, 14, 199, 172, 241, 105, 133, 157, 176, 52, 62, 61, 30, 89, 22, 70, 121, 92, 220, 128, 251, 192, 202, 95, 112, 65, 210, 83}
	rtmr2 := []byte{99, 105, 185, 201, 163, 183, 145, 235, 203, 220, 90, 11, 185, 83, 108, 251, 87, 245, 13, 242, 179, 147, 179, 60, 139, 41, 97, 109, 53, 104, 186, 166, 31, 75, 89, 220, 96, 146, 227, 30, 168, 118, 75, 203, 223, 198, 159, 32}
	rtmr3 := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	reportData := []byte{148, 94, 170, 207, 90, 188, 31, 113, 157, 134, 102, 169, 66, 253, 160, 61, 30, 220, 180, 73, 2, 119, 57, 96, 147, 220, 90, 82, 137, 171, 159, 30, 9, 74, 237, 99, 6, 12, 212, 164, 147, 58, 77, 213, 55, 237, 18, 85, 201, 199, 158, 203, 62, 216, 44, 209, 180, 134, 35, 62, 49, 194, 92, 58}
	teeTcbSvn2 := []byte{13, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	mrServiceTd := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

	mknonce := func(front []byte) []byte {
		result := make([]byte, 64)
		copy(result[:], front)
		return result
	}

	make2darray := func(size int) [][]byte {
		a := make([][]byte, 4)
		for i := range a {
			a[i] = make([]byte, size)
		}
		return a
	}

	nonce12345 := mknonce([]byte{1, 2, 3, 4, 5})

	quoteFn := func(nonce []byte) any {
		quote, err := abi.QuoteToProto(testdata.RawQuoteV5)
		if err != nil {
			t.Fatal(err)
		}
		data := make([]byte, abi.ReportDataSize)
		copy(data, nonce[:])
		switch q := quote.(type) {
		case *pb.QuoteV5:
			q.TdQuoteBodyDescriptor.TdQuoteBodyV5.ReportData = data
		default:
			t.Fatal("unsupported quote type")
		}
		return quote
	}
	quoteSample := quoteFn(reportData)
	quote12345 := quoteFn(nonce12345)

	quote12345WithDebug := quoteFn(nonce12345)
	quote12345WithDebug.(*pb.QuoteV5).TdQuoteBodyDescriptor.TdQuoteBodyV5.TdAttributes[0] |= 1

	type testCase struct {
		name    string
		quote   any
		opts    *Options
		wantErr string
	}
	tests := []testCase{
		{
			name:  "deep check v5",
			quote: quoteSample,
			opts: &Options{
				HeaderOptions: HeaderOptions{
					MinimumQeSvn:  qeSvn,
					MinimumPceSvn: pceSvn,
					QeVendorID:    qeVendorID,
				},
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MinimumTeeTcbSvn:   teeTcbSvn,
					MinimumTeeTcbSvn2:  teeTcbSvn2,
					MrSeam:             mrSeam,
					TdAttributes:       tdAttributes,
					Xfam:               xfam,
					MrTd:               mrTd,
					MrConfigID:         mrConfigID,
					MrOwner:            mrOwner,
					MrOwnerConfig:      mrOwnerConfig,
					MrServiceTd:        mrServiceTd,
					Rtmrs:              [][]byte{rtmr0, rtmr1, rtmr2, rtmr3},
					ReportData:         reportData,
					EnableTdDebugCheck: true,
				},
			},
		},
		{
			name:  "min QE security-version check",
			quote: quote12345,
			opts: &Options{
				HeaderOptions: HeaderOptions{
					MinimumQeSvn: uint16(2),
				},
			},
			wantErr: "QE security-version number 0 is less than the required minimum 2",
		},
		{
			name:  "min Pce security-version check",
			quote: quote12345,
			opts: &Options{
				HeaderOptions: HeaderOptions{
					MinimumPceSvn: uint16(2),
				},
			},
			wantErr: "PCE security-version number 0 is less than the required minimum 2",
		},
		{
			name:  "min TEE TCB security-version check",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MinimumTeeTcbSvn: []byte{12, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
				},
			},
			wantErr: "TEE TCB security-version number [11 1 4 0 0 0 0 0 0 0 0 0 0 0 0 0] is less than the required minimum [12 1 4 0 0 0 0 0 0 0 0 0 0 0 0 0]",
		},
		{
			name:  "Test incorrect MR_SEAM",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MrSeam: make([]byte, abi.MrSeamSize),
				},
			},
			wantErr: "quote field MR_SEAM",
		},
		{
			name:  "Test incorrect TD_ATTRIBUTES",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					TdAttributes: make([]byte, abi.TdAttributesSize),
				},
			},
			wantErr: "quote field TD_ATTRIBUTES",
		},
		{
			name:  "Test incorrect XFAM",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					Xfam: make([]byte, abi.XfamSize),
				},
			},
			wantErr: "quote field XFAM",
		},
		{
			name:  "Test incorrect MR_TD",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MrTd: make([]byte, abi.MrTdSize),
				},
			},
			wantErr: "quote field MR_TD",
		},
		{
			name:  "Test incorrect MR_TD of all incorrect",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					AnyMrTd: [][]byte{make([]byte, abi.MrTdSize), make([]byte, abi.MrTdSize)},
				},
			},
			wantErr: "no value in AnyMrTd matched",
		},
		{
			name:  "Test correct MR_TD of many incorrect",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					AnyMrTd: [][]byte{make([]byte, abi.MrTdSize), make([]byte, abi.MrTdSize), mrTd},
				},
			},
		},
		{
			name:  "Test AnyMrTd list containing nil element",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					AnyMrTd: [][]byte{nil},
				},
			},
			wantErr: "no value in AnyMrTd matched",
		},
		{
			name:  "Test AnyMrTd list containing empty element",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					AnyMrTd: [][]byte{{}},
				},
			},
			wantErr: "no value in AnyMrTd matched",
		},
		{
			name:  "Test incorrect MR_CONFIG_ID",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MrConfigID: convert(make([]byte, abi.MrConfigIDSize), 1),
				},
			},
			wantErr: "quote field MR_CONFIG_ID",
		},
		{
			name:  "Test incorrect MR_OWNER",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MrOwner: convert(make([]byte, abi.MrOwnerSize), 1),
				},
			},
			wantErr: "quote field MR_OWNER",
		},
		{
			name:  "Test incorrect MR_OWNER_CONFIG",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MrOwnerConfig: convert(make([]byte, abi.MrOwnerConfigSize), 1),
				},
			},
			wantErr: "quote field MR_OWNER_CONFIG",
		},
		{name: "Test incorrect RTMRS",
			quote: quote12345,
			opts: &Options{TdQuoteBodyOptions: TdQuoteBodyOptions{
				Rtmrs: make2darray(abi.RtmrSize),
			},
			},
			wantErr: "quote field RTMR",
		},
		{
			name:  "Test incorrect REPORT_DATA",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					ReportData: make([]byte, abi.ReportDataSize),
				},
			},
			wantErr: "quote field REPORT_DATA",
		},
		{
			name:  "Test incorrect QE_VENDOR_ID",
			quote: quote12345,
			opts: &Options{
				HeaderOptions: HeaderOptions{QeVendorID: make([]byte, abi.QeVendorIDSize)},
			},
			wantErr: "quote field QE_VENDOR_ID",
		},
		{
			name:  "Test disallowed TD_ATTRIBUTES DEBUG bit set",
			quote: quote12345WithDebug,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{EnableTdDebugCheck: true},
			},
			wantErr: "TD_ATTRIBUTES DEBUG bit is set, but debug is not allowed",
		},
		{
			name:  "min TEE TCB SVN2 security-version check",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MinimumTeeTcbSvn2: []byte{14, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
				},
			},
			wantErr: "teeTcbSvn2 security-version number [13 1 4 0 0 0 0 0 0 0 0 0 0 0 0 0] is less than the required minimum [14 1 4 0 0 0 0 0 0 0 0 0 0 0 0 0]",
		},
		{
			name:  "Test incorrect MR_SERVICE_TD",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MrServiceTd: convert(make([]byte, abi.MrServiceTdSizeV5), 1),
				},
			},
			wantErr: "quote field MR_SERVICE_TD",
		},
		{
			name:  "Test incorrect MinimumTeeTcbSvn option length",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MinimumTeeTcbSvn: []byte{1, 2, 3},
				},
			},
			wantErr: "option \"minimum_tee_tcb_svn\" length is 3. Want 16",
		},
	}

	for _, tc := range tests {
		if err := TdxQuote(tc.quote, tc.opts); (err == nil && tc.wantErr != "") ||
			(err != nil && (tc.wantErr == "" || !strings.Contains(err.Error(), tc.wantErr))) {
			t.Errorf("%s: TdxQuote() errored unexpectedly. Got '%v', want '%s'", tc.name, err, tc.wantErr)
		}
	}
}

func convert(a []byte, x byte) []byte {
	for i := range a {
		a[i] = x
	}
	return a
}

func TestTdxQuote(t *testing.T) {
	if err := TdxQuote(nil, nil); err != vr.ErrOptionsNil {
		t.Error(err)
	}
	qeSvn := uint16(0)
	pceSvn := uint16(0)
	qeVendorID := []byte{0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0xa, 0xd, 0xb3, 0x95, 0x7f, 0x6, 0x7}
	teeTcbSvn := []byte{0x3, 0x0, 0x4, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}
	mrSeam := []byte{0x2f, 0xd2, 0x79, 0xc1, 0x61, 0x64, 0xa9, 0x3d, 0xd5, 0xbf, 0x37, 0x3d, 0x83, 0x43, 0x28, 0xd4,
		0x60, 0x8, 0xc2, 0xb6, 0x93, 0xaf, 0x9e, 0xbb, 0x86, 0x5b, 0x8, 0xb2, 0xce, 0xd3, 0x20, 0xc9,
		0xa8, 0x9b, 0x48, 0x69, 0xa9, 0xfa, 0xb6, 0xf, 0xbe, 0x9d, 0xc, 0x5a, 0x53, 0x63, 0xc6, 0x56}
	tdAttributes := []byte{0x0, 0x0, 0x0, 0x40, 0x0, 0x0, 0x0, 0x0}
	xfam := []byte{0xe7, 0x1a, 0x6, 0x0, 0x0, 0x0, 0x0, 0x0}
	mrTd := []byte{0x63, 0x63, 0xb8, 0x4, 0x36, 0x68, 0xa3, 0xad, 0x95, 0x32, 0x78, 0xe1, 0x3, 0x89, 0x57, 0x4d,
		0x32, 0x6c, 0x67, 0x49, 0xfb, 0x78, 0xaa, 0x81, 0xe, 0xcd, 0x93, 0x36, 0x92, 0x3d, 0xb8, 0x6f,
		0x22, 0xfc, 0x0, 0xb8, 0xdc, 0xd4, 0x4, 0xbc, 0x10, 0xd5, 0xe1, 0x19, 0xd7, 0x21, 0x5c, 0xbb}
	mrConfigID := []byte{0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}
	mrOwner := []byte{0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}
	mrOwnerConfig := []byte{0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}
	rtmr0 := []byte{0x29, 0x27, 0xda, 0x70, 0x46, 0x1c, 0xd6, 0x32, 0x66, 0xf4, 0x32, 0x30, 0xcc, 0x18, 0x49, 0xc0,
		0x3e, 0xf2, 0x5e, 0xbe, 0x49, 0x0, 0x62, 0xa8, 0x1, 0xd8, 0xfc, 0xc8, 0xa, 0xf4, 0x29, 0x76,
		0x82, 0x3a, 0xdf, 0x8, 0xf8, 0x33, 0xc1, 0xe5, 0xb, 0x51, 0x77, 0x9c, 0x65, 0x93, 0xf3, 0x2a}
	rtmr1 := []byte{0x2c, 0x70, 0xb, 0x8b, 0xa9, 0xb8, 0x57, 0x83, 0xf8, 0xbe, 0x9f, 0xb9, 0x44, 0x36, 0x47, 0xbd,
		0xc0, 0xbb, 0x3c, 0x50, 0x74, 0x7f, 0x6, 0x29, 0x7c, 0xc6, 0x53, 0x8c, 0x25, 0xa5, 0xf5, 0x89,
		0xc4, 0xb5, 0x6d, 0x3, 0x5c, 0x59, 0x10, 0x7c, 0x6b, 0xc5, 0x80, 0xd, 0xb2, 0xca, 0xcb, 0x61}
	rtmr2 := []byte{0x86, 0x52, 0xf0, 0xca, 0xab, 0xa7, 0xe2, 0x15, 0xea, 0x44, 0x2d, 0xc3, 0x6a, 0x44, 0x99, 0xd8,
		0xfe, 0xc3, 0x36, 0x2f, 0x3a, 0xb, 0x2c, 0xa1, 0x51, 0xcb, 0xe4, 0xb3, 0xe6, 0x46, 0x6f, 0xe5,
		0x9c, 0x73, 0x68, 0xb3, 0xc2, 0x28, 0x7f, 0xc7, 0xc3, 0xbf, 0x5c, 0x92, 0x4e, 0xb4, 0x42, 0x4e}
	rtmr3 := []byte{0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
		0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0}
	reportData := []byte{0x6c, 0x62, 0xde, 0xc1, 0xb8, 0x19, 0x17, 0x49, 0xa3, 0x1d, 0xab, 0x49, 0xb, 0xe5, 0x32, 0xa3,
		0x59, 0x44, 0xde, 0xa4, 0x7c, 0xae, 0xf1, 0xf9, 0x80, 0x86, 0x39, 0x93, 0xd9, 0x89, 0x95, 0x45,
		0xeb, 0x74, 0x6, 0xa3, 0x8d, 0x1e, 0xed, 0x31, 0x3b, 0x98, 0x7a, 0x46, 0x7d, 0xac, 0xea, 0xd6,
		0xf0, 0xc8, 0x7a, 0x6d, 0x76, 0x6c, 0x66, 0xf6, 0xf2, 0x9f, 0x8a, 0xcb, 0x28, 0x1f, 0x11, 0x13}

	mknonce := func(front []byte) []byte {
		result := make([]byte, 64)
		copy(result[:], front)
		return result
	}

	make2darray := func(size int) [][]byte {
		a := make([][]byte, 4)
		for i := range a {
			a[i] = make([]byte, size)
		}
		return a
	}

	nonce12345 := mknonce([]byte{1, 2, 3, 4, 5})

	quoteFn := func(nonce []byte) any {
		quote, err := abi.QuoteToProto(testdata.RawQuote)
		if err != nil {
			t.Fatal(err)
		}
		data := make([]byte, abi.ReportDataSize)
		copy(data, nonce[:])
		switch q := quote.(type) {
		case *pb.QuoteV4:
			q.TdQuoteBody.ReportData = data
		default:
			t.Fatal("unsupported quote type")
		}
		return quote
	}
	quoteSample := quoteFn(reportData)
	quote12345 := quoteFn(nonce12345)

	quote12345WithDebug := quoteFn(nonce12345)
	quote12345WithDebug.(*pb.QuoteV4).TdQuoteBody.TdAttributes[0] |= 1

	quote12345WithMigratable := quoteFn(nonce12345)
	quote12345WithMigratable.(*pb.QuoteV4).TdQuoteBody.TdAttributes[3] |= 0x20

	type testCase struct {
		name    string
		quote   any
		opts    *Options
		wantErr string
	}
	tests := []testCase{
		{
			name:  "deep check",
			quote: quoteSample,
			opts: &Options{
				HeaderOptions: HeaderOptions{
					MinimumQeSvn:  qeSvn,
					MinimumPceSvn: pceSvn,
					QeVendorID:    qeVendorID,
				},
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MinimumTeeTcbSvn:   teeTcbSvn,
					MrSeam:             mrSeam,
					TdAttributes:       tdAttributes,
					Xfam:               xfam,
					MrTd:               mrTd,
					MrConfigID:         mrConfigID,
					MrOwner:            mrOwner,
					MrOwnerConfig:      mrOwnerConfig,
					Rtmrs:              [][]byte{rtmr0, rtmr1, rtmr2, rtmr3},
					ReportData:         reportData,
					EnableTdDebugCheck: true,
				},
			},
		},
		{
			name:  "min QE security-version check",
			quote: quote12345,
			opts: &Options{
				HeaderOptions: HeaderOptions{
					MinimumQeSvn: uint16(2),
				},
			},
			wantErr: "QE security-version number 0 is less than the required minimum 2",
		},
		{
			name:  "min Pce security-version check",
			quote: quote12345,
			opts: &Options{
				HeaderOptions: HeaderOptions{
					MinimumPceSvn: uint16(2),
				},
			},
			wantErr: "PCE security-version number 0 is less than the required minimum 2",
		},
		{
			name:  "min TEE TCB security-version check",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MinimumTeeTcbSvn: []byte{0x4, 0x0, 0x4, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0},
				},
			},
			wantErr: "TEE TCB security-version number [3 0 4 0 0 0 0 0 0 0 0 0 0 0 0 0] is less than the required minimum [4 0 4 0 0 0 0 0 0 0 0 0 0 0 0 0]",
		},
		{
			name:  "Test incorrect MR_SEAM",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MrSeam: make([]byte, abi.MrSeamSize),
				},
			},
			wantErr: "quote field MR_SEAM",
		},
		{
			name:  "Test incorrect TD_ATTRIBUTES",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					TdAttributes: make([]byte, abi.TdAttributesSize),
				},
			},
			wantErr: "quote field TD_ATTRIBUTES",
		},
		{
			name:  "Test incorrect XFAM",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					Xfam: make([]byte, abi.XfamSize),
				},
			},
			wantErr: "quote field XFAM",
		},
		{
			name:  "Test incorrect MR_TD",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MrTd: make([]byte, abi.MrTdSize),
				},
			},
			wantErr: "quote field MR_TD",
		},
		{
			name:  "Test incorrect MR_TD of all incorrect",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					AnyMrTd: [][]byte{make([]byte, abi.MrTdSize), make([]byte, abi.MrTdSize)},
				},
			},
			wantErr: "no value in AnyMrTd matched",
		},
		{
			name:  "Test correct MR_TD of many incorrect",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					AnyMrTd: [][]byte{make([]byte, abi.MrTdSize), make([]byte, abi.MrTdSize), mrTd},
				},
			},
		},
		{
			name:  "Test AnyMrTd list containing nil element",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					AnyMrTd: [][]byte{nil},
				},
			},
			wantErr: "no value in AnyMrTd matched",
		},
		{
			name:  "Test AnyMrTd list containing empty element",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					AnyMrTd: [][]byte{{}},
				},
			},
			wantErr: "no value in AnyMrTd matched",
		},
		{
			name:  "Test incorrect MR_CONFIG_ID",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MrConfigID: convert(make([]byte, abi.MrConfigIDSize), 1),
				},
			},
			wantErr: "quote field MR_CONFIG_ID",
		},
		{
			name:  "Test incorrect MR_OWNER",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MrOwner: convert(make([]byte, abi.MrOwnerSize), 1),
				},
			},
			wantErr: "quote field MR_OWNER",
		},
		{
			name:  "Test incorrect MR_OWNER_CONFIG",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MrOwnerConfig: convert(make([]byte, abi.MrOwnerConfigSize), 1),
				},
			},
			wantErr: "quote field MR_OWNER_CONFIG",
		},
		{name: "Test incorrect RTMRS",
			quote: quote12345,
			opts: &Options{TdQuoteBodyOptions: TdQuoteBodyOptions{
				Rtmrs: make2darray(abi.RtmrSize),
			},
			},
			wantErr: "quote field RTMR",
		},
		{
			name:  "Test incorrect REPORT_DATA",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					ReportData: make([]byte, abi.ReportDataSize),
				},
			},
			wantErr: "quote field REPORT_DATA",
		},
		{
			name:  "Test incorrect QE_VENDOR_ID",
			quote: quote12345,
			opts: &Options{
				HeaderOptions: HeaderOptions{QeVendorID: make([]byte, abi.QeVendorIDSize)},
			},
			wantErr: "quote field QE_VENDOR_ID",
		},
		{
			name:  "Test disallowed TD_ATTRIBUTES DEBUG bit set",
			quote: quote12345WithDebug,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{EnableTdDebugCheck: true},
			},
			wantErr: "TD_ATTRIBUTES DEBUG bit is set, but debug is not allowed",
		},
		{
			name:  "Test disallowed TD_ATTRIBUTES MIGRATABLE bit set",
			quote: quote12345WithMigratable,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{EnableTdMigratableCheck: true},
			},
			wantErr: "TD_ATTRIBUTES MIGRATABLE bit is set, but live migration is not allowed",
		},
		{
			name:  "Test incorrect MinimumTeeTcbSvn option length",
			quote: quote12345,
			opts: &Options{
				TdQuoteBodyOptions: TdQuoteBodyOptions{
					MinimumTeeTcbSvn: []byte{1, 2, 3},
				},
			},
			wantErr: "option \"minimum_tee_tcb_svn\" length is 3. Want 16",
		},
	}

	for _, tc := range tests {
		if err := TdxQuote(tc.quote, tc.opts); (err == nil && tc.wantErr != "") ||
			(err != nil && (tc.wantErr == "" || !strings.Contains(err.Error(), tc.wantErr))) {
			t.Errorf("%s: TdxQuote() errored unexpectedly. Got '%v', want '%s'", tc.name, err, tc.wantErr)
		}
	}
}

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
	// Match abi's unexported TDX 1.0 body type (2) and size (584), which omit TeeTcbSvn2 and MrServiceTd.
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

func FuzzRawTdxQuote(f *testing.F) {
	q4 := parseQuote[*pb.QuoteV4](f, testdata.RawQuote)
	q5 := parseQuote[*pb.QuoteV5](f, testdata.RawQuoteV5)
	ccel := parseQuote[*pb.QuoteV4](f, testdata.RawQuoteCCEL)

	ccelBody := ccel.GetTdQuoteBody()
	// Use a non-zero minimum SVN satisfied by all sample quotes so mutations hit rejection.
	minTeeTcbSvn := make([]byte, abi.TeeTcbSvnSize)
	minTeeTcbSvn[0] = 1
	opts := &Options{
		HeaderOptions: HeaderOptions{
			QeVendorID: q4.GetHeader().GetQeVendorId(),
		},
		TdQuoteBodyOptions: TdQuoteBodyOptions{
			MinimumTeeTcbSvn:  minTeeTcbSvn,
			MinimumTeeTcbSvn2: q5.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5().GetTeeTcbSvn2(),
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

	if err := RawTdxQuote(testdata.RawQuoteCCEL, opts); err != nil {
		f.Fatalf("RawTdxQuote(RawQuoteCCEL) failed: %v", err)
	}
	// Verify the other sample seeds pass every policy field shared across samples.
	sharedOpts := *opts
	sharedOpts.TdQuoteBodyOptions.Rtmrs = nil
	sharedOpts.TdQuoteBodyOptions.ReportData = nil
	v5TDX10 := rawQuoteV5TDX10(f, q5)
	for i, seed := range [][]byte{testdata.RawQuote, testdata.RawQuoteV5, v5TDX10} {
		if err := RawTdxQuote(seed, &sharedOpts); err != nil {
			f.Fatalf("RawTdxQuote() failed on seed %d: %v", i, err)
		}
	}
	// Confirm v5TDX10 skips TDX 1.5-only fields that reject RawQuoteV5.
	tdx15MismatchOpts := sharedOpts
	tdx15MismatchOpts.TdQuoteBodyOptions.MinimumTeeTcbSvn2 = convert(make([]byte, abi.TeeTcbSvn2SizeV5), 0xff)
	tdx15MismatchOpts.TdQuoteBodyOptions.MrServiceTd = convert(make([]byte, abi.MrServiceTdSizeV5), 1)
	if err := RawTdxQuote(testdata.RawQuoteV5, &tdx15MismatchOpts); err == nil {
		f.Fatal("RawTdxQuote(RawQuoteV5) unexpectedly accepted mismatched TDX 1.5 fields")
	}
	if err := RawTdxQuote(v5TDX10, &tdx15MismatchOpts); err != nil {
		f.Fatalf("RawTdxQuote(v5TDX10) failed with TDX 1.5-only mismatches: %v", err)
	}

	for _, seed := range [][]byte{testdata.RawQuote, testdata.RawQuoteV5, v5TDX10, testdata.RawQuoteCCEL, {}} {
		f.Add(seed, uint16(0), uint16(0))
	}
	f.Add(testdata.RawQuoteCCEL, uint16(1), uint16(0))
	f.Add(testdata.RawQuoteCCEL, uint16(0), uint16(1))

	// Fuzz header SVN minimums because all sample quotes carry 0 in those fields.
	f.Fuzz(func(_ *testing.T, data []byte, minQeSvn, minPceSvn uint16) {
		iterOpts := *opts
		iterOpts.HeaderOptions.MinimumQeSvn = minQeSvn
		iterOpts.HeaderOptions.MinimumPceSvn = minPceSvn
		_ = RawTdxQuote(data, &iterOpts)
	})
}
