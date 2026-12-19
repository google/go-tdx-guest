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

package rtmr

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/google/go-eventlog/ccel"
	"github.com/google/go-eventlog/register"
	"github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	tdxtest "github.com/google/go-tdx-guest/testing"
)

// minimalCCEL returns a TDX CCEL ACPI table and crypto-agile event log with a
// Spec ID Event03 header and one SHA-384 event extending RTMR0 (CC MR index 1).
func minimalCCEL(t *testing.T, digest [abi.RtmrSize]byte) (log, table []byte) {
	t.Helper()
	var sig [16]byte
	copy(sig[:], "Spec ID Event03")
	var specID bytes.Buffer
	if err := binary.Write(&specID, binary.LittleEndian, struct {
		Sig            [16]byte
		PlatformClass  uint32
		Minor, Major   uint8
		Errata, Uintn  uint8
		NumAlgs        uint32
		AlgID, AlgSize uint16
		VendorInfoSize uint8
	}{
		Sig:     sig,
		Major:   2,
		Uintn:   2,
		NumAlgs: 1,
		AlgID:   uint16(register.HashSHA384),
		AlgSize: abi.RtmrSize,
	}); err != nil {
		t.Fatalf("encode spec ID event: %v", err)
	}

	var ev bytes.Buffer
	// Legacy SHA-1 header carrying the EV_NO_ACTION (0x03) Spec ID Event03 body.
	if err := binary.Write(&ev, binary.LittleEndian, struct {
		Index, Type uint32
		Digest      [20]byte
		EventSize   uint32
	}{
		Type:      0x03,
		EventSize: uint32(specID.Len()),
	}); err != nil {
		t.Fatalf("encode legacy event header: %v", err)
	}
	ev.Write(specID.Bytes())

	// Crypto-agile EV_POST_CODE (0x01) event targeting RTMR0 (CC MR index 1).
	if err := binary.Write(&ev, binary.LittleEndian, struct {
		Index, Type uint32
		NumDigests  uint32
		AlgID       uint16
		Digest      [abi.RtmrSize]byte
		EventSize   uint32
	}{
		Index:      1,
		Type:       0x01,
		NumDigests: 1,
		AlgID:      uint16(register.HashSHA384),
		Digest:     digest,
	}); err != nil {
		t.Fatalf("encode event: %v", err)
	}

	table = make([]byte, ccel.CCELACPITableMinSize)
	copy(table[:4], ccel.CCELACPITableSig)
	binary.LittleEndian.PutUint32(table[4:8], uint32(len(table)))
	table[36] = byte(ccel.TDX)
	binary.LittleEndian.PutUint64(table[40:48], uint64(ev.Len()))
	return ev.Bytes(), table
}

func TestParseCcelWithTdQuoteRejectsMismatchedRTMR(t *testing.T) {
	var digest [abi.RtmrSize]byte
	digest[0] = 0x01
	ccelBytes, tableBytes := minimalCCEL(t, digest)

	signer, err := tdxtest.NewQuoteSigner()
	if err != nil {
		t.Fatalf("NewQuoteSigner() failed: %v", err)
	}
	quote, err := signer.SignQuoteV4(func(body *tdxpb.TDQuoteBody) {
		body.ReportData = make([]byte, abi.ReportDataSize)
		body.Rtmrs = [][]byte{
			make([]byte, abi.RtmrSize),
			make([]byte, abi.RtmrSize),
			make([]byte, abi.RtmrSize),
			make([]byte, abi.RtmrSize),
		}
	})
	if err != nil {
		t.Fatalf("SignQuoteV4() failed: %v", err)
	}
	opts := TdxDefaultOpts(make([]byte, abi.ReportDataSize))
	opts.Verification.TrustedRoots = signer.TrustedRoots()
	if _, err := ParseCcelWithTdQuote(ccelBytes, tableBytes, quote, &opts); err == nil || !strings.Contains(err.Error(), "failed to replay") {
		t.Fatalf("ParseCcelWithTdQuote() error = %v, want replay mismatch", err)
	}
}
