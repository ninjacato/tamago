// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ena

import (
	"bytes"
	"testing"
)

func TestEncodeRxDesc(t *testing.T) {
	tests := []struct {
		name    string
		bufPhys uint64
		bufLen  uint16
		reqID   uint16
		phase   uint8
		want    []byte
	}{
		{
			name:    "phase0, simple",
			bufPhys: 0x1234567890abcdef, // high bits > 48 should be masked
			bufLen:  2048,
			reqID:   17,
			phase:   0,
			want: []byte{
				0x00, 0x08, // length=2048 LE
				0x00,       // reserved2
				0x1c,       // ctrl: phase=0, first=1<<2, last=1<<3, comp_req=1<<4
				0x11, 0x00, // req_id=17
				0x00, 0x00, // reserved
				0xef, 0xcd, 0xab, 0x90, // addr_lo (LE of 0x90abcdef)
				0x78, 0x56, // addr_hi (LE of 0x5678)
				0x00, 0x00, // reserved
			},
		},
		{
			name:    "phase1",
			bufPhys: 0x100000000, // exactly 2^32
			bufLen:  1500,
			reqID:   1,
			phase:   1,
			want: []byte{
				0xdc, 0x05, // length=1500
				0x00, 0x1d, // ctrl with phase=1
				0x01, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x01, 0x00,
				0x00, 0x00,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := make([]byte, 16)
			EncodeRxDesc(d, tt.bufPhys, tt.bufLen, tt.reqID, tt.phase)
			if !bytes.Equal(d, tt.want) {
				t.Errorf("got %x\nwant %x", d, tt.want)
			}
		})
	}
}

func TestEncodeTxDesc(t *testing.T) {
	d := make([]byte, 16)
	EncodeTxDesc(d, 0x00000000deadbeef, 42, 0x1234, 1)

	// Decode len_ctrl by hand.
	// length=42=0x2a, reqID=0x1234 = b'00010010_00110100'
	//   reqHi = 0x04 (bits 15:10 of reqID = 0x1234 >> 10 = 4)
	//   reqLo = 0x234 (bits 9:0 of reqID = 0x234)
	// len_ctrl = 42 | (4<<16) | (1<<24) | (1<<26) | (1<<27) | (1<<28)
	//          = 0x0004002a | 0x1d000000
	//          = 0x1d04002a
	want0 := uint32(0x1d04002a)
	got0 := uint32(d[0]) | uint32(d[1])<<8 | uint32(d[2])<<16 | uint32(d[3])<<24
	if got0 != want0 {
		t.Errorf("len_ctrl got 0x%08x want 0x%08x", got0, want0)
	}

	// meta_ctrl: reqLo=0x234 in bits 31:22 = 0x234 << 22 = 0x8d000000.
	want1 := uint32(0x234) << 22
	got1 := uint32(d[4]) | uint32(d[5])<<8 | uint32(d[6])<<16 | uint32(d[7])<<24
	if got1 != want1 {
		t.Errorf("meta_ctrl got 0x%08x want 0x%08x", got1, want1)
	}

	// buff_addr_lo = 0xdeadbeef
	want2 := uint32(0xdeadbeef)
	got2 := uint32(d[8]) | uint32(d[9])<<8 | uint32(d[10])<<16 | uint32(d[11])<<24
	if got2 != want2 {
		t.Errorf("buff_addr_lo got 0x%08x want 0x%08x", got2, want2)
	}

	// buff_addr_hi_hdr_sz = 0 (addr fits in 32b)
	got3 := uint32(d[12]) | uint32(d[13])<<8 | uint32(d[14])<<16 | uint32(d[15])<<24
	if got3 != 0 {
		t.Errorf("buff_addr_hi got 0x%08x want 0", got3)
	}
}

func TestEncodeTxDescHighAddr(t *testing.T) {
	d := make([]byte, 16)
	EncodeTxDesc(d, 0x1234_ffffffff, 64, 0, 0)
	// addr_hi (bits 15:0) = 0x1234
	got3 := uint32(d[12]) | uint32(d[13])<<8 | uint32(d[14])<<16 | uint32(d[15])<<24
	want := uint32(0x1234)
	if got3 != want {
		t.Errorf("buff_addr_hi got 0x%08x want 0x%08x", got3, want)
	}
}

func TestDecodeRxCdescBase(t *testing.T) {
	// Build a status word:
	//  phase  = 1 at bit 24
	//  first  = 1 at bit 26
	//  last   = 1 at bit 27
	// together: (1<<24)|(1<<26)|(1<<27) = 0x0d000000
	d := []byte{
		0x00, 0x00, 0x00, 0x0d,
		0xdc, 0x05, // length = 1500
		0x03, 0x00, // req_id = 3
		0, 0, 0, 0, 0, 0, 0, 0,
	}
	phase, first, last, reqID, length := DecodeRxCdescBase(d)
	if phase != 1 || first != 1 || last != 1 {
		t.Errorf("phase=%d first=%d last=%d; want 1,1,1", phase, first, last)
	}
	if reqID != 3 || length != 1500 {
		t.Errorf("reqID=%d length=%d; want 3,1500", reqID, length)
	}
}

func TestDecodeTxCdesc(t *testing.T) {
	d := []byte{
		0x0a, 0x00, // req_id = 10
		0x00,       // status = 0
		0x01,       // flags: phase=1
		0, 0, 0, 0, // sub_qid + sq_head_idx
	}
	phase, reqID, status := DecodeTxCdesc(d)
	if phase != 1 || reqID != 10 || status != 0 {
		t.Errorf("phase=%d reqID=%d status=%d", phase, reqID, status)
	}
}

func TestRoundTripRxDesc(t *testing.T) {
	// Encode an RX desc, then check the fields the DEVICE would
	// care about decode cleanly.
	d := make([]byte, 16)
	EncodeRxDesc(d, 0xc0ffee1234, 2048, 42, 1)
	// The RX desc has no "decode" counterpart in this package (the
	// device writes a separate RX completion), so we just check
	// a couple of offsets directly.
	if d[3]&0x01 != 1 {
		t.Errorf("phase bit not set")
	}
	if d[3]&0x20 != 0 {
		t.Errorf("MBO bit set (ctrl=0x%02x)", d[3])
	}
}
