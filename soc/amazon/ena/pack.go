// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// pack.go holds the pure-Go descriptor-packing routines. These don't
// depend on tamago/dma or MMIO or anything environmental, so they
// have no build tag and can be unit-tested on any GOOS/amd64 host.

package ena

import "encoding/binary"

// EncodeRxDesc writes a 16-byte ena_eth_io_rx_desc into d. Fields:
//
//	 0  u16 length
//	 3  u8  ctrl: phase[0] first[2] last[3] comp_req[4]
//	 4  u16 req_id
//	 8  u32 buff_addr_lo
//	12  u16 buff_addr_hi
//
// NOTE: bit 5 was historically documented as "MBO" (must-be-one) but
// current drivers all leave it zero. Setting it causes the device to
// silently go FATAL after a few RX completions. Don't set it.
func EncodeRxDesc(d []byte, bufPhys uint64, bufLen uint16, reqID uint16, phase uint8) {
	_ = d[15] // bounds check hint
	binary.LittleEndian.PutUint16(d[0:2], bufLen)
	d[2] = 0
	d[3] = (phase & 0x01) | (1 << 2) | (1 << 3) | (1 << 4)
	binary.LittleEndian.PutUint16(d[4:6], reqID)
	binary.LittleEndian.PutUint16(d[6:8], 0)
	binary.LittleEndian.PutUint32(d[8:12], uint32(bufPhys))
	binary.LittleEndian.PutUint16(d[12:14], uint16(bufPhys>>32))
	binary.LittleEndian.PutUint16(d[14:16], 0)
}

// EncodeTxDesc writes a 16-byte ena_eth_io_tx_desc (first 16 bytes
// of a 64-byte descriptor; the rest is zeroed by the caller).
//
// Fields used (others left 0, meaning no csum offload, no TSO):
//
//	 0  u32 len_ctrl:
//	      length[15:0] | req_id_hi[21:16] | phase[24] | first[26] | last[27] | comp_req[28]
//	 4  u32 meta_ctrl:
//	      req_id_lo[31:22]
//	 8  u32 buff_addr_lo
//	12  u32 buff_addr_hi_hdr_sz:
//	      addr_hi[15:0] | header_length[31:24]
func EncodeTxDesc(d []byte, bufPhys uint64, bufLen uint16, reqID uint16, phase uint8) {
	_ = d[15]
	reqHi := uint32(reqID>>10) & 0x3f
	reqLo := uint32(reqID) & 0x3ff

	lenCtrl := uint32(bufLen) | (reqHi << 16)
	lenCtrl |= (uint32(phase) & 0x01) << 24
	lenCtrl |= 1 << 26 // first
	lenCtrl |= 1 << 27 // last
	lenCtrl |= 1 << 28 // comp_req
	binary.LittleEndian.PutUint32(d[0:4], lenCtrl)

	binary.LittleEndian.PutUint32(d[4:8], reqLo<<22)

	binary.LittleEndian.PutUint32(d[8:12], uint32(bufPhys))
	binary.LittleEndian.PutUint32(d[12:16], uint32(bufPhys>>32)&0xffff)
}

// DecodeRxCdescBase parses the fields we care about from a 16-byte
// ena_eth_io_rx_cdesc_base. Returns (phase, first, last, reqID, length).
//
// Caller MUST ensure d[:] reflects the latest bytes written by the
// device — either by using ForcedReadRxCdesc() (tamago amd64) which
// reads via asm so the Go compiler can't hoist/cache, or by calling
// mb() before this if you're going to pass a Go slice.
func DecodeRxCdescBase(d []byte) (phase, first, last uint8, reqID, length uint16) {
	status := binary.LittleEndian.Uint32(d[0:4])
	phase = uint8((status >> 24) & 1)
	first = uint8((status >> 26) & 1)
	last = uint8((status >> 27) & 1)
	length = binary.LittleEndian.Uint16(d[4:6])
	reqID = binary.LittleEndian.Uint16(d[6:8])
	return
}

// DecodeTxCdesc parses an 8-byte ena_eth_io_tx_cdesc. Returns
// (phase, reqID, status). Same caveat as DecodeRxCdescBase.
func DecodeTxCdesc(d []byte) (phase uint8, reqID uint16, status uint8) {
	reqID = binary.LittleEndian.Uint16(d[0:2])
	status = d[2]
	phase = d[3] & 0x01
	return
}
