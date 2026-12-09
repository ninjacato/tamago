// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ena

import (
	"encoding/binary"
	"fmt"
	"log"
	"sync/atomic"
	"unsafe"

	"github.com/usbarmory/tamago/dma"
)

// IOCQ is an I/O completion queue (for TX or RX). RX and TX queues
// each get their own pair of {IOSQ, IOCQ}.
type IOCQ struct {
	// Set by driver before CreateIOCQ:
	Depth     uint16 // # of entries; must be power of 2
	EntryWord int    // 4 or 8 (4 DW = 16 B, 8 DW = 32 B)
	Dir       uint8  // SQDirectionTX | SQDirectionRX (we tell CQ)
	MSIX      uint32 // MSI-X vector to bind, or 0 for polling

	// Unmasks counts writes of the interrupt-unmask register.
	Unmasks atomic.Uint64

	// unmaskDelay holds the moderation delay fields written with every
	// unmask, already in the device's units and bit positions. Zero
	// leaves the device's moderation settings alone.
	unmaskDelay uint32

	// Set by CreateIOCQ on success:
	Idx       uint16  // device-assigned CQ index
	UnmaskReg uintptr // absolute address of interrupt-unmask reg
	HeadDBReg uintptr // CQ head doorbell (advance consumer pos)
	NUMAReg   uintptr // optional NUMA hint reg (0 if unused)
	DMAAddr   uint64  // physical addr of the CQ ring
	Entries   []byte  // aliases the DMA region
	Head      uint16  // driver-tracked head
	Phase     uint8   // driver-tracked phase (starts at 1)
}

// IOSQ is an I/O submission queue. Paired with an IOCQ.
type IOSQ struct {
	// Set by driver before CreateIOSQ:
	TracePackets bool // enable packet tracing for this queue
	Depth        uint16
	EntrySize    int // TX and RX SQ desc are both 16 B (not 64!)
	Dir          uint8
	Placement    uint8 // PlacementHost | PlacementDevice
	CQIdx        uint16
	// CompPolicy is the completion policy. 0=DESC (CQE per desc,
	// default), 2=HEAD_ON_DEMAND, 3=HEAD (device writes SQ head to
	// HeadWB on every sent packet). If not DESC, HeadWB must point
	// at a u32 in DMA memory.
	CompPolicy uint8
	HeadWBPhys uint64 // phys addr of 8B-aligned u32 for head writeback

	// Set by CreateIOSQ on success:
	Idx          uint16
	DoorbellAddr uintptr // absolute address (BAR0 + sq_doorbell_offset)
	DMAAddr      uint64
	Entries      []byte
	Tail         uint16
	Phase        uint8

	// Doorbells counts writes of the doorbell register.
	Doorbells atomic.Uint64

	// LastDoorbellTail tracks the tail value at our last
	// RingDoorbell. Used to know which range of descriptor cache
	// lines to CLFLUSH. Re-initialized after wraparound.
	LastDoorbellTail uint16
}

// CreateIOCQ allocates a CQ DMA buffer and issues admin CREATE_CQ (op 3).
// cq fields {Depth, EntryWord, Dir, MSIX} must be set on entry.
//
// Request layout (struct ena_admin_aq_create_cq_cmd, 64 B):
//
//	 0  aq_common_desc (4 B)
//	 4  cq_caps_1 (u8): bit 5 = interrupt_mode_enabled
//	 5  cq_caps_2 (u8): bits 4:0 = cq_entry_size_words (4 or 8)
//	 6  cq_depth (u16)
//	 8  msix_vector (u32)
//	12  cq_ba: common_mem_addr (u32 lo, u16 hi, u16 reserved) — total 8 B
//	20  pad to 64
//
// Response (ena_admin_acq_create_cq_resp_desc, 64 B common+56):
//
//	 8  cq_idx (u16)
//	10  cq_actual_depth (u16)
//	12  numa_node_register_offset (u32)
//	16  cq_head_db_register_offset (u32)
//	20  cq_interrupt_unmask_register_offset (u32)
//
// AdminCmd gives us the response starting from offset 8 of the ACQ
// entry (skipping common desc), so subtract 8 from all offsets above.
func (d *Device) CreateIOCQ(cq *IOCQ) error {
	if cq.Depth == 0 || cq.Depth&(cq.Depth-1) != 0 {
		return fmt.Errorf("cq depth must be power of 2, got %d", cq.Depth)
	}
	if cq.EntryWord != 2 && cq.EntryWord != 4 && cq.EntryWord != 8 {
		return fmt.Errorf("cq entry word must be 2, 4, or 8, got %d", cq.EntryWord)
	}

	// A queue created again after a device reset keeps its memory.
	if cqSize := int(cq.Depth) * cq.EntryWord * 4; len(cq.Entries) != cqSize {
		addr, buf := dma.Reserve(cqSize, 4096)
		if addr == 0 {
			return fmt.Errorf("dma.Reserve io cq (%d bytes)", cqSize)
		}
		cq.DMAAddr = uint64(addr)
		cq.Entries = buf
	}
	zero(cq.Entries)
	cq.Head = 0
	cq.Phase = 1

	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpCreateCQ
	// interrupt_mode_enabled must always be set in cq_caps_1
	// regardless of polling vs interrupt mode; it's a protocol flag
	// meaning "CQ supports interrupt capability", not "use interrupts
	// now". With bit 5 cleared the device returns CREATE_CQ status=6
	// (UNKNOWN_ERROR) even when MSI-X is enabled in PCI config space.
	cmd[4] = 1 << 5 // interrupt_mode_enabled
	cmd[5] = byte(cq.EntryWord) & 0x1f
	binary.LittleEndian.PutUint16(cmd[6:8], cq.Depth)
	binary.LittleEndian.PutUint32(cmd[8:12], cq.MSIX)
	// cq_ba at offset 12: lo[4]=phys32, hi[2]=phys48>>32, reserved[2]
	binary.LittleEndian.PutUint32(cmd[12:16], uint32(cq.DMAAddr))
	binary.LittleEndian.PutUint16(cmd[16:18], uint16(cq.DMAAddr>>32))

	resp, status, ext, err := d.AdminCmdExt(cmd)
	if err != nil {
		return fmt.Errorf("AdminCmd CREATE_CQ: %w", err)
	}
	if status != AdminStatusSuccess {
		return fmt.Errorf("CREATE_CQ status=%d (%s) ext=0x%x; sent cmd[0:24]=%x resp[0:32]=%x",
			status, adminStatusName(status), ext, cmd[:24], resp[:32])
	}

	// resp starts at offset 8 of the ACQ entry (after common desc).
	// cq_idx is at ACQ+8, so resp[0:2].
	cq.Idx = binary.LittleEndian.Uint16(resp[0:2])
	actualDepth := binary.LittleEndian.Uint16(resp[2:4])
	numaOff := binary.LittleEndian.Uint32(resp[4:8])
	headDBOff := binary.LittleEndian.Uint32(resp[8:12])
	unmaskOff := binary.LittleEndian.Uint32(resp[12:16])

	cq.HeadDBReg = d.base + uintptr(headDBOff)
	cq.UnmaskReg = d.base + uintptr(unmaskOff)
	if numaOff != 0 {
		cq.NUMAReg = d.base + uintptr(numaOff)
	}
	if actualDepth != cq.Depth {
		// Device may cap depth.
		cq.Depth = actualDepth
	}
	fmt.Printf("ena: CREATE_CQ idx=%d depth=%d unmask_off=0x%x head_db_off=0x%x numa_off=0x%x\n",
		cq.Idx, cq.Depth, unmaskOff, headDBOff, numaOff)
	return nil
}

// CreateIOSQ allocates an SQ DMA buffer (HOST placement only) and
// issues admin CREATE_SQ (op 1). Requires an already-created IOCQ.
//
// Request layout (struct ena_admin_aq_create_sq_cmd, 64 B):
//
//	 0  aq_common_desc (4 B)
//	 4  sq_identity (u8): bits 7:5 = sq_direction
//	 5  reserved
//	 6  sq_caps_2 (u8):
//	      bits 3:0 = placement_policy (1=HOST, 3=DEV/LLQ)
//	      bits 6:4 = completion_policy (0=per desc)
//	 7  sq_caps_3 (u8): bit 0 = is_physically_contiguous
//	 8  cq_idx (u16)
//	10  sq_depth (u16)
//	12  sq_ba: common_mem_addr (8 B) — HOST mode only
//	20  sq_head_writeback (8 B) — optional
//	28  reserved
//
// Response (ena_admin_acq_create_sq_resp_desc):
//
//	 8  sq_idx (u16)
//	10  reserved (u16)
//	12  sq_doorbell_offset (u32)
//	16  llq_descriptors_offset (u32)
//	20  llq_headers_offset (u32)
func (d *Device) CreateIOSQ(sq *IOSQ) error {
	if sq.Depth == 0 || sq.Depth&(sq.Depth-1) != 0 {
		return fmt.Errorf("sq depth must be power of 2, got %d", sq.Depth)
	}
	if sq.Placement != PlacementHost {
		return fmt.Errorf("only HOST placement supported for now, got %d", sq.Placement)
	}

	// ENA SQ descriptors are 16 B for both TX (ena_eth_io_tx_desc)
	// and RX (ena_eth_io_rx_desc). Using a larger entry size means
	// slot N is written at the wrong SQ offset while the device
	// reads it at offset N*16 — slot 0 accidentally works, but
	// slot 1+ are malformed, silently triggering DEV_STS.FATAL.
	if sq.EntrySize == 0 {
		sq.EntrySize = 16
	}
	if sq.EntrySize != 16 {
		return fmt.Errorf("sq entry size must be 16 bytes, got %d", sq.EntrySize)
	}

	if sqSize := int(sq.Depth) * sq.EntrySize; len(sq.Entries) != sqSize {
		addr, buf := dma.Reserve(sqSize, 4096)
		if addr == 0 {
			return fmt.Errorf("dma.Reserve io sq (%d bytes)", sqSize)
		}
		sq.DMAAddr = uint64(addr)
		sq.Entries = buf
	}
	zero(sq.Entries)
	sq.LastDoorbellTail = 0
	sq.Tail = 0
	sq.Phase = 1

	cp := sq.CompPolicy
	// Default to DESC (CQE per desc) if caller didn't set one.

	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpCreateSQ
	cmd[4] = (sq.Dir << 5) & 0xe0 // sq_direction in bits 7:5
	cmd[6] = sq.Placement & 0x0f
	cmd[6] |= (cp << 4) & 0x70 // completion_policy
	cmd[7] = 0x01              // is_physically_contiguous
	binary.LittleEndian.PutUint16(cmd[8:10], sq.CQIdx)
	binary.LittleEndian.PutUint16(cmd[10:12], sq.Depth)
	binary.LittleEndian.PutUint32(cmd[12:16], uint32(sq.DMAAddr))
	binary.LittleEndian.PutUint16(cmd[16:18], uint16(sq.DMAAddr>>32))
	// sq_head_writeback lives at offset 20..27 (u64-ish) when
	// CompPolicy is HEAD_ON_DEMAND (2) or HEAD (3).
	if cp == CompPolicyHeadOnDemand || cp == CompPolicyHeadByDesc {
		binary.LittleEndian.PutUint32(cmd[20:24], uint32(sq.HeadWBPhys))
		binary.LittleEndian.PutUint16(cmd[24:26], uint16(sq.HeadWBPhys>>32))
	}

	resp, status, ext, err := d.AdminCmdExt(cmd)
	if err != nil {
		return fmt.Errorf("AdminCmd CREATE_SQ: %w", err)
	}
	if status != AdminStatusSuccess {
		return fmt.Errorf("CREATE_SQ status=%d (%s) ext=0x%x cmd[0:24]=%x",
			status, adminStatusName(status), ext, cmd[:24])
	}

	sq.Idx = binary.LittleEndian.Uint16(resp[0:2])
	doorbellOff := binary.LittleEndian.Uint32(resp[4:8])
	sq.DoorbellAddr = d.base + uintptr(doorbellOff)
	fmt.Printf("ena: CREATE_SQ dir=%d depth=%d idx=%d doorbell_off=0x%x resp[0:24]=%x\n",
		sq.Dir, sq.Depth, sq.Idx, doorbellOff, resp[:24])
	return nil
}

// DestroySQ issues admin DESTROY_SQ for (sqIdx, dir). dir is
// SQDirectionTX=1 or SQDirectionRX=2. Silently ignores status errors
// since the common case is "no such queue" — we use this at init to
// clean up whatever the previous driver (kernel ena) may have left.
func (d *Device) DestroySQ(sqIdx uint16, dir uint8) {
	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpDestroySQ
	binary.LittleEndian.PutUint16(cmd[4:6], sqIdx)
	cmd[6] = (dir << 5) & 0xe0
	_, status, _, _ := d.AdminCmdExt(cmd)
	log.Printf("ena: DESTROY_SQ idx=%d dir=%d status=%d", sqIdx, dir, status)
}

// DestroyCQ issues admin DESTROY_CQ for cqIdx. As with DestroySQ,
// errors are informational.
func (d *Device) DestroyCQ(cqIdx uint16) {
	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpDestroyCQ
	binary.LittleEndian.PutUint16(cmd[4:6], cqIdx)
	_, status, _, _ := d.AdminCmdExt(cmd)
	log.Printf("ena: DESTROY_CQ idx=%d status=%d", cqIdx, status)
}

// PostRxDesc writes an RX descriptor into an SQ slot.
//
// Layout of struct ena_eth_io_rx_desc (16 B):
//
//	 0  u16 length       (buffer size; 0 means 64 KB)
//	 2  u8  reserved2
//	 3  u8  ctrl:
//	        bit 0 = phase
//	        bit 2 = first
//	        bit 3 = last
//	        bit 4 = comp_req
//	        bit 5 = MBO (must be 1)
//	 4  u16 req_id       (driver-chosen; echoed in completion)
//	 6  u16 reserved6
//	 8  u32 buff_addr_lo
//	12  u16 buff_addr_hi
//	14  u16 reserved14
func (sq *IOSQ) PostRxDesc(bufPhys uint64, bufLen uint16, reqID uint16) {
	slot := int(sq.Tail&(sq.Depth-1)) * sq.EntrySize
	EncodeRxDesc(sq.Entries[slot:slot+16], bufPhys, bufLen, reqID, sq.Phase)

	sq.Tail++
	if sq.Tail&(sq.Depth-1) == 0 {
		sq.Phase ^= 1
	}
}

// SetNUMA writes the per-CQ NUMA-node configuration register. Should
// be called right after CREATE_CQ on every CQ. The register value is
// (numa_node & 0xff) | (1<<31 ENABLED). We pass node=0 (single-NUMA
// VMs) and always set ENABLED.
//
// If CREATE_CQ didn't return a numa_node_register_offset (NUMAReg=0),
// this is a no-op — some devices don't expose NUMA config for CQs.
func (cq *IOCQ) SetNUMA(node uint8) {
	if cq.NUMAReg == 0 {
		return
	}
	val := uint32(node) | (1 << 31)
	write32(cq.NUMAReg, val)
}

// Fields of the interrupt-unmask register (ena_eth_io_intr_reg).
const (
	intrDelayMask          = 0x7fff // 15 bits per direction
	intrTxDelayShift       = 15
	intrUnmask             = 1 << 30
	intrNoModerationUpdate = 1 << 31
)

// unmaskIntrCQ writes the CQ's interrupt-unmask register. The device masks
// a queue's interrupt when it fires, so it stays quiet until this write.
//
// With a moderation delay set, the write carries it and the device holds
// the next interrupt back by that long. Otherwise the write tells the
// device to leave its moderation settings alone, since zero delay fields
// would otherwise be taken as a new setting.
func unmaskIntrCQ(cq *IOCQ) {
	if cq.UnmaskReg == 0 {
		return
	}
	val := uint32(intrUnmask | intrNoModerationUpdate)
	if cq.unmaskDelay != 0 {
		val = intrUnmask | cq.unmaskDelay
	}
	write32(cq.UnmaskReg, val)
	cq.Unmasks.Add(1)
}

// RingDoorbell writes sq.Tail to the doorbell MMIO register.
//
// No fence is needed first. x86 commits a CPU's stores in program order and
// DMA is cache-coherent, so the descriptor stores that precede this call are
// visible to the device before the doorbell write is. Linux's ena driver
// likewise uses a bare writel here.
func (sq *IOSQ) RingDoorbell() {
	write32(sq.DoorbellAddr, uint32(sq.Tail))
	sq.Doorbells.Add(1)
	if sq.TracePackets {
		RingLog.Logf("ena.ring SQ doorbell: addr=0x%x tail=%d n=%d",
			sq.DoorbellAddr, sq.Tail, sq.Tail-sq.LastDoorbellTail)
	}
	sq.LastDoorbellTail = sq.Tail
}

// PostTxDesc writes a single TX descriptor sending a physically-
// contiguous packet of `bufLen` bytes at `bufPhys`. reqID is echoed
// in the TX completion so we can correlate. No checksum offload,
// no TSO, no metadata descriptor — the caller is responsible for
// the full packet including IP/UDP/TCP checksums.
//
// struct ena_eth_io_tx_desc (16 B):
//
//	 0  u32 len_ctrl:
//	      bits 15:0  length
//	      bits 21:16 req_id_hi (bits 15:10 of 16-bit req_id)
//	      bit  23    meta_desc (MBZ for regular desc)
//	      bit  24    phase
//	      bit  26    first
//	      bit  27    last
//	      bit  28    comp_req
//	 4  u32 meta_ctrl:
//	      bits 31:22 req_id_lo (bits 9:0)
//	      bits 15    ethernet_fcs_dis (0 = let device append FCS)
//	 8  u32 buff_addr_lo
//	12  u32 buff_addr_hi_hdr_sz (hi at bits 15:0)
func (sq *IOSQ) PostTxDesc(bufPhys uint64, bufLen uint16, reqID uint16) {
	slot := int(sq.Tail&(sq.Depth-1)) * sq.EntrySize
	EncodeTxDesc(sq.Entries[slot:slot+16], bufPhys, bufLen, reqID, sq.Phase)

	if sq.TracePackets {
		RingLog.Logf("ena.TX desc: tail=%d slot=%d phase=%d reqID=%d len=%d phys=0x%x",
			sq.Tail, slot/sq.EntrySize, sq.Phase, reqID, bufLen, bufPhys)
	}

	sq.Tail++
	if sq.Tail&(sq.Depth-1) == 0 {
		sq.Phase ^= 1
	}
}

// PollTxCompletion pops one TX completion if present. reqID echoes
// what PostTxDesc was given; status is non-zero on failure.
//
// struct ena_eth_io_tx_cdesc (8 B):
//
//	0  u16 req_id
//	2  u8  status
//	3  u8  flags (bit 0 = phase)
//	4  u16 sub_qid
//	6  u16 sq_head_idx
func (cq *IOCQ) PollTxCompletion() (reqID uint16, status uint8, ok bool) {
	entrySize := cq.EntryWord * 4
	slot := int(cq.Head&(cq.Depth-1)) * entrySize
	// The device writes this memory behind the compiler's back, so load
	// it atomically: that is a real load on every poll, and unlike an
	// asm helper it is inlined into the caller's loop.
	// w0 = req_id (u16) + status (u8) + flags (u8).
	w0 := atomic.LoadUint32((*uint32)(unsafe.Pointer(&cq.Entries[slot])))
	rID := uint16(w0)
	st := uint8(w0 >> 16)
	phase := uint8(w0>>24) & 0x01
	if phase != cq.Phase {
		return 0, 0, false
	}
	cq.Head++
	if cq.Head&(cq.Depth-1) == 0 {
		cq.Phase ^= 1
	}
	return rID, st, true
}

// Pending reports whether the device has posted a completion that has not
// been consumed yet. It does not consume it.
func (cq *IOCQ) Pending() bool {
	slot := int(cq.Head&(cq.Depth-1)) * cq.EntryWord * 4
	w0 := atomic.LoadUint32((*uint32)(unsafe.Pointer(&cq.Entries[slot])))
	return uint8(w0>>24)&0x01 == cq.Phase
}

// PollRxCompletion returns the next RX completion from an IOCQ, or
// (_, false, nil) if no completion is available. reqID identifies the
// buffer that received this packet; length is how many bytes landed
// in it. whole reports that the buffer holds a complete packet (both the
// first and the last flag are set); the device clears one of them when a
// packet is larger than the buffer and continues in the next one.
//
// Layout of struct ena_eth_io_rx_cdesc_base (16 B minimum; device
// can write a 32 B extended format if negotiated, but 16 B is fine):
//
//	 0  u32 status:
//	       bit 24 = phase
//	       bit 26 = first
//	       bit 27 = last
//	 4  u16 length
//	 6  u16 req_id
//	 8  u32 hash
//	12  u16 sub_qid
//	14  u8  offset
//	15  u8  reserved
func (cq *IOCQ) PollRxCompletion() (reqID, length uint16, whole, ok bool, err error) {
	entrySize := cq.EntryWord * 4
	slot := int(cq.Head&(cq.Depth-1)) * entrySize
	// Atomic loads, same rationale as PollTxCompletion. As in Linux's
	// ena_com, the rest of the descriptor is read only after the phase
	// bit has been seen to match.
	w0 := atomic.LoadUint32((*uint32)(unsafe.Pointer(&cq.Entries[slot]))) // status word (phase at bit 24)
	phase := uint8(w0>>24) & 0x01
	if phase != cq.Phase {
		return 0, 0, false, false, nil
	}
	const firstAndLast = 1<<26 | 1<<27
	whole = w0&firstAndLast == firstAndLast
	w1 := atomic.LoadUint32((*uint32)(unsafe.Pointer(&cq.Entries[slot+4]))) // length (u16) + req_id (u16)
	rID := uint16(w1 >> 16)
	ln := uint16(w1)
	cq.Head++
	if cq.Head&(cq.Depth-1) == 0 {
		cq.Phase ^= 1
	}
	return rID, ln, whole, true, nil
}
