// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ena

import (
	"encoding/binary"
	"fmt"
	"log"
	"sync"
	"time"
	"unsafe"

	"github.com/usbarmory/tamago/dma"
	"github.com/usbarmory/tamago/soc/intel/pci"
)

// Device is an ENA controller.
type Device struct {
	PCI  *pci.Device
	base uintptr // BAR0 physical address (MMIO regs), identity-mapped

	// MSI-X capability, set by EnableMSIX. Used to program per-CQ
	// interrupt vectors via SetMSIXVector.
	msix *pci.CapabilityMSIX

	// Populated by reset-time probing.
	DMAWidth     int
	ResetTimeout time.Duration
	AdminCmdTO   time.Duration

	// Admin queue. adminMu serializes commands: the queue carries one
	// command at a time and its completion is polled for.
	adminMu sync.Mutex
	sq      *adminSQ
	cq      *adminCQ
	cmdID   uint16

	// AENQ ring buffer + our read position. We don't interpret the
	// event contents (link-change, keep-alive, warnings) — we only
	// scan entries whose phase bit differs from our expected phase
	// and advance the device's AENQ head doorbell so the ring
	// doesn't fill up. Failing to drain AENQ wedges IO RX after
	// the first completion.
	aenqAddr    uint
	aenqEntries []byte
	aenqHead    uint32 // absolute; starts at q_depth
	aenqPhase   uint8  // 1 for first pass

	// Readless MMIO: when non-nil, Read32 uses the indirect DMA
	// response path. See ReadlessInit / readlessRead.
	readlessResp     []byte // 8-byte struct: u16 req_id, u16 reg_off, u32 reg_val
	readlessRespPhys uint64
	readlessSeq      uint16
}

// DrainAENQ consumes all pending async-event-queue entries and writes
// the new head value to AENQ_HEAD_DB so the device can keep producing.
// Safe to call from any goroutine. Idempotent — does nothing if no
// new entries.
func (d *Device) DrainAENQ() {
	if d.aenqEntries == nil {
		return
	}
	const entrySize = AENQEntrySize
	depth := uint32(AENQDepth)
	processed := uint32(0)
	head := d.aenqHead
	phase := d.aenqPhase
	for {
		slot := (head & (depth - 1)) * entrySize
		// aenq_common_desc layout (16 B):
		//   0 u16 group
		//   2 u16 syndrome
		//   4 u8  flags (bit 0 = phase)
		//   5-7 reserved
		//   8-15 timestamp
		//
		// Force the 4-byte header load through asm so the Go
		// compiler can't cache the flags byte across iterations.
		slotAddr := uintptr(unsafe.Pointer(&d.aenqEntries[slot]))
		header := read32(slotAddr)
		flags := uint8(header >> 32 & 0xff)
		_ = flags
		// header = [group_lo, group_hi, syndrome_lo, syndrome_hi].
		// flags is at slot+4, a different word — separate read.
		hdr2 := read32(slotAddr + 4)
		flags = uint8(hdr2)
		if (flags & 0x01) != phase {
			break
		}
		group := uint16(header & 0xffff)
		syndrome := uint16(header >> 16)
		groupName := "?"
		switch group {
		case 0:
			groupName = "LINK_CHANGE"
		case 1:
			groupName = "FATAL_ERROR"
		case 2:
			groupName = "WARNING"
		case 3:
			groupName = "NOTIFICATION"
		case 4:
			groupName = "KEEP_ALIVE"
		case 5:
			groupName = "REFRESH_CAPABILITIES"
		case 6:
			groupName = "CONF_NOTIFICATIONS"
		case 7:
			groupName = "DEVICE_REQUEST_RESET"
		}
		RingLog.Logf("ena: AENQ group=%d(%s) syndrome=%d flags=0x%x",
			group, groupName, syndrome, flags)
		head++
		processed++
		if head&(depth-1) == 0 {
			phase ^= 1
		}
	}
	if processed == 0 {
		return
	}
	d.aenqHead = head
	d.aenqPhase = phase
	d.Write32(RegAENQHeadDB, head)
	RingLog.Logf("ena: drained %d AENQ events; head=%d phase=%d",
		processed, head, phase)
}

type adminSQ struct {
	dmaAddr uint64
	entries []byte
	tail    uint16
	phase   uint8
}

type adminCQ struct {
	dmaAddr uint64
	entries []byte
	head    uint16
	phase   uint8
}

// Find returns a pointer to the first ENA VF on PCI bus 0, or nil.
func Find() *Device {
	d := pci.Probe(0, VendorID, DeviceVF)
	if d == nil {
		return nil
	}
	bar0 := d.BaseAddress(0)
	return &Device{
		PCI:  d,
		base: uintptr(bar0 &^ 0xf),
	}
}

// FindSlot returns the ENA VF at the given PCI slot on bus 0, or nil
// if that slot doesn't hold an ENA device. Useful for choosing
// between primary (slot 5) and secondary (slot 6) ENIs in multi-NIC
// EC2 instances.
func FindSlot(slot int) *Device {
	for _, d := range pci.Devices(0) {
		if int(d.Slot) != slot {
			continue
		}
		if d.Vendor != VendorID || d.Device != DeviceVF {
			return nil
		}
		bar0 := d.BaseAddress(0)
		return &Device{
			PCI:  d,
			base: uintptr(bar0 &^ 0xf),
		}
	}
	return nil
}

// read32 performs a forced 32-bit MMIO load. Asm; can't be elided by
// the Go compiler. Used to read-back an MMIO write to serialize UC
// stores.
func read32(addr uintptr) uint32

// write32 performs a 32-bit MMIO store. Asm, for symmetry with
// read32 and to keep all MMIO accesses off the Go compiler's plate.
func write32(addr uintptr, v uint32)

// read16 performs a forced 16-bit load. Asm.
func read16(addr uintptr) uint16

// write16 performs a 16-bit store. Asm.
func write16(addr uintptr, v uint16)

// BaseAddr returns the identity-mapped BAR0 base address.
func (d *Device) BaseAddr() uintptr { return d.base }

// SetAdminPolling tells the device whether we're polling the admin
// CQ (true) or expect interrupts (false). Polling masks the admin
// interrupt source at BAR0+INTR_MASK; non-polling unmasks it.
//
// The device expects this to be called (with true) right after
// AdminInit — otherwise INTR_MASK stays at its post-reset default,
// which leaves the device expecting to deliver admin interrupts.
// When we don't ACK (we have no MSI-X table entry for the admin
// vector), the device may watchdog the admin+IO queues.
func (d *Device) SetAdminPolling(polling bool) {
	var v uint32
	if polling {
		v = 1 // ENA_REGS_ADMIN_INTR_MASK — mask bit
	}
	write32(d.base+RegIntrMask, v)
}

// PCIeFLR issues a PCIe Function-Level Reset on the device by setting
// bit 15 in the PCIe capability's Device Control register. Blocks the
// mandatory PCIe FLR timeout (100 ms per spec). After FLR completes,
// the device is in power-on-reset state: PCI config space is the only
// thing guaranteed preserved; MSI-X, BARs, command register, etc. all
// revert to defaults and must be re-established.
//
// Returns true if the PCIe capability supports FLR and was kicked,
// false if the capability isn't present or the FLR-capable bit is 0.
//
// Rationale: DEV_CTL.DEV_RESET doesn't clear state from below the
// ENA admin-queue layer; FLR does. A full PCI subsystem typically
// FLRs devices on bind/unbind cycles; calling this explicitly
// ensures the device starts from a clean slate.
func (d *Device) PCIeFLR() bool {
	pcieOff := uint32(0)
	for off, hdr := range d.PCI.Capabilities() {
		if hdr.Vendor == pci.PCIe {
			pcieOff = off
			break
		}
	}
	if pcieOff == 0 {
		log.Printf("ena: PCIeFLR: no PCIe capability present")
		return false
	}
	// DevCap at cap+4: bit 28 = FLR capable.
	devCap := d.PCI.Read(0, pcieOff+4)
	if devCap&(1<<28) == 0 {
		log.Printf("ena: PCIeFLR: device doesn't support FLR (DevCap=0x%x)", devCap)
		return false
	}
	log.Printf("ena: PCIeFLR: issuing FLR via cap@0x%x (DevCap=0x%x)", pcieOff, devCap)

	// DevCtl is a u16 at cap+8 (low half of the u32 at cap+8).
	// Set bit 15 (InitiateFLR) without changing other bits.
	devCtl := d.PCI.Read(0, pcieOff+8)
	devCtl |= 1 << 15
	d.PCI.Write(0, pcieOff+8, devCtl)

	// Spec mandates ≤100ms for the device to complete FLR; poll a
	// known register (VendorID) until it's no longer 0xffff to be
	// sure the function is responding. Vendor reads as 0xffff while
	// FLR is in progress or the function is otherwise not ready.
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		v := d.PCI.Read(0, 0) // VendorID at offset 0
		if uint16(v) != 0xffff {
			log.Printf("ena: PCIeFLR: completed (vendor=0x%x after %v)",
				uint16(v), time.Until(deadline))
			return true
		}
		if time.Now().After(deadline) {
			log.Printf("ena: PCIeFLR: timed out waiting for function to return")
			return false
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// MSIXTableBase returns (bar_index, bar_base, table_addr) for the
// device's MSI-X table if EnableMSIX has been called, else (0,0,0).
func (d *Device) MSIXTableBase() (bir int, barBase, tableAddr uint64) {
	if d.msix == nil {
		return 0, 0, 0
	}
	bir = int(d.msix.TableOffset & 0b11)
	barBase = uint64(d.PCI.BaseAddress(bir))
	tableAddr = barBase + uint64(d.msix.TableOffset)&0xfffffffc
	return
}

// EnableBusMaster sets MEM + BM + MemWINV + DisINTx in PCI Command.
// DisINTx (bit 10) is required when using MSI-X — it disables legacy
// INTx. Without it, the device may deliver both INTx and MSI-X,
// confusing the interrupt routing.
func (d *Device) EnableBusMaster() {
	cmd := d.PCI.Read(0, pci.Command)
	const want = 0x0416 // Mem(1) + BusMaster(2) + MemWINV(4) + DisINTx(10)
	cmd = cmd | want
	d.PCI.Write(0, pci.Command, cmd)
}

// MSIXCap is the parsed MSI-X capability (if any) found by EnableMSIX.
// Callers can use it to program MSI-X table entries that route
// interrupts to the BSP LAPIC — see device.SetMSIXVector.
var _ = pci.CapabilityMSIX{}

// EnableMSIX locates the PCI MSI-X capability, records it on the
// Device, AND sets the PCI MSI-X Enable bit at once, and returns the
// number of MSI-X vectors the device advertises (or 0 if no MSI-X
// cap was found).
//
// Setting Enable here (vs in SetMSIXVector) matters: the device
// inspects the PCI MSI-X Enable state when it services CREATE_CQ
// (interrupt_mode_enabled=1). If Enable is off, the device still
// accepts CREATE_CQ and the first TX works, then silently wedges
// subsequent TXs and latches DEV_STS.FATAL ~1s later. MSI-X must
// be enabled before issuing any admin command; enabling it only when
// the first table entry is programmed (in SetMSIXVector) is too
// late if that happens after CREATE_CQ.
//
// Individual table entries must still be programmed by
// SetMSIXVector before the device will actually deliver a given
// vector. We program Enable with TableSize-1 in low 11 bits (RO in
// practice; firmware ignores our value) and Enable in bit 31. That
// matches what CapabilityMSIX.EnableInterrupt does, and avoids
// depending on state from a later call.
func (d *Device) EnableMSIX() int {
	for off, hdr := range d.PCI.Capabilities() {
		if hdr.Vendor != pci.MSIX {
			continue
		}
		cap := &pci.CapabilityMSIX{}
		if err := cap.Unmarshal(d.PCI, off); err != nil {
			return 0
		}
		d.msix = cap
		// Set Enable (bit 31) globally, now. Writing 1<<31 is the
		// same thing CapabilityMSIX.EnableInterrupt does later — we
		// just do it earlier so CREATE_CQ sees an MSI-X-enabled
		// function.
		d.PCI.Write(0, off, 1<<31)
		return cap.TableSize()
	}
	return 0
}

// SetMSIXVector programs MSI-X table entry n to deliver vector v
// to the BSP LAPIC. Safe to call multiple times for different entries.
// Must be called after EnableMSIX.
//
// On x86, routing is:
//
//	addr = 0xFEE00000          // LAPIC base; redirects to BSP
//	data = vector              // IDT index (low byte; we use 32..254)
func (d *Device) SetMSIXVector(n int, vector uint8) error {
	if d.msix == nil {
		return fmt.Errorf("msix capability not enabled")
	}
	const lapicBase uint64 = 0xfee00000
	return d.msix.EnableInterrupt(n, lapicBase, uint32(vector))
}

// Read32 returns the 32-bit MMIO register at offset off in BAR0.
//
// If readless mode has been initialized (ReadlessInit), uses the
// indirect readless path — writes a request to BAR0+MMIO_REG_READ
// (0x5c) containing (off << 16 | seq), waits for the device to DMA
// the response into our pre-registered host buffer, and returns the
// reg_val. Otherwise does a direct MMIO load.
//
// The device expects readless mode when the PCI revision byte lacks
// bit 0 (rev=0, the common case). Direct MMIO reads work for basic
// register access, but the device's firmware may gate later state
// transitions (including TX servicing) on the readless handshake
// having been observed.
func (d *Device) Read32(off uintptr) uint32 {
	if d.readlessResp != nil {
		return d.readlessRead(uint16(off))
	}
	return read32(d.base + off)
}

// readlessRead does the indirect register read via DMA. Caller must
// have called ReadlessInit first.
//
// Protocol:
//  1. Write sentinel (seq+0xDEAD) to resp.req_id
//  2. Write (offset<<16 | seq) to BAR0+MMIO_REG_READ
//  3. Poll resp.req_id until it equals seq (device overwrites sentinel)
//  4. Return resp.reg_val
//
// No CLFLUSH: on x86, DMA is cache-coherent. The device's DMA write
// snoops the CPU cache and updates it. Our previous CLFLUSH before
// the MMIO write was racing with the device's DMA response, causing
// the evicted sentinel to overwrite the device's req_id.
func (d *Device) readlessRead(off uint16) uint32 {
	d.readlessSeq++
	seq := d.readlessSeq

	respAddr := uintptr(unsafe.Pointer(&d.readlessResp[0]))

	// Write sentinel to req_id.
	write16(respAddr, seq+0xDEAD)
	// Also zero reg_off so we can detect when the device writes it.
	write16(respAddr+2, 0xFFFF)

	request := (uint32(off) << 16) | uint32(seq)
	write32(d.base+RegMMIORegRd, request)

	// Poll for response. Some firmware revisions appear to not write
	// req_id (bytes 0-1 stay at our sentinel), but DO write
	// reg_off + reg_val. Match on req_id first (standard path),
	// fall back to matching reg_off if req_id never arrives.
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if read16(respAddr) == seq {
			return read32(respAddr + 4)
		}
		if read16(respAddr+2) == off {
			return read32(respAddr + 4)
		}
	}
	b0 := read32(respAddr)
	b4 := read32(respAddr + 4)
	log.Printf("ena: readlessRead(0x%x) TIMEOUT seq=%d resp=[0x%08x 0x%08x] phys=0x%x",
		off, seq, b0, b4, d.readlessRespPhys)
	return read32(d.base + uintptr(off))
}

// ReadlessInit allocates a coherent DMA region for the MMIO-readless
// response struct, writes its physical address to BAR0
// (RegMMIORespLo/Hi), and enables the readless path for subsequent
// Read32 calls. Idempotent.
//
// Must be called AFTER Reset: Reset clears the RESP_LO/HI registers
// so readless registration must happen after every reset.
func (d *Device) ReadlessInit() error {
	if d.readlessResp == nil {
		// Align to 64-byte cache line just to rule out alignment
		// surprises. Device spec says the addr just needs to be the
		// address of an 8-byte struct, but some firmwares are picky.
		addr, buf := dma.Reserve(64, 64)
		if addr == 0 {
			return fmt.Errorf("dma.Reserve readless resp")
		}
		// Zero and stash.
		for i := range buf {
			buf[i] = 0
		}
		d.readlessRespPhys = uint64(addr)
		d.readlessResp = buf
	}
	// (Re)register the physical address with the device.
	// Register phys+0 as the response address. The device writes an
	// 8-byte struct: [u16 req_id, u16 reg_off, u32 reg_val].
	write32(d.base+RegMMIORespLo, uint32(d.readlessRespPhys))
	write32(d.base+RegMMIORespHi, uint32(d.readlessRespPhys>>32))
	log.Printf("ena: readless resp registered at phys=0x%x", d.readlessRespPhys)
	return nil
}

// DisableReadless switches Read32 back to direct MMIO loads.
func (d *Device) DisableReadless() {
	d.readlessResp = nil
}

// Write32 stores v in the 32-bit MMIO register at offset off.
// Uses an asm helper for symmetry and safety (same rationale as Read32).
func (d *Device) Write32(off uintptr, v uint32) {
	write32(d.base+off, v)
}

// ReadCapabilities populates DMAWidth / ResetTimeout / AdminCmdTO
// from the CAPS register. Must be called after the device has
// exposed its registers (i.e., any time after PCI bus master is on).
func (d *Device) ReadCapabilities() {
	caps := d.Read32(RegCaps)
	d.DMAWidth = int((caps >> CapsDMAWidthSh) & CapsDMAWidthMask)
	rt := (caps >> CapsResetTimeoutSh) & CapsResetTimeoutMask
	if rt == 0 {
		rt = 20 // 2 s
	}
	d.ResetTimeout = time.Duration(rt) * 100 * time.Millisecond
	at := (caps >> CapsAdminCmdToSh) & CapsAdminCmdToMask
	if at == 0 {
		d.AdminCmdTO = 3 * time.Second
	} else {
		d.AdminCmdTO = time.Duration(at) * 100 * time.Millisecond
	}
}

// Reset performs the standard ENA reset dance.
func (d *Device) Reset(reason uint32) error {
	sts := d.Read32(RegDevSts)
	if sts&DevStsReady == 0 {
		return fmt.Errorf("not ready, DEV_STS=0x%08x", sts)
	}
	if sts&DevStsFatalError != 0 {
		return fmt.Errorf("fatal error, DEV_STS=0x%08x", sts)
	}

	val := uint32(DevCtlReset) | (reason << DevCtlResReasonSh)
	d.Write32(RegDevCtl, val)

	// Reset clears MMIO_RESP_LO/HI; re-register the readless DMA
	// address so subsequent Read32 calls use the indirect path.
	if d.readlessResp != nil {
		write32(d.base+RegMMIORespLo, uint32(d.readlessRespPhys))
		write32(d.base+RegMMIORespHi, uint32(d.readlessRespPhys>>32))
	}

	if err := d.pollReg(RegDevSts, DevStsResetInProg, DevStsResetInProg, d.ResetTimeout); err != nil {
		return fmt.Errorf("waiting RESET_IN_PROGRESS: %w", err)
	}

	d.Write32(RegDevCtl, 0)

	if err := d.pollReg(RegDevSts, DevStsResetInProg, 0, d.ResetTimeout); err != nil {
		return fmt.Errorf("waiting reset completion: %w", err)
	}
	return nil
}

// pollReg reads reg every 1ms until (value & mask) == want or the
// timeout elapses.
func (d *Device) pollReg(reg uintptr, mask, want uint32, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if d.Read32(reg)&mask == want {
			return nil
		}
		time.Sleep(time.Millisecond)
	}
	return fmt.Errorf("timeout: [0x%02x]&0x%x == 0x%x (got 0x%08x)",
		reg, mask, want, d.Read32(reg))
}

// AdminInit allocates DMA for the admin SQ/CQ and the AENQ, programs
// their base addresses and caps into the device. Must be called
// after Reset.
func (d *Device) AdminInit() error {
	sqAddr, sqBuf := dma.Reserve(AdminQueueDepth*SQEntrySize, 4096)
	if sqAddr == 0 {
		return fmt.Errorf("dma.Reserve SQ")
	}
	zero(sqBuf)
	d.sq = &adminSQ{
		dmaAddr: uint64(sqAddr),
		entries: sqBuf,
		phase:   1,
	}

	cqAddr, cqBuf := dma.Reserve(AdminQueueDepth*CQEntrySize, 4096)
	if cqAddr == 0 {
		return fmt.Errorf("dma.Reserve CQ")
	}
	zero(cqBuf)
	d.cq = &adminCQ{
		dmaAddr: uint64(cqAddr),
		entries: cqBuf,
		phase:   1,
	}

	d.Write32(RegAQBaseLo, uint32(d.sq.dmaAddr))
	d.Write32(RegAQBaseHi, uint32(d.sq.dmaAddr>>32))
	d.Write32(RegACQBaseLo, uint32(d.cq.dmaAddr))
	d.Write32(RegACQBaseHi, uint32(d.cq.dmaAddr>>32))

	aqCaps := uint32(AdminQueueDepth) | (uint32(SQEntrySize) << 16)
	d.Write32(RegAQCaps, aqCaps)
	acqCaps := uint32(AdminQueueDepth) | (uint32(CQEntrySize) << 16)
	d.Write32(RegACQCaps, acqCaps)

	// AENQ.
	aenqAddr, aenqBuf := dma.Reserve(AENQDepth*AENQEntrySize, 4096)
	if aenqAddr == 0 {
		return fmt.Errorf("dma.Reserve AENQ")
	}
	zero(aenqBuf)
	d.aenqAddr = aenqAddr
	d.aenqEntries = aenqBuf
	d.aenqHead = uint32(AENQDepth)
	d.aenqPhase = 1
	d.Write32(RegAENQBaseLo, uint32(aenqAddr))
	d.Write32(RegAENQBaseHi, uint32(uint64(aenqAddr)>>32))
	aenqCaps := uint32(AENQDepth) | (uint32(AENQEntrySize) << 16)
	d.Write32(RegAENQCaps, aenqCaps)
	// Mark all AENQ slots initially available by bumping the head DB
	// to q_depth.
	d.Write32(RegAENQHeadDB, AENQDepth)

	log.Printf("ena: admin init done. AQ@0x%x ACQ@0x%x AENQ@0x%x",
		d.sq.dmaAddr, d.cq.dmaAddr, d.aenqAddr)

	return nil
}

// zero writes zeros over a byte slice.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// AdminCmd submits an admin command (a 64-byte ena_admin_aq_entry)
// and polls the ACQ for its completion. Returns the 56-byte
// response_specific_data and the completion status (0=success).
//
// The caller fills cmd[2] with the opcode and any command-specific
// bytes starting at cmd[4]. AdminCmd patches cmd[0:2] = command_id
// and cmd[3]'s phase bit.
func (d *Device) AdminCmd(cmd []byte) (response []byte, status uint8, err error) {
	response, status, _, err = d.AdminCmdExt(cmd)
	return
}

// AdminCmdExt is like AdminCmd but additionally returns extStatus,
// the 16-bit extended_status field from the ACQ common_desc.
// (extended_status carries ENA-specific error details when status
// is non-zero.)
func (d *Device) AdminCmdExt(cmd []byte) (response []byte, status uint8, extStatus uint16, err error) {
	if len(cmd) != SQEntrySize {
		return nil, 0, 0, fmt.Errorf("cmd must be %d bytes, got %d", SQEntrySize, len(cmd))
	}

	d.adminMu.Lock()
	defer d.adminMu.Unlock()

	cid := d.cmdID
	d.cmdID = (d.cmdID + 1) & (AdminQueueDepth - 1)

	binary.LittleEndian.PutUint16(cmd[0:2], cid&0x0fff)
	cmd[3] = (cmd[3] &^ 0x01) | (d.sq.phase & 0x01)

	slot := int(d.sq.tail&(AdminQueueDepth-1)) * SQEntrySize
	copy(d.sq.entries[slot:slot+SQEntrySize], cmd)

	// x86 DMA is cache-coherent — no CLFLUSH needed. wmb() ensures
	// ordering.
	wmb()

	d.sq.tail++
	if d.sq.tail&(AdminQueueDepth-1) == 0 {
		d.sq.phase ^= 1
	}
	d.Write32(RegAQDoorbell, uint32(d.sq.tail))

	deadline := time.Now().Add(d.AdminCmdTO)
	for {
		cqSlot := int(d.cq.head&(AdminQueueDepth-1)) * CQEntrySize
		cqeAddr := uintptr(unsafe.Pointer(&d.cq.entries[cqSlot]))
		// Force the phase-word load through asm so the Go compiler
		// can't cache it across iterations. word0 = [cmd_id lo, cmd_id
		// hi, status, flags(incl. phase@bit 0)].
		w0 := read32(cqeAddr)
		cqePhase := uint8(w0>>24) & 0x01
		if cqePhase == d.cq.phase {
			gotCmd := uint16(w0) & 0x0fff
			status = uint8(w0 >> 16)
			w1 := read32(cqeAddr + 4)
			extStatus = uint16(w1)
			resp := make([]byte, CQEntrySize-8)
			copy(resp, d.cq.entries[cqSlot+8:cqSlot+CQEntrySize])

			d.cq.head++
			if d.cq.head&(AdminQueueDepth-1) == 0 {
				d.cq.phase ^= 1
			}

			if gotCmd != cid {
				return resp, status, extStatus, fmt.Errorf("command_id mismatch: got %d, want %d", gotCmd, cid)
			}
			return resp, status, extStatus, nil
		}
		if time.Now().After(deadline) {
			return nil, 0, 0, fmt.Errorf("admin cmd timeout after %v (cid=%d, cqe[0:4]=0x%08x)",
				d.AdminCmdTO, cid, w0)
		}
		time.Sleep(500 * time.Microsecond)
	}
}
