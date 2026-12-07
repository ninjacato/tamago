// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ena

import (
	"fmt"
	"log"
	"runtime"
	"sync"

	"github.com/usbarmory/tamago/dma"
)

// MSIXVectorBase is the lowest IDT vector number that MSI-X interrupts
// from ENA's CQs deliver to. Vectors 0..31 are reserved for CPU
// exceptions; 32..254 are available for device interrupts (255 is
// tamago's internal wakeup IPI). We assign TX CQ → base+1, RX CQ →
// base+2, following our CREATE_CQ MSIX-vector numbering.
const MSIXVectorBase uint8 = 32

// NIC wraps a single ENA {TX CQ+SQ, RX CQ+SQ} pair into something that
// looks like a conventional L2 NIC: you call Tx(frame) to send, and
// incoming frames arrive via a callback installed with SetRxHandler.
// It owns a pool of RX buffers that are continuously reposted as
// completions drain, and a blocking Run loop that polls both CQs.
//
// Currently polling-only (no MSI-X). Single-queue. Good enough to
// drive the existing minimal DHCP client and hand up to a gVisor NIC.
type NIC struct {
	dev  *Device
	rxCQ *IOCQ
	rxSQ *IOSQ
	txCQ *IOCQ
	txSQ *IOSQ

	// rxBufs is indexed by reqID. Each entry holds the phys addr and
	// the host-visible slice for a 2 KiB RX buffer. A given reqID
	// stays with the same buffer for the lifetime of the NIC; when
	// we consume a completion we rearm the same slot.
	rxBufs []rxBuf

	// txBufs is a pool of TX buffers keyed by reqID. The next entry
	// to use is tracked by txNext; completions move txTail forward.
	// We size the pool the same as sq depth so enqueues don't block
	// until we've filled the queue.
	txMu   sync.Mutex // serializes TX submissions and completion reclamation
	txBufs []txBuf
	txNext uint16
	txTail uint16 // outstanding head: bufs below this are reclaimed

	mu        sync.Mutex
	rxHandler func([]byte)
	stop      chan struct{}
	stopOnce  sync.Once
}

type rxBuf struct {
	phys uint64
	buf  []byte // host-mapped view; unused today (we pass raw to handler)
}

type txBuf struct {
	phys uint64
	buf  []byte
	used bool
}

// NICConfig configures the ENA I/O queues.
type NICConfig struct {
	TracePackets bool   // record per-packet descriptors, completions and doorbells in RingLog
	RxDepth      uint16 // must be power of 2
	TxDepth      uint16 // must be power of 2
	RxBufSize    uint16 // per-RX-buffer size in bytes (e.g. 2048)
}

// NewNIC creates a NIC on the given Device. The device must already
// have had Reset / AdminInit / SetHostAttrConfig / SetAENQConfig called
// on it. NewNIC does the CREATE_CQ/CREATE_SQ work for both directions
// and posts the full RX ring.
func NewNIC(dev *Device, cfg NICConfig) (*NIC, error) {
	if cfg.RxDepth == 0 || cfg.RxDepth&(cfg.RxDepth-1) != 0 {
		return nil, fmt.Errorf("rx depth must be power of 2, got %d", cfg.RxDepth)
	}
	if cfg.TxDepth == 0 || cfg.TxDepth&(cfg.TxDepth-1) != 0 {
		return nil, fmt.Errorf("tx depth must be power of 2, got %d", cfg.TxDepth)
	}
	if cfg.RxBufSize == 0 {
		cfg.RxBufSize = 2048
	}

	n := &NIC{dev: dev, stop: make(chan struct{})}

	// MSI-X vectors: admin/AENQ owns 0, IO rings start at 1. Some
	// drivers share a single vector between a ring's TX and RX CQs;
	// we've left them distinct here since we're polling only.
	const txVec uint32 = 1
	const rxVec uint32 = 2

	// Program MSI-X table entries for ALL vectors BEFORE CREATE_CQ.
	// Without valid MSI-X entries, the device's attempt to deliver an
	// interrupt hits addr=0/data=0 and the Nitro firmware may
	// interpret this as a driver failure.
	const adminVec uint32 = 0
	for _, vec := range []uint32{adminVec, txVec, rxVec} {
		if err := dev.SetMSIXVector(int(vec), MSIXVectorBase+uint8(vec)); err != nil {
			return nil, fmt.Errorf("program MSI-X vector %d: %w", vec, err)
		}
	}
	log.Printf("ena.NIC: MSI-X entries pre-programmed (admin=IDT%d, tx=IDT%d, rx=IDT%d)",
		MSIXVectorBase+uint8(adminVec), MSIXVectorBase+uint8(txVec), MSIXVectorBase+uint8(rxVec))

	// Create TX CQ/SQ first. Setting up TX before RX also makes the
	// TX CQ's interrupt-unmask register available as the "shared
	// MSI-X" unmask point that both directions rely on.
	n.txCQ = &IOCQ{
		Depth:     cfg.TxDepth,
		EntryWord: 2, // 8 B tx_cdesc
		Dir:       SQDirectionTX,
		MSIX:      txVec,
	}
	if err := dev.CreateIOCQ(n.txCQ); err != nil {
		return nil, fmt.Errorf("CreateIOCQ(TX): %w", err)
	}
	n.txCQ.SetNUMA(0)
	// HEAD and HEAD_ON_DEMAND completion policies both fail with
	// CREATE_SQ status=6 (UNKNOWN_ERROR), so DESC (one CQE per
	// descriptor) is the only supported option.
	n.txSQ = &IOSQ{
		TracePackets: cfg.TracePackets,
		Depth:        cfg.TxDepth,
		Dir:          SQDirectionTX,
		Placement:    PlacementHost,
		CQIdx:        n.txCQ.Idx,
	}
	if err := dev.CreateIOSQ(n.txSQ); err != nil {
		return nil, fmt.Errorf("CreateIOSQ(TX): %w", err)
	}

	n.rxCQ = &IOCQ{
		Depth:     cfg.RxDepth,
		EntryWord: 4, // 16 B rx_cdesc_base
		Dir:       SQDirectionRX,
		MSIX:      rxVec,
	}
	if err := dev.CreateIOCQ(n.rxCQ); err != nil {
		return nil, fmt.Errorf("CreateIOCQ(RX): %w", err)
	}
	n.rxCQ.SetNUMA(0)

	n.rxSQ = &IOSQ{
		TracePackets: cfg.TracePackets,
		Depth:        cfg.RxDepth,
		Dir:          SQDirectionRX,
		Placement:    PlacementHost,
		CQIdx:        n.rxCQ.Idx,
	}
	if err := dev.CreateIOSQ(n.rxSQ); err != nil {
		return nil, fmt.Errorf("CreateIOSQ(RX): %w", err)
	}

	// (MSI-X table entries were programmed above, before CREATE_CQ.)

	// Fill every RSS indirection-table slot with our RX *SQ's* device
	// index (NOT the CQ's). Despite the struct field being named
	// cq_idx, the ena-com reference implementation's
	// ena_com_ind_tbl_convert_to_device writes io_sq->idx into that
	// field. Without this, unicast RX (e.g. our DHCP ACK after OFFER)
	// gets hashed to a queue that doesn't exist and the frames are
	// silently dropped by the NIC.
	minLog, maxLog, curLog, err := dev.GetRSSIndirectionSize()
	if err != nil {
		log.Printf("ena.NIC: GET_FEATURE(RSS_INDIRECT) failed (%v); assuming min=max=7", err)
		minLog, maxLog, curLog = 7, 7, 0
	}
	log.Printf("ena.NIC: RSS indir table size: min=2^%d max=2^%d cur=2^%d (→ rxSQ.Idx=%d)",
		minLog, maxLog, curLog, n.rxSQ.Idx)
	logSize := minLog
	if err := dev.SetRSSIndirectionTable(logSize, n.rxSQ.Idx); err != nil {
		log.Printf("ena.NIC: SetRSSIndirectionTable(logSize=%d, sq=%d) failed: %v",
			logSize, n.rxSQ.Idx, err)
	} else {
		log.Printf("ena.NIC: RSS indirection table (2^%d=%d entries) → sq %d",
			logSize, 1<<logSize, n.rxSQ.Idx)
	}

	// Pre-allocate the RX buffer pool and post one descriptor per slot.
	n.rxBufs = make([]rxBuf, cfg.RxDepth)
	for i := uint16(0); i < cfg.RxDepth; i++ {
		addr, buf := dma.Reserve(int(cfg.RxBufSize), 64)
		if addr == 0 {
			return nil, fmt.Errorf("dma.Reserve RX buf %d", i)
		}
		n.rxBufs[i] = rxBuf{phys: uint64(addr), buf: buf}
		n.rxSQ.PostRxDesc(uint64(addr), cfg.RxBufSize, i)
	}
	n.rxSQ.RingDoorbell()
	log.Printf("ena.NIC: RX SQ primed with %d descriptors; doorbell=%d",
		cfg.RxDepth, n.rxSQ.Tail)
	unmaskIntrCQ(n.rxCQ)

	// TX pool: one physically-contiguous 2 KiB scratch buffer per slot.
	// Tx() copies frame bytes into the next available buffer. Good
	// enough for small DHCP frames; a real driver would accept caller
	// buffers directly.
	n.txBufs = make([]txBuf, cfg.TxDepth)
	for i := uint16(0); i < cfg.TxDepth; i++ {
		addr, buf := dma.Reserve(2048, 64)
		if addr == 0 {
			return nil, fmt.Errorf("dma.Reserve TX buf %d", i)
		}
		n.txBufs[i] = txBuf{phys: uint64(addr), buf: buf}
	}

	return n, nil
}

// Tx copies frame into the next TX slot and posts a descriptor.
// Blocks (briefly) reclaiming TX completions if the ring is full.
func (n *NIC) Tx(frame []byte) {
	if len(frame) > 2048 {
		log.Printf("ena.NIC.Tx: frame too big (%d bytes), dropping", len(frame))
		return
	}

	n.txMu.Lock()
	defer n.txMu.Unlock()

	// Reap finished TX completions before picking a slot — otherwise
	// we could think the ring is full when in fact the device already
	// acked half of it. This also lets Tx be called from a goroutine
	// that isn't the Run loop.
	n.reclaimTx()

	depth := n.txSQ.Depth
	// If the next slot is still in use, wait until it isn't. We only
	// expect this to spin under sustained load; for DHCP it's rare.
	for n.txBufs[n.txNext&(depth-1)].used {
		n.reclaimTx()
	}

	slot := n.txNext & (depth - 1)
	buf := &n.txBufs[slot]
	copy(buf.buf, frame)
	buf.used = true
	n.txSQ.PostTxDesc(buf.phys, uint16(len(frame)), n.txNext)
	n.txSQ.RingDoorbell()
	n.txNext++
}

// reclaimTx polls the TX CQ and marks completed slots free. The caller holds txMu.
// After reaping at least one completion, writes to the TX CQ's
// interrupt-unmask register. This is NOT OPTIONAL even in polling
// mode: the device gates subsequent TX servicing on this unmask
// write. Without it, the device services exactly one TX descriptor
// then stops and ultimately latches DEV_STS.FATAL.
func (n *NIC) reclaimTx() {
	depth := n.txSQ.Depth
	for {
		reqID, status, ok := n.txCQ.PollTxCompletion()
		if !ok {
			break
		}
		if n.txSQ.TracePackets || status != 0 {
			RingLog.Logf("ena.TX cdesc reaped: reqID=%d status=0x%x", reqID, status)
		}
		n.txBufs[reqID&(depth-1)].used = false
		n.txTail = reqID + 1
	}
	// Always unmask: even if we saw nothing, the device may have
	// decided not to post a CQE because it's waiting for our prior
	// unmask. Writing the unmask register can't hurt.
	unmaskIntrCQ(n.txCQ)
}

// SetRxHandler installs a callback invoked for each frame received.
// Safe to set to nil to disable. The handler is called synchronously
// from Run.
func (n *NIC) SetRxHandler(f func(frame []byte)) {
	n.mu.Lock()
	n.rxHandler = f
	n.mu.Unlock()
}

// Stop asks Run to return. It does not destroy ENA queues; it only
// stops the polling goroutine so callers can safely perform slow
// firmware-backed operations such as serial logging.
func (n *NIC) Stop() {
	n.stopOnce.Do(func() {
		close(n.stop)
	})
}

// Run is a blocking poll loop that drains RX completions (and
// opportunistically TX completions) until Stop is called. Returns
// only on unrecoverable error.
func (n *NIC) Run() error {
	for {
		select {
		case <-n.stop:
			return nil
		default:
		}
		reqID, length, ok, err := n.rxCQ.PollRxCompletion()
		if err != nil {
			return fmt.Errorf("RX cqe: %w", err)
		}
		if !ok {
			// Nothing on RX right now. Also drain TX to keep the
			// ring from filling under send-only workloads.
			n.txMu.Lock()
			n.reclaimTx()
			n.txMu.Unlock()
			// Yield so the runtime can schedule other goroutines.
			// Without this, a tight poll loop starves the DHCP
			// client's retry timer.
			runtime.Gosched()
			continue
		}

		if length > uint16(len(n.rxBufs[reqID].buf)) {
			log.Printf("ena.NIC: RX length %d > buf %d; truncating",
				length, len(n.rxBufs[reqID].buf))
			length = uint16(len(n.rxBufs[reqID].buf))
		}
		frame := n.rxBufs[reqID].buf[:length]

		n.mu.Lock()
		h := n.rxHandler
		n.mu.Unlock()
		if h != nil {
			// Copy before handing up: we're about to re-arm this
			// buffer and the device may start writing into it the
			// moment we ring the doorbell.
			cp := make([]byte, length)
			copy(cp, frame)
			h(cp)
		}

		n.rxSQ.PostRxDesc(n.rxBufs[reqID].phys, uint16(len(n.rxBufs[reqID].buf)), reqID)
		n.rxSQ.RingDoorbell()
		unmaskIntrCQ(n.rxCQ)
	}
}
