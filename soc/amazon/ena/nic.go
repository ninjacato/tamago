// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ena

import (
	"fmt"
	"log"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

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
// Currently polling-only (no MSI-X). Single-queue.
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

	// txBufs is a pool of TX buffers keyed by reqID, which is the slot
	// index. The next entry to use is tracked by txNext and each
	// completion frees its own slot. The pool is sized the same as the
	// SQ depth so enqueues don't wait until the ring is full.
	txMu       sync.Mutex // serializes TX submissions and completion reclamation
	txBufs     []txBuf
	txNext     uint16
	txPending  bool // descriptors posted since the last doorbell, protected by txMu
	txStalled  bool // the last send timed out on a full ring, protected by txMu
	txInFlight int  // frames posted and not completed, protected by txMu
	txDrops    atomic.Uint64

	rxPackets   atomic.Uint64
	rxOversize  atomic.Uint64
	txPackets   atomic.Uint64
	txCompleted atomic.Uint64

	rxHandler     atomic.Pointer[func([]byte)]
	rxPollHandler atomic.Pointer[func() bool]

	ioInterrupts  <-chan struct{}
	irqWakes      atomic.Uint64
	watchdogWakes atomic.Uint64
	watchdogWork  atomic.Uint64
	stop          chan struct{}
	stopOnce      sync.Once

	// Device recovery, used only by Run. See reset.go.
	cfg                NICConfig
	unconfirmed        int // resets since the last keep-alive
	keepAlivesAtReset  uint64
	txCompletedAtCheck uint64
	txStuckFor         time.Duration
}

type rxBuf struct {
	phys uint64
	buf  []byte // host-mapped view, lent to the RX handler for each frame
}

// defaultBufSize holds a standard 1514-byte frame.
const defaultBufSize = 2048

const (
	// rxBudget bounds the completions handled between stop checks and TX
	// reclamation, like a NAPI poll budget.
	rxBudget = 64
	// rxRefillDivider batches RX doorbells: buffers go back to the device
	// once depth/rxRefillDivider are owed, or when the CQ runs dry.
	rxRefillDivider = 8
	// idleRearmPolls is how many consecutive empty polls pass between
	// precautionary interrupt-unmask writes while the NIC is idle.
	idleRearmPolls = 64
	// With an interrupt channel, Run parks after parkAfterPolls consecutive
	// empty polls. Polling a little longer first keeps a burst that is
	// still in progress from paying a park and wake per packet.
	parkAfterPolls = 256
	// The watchdog wakes a parked Run in case an interrupt notification
	// is late or lost. It starts at watchdogMin after traffic and doubles
	// up to watchdogMax while the NIC stays quiet.
	watchdogMin = time.Millisecond
	watchdogMax = 128 * time.Millisecond
	// txFullTimeout bounds the wait for a free slot on a full TX ring.
	txFullTimeout = 100 * time.Millisecond
)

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
	// RxBufSize and TxBufSize are the bytes reserved per ring slot, 2048
	// if zero. A frame must fit in one buffer in either direction, so
	// both must be at least the MTU plus the 14-byte Ethernet header.
	RxBufSize uint16
	TxBufSize uint16

	// IOInterrupts, if set, receives a value after the TX or RX queue
	// raised an interrupt; notifications may be coalesced. Run then
	// blocks on it while the NIC is idle instead of polling. Use a
	// buffered channel and send without blocking, from a context where
	// the scheduler may be entered (never from the interrupt handler).
	// Nil selects continuous polling.
	IOInterrupts <-chan struct{}

	// RxIntrDelay and TxIntrDelay, in microseconds, ask the device to
	// hold back a queue's interrupt for that long after Run unmasks it,
	// so that a wakeup finds more than one completion. They only matter
	// with IOInterrupts. Zero leaves the device's setting alone; a
	// device without interrupt moderation ignores both.
	RxIntrDelay uint16
	TxIntrDelay uint16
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
		cfg.RxBufSize = defaultBufSize
	}
	if cfg.TxBufSize == 0 {
		cfg.TxBufSize = defaultBufSize
	}

	n := &NIC{dev: dev, stop: make(chan struct{}), ioInterrupts: cfg.IOInterrupts, cfg: cfg}

	// One buffer per ring slot in each direction. A receive buffer stays
	// with its slot, which is also its request ID; QueueTxParts copies
	// each frame into the next free transmit buffer.
	n.rxBufs = make([]rxBuf, cfg.RxDepth)
	for i := range n.rxBufs {
		addr, buf := dma.Reserve(int(cfg.RxBufSize), 64)
		if addr == 0 {
			return nil, fmt.Errorf("dma.Reserve RX buf %d", i)
		}
		n.rxBufs[i] = rxBuf{phys: uint64(addr), buf: buf}
	}
	n.txBufs = make([]txBuf, cfg.TxDepth)
	for i := range n.txBufs {
		addr, buf := dma.Reserve(int(cfg.TxBufSize), 64)
		if addr == 0 {
			return nil, fmt.Errorf("dma.Reserve TX buf %d", i)
		}
		n.txBufs[i] = txBuf{phys: uint64(addr), buf: buf}
	}

	n.txCQ = &IOCQ{
		Depth:     cfg.TxDepth,
		EntryWord: 2, // 8 B tx_cdesc
		Dir:       SQDirectionTX,
	}
	// HEAD and HEAD_ON_DEMAND completion policies both fail with
	// CREATE_SQ status=6 (UNKNOWN_ERROR), so DESC (one CQE per
	// descriptor) is the only supported option.
	n.txSQ = &IOSQ{
		TracePackets: cfg.TracePackets,
		Depth:        cfg.TxDepth,
		Dir:          SQDirectionTX,
		Placement:    PlacementHost,
	}
	n.rxCQ = &IOCQ{
		Depth:     cfg.RxDepth,
		EntryWord: 4, // 16 B rx_cdesc_base
		Dir:       SQDirectionRX,
	}
	n.rxSQ = &IOSQ{
		TracePackets: cfg.TracePackets,
		Depth:        cfg.RxDepth,
		Dir:          SQDirectionRX,
		Placement:    PlacementHost,
	}

	if err := n.setupQueues(); err != nil {
		return nil, err
	}
	return n, nil
}

// setupQueues creates the device's I/O queues and hands it every receive
// buffer. NewNIC calls it, and reset calls it again after a device reset,
// when the queues are gone from the device but their memory is still ours.
func (n *NIC) setupQueues() error {
	dev, cfg := n.dev, n.cfg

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
			return fmt.Errorf("program MSI-X vector %d: %w", vec, err)
		}
	}
	log.Printf("ena.NIC: MSI-X entries pre-programmed (admin=IDT%d, tx=IDT%d, rx=IDT%d)",
		MSIXVectorBase+uint8(adminVec), MSIXVectorBase+uint8(txVec), MSIXVectorBase+uint8(rxVec))

	// Create TX CQ/SQ first. Setting up TX before RX also makes the
	// TX CQ's interrupt-unmask register available as the "shared
	// MSI-X" unmask point that both directions rely on.
	n.txCQ.MSIX = txVec
	if err := dev.CreateIOCQ(n.txCQ); err != nil {
		return fmt.Errorf("CreateIOCQ(TX): %w", err)
	}
	n.txCQ.SetNUMA(0)
	n.txSQ.CQIdx = n.txCQ.Idx
	if err := dev.CreateIOSQ(n.txSQ); err != nil {
		return fmt.Errorf("CreateIOSQ(TX): %w", err)
	}

	n.rxCQ.MSIX = rxVec
	if err := dev.CreateIOCQ(n.rxCQ); err != nil {
		return fmt.Errorf("CreateIOCQ(RX): %w", err)
	}
	n.rxCQ.SetNUMA(0)
	n.rxSQ.CQIdx = n.rxCQ.Idx
	if err := dev.CreateIOSQ(n.rxSQ); err != nil {
		return fmt.Errorf("CreateIOSQ(RX): %w", err)
	}
	if int(n.rxSQ.Depth) != len(n.rxBufs) || int(n.txSQ.Depth) != len(n.txBufs) ||
		n.rxCQ.Depth != n.rxSQ.Depth || n.txCQ.Depth != n.txSQ.Depth {
		return fmt.Errorf("device changed the queue depths: rx %d/%d, tx %d/%d",
			n.rxSQ.Depth, n.rxCQ.Depth, n.txSQ.Depth, n.txCQ.Depth)
	}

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

	// Post one receive descriptor per buffer.
	for i := range n.rxBufs {
		n.rxSQ.PostRxDesc(n.rxBufs[i].phys, cfg.RxBufSize, uint16(i))
	}
	n.rxSQ.RingDoorbell()
	log.Printf("ena.NIC: RX SQ primed with %d descriptors; doorbell=%d",
		len(n.rxBufs), n.rxSQ.Tail)
	if cfg.RxIntrDelay != 0 || cfg.TxIntrDelay != 0 {
		unit, err := dev.InterruptDelayResolution()
		if err != nil || unit == 0 {
			log.Printf("ena.NIC: no interrupt moderation (resolution %d, err %v)", unit, err)
		} else {
			n.rxCQ.unmaskDelay = min(uint32(cfg.RxIntrDelay/unit), intrDelayMask)
			n.txCQ.unmaskDelay = min(uint32(cfg.TxIntrDelay/unit), intrDelayMask) << intrTxDelayShift
			log.Printf("ena.NIC: interrupt delay rx=%dus tx=%dus (unit %dus)",
				cfg.RxIntrDelay, cfg.TxIntrDelay, unit)
		}
	}
	unmaskIntrCQ(n.rxCQ)
	return nil
}

// Tx copies frame into the next TX slot, posts a descriptor and rings the
// doorbell. See QueueTxParts for the behavior on a full ring.
func (n *NIC) Tx(frame []byte) {
	if n.QueueTxParts(frame, nil) {
		n.FlushTx()
	}
}

// QueueTxParts copies the prefix and fragments in order into a single DMA
// slot and posts it to the TX ring without ringing the doorbell: the device
// is only told about it by the next FlushTx (or Tx). Callers sending several
// frames in a row queue them all and flush once. The caller owns the input
// slices and may reuse them once QueueTxParts returns.
//
// On a full ring it rings the doorbell for anything pending and waits, without
// holding the TX lock, for a completion to free a slot. After txFullTimeout
// the frame is dropped and false is returned; further frames are then dropped
// immediately until the device completes something.
func (n *NIC) QueueTxParts(prefix []byte, fragments [][]byte) bool {
	txBufferSize := len(n.txBufs[0].buf)
	size := len(prefix)
	if size > txBufferSize {
		log.Printf("ena.NIC.Tx: frame too big (%d bytes), dropping", size)
		return false
	}

	for _, fragment := range fragments {
		if len(fragment) > txBufferSize-size {
			log.Printf("ena.NIC.Tx: frame exceeds %d bytes, dropping", txBufferSize)
			return false
		}
		size += len(fragment)
	}

	mask := n.txSQ.Depth - 1

	n.txMu.Lock()
	// Reap finished TX completions before picking a slot — otherwise
	// we could think the ring is full when in fact the device already
	// acked half of it. This also lets Tx be called from a goroutine
	// that isn't the Run loop.
	n.reclaimTx()

	if n.txBufs[n.txNext&mask].used {
		// The device must see what we already posted before it can
		// complete anything.
		n.flushTxLocked()
		var deadline time.Time
		for n.txBufs[n.txNext&mask].used {
			if n.txStalled || (!deadline.IsZero() && !time.Now().Before(deadline)) {
				n.txStalled = true
				n.txMu.Unlock()
				n.txDrops.Add(1)
				return false
			}
			if deadline.IsZero() {
				deadline = time.Now().Add(txFullTimeout)
			}
			// Let Run and other senders take the lock while we wait.
			n.txMu.Unlock()
			runtime.Gosched()
			n.txMu.Lock()
			n.reclaimTx()
		}
	}
	n.txStalled = false

	slot := n.txNext & mask
	buf := &n.txBufs[slot]
	offset := copy(buf.buf, prefix)
	for _, fragment := range fragments {
		offset += copy(buf.buf[offset:], fragment)
	}
	buf.used = true
	n.txSQ.PostTxDesc(buf.phys, uint16(size), slot)
	n.txNext++
	n.txInFlight++
	n.txPending = true
	n.txPackets.Add(1)
	n.txMu.Unlock()
	return true
}

// FlushTx rings the TX doorbell if frames were queued since the last one.
func (n *NIC) FlushTx() {
	n.txMu.Lock()
	n.flushTxLocked()
	n.txMu.Unlock()
}

func (n *NIC) flushTxLocked() {
	if n.txPending {
		n.txSQ.RingDoorbell()
		n.txPending = false
	}
}

// Counters is a snapshot of the NIC's cumulative packet counts.
type Counters struct {
	RxPackets   uint64 // buffers taken off the RX completion queue
	RxOversize  uint64 // of those, parts of packets larger than one buffer, dropped
	TxPackets   uint64 // frames posted to the TX ring
	TxCompleted uint64 // TX completions reaped
	TxDrops     uint64 // frames dropped on a full TX ring

	// Interrupt mode only.
	IRQWakes      uint64 // parks ended by an interrupt notification
	WatchdogWakes uint64 // parks ended by the watchdog timer
	WatchdogWork  uint64 // watchdog wakes that found completions waiting

	// Register writes.
	TxDoorbells uint64
	RxDoorbells uint64
	TxUnmasks   uint64
	RxUnmasks   uint64
}

// Counters returns the NIC's cumulative packet counts.
func (n *NIC) Counters() Counters {
	return Counters{
		RxPackets:   n.rxPackets.Load(),
		RxOversize:  n.rxOversize.Load(),
		TxPackets:   n.txPackets.Load(),
		TxCompleted: n.txCompleted.Load(),
		TxDrops:     n.txDrops.Load(),

		IRQWakes:      n.irqWakes.Load(),
		WatchdogWakes: n.watchdogWakes.Load(),
		WatchdogWork:  n.watchdogWork.Load(),

		TxDoorbells: n.txSQ.Doorbells.Load(),
		RxDoorbells: n.rxSQ.Doorbells.Load(),
		TxUnmasks:   n.txCQ.Unmasks.Load(),
		RxUnmasks:   n.rxCQ.Unmasks.Load(),
	}
}

// txCompletionPending reports whether the TX CQ holds an unreaped completion. Senders
// reap under txMu too, so the queue head is only stable with it held.
func (n *NIC) txCompletionPending() bool {
	n.txMu.Lock()
	defer n.txMu.Unlock()
	return n.txCQ.Pending()
}

// reclaimTx polls the TX CQ and marks completed slots free. The caller holds
// txMu. It returns the number of completions reaped.
//
// In polling mode it writes the TX CQ's interrupt-unmask register after
// reaping at least one completion. Early bring-up found the device stopped
// servicing TX without that write. With interrupts the write is left to Run,
// which unmasks both queues before it parks: an interrupt while the loop is
// awake only costs time.
func (n *NIC) reclaimTx() int {
	mask := n.txSQ.Depth - 1
	reaped := 0
	for {
		reqID, status, ok := n.txCQ.PollTxCompletion()
		if !ok {
			break
		}
		if n.txSQ.TracePackets || status != 0 {
			RingLog.Logf("ena.TX cdesc reaped: reqID=%d status=0x%x", reqID, status)
		}
		n.txBufs[reqID&mask].used = false
		reaped++
	}
	if reaped > 0 {
		n.txInFlight = max(n.txInFlight-reaped, 0)
		n.txCompleted.Add(uint64(reaped))
		if n.ioInterrupts == nil {
			unmaskIntrCQ(n.txCQ)
		}
	}
	return reaped
}

// SetRxHandler installs a synchronous receive callback. Each frame belongs to
// the callback and can be retained after it returns. Pass nil to disable it.
func (n *NIC) SetRxHandler(f func(frame []byte)) {
	if f == nil {
		n.SetBorrowedRxHandler(nil)
		return
	}
	n.SetBorrowedRxHandler(func(frame []byte) {
		owned := make([]byte, len(frame))
		copy(owned, frame)
		f(owned)
	})
}

// SetBorrowedRxHandler replaces the receive callback. Run lends the handler a
// read-only DMA frame until the callback returns, then reposts the buffer to
// ENA. The handler must copy any bytes it needs to retain. Pass nil to disable.
func (n *NIC) SetBorrowedRxHandler(f func(frame []byte)) {
	if f == nil {
		n.rxHandler.Store(nil)
		return
	}
	n.rxHandler.Store(&f)
}

// SetRxPollHandler installs f, which Run calls after every pass over the
// receive queue, whether or not the pass delivered frames. A handler that
// collects frames from the receive callback uses it to pass them on. While f
// returns true, meaning it still holds frames, Run keeps polling and does not
// park. Pass nil to remove it.
func (n *NIC) SetRxPollHandler(f func() (holding bool)) {
	if f == nil {
		n.rxPollHandler.Store(nil)
		return
	}
	n.rxPollHandler.Store(&f)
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
// opportunistically TX completions) until Stop is called. It resets a
// device that fails (see reset.go) and returns an error only when resetting
// does not bring the device back.
//
// RX completions are handled in batches of up to rxBudget. Buffers are
// reposted as they are consumed, but the RX doorbell is only written once
// depth/rxRefillDivider buffers are owed or the CQ is empty. In polling mode
// the RX interrupt-unmask register is written once per drained burst; with
// IOInterrupts it is only written before parking.
//
// Without NICConfig.IOInterrupts, Run never blocks: between polls it yields
// with runtime.Gosched. Its P is then never idle and never steals work from
// other Ps, so every other goroutine in the program must yield rather than
// busy-wait.
//
// With IOInterrupts, Run parks once the NIC has been quiet for
// parkAfterPolls polls. Before parking it unmasks both queues and looks once
// more for a completion that arrived while they were masked. It is woken by
// the interrupt notification, or by a watchdog timer as a safety net.
func (n *NIC) Run() error {
	refillThreshold := n.rxSQ.Depth / rxRefillDivider
	if refillThreshold == 0 {
		refillThreshold = 1
	}
	bufLen := uint16(len(n.rxBufs[0].buf))
	var owed uint16 // reposted descriptors the device hasn't been told about
	var idlePolls int

	check := time.NewTicker(checkInterval)
	defer check.Stop()

	var watchdog *time.Timer
	watchdogInterval := watchdogMin
	watchdogWoke := false
	if n.ioInterrupts != nil {
		watchdog = time.NewTimer(watchdogMax)
		defer watchdog.Stop()
	}

	for {
		select {
		case <-n.stop:
			return nil
		case <-check.C:
			n.check()
		default:
		}

		// Reading the device's event queue here keeps it from filling
		// up, whether Run is busy or woken by the watchdog.
		n.dev.PollEvents()

		if n.dev.resetReason.Load() != 0 {
			if err := n.recover(); err != nil {
				return err
			}
			// The receive ring is full again and the queues start
			// from zero.
			owed, idlePolls = 0, 0
			continue
		}

		if watchdogWoke {
			watchdogWoke = false
			if n.rxCQ.Pending() || n.txCompletionPending() {
				n.watchdogWork.Add(1)
			}
		}

		handler := n.rxHandler.Load()
		work := 0
		for work < rxBudget {
			reqID, length, whole, ok, err := n.rxCQ.PollRxCompletion()
			if err != nil || (ok && int(reqID) >= len(n.rxBufs)) {
				// The queue cannot be trusted from here on.
				log.Printf("ena.NIC: bad RX completion: request ID %d, err %v", reqID, err)
				n.dev.RequestReset(ResetInvalidRxReqID)
				break
			}
			if !ok {
				break
			}
			work++
			n.rxPackets.Add(1)

			buf := &n.rxBufs[reqID]
			if length > bufLen {
				log.Printf("ena.NIC: RX length %d > buf %d; truncating", length, bufLen)
				length = bufLen
			}
			if !whole {
				// A packet larger than one buffer. Every part
				// arrives with a flag missing, so dropping each
				// one drops the packet.
				n.rxOversize.Add(1)
			} else if handler != nil {
				(*handler)(buf.buf[:length:length])
			}

			n.rxSQ.PostRxDesc(buf.phys, bufLen, reqID)
			owed++
			if owed >= refillThreshold {
				n.rxSQ.RingDoorbell()
				owed = 0
			}
		}

		holding := false
		if poll := n.rxPollHandler.Load(); poll != nil {
			holding = (*poll)()
		}

		// Keep the TX ring from filling under send-heavy workloads.
		n.txMu.Lock()
		reaped := n.reclaimTx()
		n.txMu.Unlock()
		if work > 0 || reaped > 0 {
			watchdogInterval = watchdogMin
		}

		if work == rxBudget {
			// The CQ may hold more; go straight back to it.
			idlePolls = 0
			continue
		}

		// The RX CQ is empty: hand back every buffer we still owe.
		if owed > 0 {
			n.rxSQ.RingDoorbell()
			owed = 0
		}
		if work > 0 {
			if watchdog == nil {
				unmaskIntrCQ(n.rxCQ)
			}
			idlePolls = 0
			continue
		}
		if holding {
			// The poll handler is waiting for more frames to
			// arrive; stay awake for it.
			idlePolls = 0
			runtime.Gosched()
			continue
		}

		idlePolls++
		if watchdog == nil || idlePolls < parkAfterPolls {
			if reaped > 0 {
				idlePolls = 0
			} else if watchdog == nil && idlePolls%idleRearmPolls == 0 {
				unmaskIntrCQ(n.rxCQ)
				unmaskIntrCQ(n.txCQ)
			}
			runtime.Gosched()
			continue
		}

		// Park. The device masks a queue's interrupt when it fires, so
		// unmask both first, then look again: a completion posted while
		// a queue was masked raises no interrupt.
		idlePolls = 0
		unmaskIntrCQ(n.rxCQ)
		unmaskIntrCQ(n.txCQ)
		if n.rxCQ.Pending() || n.txCompletionPending() {
			continue
		}
		watchdog.Reset(watchdogInterval)
		select {
		case <-n.stop:
			return nil
		case <-n.ioInterrupts:
			n.irqWakes.Add(1)
		case <-check.C:
			n.check()
		case <-watchdog.C:
			n.watchdogWakes.Add(1)
			watchdogWoke = true
			if watchdogInterval < watchdogMax {
				watchdogInterval *= 2
			}
		}
	}
}
