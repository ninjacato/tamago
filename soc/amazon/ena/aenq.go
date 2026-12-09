package ena

import (
	"encoding/binary"
	"log"
	"sync/atomic"
	"time"
	"unsafe"
)

// The device reports link changes, keep-alives, warnings and errors through
// the asynchronous event notification queue (AENQ), a ring of 64-byte
// entries it writes and the driver reads. Each entry starts with
// struct ena_admin_aenq_common_desc:
//
//	0  u16 group
//	2  u16 syndrome
//	4  u8  flags (bit 0 = phase)
//	8  u64 timestamp
//
// followed by group-specific data at offset 16. An entry is new when its
// phase bit matches the phase the driver expects, which flips each time the
// ring wraps. After reading, the driver writes its head position to
// AENQ_HEAD_DB so the device can reuse the slots; with the ring full the
// device has nowhere to put further events.

// Event groups (enum ena_admin_aenq_group).
const (
	aenqLinkChange          = 0
	aenqFatalError          = 1
	aenqWarning             = 2
	aenqNotification        = 3
	aenqKeepAlive           = 4
	aenqRefreshCapabilities = 5
	aenqConfNotifications   = 6
	aenqDeviceRequestReset  = 7
	aenqGroups              = 8
)

var aenqGroupNames = [aenqGroups]string{
	"LINK_CHANGE", "FATAL_ERROR", "WARNING", "NOTIFICATION",
	"KEEP_ALIVE", "REFRESH_CAPABILITIES", "CONF_NOTIFICATIONS", "DEVICE_REQUEST_RESET",
}

// KeepAliveTimeout is how long the device may stay silent before it is
// considered hung. The device sends a keep-alive every second; Linux uses
// the same six seconds.
const KeepAliveTimeout = 6 * time.Second

// eventState is what PollEvents has learned, readable from any goroutine.
type eventState struct {
	counts        [aenqGroups]atomic.Uint64
	unknown       atomic.Uint64
	linkKnown     atomic.Bool
	linkUp        atomic.Bool
	lastKeepAlive atomic.Int64 // UnixNano; 0 before the first keep-alive
	rxDrops       atomic.Uint64
	txDrops       atomic.Uint64
	overdue       atomic.Bool // a missed keep-alive has been logged
}

// Events is a snapshot of what the device has reported through its event
// queue.
type Events struct {
	LinkChanges   uint64
	FatalErrors   uint64
	Warnings      uint64
	Notifications uint64
	KeepAlives    uint64
	ResetRequests uint64 // the device asked the driver to reset it
	Other         uint64 // any other group

	// LinkKnown is false until the device has sent a link event.
	LinkKnown bool
	LinkUp    bool

	// LastKeepAlive is when the last keep-alive arrived or, before the
	// first one, when the driver enabled the group, at boot or after a
	// reset. The device sends one every second. It is zero while the
	// group is not enabled.
	LastKeepAlive time.Time
	// RxDrops and TxDrops are the device's drop counts as of the last
	// keep-alive.
	RxDrops uint64
	TxDrops uint64

	// Resets counts the times the driver reset the device to recover
	// it, ResetFailures the attempts that failed.
	Resets        uint64
	ResetFailures uint64
}

// KeepAliveOverdue reports whether keep-alives are enabled and the last one
// is older than KeepAliveTimeout: the device, or the driver's polling of
// it, has stopped.
func (e Events) KeepAliveOverdue() bool {
	return !e.LastKeepAlive.IsZero() && time.Since(e.LastKeepAlive) > KeepAliveTimeout
}

// Events returns what the device has reported so far. It is safe to call
// from any goroutine.
func (d *Device) Events() Events {
	s := &d.events
	e := Events{
		LinkChanges:   s.counts[aenqLinkChange].Load(),
		FatalErrors:   s.counts[aenqFatalError].Load(),
		Warnings:      s.counts[aenqWarning].Load(),
		Notifications: s.counts[aenqNotification].Load(),
		KeepAlives:    s.counts[aenqKeepAlive].Load(),
		ResetRequests: s.counts[aenqDeviceRequestReset].Load(),
		Other: s.counts[aenqRefreshCapabilities].Load() +
			s.counts[aenqConfNotifications].Load() + s.unknown.Load(),
		LinkKnown: s.linkKnown.Load(),
		LinkUp:    s.linkUp.Load(),
		RxDrops:   s.rxDrops.Load(),
		TxDrops:   s.txDrops.Load(),

		Resets:        d.resets.Load(),
		ResetFailures: d.resetFailures.Load(),
	}
	if t := s.lastKeepAlive.Load(); t != 0 {
		e.LastKeepAlive = time.Unix(0, t)
	}
	return e
}

// PollEvents reads the events the device has queued, records them and hands
// the queue slots back. It returns the number of events read. With nothing
// queued it costs one memory read.
//
// It must not be called concurrently with itself; NIC.Run calls it on every
// pass. A fatal error or a reset request from the device makes it request a
// reset, which Run carries out (see reset.go).
func (d *Device) PollEvents() int {
	if d.aenqEntries == nil {
		return 0
	}
	const mask = AENQDepth - 1
	n := 0
	for {
		entry := d.aenqEntries[(d.aenqHead&mask)*AENQEntrySize:][:AENQEntrySize]
		// Read the word holding the phase bit through read32, so the
		// compiler cannot reuse a value loaded before the device
		// wrote the entry.
		if uint8(read32(uintptr(unsafe.Pointer(&entry[4]))))&1 != d.aenqPhase {
			break
		}
		d.handleEvent(binary.LittleEndian.Uint16(entry[0:2]), binary.LittleEndian.Uint16(entry[2:4]), entry[16:])
		d.aenqHead++
		if d.aenqHead&mask == 0 {
			d.aenqPhase ^= 1
		}
		n++
		if n == 2*AENQDepth {
			// The device is refilling the ring as fast as it is
			// read; let the caller get on with its other work.
			break
		}
	}
	if n > 0 {
		d.Write32(RegAENQHeadDB, d.aenqHead)
	}
	return n
}

func (d *Device) handleEvent(group, syndrome uint16, data []byte) {
	s := &d.events
	if group >= aenqGroups {
		s.unknown.Add(1)
		log.Printf("ena: event of unknown group %d, syndrome %d", group, syndrome)
		return
	}
	s.counts[group].Add(1)
	switch group {
	case aenqKeepAlive:
		s.lastKeepAlive.Store(time.Now().UnixNano())
		s.rxDrops.Store(binary.LittleEndian.Uint64(data[0:8]))
		s.txDrops.Store(binary.LittleEndian.Uint64(data[8:16]))
		if s.overdue.Swap(false) {
			log.Printf("ena: keep-alives from the device resumed")
		}
	case aenqLinkChange:
		// struct ena_admin_aenq_link_change_desc: bit 0 of the first
		// word is the link status.
		up := data[0]&1 != 0
		was, known := s.linkUp.Swap(up), s.linkKnown.Swap(true)
		if !known || was != up {
			log.Printf("ena: link is %s", map[bool]string{true: "up", false: "down"}[up])
		}
	case aenqFatalError, aenqDeviceRequestReset:
		log.Printf("ena: device reported %s, syndrome %d", aenqGroupNames[group], syndrome)
		d.RequestReset(ResetGeneric)
	default:
		RingLog.Logf("ena: event %s, syndrome %d", aenqGroupNames[group], syndrome)
	}
}
