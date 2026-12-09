package ena

import (
	"fmt"
	"log"
	"time"
)

// Device recovery.
//
// A device that reports a fatal error, asks for a reset, stops sending
// keep-alives, stops answering admin commands or stops completing transmits
// is reset in place, as the Linux driver does. NIC.Run performs the reset
// between two passes: it resets the device, sets the admin queue and the
// configured features up again, and creates the I/O queues again on the
// memory they already have. The NIC, its buffers and its handlers stay, so
// whatever sits on top of it sees a pause with lost frames and nothing else.
//
// A reset counts as confirmed once the device sends a keep-alive after it.
// Run gives up, and returns an error, when resetAttempts resets in a row
// fail or go unconfirmed; the caller is then expected to restart the
// machine.

const (
	// resetAttempts is how many resets in a row may fail, or succeed
	// without the device coming back to life, before Run gives up.
	resetAttempts = 3
	// resetRetryDelay is the pause between failed attempts.
	resetRetryDelay = time.Second
	// checkInterval is how often Run looks for a hung device.
	checkInterval = time.Second
	// txCompletionTimeout is how long posted frames may go without a
	// single completion. Linux uses five seconds per frame.
	txCompletionTimeout = 5 * time.Second
)

var resetReasonNames = map[uint32]string{
	ResetNormal:           "normal",
	ResetKeepAliveTimeout: "no keep-alive",
	ResetAdminTimeout:     "admin command timeout",
	ResetMissedTxComp:     "transmits not completed",
	ResetInvalidRxReqID:   "invalid receive completion",
	ResetInvalidTxReqID:   "invalid transmit completion",
	ResetInitErr:          "initialization error",
	ResetUserTrigger:      "requested by the program",
	ResetGeneric:          "reported by the device",
}

// RequestReset asks for the device to be reset, with one of the Reset*
// reasons. NIC.Run carries it out on its next pass, within about a tenth of
// a second when it is parked. A request made while another is pending is
// dropped. It is safe to call from any goroutine.
func (d *Device) RequestReset(reason uint32) {
	if d.resetReason.CompareAndSwap(0, reason+1) {
		log.Printf("ena: device reset requested: %s", resetReasonNames[reason])
	}
}

// reinit resets the device and brings it back to where bootstrap left it:
// admin queue up, host attributes, event groups and MTU configured, no I/O
// queues.
func (d *Device) reinit(reason uint32) error {
	// A reset is done through the readless register path, as at boot,
	// even when the program has since switched to direct reads.
	if direct := !d.readless.Load() && d.readlessBuf != nil; direct {
		if err := d.ReadlessInit(); err != nil {
			return err
		}
		defer d.DisableReadless()
	}

	// An admin command in flight holds the lock until it times out.
	d.adminMu.Lock()
	err := d.Reset(reason)
	if err == nil {
		err = d.AdminInit()
	}
	d.adminMu.Unlock()
	if err != nil {
		return err
	}

	if d.hostAttr {
		if err := d.SetHostAttrConfig(); err != nil {
			return err
		}
	}
	if d.aenqSet {
		if err := d.SetAENQConfig(d.aenqGroups); err != nil {
			return err
		}
	}
	if d.mtu != 0 {
		if err := d.SetMTU(d.mtu); err != nil {
			return err
		}
	}
	return nil
}

// RequestReset asks Run to reset the device and set the queues up again,
// as it does on its own when the device fails. Frames in the device's
// queues are lost.
func (n *NIC) RequestReset() {
	n.dev.RequestReset(ResetUserTrigger)
}

// reset resets the device and creates the queues again. Senders wait on
// txMu for the duration.
func (n *NIC) reset(reason uint32) error {
	n.txMu.Lock()
	defer n.txMu.Unlock()

	if err := n.dev.reinit(reason); err != nil {
		return err
	}
	if err := n.setupQueues(); err != nil {
		return err
	}
	// The frames in the old transmit ring are gone.
	for i := range n.txBufs {
		n.txBufs[i].used = false
	}
	n.txInFlight = 0
	n.txPending = false
	n.txStalled = false
	return nil
}

// recover carries out a pending reset request. It returns an error when
// the device cannot be brought back.
func (n *NIC) recover() error {
	d := n.dev
	reason := d.resetReason.Load() - 1
	if n.unconfirmed >= resetAttempts {
		return fmt.Errorf("device failed again (%s) after %d resets without a keep-alive",
			resetReasonNames[reason], n.unconfirmed)
	}
	for attempt := 1; ; attempt++ {
		// Requests made from here on are about the device as it is
		// after this attempt.
		d.resetReason.Store(0)
		start := time.Now()
		err := n.reset(reason)
		if err == nil {
			d.resets.Add(1)
			n.unconfirmed++
			n.keepAlivesAtReset = d.events.counts[aenqKeepAlive].Load()
			n.txStuckFor = 0
			log.Printf("ena: device reset done in %v (%s)", time.Since(start).Round(time.Millisecond), resetReasonNames[reason])
			return nil
		}
		d.resetFailures.Add(1)
		log.Printf("ena: device reset attempt %d of %d failed: %v", attempt, resetAttempts, err)
		if attempt == resetAttempts {
			return fmt.Errorf("device reset failed %d times (%s): %w", attempt, resetReasonNames[reason], err)
		}
		select {
		case <-n.stop:
			return nil
		case <-time.After(resetRetryDelay):
		}
	}
}

// check runs every checkInterval from Run and requests a reset when the
// device looks hung.
func (n *NIC) check() {
	d := n.dev

	// Keep-alives. One that arrived after the last reset confirms it.
	if d.aenqGroups&AENQGroupKeepAlive == 0 ||
		d.events.counts[aenqKeepAlive].Load() != n.keepAlivesAtReset {
		n.unconfirmed = 0
	}
	if d.Events().KeepAliveOverdue() && !d.events.overdue.Swap(true) {
		log.Printf("ena: no keep-alive from the device for %v", KeepAliveTimeout)
		d.RequestReset(ResetKeepAliveTimeout)
	}

	// Transmits. Frames are in the ring and not one has completed since
	// the previous checks.
	n.txMu.Lock()
	n.flushTxLocked()
	inFlight := n.txInFlight
	n.txMu.Unlock()
	completed := n.txCompleted.Load()
	if inFlight == 0 || completed != n.txCompletedAtCheck {
		n.txStuckFor = 0
	} else if n.txStuckFor += checkInterval; n.txStuckFor >= txCompletionTimeout {
		n.txStuckFor = 0
		log.Printf("ena: %d transmits without a completion for %v", inFlight, txCompletionTimeout)
		d.RequestReset(ResetMissedTxComp)
	}
	n.txCompletedAtCheck = completed
}
