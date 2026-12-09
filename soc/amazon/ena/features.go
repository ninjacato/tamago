// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ena

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"time"

	"github.com/usbarmory/tamago/dma"
)

// DeviceAttrs is struct ena_admin_device_attr_feature_desc (40 B).
type DeviceAttrs struct {
	ImplID            uint32
	DeviceVersion     uint32
	SupportedFeatures uint32
	Capabilities      uint32
	PhysAddrWidth     uint32
	VirtAddrWidth     uint32
	MAC               [6]byte
	MaxMTU            uint32
}

// GetDeviceAttrs issues GET_FEATURE(DEVICE_ATTRIBUTES, version=0).
//
// Request layout (struct ena_admin_get_feat_cmd, 64 B):
//
//	 0  aq_common_desc (4 B): u16 command_id, u8 opcode, u8 flags(phase)
//	 4  control_buffer (12 B): length, mem_addr_low, mem_addr_high
//	16  feat_common (4 B): u8 flags, u8 feature_id, u8 feature_version, u8 reserved
//	20  raw[11] (44 B)
func (d *Device) GetDeviceAttrs() (*DeviceAttrs, error) {
	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpGetFeature
	// cmd[16] = flags = 0 (select=current value)
	cmd[17] = FeatDeviceAttrs
	// cmd[18] = feature_version = 0

	resp, status, err := d.AdminCmd(cmd)
	if err != nil {
		return nil, err
	}
	if status != AdminStatusSuccess {
		return nil, fmt.Errorf("status=%d (%s)", status, adminStatusName(status))
	}
	if len(resp) < 36 {
		return nil, fmt.Errorf("response too short: %d", len(resp))
	}
	a := &DeviceAttrs{
		ImplID:            binary.LittleEndian.Uint32(resp[0:4]),
		DeviceVersion:     binary.LittleEndian.Uint32(resp[4:8]),
		SupportedFeatures: binary.LittleEndian.Uint32(resp[8:12]),
		Capabilities:      binary.LittleEndian.Uint32(resp[12:16]),
		PhysAddrWidth:     binary.LittleEndian.Uint32(resp[16:20]),
		VirtAddrWidth:     binary.LittleEndian.Uint32(resp[20:24]),
	}
	copy(a.MAC[:], resp[24:30])
	a.MaxMTU = binary.LittleEndian.Uint32(resp[32:36])
	return a, nil
}

// MaxQueuesExt is struct ena_admin_queue_ext_feature_fields, which is
// the body of MAX_QUEUES_EXT's response.
type MaxQueuesExt struct {
	MaxTxSQNum          uint32
	MaxTxCQNum          uint32
	MaxRxSQNum          uint32
	MaxRxCQNum          uint32
	MaxTxSQDepth        uint32
	MaxTxCQDepth        uint32
	MaxRxSQDepth        uint32
	MaxRxCQDepth        uint32
	MaxTxHeaderSize     uint32
	MaxPerPacketTxDescs uint16
	MaxPerPacketRxDescs uint16
}

// GetMaxQueuesExt issues GET_FEATURE(MAX_QUEUES_EXT, version=1).
// Returns max counts/depths for TX + RX queues the device will allow.
func (d *Device) GetMaxQueuesExt() (*MaxQueuesExt, error) {
	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpGetFeature
	// cmd[16] = flags = 0 (select=current)
	cmd[17] = FeatMaxQueuesExt
	cmd[18] = 1 // feature_version=1

	resp, status, err := d.AdminCmd(cmd)
	if err != nil {
		return nil, err
	}
	if status != AdminStatusSuccess {
		return nil, fmt.Errorf("status=%d (%s)", status, adminStatusName(status))
	}

	// struct ena_admin_queue_ext_feature_desc (44 B):
	//  0  u8  version
	//  1  u8[3] reserved
	//  4  u32 max_tx_sq_num
	//  8  u32 max_tx_cq_num
	// 12  u32 max_rx_sq_num
	// 16  u32 max_rx_cq_num
	// 20  u32 max_tx_sq_depth
	// 24  u32 max_tx_cq_depth
	// 28  u32 max_rx_sq_depth
	// 32  u32 max_rx_cq_depth
	// 36  u32 max_tx_header_size
	// 40  u16 max_per_packet_tx_descs
	// 42  u16 max_per_packet_rx_descs
	if len(resp) < 44 {
		return nil, fmt.Errorf("short response %d", len(resp))
	}
	m := &MaxQueuesExt{
		MaxTxSQNum:          binary.LittleEndian.Uint32(resp[4:8]),
		MaxTxCQNum:          binary.LittleEndian.Uint32(resp[8:12]),
		MaxRxSQNum:          binary.LittleEndian.Uint32(resp[12:16]),
		MaxRxCQNum:          binary.LittleEndian.Uint32(resp[16:20]),
		MaxTxSQDepth:        binary.LittleEndian.Uint32(resp[20:24]),
		MaxTxCQDepth:        binary.LittleEndian.Uint32(resp[24:28]),
		MaxRxSQDepth:        binary.LittleEndian.Uint32(resp[28:32]),
		MaxRxCQDepth:        binary.LittleEndian.Uint32(resp[32:36]),
		MaxTxHeaderSize:     binary.LittleEndian.Uint32(resp[36:40]),
		MaxPerPacketTxDescs: binary.LittleEndian.Uint16(resp[40:42]),
		MaxPerPacketRxDescs: binary.LittleEndian.Uint16(resp[42:44]),
	}
	return m, nil
}

// SetAENQConfig issues SET_FEATURE(AENQ_CONFIG) with the given enabled
// groups bitmap. This must be called before CREATE_CQ; without it,
// the device rejects CREATE_CQ with UNKNOWN_ERROR (status=6), even
// though AENQ itself is set up by AdminInit.
//
// Request body (struct ena_admin_feature_aenq_desc at offset 20):
//
//	0  u32 supported_groups  (MBZ on SET)
//	4  u32 enabled_groups
func (d *Device) SetAENQConfig(enabledGroups uint32) error {
	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpSetFeature
	cmd[17] = FeatAENQConfig
	binary.LittleEndian.PutUint32(cmd[24:28], enabledGroups)

	_, status, ext, err := d.AdminCmdExt(cmd)
	if err != nil {
		return err
	}
	if status != AdminStatusSuccess {
		return fmt.Errorf("SET_FEATURE(AENQ_CONFIG) status=%d (%s) ext=0x%x",
			status, adminStatusName(status), ext)
	}
	// Writing the head doorbell with every slot free starts the queue.
	// Linux does this after the groups are configured
	// (ena_com_admin_aenq_enable); written before, during admin setup,
	// the device never produced an event.
	if d.aenqEntries != nil && d.aenqHead == AENQDepth {
		d.Write32(RegAENQHeadDB, AENQDepth)
	}
	d.aenqSet, d.aenqGroups = true, enabledGroups
	if enabledGroups&AENQGroupKeepAlive != 0 {
		// The first keep-alive is due within a second of now.
		d.events.lastKeepAlive.Store(time.Now().UnixNano())
		d.events.overdue.Store(false)
	}
	return nil
}

// ConfigureLLQ queries the device's Low-Latency-Queue capability
// via GET_FEATURE(LLQ=4, version=1), then echoes back a reasonable
// SET_FEATURE(LLQ=4).
//
// Even though we use HOST placement (not LLQ/DEV), the device
// expects this negotiation, and the TX engine may gate on it having
// completed.
func (d *Device) ConfigureLLQ() error {
	// First do the GET to wake up the feature. We throw away the
	// result; what matters is the admin-queue dance.
	getCmd := make([]byte, SQEntrySize)
	getCmd[2] = OpGetFeature
	getCmd[17] = 4    // FeatLLQ
	getCmd[18] = 0x01 // feature_version = 1
	_, status, _, err := d.AdminCmdExt(getCmd)
	if err != nil {
		return fmt.Errorf("GetFeature(LLQ): %w", err)
	}
	if status != AdminStatusSuccess {
		return fmt.Errorf("GetFeature(LLQ) status=%d (%s)", status, adminStatusName(status))
	}

	// Now SET with known-good values.
	setCmd := make([]byte, SQEntrySize)
	setCmd[2] = OpSetFeature
	setCmd[17] = 4 // FeatLLQ
	binary.LittleEndian.PutUint32(setCmd[20:24], 0x00000000)
	binary.LittleEndian.PutUint32(setCmd[24:28], 0x00010000)
	binary.LittleEndian.PutUint32(setCmd[28:32], 0x00010000)
	binary.LittleEndian.PutUint32(setCmd[32:36], 0x00020000)
	binary.LittleEndian.PutUint32(setCmd[36:40], 0x00020000)
	binary.LittleEndian.PutUint32(setCmd[40:44], 0x00000000)
	binary.LittleEndian.PutUint32(setCmd[44:48], 0x00000003)

	_, status, ext, err := d.AdminCmdExt(setCmd)
	if err != nil {
		return fmt.Errorf("SetFeature(LLQ): %w", err)
	}
	if status != AdminStatusSuccess {
		return fmt.Errorf("SetFeature(LLQ) status=%d (%s) ext=0x%x",
			status, adminStatusName(status), ext)
	}
	return nil
}

// InterruptDelayResolution issues GET_FEATURE(INTERRUPT_MODERATION=20) and
// returns the unit, in microseconds, of the delay fields in the
// interrupt-unmask register. A device without interrupt moderation
// returns an error.
func (d *Device) InterruptDelayResolution() (uint16, error) {
	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpGetFeature
	cmd[17] = 20 // FeatInterruptMod
	resp, status, err := d.AdminCmd(cmd)
	if err != nil {
		return 0, fmt.Errorf("GetFeature(INTERRUPT_MODERATION): %w", err)
	}
	if status != AdminStatusSuccess {
		return 0, fmt.Errorf("GetFeature(INTERRUPT_MODERATION) status=%d (%s)",
			status, adminStatusName(status))
	}
	if len(resp) < 2 {
		return 0, fmt.Errorf("GetFeature(INTERRUPT_MODERATION): response too short: %d", len(resp))
	}
	return binary.LittleEndian.Uint16(resp[0:2]), nil
}

// ConfigureRSSHashFunction issues GET_FEATURE then SET_FEATURE for
// RSS_HASH_FUNCTION (feat=10) with an indirect control buffer holding
// the hash key (initially zero).
//
// Uses a 48-byte control buffer, hash function=2 (Toeplitz),
// inline_index=0xffffffff (use-default-key sentinel).
func (d *Device) ConfigureRSSHashFunction() error {
	// Allocate a 48-byte control buffer for the hash function/key.
	const cbLen = 48
	addr, cbuf := dma.Reserve(cbLen, 64)
	if addr == 0 {
		return fmt.Errorf("dma.Reserve hash key")
	}
	for i := range cbuf {
		cbuf[i] = 0
	}

	// Flush the zero'd control buffer to DRAM before handing its
	// phys addr to the device.

	// GET first.
	getCmd := make([]byte, SQEntrySize)
	getCmd[2] = OpGetFeature
	getCmd[3] = 0x04 // CTRL_DATA_INDIRECT
	binary.LittleEndian.PutUint32(getCmd[4:8], cbLen)
	binary.LittleEndian.PutUint32(getCmd[8:12], uint32(addr))
	binary.LittleEndian.PutUint16(getCmd[12:14], uint16(uint64(addr)>>32))
	getCmd[17] = 10 // FeatRSSHashFn
	if _, s, ext, err := d.AdminCmdExt(getCmd); err != nil {
		return fmt.Errorf("GetFeature(RSS_HASH_FUNCTION): %w", err)
	} else if s != AdminStatusSuccess {
		return fmt.Errorf("GetFeature(RSS_HASH_FUNCTION) status=%d ext=0x%x", s, ext)
	}

	// SET with known-good values.
	setCmd := make([]byte, SQEntrySize)
	setCmd[2] = OpSetFeature
	setCmd[3] = 0x04
	binary.LittleEndian.PutUint32(setCmd[4:8], cbLen)
	binary.LittleEndian.PutUint32(setCmd[8:12], uint32(addr))
	binary.LittleEndian.PutUint16(setCmd[12:14], uint16(uint64(addr)>>32))
	setCmd[17] = 10                                          // FeatRSSHashFn
	binary.LittleEndian.PutUint32(setCmd[24:28], 2)          // hash_function = TOEPLITZ
	binary.LittleEndian.PutUint32(setCmd[28:32], 0xffffffff) // inline_index = use default key
	if _, s, ext, err := d.AdminCmdExt(setCmd); err != nil {
		return fmt.Errorf("SetFeature(RSS_HASH_FUNCTION): %w", err)
	} else if s != AdminStatusSuccess {
		return fmt.Errorf("SetFeature(RSS_HASH_FUNCTION) status=%d ext=0x%x", s, ext)
	}
	return nil
}

// GetCustomerMetrics issues GET_STATS(type=CUSTOMER_METRICS=4) —
// We issue it purely for side-effects — don't parse the result.
func (d *Device) GetCustomerMetrics() error {
	cmd := make([]byte, SQEntrySize)
	cmd[2] = 11 // OpGetStats
	cmd[16] = 4 // type = CUSTOMER_METRICS
	cmd[17] = 0 // scope
	binary.LittleEndian.PutUint16(cmd[22:24], 0x003f)
	binary.LittleEndian.PutUint32(cmd[24:28], 0x3f)
	_, status, ext, err := d.AdminCmdExt(cmd)
	if err != nil {
		return fmt.Errorf("GetCustomerMetrics admin: %w", err)
	}
	if status != AdminStatusSuccess {
		return fmt.Errorf("GetCustomerMetrics status=%d (%s) ext=0x%x",
			status, adminStatusName(status), ext)
	}
	return nil
}

// getStats issues GET_STATS and returns the response union (struct
// ena_admin_acq_get_stats_resp without its common descriptor). Like Linux's
// ena_get_dev_stats it sets only the type and leaves scope, queue and
// device id zero.
func (d *Device) getStats(statsType uint8) ([]byte, error) {
	cmd := make([]byte, SQEntrySize)
	cmd[2] = 11 // ENA_ADMIN_GET_STATS
	cmd[16] = statsType
	resp, status, ext, err := d.AdminCmdExt(cmd)
	if err != nil {
		return nil, fmt.Errorf("GET_STATS(type=%d): %w", statsType, err)
	}
	if status != AdminStatusSuccess {
		return nil, fmt.Errorf("GET_STATS(type=%d) status=%d (%s) ext=0x%x",
			statsType, status, adminStatusName(status), ext)
	}
	return resp, nil
}

// BasicStats holds the device's own traffic counters for this interface
// (struct ena_admin_basic_stats).
type BasicStats struct {
	TxBytes, TxPackets uint64
	RxBytes, RxPackets uint64
	RxDrops, TxDrops   uint64
}

// GetBasicStats issues GET_STATS(type=BASIC). RxDrops
// counts frames the device discarded because no receive buffer was posted.
func (d *Device) GetBasicStats() (BasicStats, error) {
	resp, err := d.getStats(0)
	if err != nil {
		return BasicStats{}, err
	}
	if len(resp) < 48 {
		return BasicStats{}, fmt.Errorf("GET_STATS short resp: %d bytes", len(resp))
	}
	get := func(off int) uint64 { return binary.LittleEndian.Uint64(resp[off:]) }
	return BasicStats{
		TxBytes: get(0), TxPackets: get(8),
		RxBytes: get(16), RxPackets: get(24),
		RxDrops: get(32), TxDrops: get(40),
	}, nil
}

// ENIStats holds the EC2 allowance counters (struct ena_admin_eni_stats):
// packets queued or dropped because the instance exceeded a network limit
// of its type. Linux shows them in ethtool -S.
type ENIStats struct {
	BwInAllowanceExceeded      uint64
	BwOutAllowanceExceeded     uint64
	PpsAllowanceExceeded       uint64
	ConntrackAllowanceExceeded uint64
	LinklocalAllowanceExceeded uint64
}

// GetENIStats issues GET_STATS(type=ENI). Devices without the ENI_STATS
// capability reject the command.
func (d *Device) GetENIStats() (ENIStats, error) {
	resp, err := d.getStats(2)
	if err != nil {
		return ENIStats{}, err
	}
	if len(resp) < 40 {
		return ENIStats{}, fmt.Errorf("GET_STATS short resp: %d bytes", len(resp))
	}
	get := func(off int) uint64 { return binary.LittleEndian.Uint64(resp[off:]) }
	return ENIStats{get(0), get(8), get(16), get(24), get(32)}, nil
}

// SetMTU issues SET_FEATURE(ENA_ADMIN_MTU=14). The device requires
// this before the first TX; without it, the device won't service
// transmit descriptors.
//
// Request layout: ena_admin_set_feature_mtu_desc has just one u32
// (mtu, "excludes L2") at the start of the feature-specific area,
// which for SET_FEATURE lives at cmd[20:24] in our layout.
func (d *Device) SetMTU(mtu uint32) error {
	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpSetFeature
	cmd[17] = FeatMTU
	binary.LittleEndian.PutUint32(cmd[20:24], mtu)

	_, status, ext, err := d.AdminCmdExt(cmd)
	if err != nil {
		return err
	}
	if status != AdminStatusSuccess {
		return fmt.Errorf("SET_FEATURE(MTU=%d) status=%d (%s) ext=0x%x",
			mtu, status, adminStatusName(status), ext)
	}
	d.mtu = mtu
	return nil
}

// AENQ group bits (enum ena_admin_aenq_group).
const (
	AENQGroupLinkChange   = 1 << 0
	AENQGroupFatalError   = 1 << 1
	AENQGroupWarning      = 1 << 2
	AENQGroupNotification = 1 << 3
	AENQGroupKeepAlive    = 1 << 4
	AENQGroupConfNotif    = 1 << 6

	// Subscribe to all supported AENQ groups. The device may gate
	// IO-queue servicing on certain AENQ states being delivered;
	// subscribing to the full set avoids silent wedges.
	//
	// 0xdf = LINK_CHANGE | FATAL_ERROR | WARNING | NOTIFICATION |
	//        KEEP_ALIVE | CONF_NOTIFICATIONS | (bit 7)
	AENQGroupsDefault = 0xdf
)

// GetAENQConfig issues GET_FEATURE(AENQ_CONFIG) and returns
// (supported_groups, enabled_groups).
func (d *Device) GetAENQConfig() (supported, enabled uint32, err error) {
	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpGetFeature
	cmd[17] = FeatAENQConfig

	resp, status, err := d.AdminCmd(cmd)
	if err != nil {
		return 0, 0, err
	}
	if status != AdminStatusSuccess {
		return 0, 0, fmt.Errorf("GET_FEATURE(AENQ_CONFIG) status=%d (%s)",
			status, adminStatusName(status))
	}
	if len(resp) < 8 {
		return 0, 0, fmt.Errorf("short response %d", len(resp))
	}
	supported = binary.LittleEndian.Uint32(resp[0:4])
	enabled = binary.LittleEndian.Uint32(resp[4:8])
	return
}

// SetHostAttrConfig issues SET_FEATURE(HOST_ATTR_CONFIG), handing the
// device DMA pointers to a 4 KiB host-info page (see allocHostInfo) and a
// debug area. Call it right after AdminInit, before GetDeviceAttrs: the
// device answers later commands according to what the page says, and
// CREATE_CQ fails with UNKNOWN_ERROR if this hasn't run.
//
// Request body (struct ena_admin_set_feature_host_attr_desc at offset 20):
//
//	 0  os_info_ba      (8 B mem_addr: u32 lo, u16 hi, u16 resv)
//	 8  debug_ba        (8 B mem_addr)
//	16  u32 debug_area_size
func (d *Device) SetHostAttrConfig() error {
	if d.hostInfoAddr == 0 {
		infoAddr, _, err := d.allocHostInfo()
		if err != nil {
			return err
		}
		// Allocate a small debug area. The device rejects this command
		// with ILLEGAL_PARAMETER when debug_ba is 0, even if
		// debug_area_size is also 0 — so give it a real page.
		dbgAddr, dbgBuf := dma.Reserve(4096, 4096)
		if dbgAddr == 0 {
			return fmt.Errorf("dma.Reserve debug area")
		}
		zero(dbgBuf)
		d.hostInfoAddr, d.debugAddr = infoAddr, uint64(dbgAddr)
	}
	// The same pages are handed over again after a reset.
	infoAddr, dbgAddr := d.hostInfoAddr, d.debugAddr
	const dbgSize = 4096

	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpSetFeature
	cmd[17] = FeatHostAttr
	// os_info_ba at offset 20: lo[4]=phys32, hi[2]=phys48>>32, resv[2]=0
	binary.LittleEndian.PutUint32(cmd[20:24], uint32(infoAddr))
	binary.LittleEndian.PutUint16(cmd[24:26], uint16(infoAddr>>32))
	// debug_ba at offset 28
	binary.LittleEndian.PutUint32(cmd[28:32], uint32(dbgAddr))
	binary.LittleEndian.PutUint16(cmd[32:34], uint16(uint64(dbgAddr)>>32))
	// debug_area_size at offset 36
	binary.LittleEndian.PutUint32(cmd[36:40], dbgSize)

	// Flush both DMA buffers we wrote (host info + debug area) so
	// the device's DMA read sees current bytes.

	_, status, ext, err := d.AdminCmdExt(cmd)
	if err != nil {
		return err
	}
	if status != AdminStatusSuccess {
		return fmt.Errorf("SET_FEATURE(HOST_ATTR_CONFIG) status=%d (%s) ext=0x%x cmd[0:40]=%x",
			status, adminStatusName(status), ext, cmd[:40])
	}
	d.hostAttr = true
	return nil
}

// GetRSSIndirectionSize issues GET_FEATURE(RSS_INDIRECTION_TABLE_CONFIG)
// and returns the (min, max) log2 sizes the device accepts. Passing
// log_size to SetRSSIndirectionTable outside [min, max] is rejected.
//
// Response body (struct ena_admin_feature_rss_ind_table at offset 0):
//
//	0  u16 min_size   (log2; actual entries = 1<<min_size)
//	2  u16 max_size
//	4  u16 size       (current; 0 if never set)
//	6  u8  flags
//	8  u32 inline_index
func (d *Device) GetRSSIndirectionSize() (minLog, maxLog, curLog uint16, err error) {
	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpGetFeature
	cmd[17] = FeatRSSIndirect

	resp, status, err := d.AdminCmd(cmd)
	if err != nil {
		return 0, 0, 0, err
	}
	if status != AdminStatusSuccess {
		return 0, 0, 0, fmt.Errorf("GET_FEATURE(RSS_INDIRECT) status=%d (%s)",
			status, adminStatusName(status))
	}
	if len(resp) < 6 {
		return 0, 0, 0, fmt.Errorf("short response %d", len(resp))
	}
	minLog = binary.LittleEndian.Uint16(resp[0:2])
	maxLog = binary.LittleEndian.Uint16(resp[2:4])
	curLog = binary.LittleEndian.Uint16(resp[4:6])
	return
}

// SetRSSIndirectionTable writes a RSS indirection table where every
// entry maps to cqIdx, and with 1<<logSize total entries. Single-queue
// callers want this: without it, the NIC hashes unicast receive traffic
// across all RSS slots in the default table, and any hash bucket that
// points to a CQ we never created is silently dropped. Matches
// ena_com_indirect_table_set in the ena-com reference implementation.
//
// The table lives in host DMA; the admin command carries the control
// buffer via flags=CTRL_DATA_INDIRECT (bit 2 = 0x04) and the
// control_buffer descriptor at offsets 4..15.
//
// Command layout (struct ena_admin_set_feat_cmd, 64 B):
//
//	 0  aq_common_desc (4 B): u16 command_id, u8 opcode, u8 flags
//	 4  control_buffer (12 B): u32 length, u32 addr_lo, u16 addr_hi, u16 resv
//	16  feat_common (4 B): u8 flags, u8 feature_id, u8 feature_version, u8 resv
//	20  ena_admin_feature_rss_ind_table (16 B):
//	    u16 size (= logSize); u8 flags; u8 resv; u32 inline_index (= 0xffffffff);
//	    u16 inline_entry.cq_idx; u16 inline_entry.resv
func (d *Device) SetRSSIndirectionTable(logSize uint16, cqIdx uint16) error {
	entries := 1 << logSize
	const entryBytes = 4 // sizeof(struct ena_admin_rss_ind_table_entry): u16 cq_idx + u16 resv
	tblBytes := entries * entryBytes

	addr, buf := dma.Reserve(tblBytes, 64)
	if addr == 0 {
		return fmt.Errorf("dma.Reserve rss indir %d B", tblBytes)
	}
	defer dma.Release(addr)
	zero(buf)
	for i := 0; i < entries; i++ {
		binary.LittleEndian.PutUint16(buf[i*entryBytes:], cqIdx)
	}

	cmd := make([]byte, SQEntrySize)
	cmd[2] = OpSetFeature
	// aq_common_desc.flags bit 2 = ctrl_data_indirect. The ENA
	// protocol uses this for a flat table rather than a page-list.
	cmd[3] = 0x04
	// control_buffer.length
	binary.LittleEndian.PutUint32(cmd[4:8], uint32(tblBytes))
	// control_buffer.address (u32 lo + u16 hi + u16 resv)
	binary.LittleEndian.PutUint32(cmd[8:12], uint32(addr))
	binary.LittleEndian.PutUint16(cmd[12:14], uint16(uint64(addr)>>32))
	// feat_common: feature_id at offset 17, version at offset 18.
	// version=1 is required for the extended table format.
	cmd[17] = FeatRSSIndirect
	cmd[18] = 0x01
	// ena_admin_feature_rss_ind_table at offset 20:
	//    0 u16 min_size (ignored on SET)
	//    2 u16 max_size (ignored on SET)
	//    4 u16 size = logSize
	//    6 u8  flags = 0
	//    7 u8  reserved
	//    8 u32 inline_index = 0xffffffff (not using inline-entry update)
	//   12 u16 inline_entry.cq_idx (ignored when inline_index=-1)
	//   14 u16 inline_entry.reserved
	binary.LittleEndian.PutUint16(cmd[24:26], logSize)
	binary.LittleEndian.PutUint32(cmd[28:32], 0xffffffff)

	// Flush the indirection-table bytes we just wrote out to DRAM
	// so the device's DMA read sees our values, not stale cache.

	_, status, ext, err := d.AdminCmdExt(cmd)
	if err != nil {
		return err
	}
	if status != AdminStatusSuccess {
		return fmt.Errorf("SET_FEATURE(RSS_INDIRECT) status=%d (%s) ext=0x%x",
			status, adminStatusName(status), ext)
	}
	return nil
}

// What the driver tells the device about itself in the host information
// page. The device adapts to it: it reports a different set of supported
// features depending on the OS type, driver version and driver features,
// and the devices of 6th-generation instance types (seen on c6a) refuse
// CREATE_CQ with UNKNOWN_ERROR while the driver version is zero.
//
// The driver follows the Linux driver's use of the device, so it reports
// Linux's OS type and the version of the Linux driver it was written
// against.
const (
	hostOSTypeLinux = 1 // ENA_ADMIN_OS_LINUX
	// major | minor<<8 | sub-minor<<16 (Linux driver 2.17.4).
	hostDriverVersion = 2 | 17<<8 | 4<<16
	// Optional driver features (driver_supported_features). None are
	// reported. With ENA_ADMIN_HOST_INFO_INTERRUPT_MODERATION (bit 2)
	// the c6a device adds interrupt moderation to its feature list;
	// the moderation delays are off by default, so it is left out.
	hostDriverFeatures = 0
)

// allocHostInfo reserves a 4 KiB physically-contiguous page and fills
// struct ena_admin_host_info (ena_admin_defs.h):
//
//	  0  u32 os_type
//	  4  u8[128] os_dist_str
//	132  u32 os_dist
//	136  u8[32] kernel_ver_str
//	168  u32 kernel_ver
//	172  u32 driver_version
//	176  u32 supported_network_features[2]
//	184  u16 ena_spec_version      (major<<8 | minor)
//	186  u16 bdf                   (bus<<8 | device<<3 | function)
//	188  u16 num_cpus
//	192  u32 driver_supported_features
func (d *Device) allocHostInfo() (uint64, []byte, error) {
	addr, buf := dma.Reserve(4096, 4096)
	if addr == 0 {
		return 0, nil, fmt.Errorf("dma.Reserve host_info")
	}
	zero(buf)
	binary.LittleEndian.PutUint32(buf[0:4], hostOSTypeLinux)
	copy(buf[4:131], "TamaGo")
	copy(buf[136:167], runtime.Version())
	binary.LittleEndian.PutUint32(buf[172:176], hostDriverVersion)
	binary.LittleEndian.PutUint16(buf[184:186], (2<<8)|0)
	if d.PCI != nil {
		binary.LittleEndian.PutUint16(buf[186:188], uint16(d.PCI.Bus)<<8|uint16(d.PCI.Slot)<<3)
	}
	binary.LittleEndian.PutUint16(buf[188:190], uint16(runtime.NumCPU()))
	binary.LittleEndian.PutUint32(buf[192:196], hostDriverFeatures)
	return uint64(addr), buf, nil
}

// adminStatusName returns a human name for a completion status code.
func adminStatusName(s uint8) string {
	switch s {
	case AdminStatusSuccess:
		return "SUCCESS"
	case AdminStatusResourceAllocFail:
		return "RESOURCE_ALLOCATION_FAILURE"
	case AdminStatusBadOpcode:
		return "BAD_OPCODE"
	case AdminStatusUnsupported:
		return "UNSUPPORTED_OPCODE"
	case AdminStatusMalformed:
		return "MALFORMED_REQUEST"
	case AdminStatusIllegalParam:
		return "ILLEGAL_PARAMETER"
	case AdminStatusUnknownError:
		return "UNKNOWN_ERROR"
	case AdminStatusResourceBusy:
		return "RESOURCE_BUSY"
	}
	return fmt.Sprintf("unknown(%d)", s)
}

// FeatureNames returns a table of supported-features bits → names,
// for pretty-printing DeviceAttrs.SupportedFeatures.
func FeatureNames() map[int]string {
	return map[int]string{
		1:  "DEVICE_ATTRIBUTES",
		2:  "MAX_QUEUES_NUM",
		3:  "HW_HINTS",
		4:  "LLQ",
		5:  "EXTRA_PROPERTIES_STRINGS",
		6:  "EXTRA_PROPERTIES_FLAGS",
		7:  "MAX_QUEUES_EXT",
		10: "RSS_HASH_FUNCTION",
		11: "STATELESS_OFFLOAD_CONFIG",
		12: "RSS_INDIRECTION_TABLE_CONFIG",
		14: "MTU",
		18: "RSS_HASH_INPUT",
		20: "INTERRUPT_MODERATION",
		26: "AENQ_CONFIG",
		27: "LINK_CONFIG",
		28: "HOST_ATTR_CONFIG",
		29: "PHC_CONFIG",
	}
}
