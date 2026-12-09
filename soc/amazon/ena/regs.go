// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// Package ena implements a Go driver for Amazon Nitro's ENA (Elastic
// Network Adapter) PCIe device, intended to run under TamaGo on
// AWS EC2 instances booted as a UEFI application.
//
// Reference: ena-com (BSD-3-Clause).
package ena

// ENA PCI IDs.
const (
	VendorID = 0x1d0f // Amazon
	DeviceVF = 0xec20 // ENA VF (typical on EC2 instances)
	DevicePF = 0xec21 // ENA PF (rare in practice)
)

// ENA MMIO register offsets, per ena_regs_defs.h.
const (
	RegVersion    = 0x00 // (u8 major<<8 | u8 minor)
	RegCtrlVer    = 0x04 // (u8 impl<<24 | u8 major<<16 | u8 minor<<8 | u8 subminor)
	RegCaps       = 0x08 // contiguous[0], reset_to[5:1], dma_width[15:8], admin_cmd_to[19:16]
	RegCapsExt    = 0x0c
	RegAQBaseLo   = 0x10 // admin SQ base, low 32b
	RegAQBaseHi   = 0x14 // admin SQ base, high 16b (in low 16 of reg)
	RegAQCaps     = 0x18 // depth[15:0], entry_size[31:16]
	RegACQBaseLo  = 0x20
	RegACQBaseHi  = 0x24
	RegACQCaps    = 0x28
	RegAQDoorbell = 0x2c // write sq.tail here
	RegACQTail    = 0x30
	RegAENQCaps   = 0x34
	RegAENQBaseLo = 0x38
	RegAENQBaseHi = 0x3c
	RegAENQHeadDB = 0x40
	RegAENQTail   = 0x44
	RegIntrMask   = 0x4c
	RegDevCtl     = 0x54
	RegDevSts     = 0x58
	RegMMIORegRd  = 0x5c
	RegMMIORespLo = 0x60
	RegMMIORespHi = 0x64
)

// DEV_CTL bits.
const (
	DevCtlReset       = 1 << 0
	DevCtlResReasonSh = 28
)

// DEV_STS bits.
const (
	DevStsReady       = 1 << 0
	DevStsResetInProg = 1 << 3
	DevStsResetFini   = 1 << 4
	DevStsFatalError  = 1 << 5
)

// CAPS field shifts/masks.
const (
	CapsResetTimeoutSh   = 1
	CapsResetTimeoutMask = 0x1f // in 100-ms units
	CapsDMAWidthSh       = 8
	CapsDMAWidthMask     = 0xff
	CapsAdminCmdToSh     = 16
	CapsAdminCmdToMask   = 0xf // in 100-ms units
)

// Queue sizing defaults. Admin queues are fixed by spec; IO queues
// are negotiated via GET_FEATURE(MAX_QUEUES_EXT).
const (
	AdminQueueDepth = 32
	AENQDepth       = 16

	// The ena-com library defines ena_admin_aq_entry and
	// ena_admin_acq_entry at *64 bytes each* (4 dwords header + 14
	// dwords body in ACQ, 16 dwords total in AQ). AQ_CAPS encodes
	// entry_size in *bytes* in the upper 16 bits.
	SQEntrySize   = 64
	CQEntrySize   = 64
	AENQEntrySize = 64
)

// Admin opcodes (enum ena_admin_aq_opcode).
const (
	OpCreateSQ   uint8 = 1
	OpDestroySQ  uint8 = 2
	OpCreateCQ   uint8 = 3
	OpDestroyCQ  uint8 = 4
	OpGetFeature uint8 = 8
	OpSetFeature uint8 = 9
	OpGetStats   uint8 = 11
)

// Feature IDs (enum ena_admin_aq_feature_id).
const (
	FeatDeviceAttrs  uint8 = 1
	FeatMaxQueuesNum uint8 = 2
	FeatHWHints      uint8 = 3
	FeatLLQ          uint8 = 4
	FeatMaxQueuesExt uint8 = 7
	FeatRSSHashFn    uint8 = 10
	FeatOffload      uint8 = 11
	FeatRSSIndirect  uint8 = 12
	FeatMTU          uint8 = 14
	FeatRSSHashIn    uint8 = 18
	FeatInterruptMod uint8 = 20
	FeatAENQConfig   uint8 = 26
	FeatLinkConfig   uint8 = 27
	FeatHostAttr     uint8 = 28
	FeatPHCConfig    uint8 = 29
)

// Reset reasons (enum ena_regs_reset_reason_types).
const (
	ResetNormal           = 0
	ResetKeepAliveTimeout = 1
	ResetAdminTimeout     = 2
	ResetMissedTxComp     = 3
	ResetInvalidRxReqID   = 4
	ResetInvalidTxReqID   = 5
	ResetInitErr          = 7
	ResetUserTrigger      = 12
	ResetGeneric          = 13
	// The reason field holds four bits. Linux sends larger reasons, such
	// as DEVICE_REQUEST (19), only to devices with the extended field
	// and GENERIC to the rest; this driver always sends GENERIC.
	resetReasonMax = 15
)

// SQ direction (enum ena_admin_sq_direction).
const (
	SQDirectionTX uint8 = 1
	SQDirectionRX uint8 = 2
)

// SQ placement policy (ena_admin_aq_create_sq_cmd.sq_caps_2 [3:0]).
const (
	PlacementHost   uint8 = 1 // descriptors + headers in host memory
	PlacementDevice uint8 = 3 // LLQ (low-latency queue)
)

// CQ/SQ completion policy (sq_caps_2 [6:4]).
const (
	CompPolicyDescByDesc   uint8 = 0 // one cqe per descriptor
	CompPolicyOnDemand     uint8 = 1 // cqe when requested in sqe
	CompPolicyHeadOnDemand uint8 = 2 // head writeback on request
	CompPolicyHeadByDesc   uint8 = 3 // head writeback every descriptor
)

// Admin completion status codes (enum ena_admin_aq_completion_status).
const (
	AdminStatusSuccess           uint8 = 0
	AdminStatusResourceAllocFail uint8 = 1
	AdminStatusBadOpcode         uint8 = 2
	AdminStatusUnsupported       uint8 = 3
	AdminStatusMalformed         uint8 = 4
	AdminStatusIllegalParam      uint8 = 5
	AdminStatusUnknownError      uint8 = 6
	AdminStatusResourceBusy      uint8 = 7
)
