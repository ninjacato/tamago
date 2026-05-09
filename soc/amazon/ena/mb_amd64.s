// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build tamago && amd64

#include "textflag.h"

// func wmb()
// Orders preceding stores with respect to anything that follows.
// On amd64 we use MFENCE (not SFENCE) because the doorbell is an MMIO
// store to an UC-mapped region and we need the preceding DRAM stores
// (descriptor writes) to be fully visible to bus-master DMA engines
// before the doorbell write races the device's DMA read.
TEXT ·wmb(SB),NOSPLIT,$0-0
	MFENCE
	RET

// func mb()
// Full fence: all prior loads/stores are globally visible before any
// subsequent instruction executes. Used where we need the stronger
// ordering (e.g. reading back a device register after a write).
TEXT ·mb(SB),NOSPLIT,$0-0
	MFENCE
	RET

// func read32(addr uintptr) uint32
// Performs an unconditional 32-bit load from addr. Used to force a
// read-back after an MMIO store so the UC store drains before the
// next instruction retires. Using asm prevents the Go compiler from
// eliding the read (no `volatile` in Go).
TEXT ·read32(SB),NOSPLIT,$0-16
	MOVQ   addr+0(FP), AX
	MOVL   (AX), AX
	MOVL   AX, ret+8(FP)
	RET

// func write32(addr uintptr, v uint32)
// Performs an unconditional 32-bit store to addr. Kept in asm for
// symmetry with read32 — paranoia about Go optimizing MMIO.
TEXT ·write32(SB),NOSPLIT,$0-12
	MOVQ   addr+0(FP), AX
	MOVL   v+8(FP), BX
	MOVL   BX, (AX)
	RET

// func read16(addr uintptr) uint16
TEXT ·read16(SB),NOSPLIT,$0-16
	MOVQ   addr+0(FP), AX
	MOVWLZX (AX), AX
	MOVQ   AX, ret+8(FP)
	RET

// func write16(addr uintptr, v uint16)
TEXT ·write16(SB),NOSPLIT,$0-10
	MOVQ   addr+0(FP), AX
	MOVW   v+8(FP), BX
	MOVW   BX, (AX)
	RET
