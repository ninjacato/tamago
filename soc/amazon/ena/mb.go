// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package ena

// wmb is a store memory barrier. See mb_amd64.s for the amd64 SFENCE
// implementation.
func wmb()

// mb is a full memory barrier (MFENCE on amd64). Not currently used
// but handy to have.
func mb()
