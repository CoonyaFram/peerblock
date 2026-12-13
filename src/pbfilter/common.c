/*
	Original code copyright (C) 2004-2005 Cory Nelson
	PeerBlock modifications copyright (C) 2009-2010 PeerBlock, LLC
	Based on the original work by Tim Leonard

	This software is provided 'as-is', without any express or implied
	warranty.  In no event will the authors be held liable for any damages
	arising from the use of this software.

	Permission is granted to anyone to use this software for any purpose,
	including commercial applications, and to alter it and redistribute it
	freely, subject to the following restrictions:

	1. The origin of this software must not be misrepresented; you must not
		claim that you wrote the original software. If you use this software
		in a product, an acknowledgment in the product documentation would be
		appreciated but is not required.
	2. Altered source versions must be plainly marked as such, and must not be
		misrepresented as being the original software.
	3. This notice may not be removed or altered from any source distribution.

*/

#include <wdm.h>
#include <ntddk.h>
#include <stdlib.h>
#include "internal.h"

PBINTERNAL *g_internal;

static void *AllocatePolicy(SIZE_T bytes)
{
#ifdef PB_WINDOWS11
    return ExAllocatePool2(POOL_FLAG_NON_PAGED, bytes, '02GP');
#else
    return ExAllocatePoolWithTag(NonPagedPool, bytes, '02GP');
#endif
}

NTSTATUS ReplaceRanges(const PBRANGES *input, int block, ULONG ownerPid, ULONGLONG *cutoff)
{
    PB_RANGE_TABLE replacement = {0};
    PB_RANGE_TABLE *table = block ? &g_internal->policy.blocked : &g_internal->policy.allowed;
    PBIPRANGE *old;
    KIRQL irql;
    if (input && input->count) {
        SIZE_T bytes = (SIZE_T)input->count * sizeof(PBIPRANGE);
        ULONG i;
        replacement.directional = block == 2;
        replacement.ownerPid = ownerPid;
        for (i = 0; i < input->count; ++i) {
            if ((replacement.directional && (input->ranges[i].label == 0 || input->ranges[i].label > 3)) ||
                input->ranges[i].start > input->ranges[i].end ||
                (i && input->ranges[i-1].end >= input->ranges[i].start))
                return STATUS_INVALID_PARAMETER;
        }
        replacement.ranges = AllocatePolicy(bytes);
        if (!replacement.ranges) return STATUS_INSUFFICIENT_RESOURCES;
        RtlCopyMemory(replacement.ranges, input->ranges, bytes);
        replacement.count = input->count;
        replacement.labelsid = input->labelsid;
    }
    KeAcquireSpinLock(&g_internal->rangeslock, &irql);
    old = table->ranges;
    *table = replacement;
    if (cutoff) {
        KeAcquireSpinLockAtDpcLevel(&g_internal->queue.lock);
        *cutoff = g_internal->queue.blockedEnqueued;
        KeReleaseSpinLockFromDpcLevel(&g_internal->queue.lock);
    }
    KeReleaseSpinLock(&g_internal->rangeslock, irql);
    if (old) ExFreePoolWithTag(old, '02GP');
    return STATUS_SUCCESS;
}

NTSTATUS SetRanges(const PBRANGES *input, int block) { return ReplaceRanges(input, block, 0, NULL); }

static NTSTATUS SetPorts(PB_PORT_MAP **slot, const USHORT *ports, ULONG count)
{
    PB_PORT_MAP *replacement = NULL, *old;
    KIRQL irql;
    if (count) {
        ULONG i;
        if (!ports || count > 65536) return STATUS_INVALID_PARAMETER;
        replacement = AllocatePolicy(sizeof(*replacement));
        if (!replacement) return STATUS_INSUFFICIENT_RESOURCES;
        RtlZeroMemory(replacement, sizeof(*replacement));
        for (i = 0; i < count; ++i) PbAddPort(replacement, ports[i]);
    }
    KeAcquireSpinLock(&g_internal->rangeslock, &irql);
    old = *slot;
    *slot = replacement;
    KeReleaseSpinLock(&g_internal->rangeslock, irql);
    if (old) ExFreePoolWithTag(old, '02GP');
    return STATUS_SUCCESS;
}

NTSTATUS SetSourcePorts(const USHORT *ports, ULONG count) {
    return SetPorts(&g_internal->policy.sourceports, ports, count);
}
NTSTATUS SetDestinationPorts(const USHORT *ports, ULONG count) {
    return SetPorts(&g_internal->policy.destinationports, ports, count);
}

#ifndef PB_WINDOWS11
static int PortAllowed(PB_PORT_MAP **slot, USHORT port)
{
    KIRQL irql;
    int found;
    KeAcquireSpinLock(&g_internal->rangeslock, &irql);
    found = PbHasPort(*slot, port);
    KeReleaseSpinLock(&g_internal->rangeslock, irql);
    return found;
}
int SourcePortAllowed(USHORT port) { return PortAllowed(&g_internal->policy.sourceports, port); }
int DestinationPortAllowed(USHORT port) { return PortAllowed(&g_internal->policy.destinationports, port); }
#endif
