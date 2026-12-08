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
#include "internal.h"

void InitNotificationQueue(NOTIFICATION_QUEUE *queue)
{
    KeInitializeSpinLock(&queue->lock);
    InitializeListHead(&queue->readers);
    queue->head = queue->count = 0;
    queue->open = FALSE;
}

void OpenNotificationQueue(NOTIFICATION_QUEUE *queue)
{
    KIRQL irql;
    KeAcquireSpinLock(&queue->lock, &irql);
    queue->blockedEnqueued = 0;
    queue->open = TRUE;
    KeReleaseSpinLock(&queue->lock, irql);
}

static void CompleteRead(PIRP irp, NTSTATUS status)
{
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = NT_SUCCESS(status) ? sizeof(PBNOTIFICATION) : 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
}

static DRIVER_CANCEL CancelRead;
static void CancelRead(PDEVICE_OBJECT device, PIRP irp)
{
    NOTIFICATION_QUEUE *queue = &((PBINTERNAL *)device->DeviceExtension)->queue;
    KIRQL irql;
    IoReleaseCancelSpinLock(irp->CancelIrql);
    KeAcquireSpinLock(&queue->lock, &irql);
    RemoveEntryList(&irp->Tail.Overlay.ListEntry);
    KeReleaseSpinLock(&queue->lock, irql);
    CompleteRead(irp, STATUS_CANCELLED);
}

/* Called under queue->lock. A NULL old cancel routine means CancelRead owns the IRP. */
static PIRP TakeReader(NOTIFICATION_QUEUE *queue)
{
    PLIST_ENTRY e;
    for (e = queue->readers.Flink; e != &queue->readers; e = e->Flink) {
        PIRP irp = CONTAINING_RECORD(e, IRP, Tail.Overlay.ListEntry);
        if (IoSetCancelRoutine(irp, NULL)) {
            RemoveEntryList(e);
            return irp;
        }
    }
    return NULL;
}

void DestroyNotificationQueue(NOTIFICATION_QUEUE *queue)
{
    KIRQL irql;
    LIST_ENTRY pending;
    PIRP irp;
    InitializeListHead(&pending);
    KeAcquireSpinLock(&queue->lock, &irql);
    queue->open = FALSE;
    queue->head = queue->count = 0;
    while ((irp = TakeReader(queue)) != NULL)
        InsertTailList(&pending, &irp->Tail.Overlay.ListEntry);
    KeReleaseSpinLock(&queue->lock, irql);
    while (!IsListEmpty(&pending)) {
        PLIST_ENTRY entry = RemoveHeadList(&pending);
        CompleteRead(CONTAINING_RECORD(entry, IRP, Tail.Overlay.ListEntry), STATUS_CANCELLED);
    }
}

PIRP Notification_Queue(NOTIFICATION_QUEUE *queue, const PBNOTIFICATION *notification)
{
    KIRQL irql;
    PIRP reader = NULL;
    KeAcquireSpinLock(&queue->lock, &irql);
    if (queue->open) {
        reader = TakeReader(queue);
        if (!notification->action && (reader || queue->count < PB_NOTIFICATION_CAPACITY)) ++queue->blockedEnqueued;
        if (reader) {
            RtlCopyMemory(reader->AssociatedIrp.SystemBuffer, notification, sizeof(*notification));
        } else if (queue->count < PB_NOTIFICATION_CAPACITY) {
            queue->notifications[(queue->head + queue->count) % PB_NOTIFICATION_CAPACITY] = *notification;
            ++queue->count;
        }
    }
    KeReleaseSpinLock(&queue->lock, irql);
    return reader;
}

void Notification_Finish(PIRP reader) {
    if (reader) CompleteRead(reader, STATUS_SUCCESS);
}

void Notification_Send(NOTIFICATION_QUEUE *queue, const PBNOTIFICATION *notification) {
    Notification_Finish(Notification_Queue(queue, notification));
}

NTSTATUS Notification_Recieve(NOTIFICATION_QUEUE *queue, PIRP irp)
{
    KIRQL irql;
    NTSTATUS status;
    if (IoGetCurrentIrpStackLocation(irp)->Parameters.DeviceIoControl.OutputBufferLength != sizeof(PBNOTIFICATION)) {
        CompleteRead(irp, STATUS_BUFFER_TOO_SMALL);
        return STATUS_BUFFER_TOO_SMALL;
    }
    KeAcquireSpinLock(&queue->lock, &irql);
    if (!queue->open || irp->Cancel) {
        status = STATUS_CANCELLED;
    } else if (queue->count) {
        RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, &queue->notifications[queue->head], sizeof(PBNOTIFICATION));
        queue->head = (queue->head + 1) % PB_NOTIFICATION_CAPACITY;
        --queue->count;
        status = STATUS_SUCCESS;
    } else {
        BOOLEAN cancelHere;
        IoMarkIrpPending(irp);
        InsertTailList(&queue->readers, &irp->Tail.Overlay.ListEntry);
        IoSetCancelRoutine(irp, CancelRead);
        cancelHere = irp->Cancel && IoSetCancelRoutine(irp, NULL) != NULL;
        if (cancelHere) RemoveEntryList(&irp->Tail.Overlay.ListEntry);
        KeReleaseSpinLock(&queue->lock, irql);
        if (cancelHere) CompleteRead(irp, STATUS_CANCELLED);
        return STATUS_PENDING;
    }
    KeReleaseSpinLock(&queue->lock, irql);
    CompleteRead(irp, status);
    return status;
}
