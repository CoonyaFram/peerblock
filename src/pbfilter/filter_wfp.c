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

#define NDIS60 1

#include <stddef.h>
#include <wdm.h>
#include <ntddk.h>
#include <ntstrsafe.h>
#include <fwpmk.h>
#include <fwpsk.h>
#include "internal.h"

#include <wdmsec.h>

typedef struct {
    UINT protocol, localAddress, localPort, remoteAddress, remotePort;
} ALE_FIELDS;

#define ALE_FIELDS_FOR(layer) { FWPS_FIELD_ALE_##layer##_IP_PROTOCOL, \
    FWPS_FIELD_ALE_##layer##_IP_LOCAL_ADDRESS, FWPS_FIELD_ALE_##layer##_IP_LOCAL_PORT, \
    FWPS_FIELD_ALE_##layer##_IP_REMOTE_ADDRESS, FWPS_FIELD_ALE_##layer##_IP_REMOTE_PORT }

static const ALE_FIELDS Connect4 = ALE_FIELDS_FOR(AUTH_CONNECT_V4);
static const ALE_FIELDS Accept4 = ALE_FIELDS_FOR(AUTH_RECV_ACCEPT_V4);
static const ALE_FIELDS Connect6 = ALE_FIELDS_FOR(AUTH_CONNECT_V6);
static const ALE_FIELDS Accept6 = ALE_FIELDS_FOR(AUTH_RECV_ACCEPT_V6);

static void NTAPI Classify(const FWPS_INCOMING_VALUES0 *in, const FWPS_INCOMING_METADATA_VALUES0 *meta,
    void *packet, const FWPS_FILTER0 *filter, UINT64 flow, FWPS_CLASSIFY_OUT0 *out)
{
    const ALE_FIELDS *fields;
    const FWPS_INCOMING_VALUE0 *v = in->incomingValue;
    BOOLEAN inbound, ipv6;
    const BOOLEAN writable = (out->rights & FWPS_RIGHT_ACTION_WRITE) != 0;
    PB_MATCH match = {2, 0, 0};
    PBNOTIFICATION notice = {0};
    PBADDR *local, *remote;
    unsigned int ip = 0;
    int hasIPv4 = 1;
    USHORT localPort, remotePort;
    KIRQL irql;

    UNREFERENCED_PARAMETER(packet);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flow);
    /* WFP allows a veto of a prior permit, but a callout cannot undo a prior block. */
    if (!writable && out->actionType != FWP_ACTION_PERMIT) return;
    if (writable) out->actionType = FWP_ACTION_CONTINUE;
    if (!g_internal->block) return;

    switch (in->layerId) {
    case FWPS_LAYER_ALE_AUTH_CONNECT_V4: fields = &Connect4; inbound = FALSE; ipv6 = FALSE; break;
    case FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4: fields = &Accept4; inbound = TRUE; ipv6 = FALSE; break;
    case FWPS_LAYER_ALE_AUTH_CONNECT_V6: fields = &Connect6; inbound = FALSE; ipv6 = TRUE; break;
    case FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V6: fields = &Accept6; inbound = TRUE; ipv6 = TRUE; break;
    default: return;
    }
    local = inbound ? &notice.dest : &notice.source;
    remote = inbound ? &notice.source : &notice.dest;
    notice.protocol = v[fields->protocol].value.uint8;
    localPort = v[fields->localPort].value.uint16;
    remotePort = v[fields->remotePort].value.uint16;
    if (ipv6) {
        const UINT8 *addr = v[fields->remoteAddress].value.byteArray16->byteArray16;
        local->addr6.sin6_family = remote->addr6.sin6_family = AF_INET6;
        local->addr6.sin6_port = NTOHS(localPort);
        remote->addr6.sin6_port = NTOHS(remotePort);
        RtlCopyMemory(&local->addr6.sin6_addr, v[fields->localAddress].value.byteArray16->byteArray16, 16);
        RtlCopyMemory(&remote->addr6.sin6_addr, addr, 16);
        hasIPv4 = PbTunnelIPv4(addr, &ip);
    } else {
        ip = v[fields->remoteAddress].value.uint32;
        local->addr4.sin_family = remote->addr4.sin_family = AF_INET;
        local->addr4.sin_port = NTOHS(localPort);
        remote->addr4.sin_port = NTOHS(remotePort);
        local->addr4.sin_addr.s_addr = NTOHL(v[fields->localAddress].value.uint32);
        remote->addr4.sin_addr.s_addr = NTOHL(ip);
    }

    if (hasIPv4) {
        KeAcquireSpinLock(&g_internal->rangeslock, &irql);
        match = PbClassifyRemote(&g_internal->policy, ip, notice.protocol == IPPROTO_TCP, localPort, remotePort, inbound ? 1u : 2u,
            FWPS_IS_METADATA_FIELD_PRESENT(meta, FWPS_METADATA_FIELD_PROCESS_ID) ? (ULONG)meta->processId : 0);
        /* The x64 front end resolves the original range(s) using this policy generation. */
        if (!match.action && g_internal->policy.blocked.directional)
            match.label = (size_t)(((UINT64)ip << 2) | (inbound ? 1u : 2u));
        notice.action = match.action;
        notice.label = match.label;
        notice.labelsid = match.labelsid;
        /* Publish in policy order. Complete an IRP only after both spin locks have been released. */
        {
            PIRP reader = Notification_Queue(&g_internal->queue, &notice);
            KeReleaseSpinLock(&g_internal->rangeslock, irql);
            Notification_Finish(reader);
        }
    } else {
        notice.action = 2;
        Notification_Send(&g_internal->queue, &notice);
    }
    if (match.action == 0) {
        out->actionType = FWP_ACTION_BLOCK;
        out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
}

static NTSTATUS NTAPI NullNotify(FWPS_CALLOUT_NOTIFY_TYPE type, const GUID *key, FWPS_FILTER0 *filter)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(key);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static NTSTATUS InstallCallouts(PDEVICE_OBJECT device)
{
	FWPS_CALLOUT0 c = {0};
	NTSTATUS ret;

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  > Entering InstallCallouts()\n");
	c.notifyFn = NullNotify;

	// IPv4 connect filter.

	c.calloutKey = PBWFP_CONNECT_CALLOUT_V4;
	c.classifyFn = Classify;

	ret = FwpsCalloutRegister0(device, &c, &g_internal->connect4);
	if(!NT_SUCCESS(ret)) return ret;

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    Installed V4 connect callout: %d\n", ret);

	// IPv4 accept filter.

	c.calloutKey = PBWFP_ACCEPT_CALLOUT_V4;
	c.classifyFn = Classify;

	ret = FwpsCalloutRegister0(device, &c, &g_internal->accept4);
	if(!NT_SUCCESS(ret)) return ret;

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    Installed V4 accept callout: %d\n", ret);

	// IPv6 connect filter.

	c.calloutKey = PBWFP_CONNECT_CALLOUT_V6;
	c.classifyFn = Classify;

	ret = FwpsCalloutRegister0(device, &c, &g_internal->connect6);
	if(!NT_SUCCESS(ret)) return ret;

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    Installed V6 connect callout: %d\n", ret);

	// IPv6 accept filter.

	c.calloutKey = PBWFP_ACCEPT_CALLOUT_V6;
	c.classifyFn = Classify;

	ret = FwpsCalloutRegister0(device, &c, &g_internal->accept6);
	if(!NT_SUCCESS(ret)) return ret;

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    Installed V6 accept callout: %d\n", ret);

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  < Leaving InstallCallouts()\n");
	return ret;
}



static NTSTATUS Driver_OnCreate(PDEVICE_OBJECT device, PIRP irp)
{
    if (IoGetCurrentIrpStackLocation(irp)->MajorFunction == IRP_MJ_CREATE)
        OpenNotificationQueue(&((PBINTERNAL *)device->DeviceExtension)->queue);
	irp->IoStatus.Status = STATUS_SUCCESS;
	irp->IoStatus.Information = 0;

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    completing IRP\n");
	IoCompleteRequest(irp, IO_NO_INCREMENT);
	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  < Leaving Driver_OnCreate()\n");
	return STATUS_SUCCESS;
}

static NTSTATUS Driver_OnCleanup(PDEVICE_OBJECT device, PIRP irp)
{
	UNREFERENCED_PARAMETER(device);
	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  > Entering Driver_OnCleanup()\n");

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    resetting internal block/allow lists\n");
	InterlockedExchange(&g_internal->block, 0);
	SetRanges(NULL, 0);
	SetRanges(NULL, 1);
	SetSourcePorts(NULL, 0);
	SetDestinationPorts(NULL, 0);

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    removing notificationqueue\n");
	DestroyNotificationQueue(&g_internal->queue);

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    completing IRP\n");
	irp->IoStatus.Status = STATUS_SUCCESS;
	irp->IoStatus.Information = 0;
	IoCompleteRequest(irp, IO_NO_INCREMENT);

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  < Leaving Driver_OnCleanup()\n");
	return STATUS_SUCCESS;
}

static NTSTATUS Driver_OnDeviceControl(PDEVICE_OBJECT device, PIRP irp)
{
	PIO_STACK_LOCATION irpstack;
	ULONG controlcode;
	NTSTATUS status;
	UNREFERENCED_PARAMETER(device);

	irp->IoStatus.Status = STATUS_SUCCESS;
	irp->IoStatus.Information = 0;

	irpstack = IoGetCurrentIrpStackLocation(irp);
	controlcode = irpstack->Parameters.DeviceIoControl.IoControlCode;

	switch(controlcode)
	{
	case IOCTL_PEERBLOCK_HOOK:
		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  > IOCTL_PEERBLOCK_HOOK\n");
		if(irp->AssociatedIrp.SystemBuffer != NULL && irpstack->Parameters.DeviceIoControl.InputBufferLength == sizeof(int))
		{
			DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    setting block\n");
			InterlockedExchange(&g_internal->block, *(int*)irp->AssociatedIrp.SystemBuffer != 0);
		}
		else
		{
			DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL, "pbfilter:  * ERROR: IOCTL_PEERBLOCK_HOOK, invalid parameter\n");
			irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
		}
		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  < IOCTL_PEERBLOCK_HOOK\n");
		break;

	case IOCTL_PEERBLOCK_SETUPDATEALLOW:
	case IOCTL_PEERBLOCK_SETDIRECTIONS:
	case IOCTL_PEERBLOCK_SETRANGES:
	{
		PBRANGES *ranges;
		ULONG inputlen;

		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  > IOCTL_PEERBLOCK_SETRANGES\n");
		ranges = irp->AssociatedIrp.SystemBuffer;
		inputlen = irpstack->Parameters.DeviceIoControl.InputBufferLength;

		if(ranges && inputlen >= offsetof(PBRANGES, ranges) &&
		   ranges->count <= (inputlen - offsetof(PBRANGES, ranges)) / sizeof(PBIPRANGE))
		{
			DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    setting ranges\n");
			if (controlcode == IOCTL_PEERBLOCK_SETDIRECTIONS) {
                ULONGLONG cutoff = 0;
                irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
                if (irpstack->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(cutoff)) {
                    irp->IoStatus.Status = ReplaceRanges(ranges, 2, 0, &cutoff);
                    if (NT_SUCCESS(irp->IoStatus.Status)) {
                        RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, &cutoff, sizeof(cutoff));
                        irp->IoStatus.Information = sizeof(cutoff);
                    }
                }
            } else if (controlcode == IOCTL_PEERBLOCK_SETUPDATEALLOW) {
                const ULONG owner = IoGetRequestorProcessId(irp);
                irp->IoStatus.Status = owner ? ReplaceRanges(ranges, 0, owner, NULL) : STATUS_INVALID_PARAMETER;
            } else irp->IoStatus.Status = SetRanges(ranges, !!ranges->block);
		}
		else
		{
			DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_ERROR_LEVEL, "pbfilter:  * ERROR: IOCTL_PEERBLOCK_SETRANGES, invalid parameter\n");
			irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
		}
		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  < IOCTL_PEERBLOCK_SETRANGES\n");
	}
	break;

	case IOCTL_PEERBLOCK_GETNOTIFICATION:
		return Notification_Recieve(&g_internal->queue, irp);

	case IOCTL_PEERBLOCK_SETDESTINATIONPORTS:
	{
		USHORT *ports;
		ULONG count;

		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  > IOCTL_PEERBLOCK_SETDESTINATIONPORTS\n");
		ports = irp->AssociatedIrp.SystemBuffer;
		count = irpstack->Parameters.DeviceIoControl.InputBufferLength;

		irp->IoStatus.Status = count % sizeof(USHORT) ? STATUS_INVALID_PARAMETER :
			SetDestinationPorts(ports, count / sizeof(USHORT));
		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  < IOCTL_PEERBLOCK_SETDESTINATIONPORTS\n");

	}
	break;

	case IOCTL_PEERBLOCK_SETSOURCEPORTS:
	{
		USHORT *ports;
		ULONG count;

		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  > IOCTL_PEERBLOCK_SETSOURCEPORTS\n");
		ports = irp->AssociatedIrp.SystemBuffer;
		count = irpstack->Parameters.DeviceIoControl.InputBufferLength;

		irp->IoStatus.Status = count % sizeof(USHORT) ? STATUS_INVALID_PARAMETER :
			SetSourcePorts(ports, count / sizeof(USHORT));
		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  < IOCTL_PEERBLOCK_SETSOURCEPORTS\n");

	}
	break;

	default:
		irp->IoStatus.Status=STATUS_INVALID_PARAMETER;
	}

	status = irp->IoStatus.Status;
	IoCompleteRequest(irp, IO_NO_INCREMENT);

	return status;
}

static void UnregisterCallouts(void)
{
	NTSTATUS status;

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:  > Entering Driver_OnUnload()\n");

	DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    unregistering callouts\n");

	if(g_internal->connect4) {
		status = FwpsCalloutUnregisterById0(g_internal->connect4);
		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    unregistered V4 connect: %d\n", status);
	}

	if(g_internal->accept4) {
		status = FwpsCalloutUnregisterById0(g_internal->accept4);
		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    unregistered V4 accept: %d\n", status);
	}

	if(g_internal->connect6) {
		status = FwpsCalloutUnregisterById0(g_internal->connect6);
		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    unregistered V6 connect: %d\n", status);
	}

	if(g_internal->accept6) {
		status = FwpsCalloutUnregisterById0(g_internal->accept6);
		DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_TRACE_LEVEL, "pbfilter:    unregistered V6 accept: %d\n", status);
	}

}

static void Driver_OnUnload(PDRIVER_OBJECT driver)
{
    UNICODE_STRING link = RTL_CONSTANT_STRING(DOS_DEVICE_NAME);
    IoDeleteSymbolicLink(&link);
    UnregisterCallouts();
    DestroyNotificationQueue(&g_internal->queue);
    SetRanges(NULL, 0);
    SetRanges(NULL, 1);
    SetSourcePorts(NULL, 0);
    SetDestinationPorts(NULL, 0);
    IoDeleteDevice(driver->DeviceObject);
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registryPath)
{
    static const GUID deviceClass = {0x39aafc61,0xbe8e,0x4339,{0x82,0x3a,0x0a,0x9c,0xf1,0xbb,0xdf,0x19}};
    UNICODE_STRING name = RTL_CONSTANT_STRING(NT_DEVICE_NAME);
    UNICODE_STRING link = RTL_CONSTANT_STRING(DOS_DEVICE_NAME);
    PDEVICE_OBJECT device;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(registryPath);

    status = IoCreateDeviceSecure(driver, sizeof(PBINTERNAL), &name, FILE_DEVICE_PEERBLOCK,
        FILE_DEVICE_SECURE_OPEN, TRUE, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, &deviceClass, &device);
    if (!NT_SUCCESS(status)) return status;

    device->Flags |= DO_BUFFERED_IO;
    g_internal = device->DeviceExtension;
    KeInitializeSpinLock(&g_internal->rangeslock);
    InitNotificationQueue(&g_internal->queue);
    driver->MajorFunction[IRP_MJ_CREATE] = Driver_OnCreate;
    driver->MajorFunction[IRP_MJ_CLOSE] = Driver_OnCreate;
    driver->MajorFunction[IRP_MJ_CLEANUP] = Driver_OnCleanup;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Driver_OnDeviceControl;
    driver->DriverUnload = Driver_OnUnload;

    status = InstallCallouts(device);
    if (NT_SUCCESS(status)) status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status)) {
        UnregisterCallouts();
        DestroyNotificationQueue(&g_internal->queue);
        IoDeleteDevice(device);
        return status;
    }
    device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
