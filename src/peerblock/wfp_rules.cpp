#define WIN32_LEAN_AND_MEAN
#define INITGUID
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include "../pbfilter/filter.h"
#include "wfp_rules.h"

DWORD AddPeerBlockRules(HANDLE engine)
{
    wchar_t sublayerName[] = L"PeerBlock";
    FWPM_SUBLAYER0 sublayer = {};
    sublayer.subLayerKey = PB_MONITOR_SUBLAYER;
    sublayer.displayData.name = sublayerName;
    DWORD error = FwpmSubLayerAdd0(engine, &sublayer, NULL);
    if (error) return error;
    struct Rule {
        const GUID &layer, &callout, &filter;
        wchar_t name[40];
    } rules[] = {
        {FWPM_LAYER_ALE_AUTH_CONNECT_V4, PBWFP_CONNECT_CALLOUT_V4, PBWFP_CONNECT_FILTER_V4, L"PeerBlock outbound IPv4"},
        {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, PBWFP_ACCEPT_CALLOUT_V4, PBWFP_ACCEPT_FILTER_V4, L"PeerBlock inbound IPv4"},
        {FWPM_LAYER_ALE_AUTH_CONNECT_V6, PBWFP_CONNECT_CALLOUT_V6, PBWFP_CONNECT_FILTER_V6, L"PeerBlock outbound IPv6"},
        {FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, PBWFP_ACCEPT_CALLOUT_V6, PBWFP_ACCEPT_FILTER_V6, L"PeerBlock inbound IPv6"}
    };
    for (auto &rule : rules) {
        FWPM_CALLOUT0 callout = {};
        callout.calloutKey = rule.callout;
        callout.applicableLayer = rule.layer;
        callout.displayData.name = rule.name;
        error = FwpmCalloutAdd0(engine, &callout, NULL, NULL);
        if (error) return error;
        FWPM_FILTER0 filter = {};
        filter.filterKey = rule.filter;
        filter.layerKey = rule.layer;
        filter.subLayerKey = sublayer.subLayerKey;
        filter.displayData.name = rule.name;
        filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
        filter.action.calloutKey = rule.callout;
        error = FwpmFilterAdd0(engine, &filter, NULL, NULL);
        if (error) return error;
    }
    return ERROR_SUCCESS;
}
