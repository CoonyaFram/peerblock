#define WIN32_LEAN_AND_MEAN
#define INITGUID
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <fwpmu.h>
#include "../src/pbfilter/filter.h"
#include "../src/peerblock/driver.h"
#include "../src/peerblock/wfp_rules.h"
#include "../src/peerblock/win32_error.h"
#include <iostream>

static DWORD CheckWfp(HANDLE engine)
{
    DWORD error = FwpmTransactionBegin0(engine, 0);
    if (error) return error;
    error = AddPeerBlockRules(engine);
    const GUID *keys[] = {&PBWFP_CONNECT_FILTER_V4, &PBWFP_ACCEPT_FILTER_V4, &PBWFP_CONNECT_FILTER_V6, &PBWFP_ACCEPT_FILTER_V6};
    const GUID *layers[] = {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                            &FWPM_LAYER_ALE_AUTH_CONNECT_V6, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};
    for (unsigned i = 0; !error && i < 4; ++i) {
        FWPM_FILTER0 *filter = NULL;
        error = FwpmFilterGetByKey0(engine, keys[i], &filter);
        if (!error) {
            if (!IsEqualGUID(filter->layerKey, *layers[i]) || filter->action.type != FWP_ACTION_CALLOUT_UNKNOWN ||
                !IsEqualGUID(filter->subLayerKey, PB_MONITOR_SUBLAYER)) error = ERROR_INVALID_DATA;
            FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
        }
    }
    DWORD abortError = FwpmTransactionAbort0(engine);
    if (error || abortError) return error ? error : abortError;
    for (const GUID *key : keys) {
        FWPM_FILTER0 *filter = NULL;
        error = FwpmFilterGetByKey0(engine, key, &filter);
        if (filter) FwpmFreeMemory0(reinterpret_cast<void**>(&filter));
        if (error != FWP_E_FILTER_NOT_FOUND) return error ? error : ERROR_INVALID_DATA;
    }
    return ERROR_SUCCESS;
}

static int ServiceTest()
{
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    const auto name = L"PeerBlockCi-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(now.dwLowDateTime);
    wchar_t windows[MAX_PATH + 1];
    if (!GetWindowsDirectoryW(windows, MAX_PATH + 1)) return 1;
    const auto path = std::wstring(L"\\??\\") + windows + L"\\System32\\drivers\\" + name + L".sys";
    for (int attempt = 0; attempt < 2; ++attempt) {
        driver device;
        device.removable = true;
        device.load(name, path);
        try { device.start(); return 1; }
        catch (const win32_error &e) {
            if (e.error() != ERROR_FILE_NOT_FOUND && e.error() != ERROR_PATH_NOT_FOUND) throw;
        }
        device.close();
        SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
        if (!manager) throw win32_error("OpenSCManagerW");
        SC_HANDLE remaining = OpenServiceW(manager, name.c_str(), SERVICE_QUERY_STATUS);
        DWORD error = remaining ? ERROR_SUCCESS : GetLastError();
        if (remaining) CloseServiceHandle(remaining);
        CloseServiceHandle(manager);
        if (error != ERROR_SERVICE_DOES_NOT_EXIST) return 1;
    }
    std::cout << "PASS SCM: two failed starts left no temporary service\n";
    return 0;
}

int main(int argc, char **argv)
{
    try {
        if (argc == 2 && std::string(argv[1]) == "scm") return ServiceTest();
        FWPM_SESSION0 session = {};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        HANDLE engine = NULL;
        DWORD error = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &engine);
        if (error) throw win32_error("FwpmEngineOpen0", error);
        error = CheckWfp(engine);
        FwpmEngineClose0(engine);
        if (error) throw win32_error("WFP registration and rollback", error);
        std::cout << "PASS WFP: all four ALE filters registered and rolled back\n";
        return 0;
    } catch (const win32_error &e) {
        std::cerr << e.func() << " failed with " << e.error() << ": " << e.what() << '\n';
        return 1;
    }
}
