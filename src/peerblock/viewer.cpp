#include "stdafx.h"
#include "viewer.h"
#include "resource.h"
#include "rule_browser.h"
#include <algorithm>

ViewerSession *g_viewer = nullptr;
bool IsViewerMode() { return g_viewer != nullptr; }

namespace {
constexpr UINT LoadViewer = WM_APP + 80;

void UpdateStatus(HWND hwnd) {
    const size_t lists = g_config.StaticLists.size() + g_config.DynamicLists.size();
    std::wstring status;
    if (!lists) status = L"No lists yet. Open the example or add a local file in List manager.";
    else {
        status = std::to_wstring(lists) + L" lists, " + std::to_wstring(g_viewer->index->entries.size()) + L" entries.";
        if (g_viewer->unavailable)
            status += L" Unavailable: " + std::to_wstring(g_viewer->unavailable) + L". " + g_viewer->firstError;
    }
    SetDlgItemTextW(hwnd, IDC_VIEWER_STATUS, status.c_str());
}

void OpenHistory(HWND hwnd) {
    const path file = path::base_dir()/L"history.db";
    if (!path::exists(file)) {
        SetDlgItemTextW(hwnd, IDC_VIEWER_STATUS, L"No saved history in this folder. Try an example block to inspect matching lists.");
        return;
    }
    try {
        g_con.open_readonly(TSTRING_UTF8(file.file_str()));
        g_con.setbusytimeout(250);
        if (g_con.executeint("select count(*) from sqlite_master where type='table' and name in ('t_history','t_names')") != 2)
            throw std::runtime_error("Missing PeerBlock history tables");
        if (DialogBoxW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDD_HISTORY), hwnd, History_DlgProc) == -1)
            throw std::runtime_error("Cannot open the saved history window");
    } catch (const std::exception &error) {
        std::wstring message = L"Could not read saved history. If the file is in use, open View History in the running filtering session.\n\n";
        message += UTF8_TSTRING(error.what());
        MessageBoxW(hwnd, message.c_str(), L"Saved history unavailable", MB_OK | MB_ICONINFORMATION);
    }
    g_con.close();
}

void ShowExample(HWND hwnd) {
    struct Sample { const wchar_t *file, *name; unsigned direction; };
    const Sample samples[] = {
        {L"examples\\example-network.netset", L"Example network", rules::Both},
        {L"examples\\example-hosts.p2p", L"Example inbound hosts", rules::Inbound}
    };
    for (const auto &sample : samples) {
        if (!path::exists(path::base_dir()/sample.file))
            throw std::runtime_error("Extract the examples folder beside peerblock.exe to open the example block.");
    }
    for (const auto &sample : samples) {
        auto &lists = g_config.StaticLists;
        if (std::none_of(lists.begin(), lists.end(), [&](const StaticList &l) { return l.File == sample.file; })) {
            StaticList list;
            list.File = sample.file;
            list.Description = sample.name;
            list.Direction = sample.direction;
            lists.push_back(std::move(list));
        }
    }
    LoadLists(hwnd, true);
    UpdateStatus(hwnd);
    const auto event = ActiveRules()->Explain(0xc0000207, rules::Inbound); // TEST-NET-1, no connection is made.
    if (event.hits.empty()) {
        SetDlgItemTextW(hwnd, IDC_VIEWER_STATUS, L"The current session allows the example inbound IP 192.0.2.7. Inspect its directions and exceptions in Browse all entries.");
        return;
    }
    ShowRuleBrowser(hwnd, &event, GetModuleHandleW(nullptr), {}, true);
}

INT_PTR CALLBACK ViewerDialog(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    try {
        if (msg == WM_INITDIALOG) {
            if (lParam) SetDlgItemTextW(hwnd, IDC_VIEWER_NOTICE,
                L"Filtering is inactive. The driver is not registered. This viewer does not monitor or block traffic.");
            SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(
                LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDI_DISABLED))));
            PostMessageW(hwnd, LoadViewer, 0, 0);
            return TRUE;
        }
        if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD(wParam) == IDCANCEL)) {
            EndDialog(hwnd, 0);
            return TRUE;
        }
        if (msg == LoadViewer) {
            bool loaded = g_config.Load();
            g_config.Block = false;
            LoadLists(hwnd, true);
            UpdateStatus(hwnd);
            if (!loaded && path::exists(path::base_dir()/L"peerblock.conf"))
                SetDlgItemTextW(hwnd, IDC_VIEWER_STATUS, L"Could not read the saved configuration. You can still open the example or add local lists.");
            return TRUE;
        }
        if (msg != WM_COMMAND) return FALSE;
        switch (LOWORD(wParam)) {
        case IDC_VIEWER_LISTS: {
            g_viewer->browseSource.clear();
            auto result = DialogBoxW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDD_LISTS), hwnd, Lists_DlgProc);
            if (result == -1) throw std::runtime_error("Cannot open the list manager");
            if ((result & (LISTS_NEEDRELOAD | LISTS_NEEDUPDATE)) || !g_viewer->index) LoadLists(hwnd, true);
            if (result & LISTS_BROWSE) ShowRuleBrowser(hwnd, nullptr, GetModuleHandleW(nullptr), g_viewer->browseSource);
            UpdateStatus(hwnd);
            break;
        }
        case IDC_BROWSE_RULES:
            if (!g_viewer->index) LoadLists(hwnd, true);
            ShowRuleBrowser(hwnd);
            UpdateStatus(hwnd);
            break;
        case IDC_VIEWER_EXAMPLE:
            ShowExample(hwnd);
            break;
        case IDC_HISTORY:
            OpenHistory(hwnd);
            break;
        default:
            return FALSE;
        }
        return TRUE;
    } catch (const std::exception &error) {
        MessageBoxW(hwnd, UTF8_TSTRING(error.what()).c_str(), L"PeerBlock Viewer", MB_ICONWARNING | MB_OK);
        return TRUE;
    }
}
}

int RunViewer(HINSTANCE instance, bool missingDriver) {
    const HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(com)) return static_cast<int>(com);
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_WIN95_CLASSES | ICC_DATE_CLASSES | ICC_INTERNET_CLASSES};
    if (!InitCommonControlsEx(&controls)) {
        CoUninitialize();
        return ERROR_DLL_INIT_FAILED;
    }
    ViewerSession session;
    g_viewer = &session;
    const auto result = DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_VIEWER), nullptr, ViewerDialog, missingDriver);
    DWORD error = GetLastError();
    const int code = result == -1 ? static_cast<int>(error ? error : ERROR_GEN_FAILURE) : static_cast<int>(result);
    g_viewer = nullptr;
    CoUninitialize();
    return code;
}
