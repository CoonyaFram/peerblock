// Exercise the packaged viewer with no usable Administrators group or privileges.
#include <windows.h>
#include <cwchar>
#include <iostream>
#include <memory>
#include <string>
#include "../src/peerblock/resource.h"

using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
static BOOL CALLBACK FindViewer(HWND hwnd, LPARAM target) {
    wchar_t title[128]{}, status[256]{};
    GetWindowTextW(hwnd, title, 128);
    GetDlgItemTextW(hwnd, IDC_VIEWER_STATUS, status, 256);
    if (wcscmp(title, L"PeerBlock Viewer - Filtering inactive") || !status[0] || !IsWindowEnabled(hwnd)) return TRUE;
    *reinterpret_cast<HWND*>(target) = hwnd;
    return FALSE;
}
static int Fail(const char *operation) {
    DWORD error = GetLastError();
    std::cerr << operation << " failed, Windows error " << error << std::endl;
    return 1;
}

int wmain(int argc, wchar_t **argv) {
    if (argc != 2 && argc != 3) return 1;
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &raw)) return Fail("OpenProcessToken");
    Handle original(raw, CloseHandle);
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(sid);
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &size)) return Fail("CreateWellKnownSid");
    SID_AND_ATTRIBUTES disabled{sid, 0};
    if (!CreateRestrictedToken(original.get(), DISABLE_MAX_PRIVILEGE, 1, &disabled, 0, nullptr, 0, nullptr, &raw))
        return Fail("CreateRestrictedToken");
    Handle restricted(raw, CloseHandle);
    BYTE medium[SECURITY_MAX_SID_SIZE];
    size = sizeof(medium);
    if (!CreateWellKnownSid(WinMediumLabelSid, nullptr, medium, &size)) return Fail("Create medium integrity SID");
    TOKEN_MANDATORY_LABEL label{{medium, SE_GROUP_INTEGRITY}};
    if (!SetTokenInformation(restricted.get(), TokenIntegrityLevel, &label, sizeof(label) + GetLengthSid(medium)))
        return Fail("Set standard desktop integrity");
    if (!DuplicateToken(restricted.get(), SecurityIdentification, &raw)) return Fail("DuplicateToken");
    Handle check(raw, CloseHandle);
    BOOL admin = TRUE;
    if (!CheckTokenMembership(check.get(), sid, &admin) || admin) return Fail("Admin membership check");

    // A live filtering instance can own this mutex while someone uses the viewer.
    Handle liveMutex(CreateMutexW(nullptr, FALSE, L"Global\\PeerBlock"), CloseHandle);
    if (!liveMutex) return Fail("CreateMutex");
    std::wstring command = std::wstring(L"\"") + argv[1] + L"\"";
    if (argc == 3) command += L" --view";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessAsUserW(restricted.get(), argv[1], &command[0], nullptr, nullptr, FALSE, 0,
                              nullptr, nullptr, &startup, &process)) return Fail("Launch restricted viewer");
    Handle child(process.hProcess, CloseHandle), thread(process.hThread, CloseHandle);
    HWND window = nullptr;
    for (int tries = 0; tries < 180 && !window && WaitForSingleObject(child.get(), 50) == WAIT_TIMEOUT; ++tries)
        EnumThreadWindows(process.dwThreadId, FindViewer, reinterpret_cast<LPARAM>(&window));
    if (window) PostMessageW(window, WM_CLOSE, 0, 0);
    if (!window || WaitForSingleObject(child.get(), 5000) != WAIT_OBJECT_0) {
        TerminateProcess(child.get(), 1);
        WaitForSingleObject(child.get(), 5000);
        std::cerr << "Restricted viewer did not open and close independently of the filtering instance" << std::endl;
        return 1;
    }
    DWORD code = 1;
    if (!GetExitCodeProcess(child.get(), &code)) return Fail("GetExitCodeProcess");
    return static_cast<int>(code);
}
