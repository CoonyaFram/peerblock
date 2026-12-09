/*
	Original code copyright (C) 2004-2005 Cory Nelson
	PeerBlock modifications copyright (C) 2009-2011, 2015 PeerBlock, LLC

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

#include "stdafx.h"
#include "resource.h"
#include "updatelists.h"
#include "exceptionfilter.h"
#include "versioninfo.h"
#include "viewer.h"

using namespace std;

static const LPCTSTR g_pgmutex_name=_T("Global\\PeerGuardian2");
static const LPCTSTR g_pbmutex_name=_T("Global\\PeerBlock");

#include "TraceLog.h"
TraceLog g_tlog;

HINSTANCE hPeerBlockInstance = 0;


//================================================================================================
//
//  CheckOS()
//
//    - Called by _tWinMain at app start
//
/// <summary>
///   Simply gets/logs the OS Version, doesn't actually do anything permanent with it.
/// </summary>
//
static bool CheckOS() {
	OSVERSIONINFOEX osv = {0};
	osv.dwOSVersionInfoSize = sizeof(osv);
	if(!GetVersionEx((OSVERSIONINFO *)&osv)) return false;

	SYSTEM_INFO si;
	GetNativeSystemInfo(&si);

	//TODO: save version info

	tstring strOsName;

	if (osv.dwMajorVersion == 10 && osv.wProductType == VER_NT_WORKSTATION)
        strOsName = osv.dwBuildNumber >= 22000 ? _T("Windows 11") : _T("Windows 10");
    else if (osv.dwMajorVersion == 10)
        strOsName = _T("Windows Server");
    else if ( osv.dwMajorVersion == 6 && osv.dwMinorVersion == 3 && osv.wProductType == VER_NT_WORKSTATION )
		strOsName = _T("Windows 8.1");
	else if ( osv.dwMajorVersion == 6 && osv.dwMinorVersion == 2 && osv.wProductType == VER_NT_WORKSTATION )
		strOsName = _T("Windows 8");
	else if ( osv.dwMajorVersion == 6 && osv.dwMinorVersion == 2 && osv.wProductType != VER_NT_WORKSTATION )
		strOsName = _T("Windows 8 Server");
	else if ( osv.dwMajorVersion == 6 && osv.dwMinorVersion == 1 && osv.wProductType == VER_NT_WORKSTATION )
		strOsName = _T("Windows 7");
	else if ( osv.dwMajorVersion == 6 && osv.dwMinorVersion == 1 && osv.wProductType != VER_NT_WORKSTATION )
		strOsName = _T("Windows Server 2008 R2");
	else if ( osv.dwMajorVersion == 6 && osv.dwMinorVersion == 0 && osv.wProductType == VER_NT_WORKSTATION )
		strOsName = _T("Windows Vista");
	else if ( osv.dwMajorVersion == 6 && osv.dwMinorVersion == 0 && osv.wProductType != VER_NT_WORKSTATION )
		strOsName = _T("Windows Server 2008");
	else if ( osv.dwMajorVersion == 5 && osv.dwMinorVersion == 2 && GetSystemMetrics(SM_SERVERR2) != 0 )
		strOsName = _T("Windows Server 2003 R2");
	else if ( osv.dwMajorVersion == 5 && osv.dwMinorVersion == 2 && osv.wSuiteMask == VER_SUITE_WH_SERVER )
		strOsName = _T("Windows Home Server");
	else if ( osv.dwMajorVersion == 5 && osv.dwMinorVersion == 2 && osv.wProductType == VER_NT_WORKSTATION
				&& si.wProcessorArchitecture==PROCESSOR_ARCHITECTURE_AMD64 )
		strOsName = _T("Windows XP Professional 64-bit Edition");
	else if ( osv.dwMajorVersion == 5 && osv.dwMinorVersion == 2 && GetSystemMetrics(SM_SERVERR2) == 0 )
		strOsName = _T("Windows Server 2003");
	else if ( osv.dwMajorVersion == 5 && osv.dwMinorVersion == 1 )
		strOsName = _T("Windows XP");
	else
		strOsName = boost::str(tformat(_T("UNKNOWN OS %1%.%2%")) % osv.dwMajorVersion % osv.dwMinorVersion );

	// TODO: Check for Media Center / Starter / Tablet PC (as per OSVERSIONINFOEX docs)

	tstring strOsBitness;

	if ( si.wProcessorArchitecture==PROCESSOR_ARCHITECTURE_AMD64 )
		strOsBitness = _T("64-bit");
	else if (si.wProcessorArchitecture==PROCESSOR_ARCHITECTURE_INTEL )
		strOsBitness = _T("32-bit");
	else
		strOsBitness = _T("??-bit");


	tstring strOsString = boost::str(tformat(_T("%1% %5% - Build:[%2%], SP:[%3%.%4%]"))
		% strOsName % osv.dwBuildNumber % osv.wServicePackMajor % osv.wServicePackMinor % strOsBitness.c_str());

	TCHAR chBuf[256];
	_stprintf_s(chBuf, _countof(chBuf), _T("Running on OS: %s"), strOsString.c_str());
	g_tlog.LogMessage(chBuf, TRACELOG_LEVEL_SUCCESS);

	return true;

} // End of CheckOS()



// A denied query or another service error must take the normal filtering error path.
static bool DriverNotRegistered() {
#if _WIN32_WINNT >= 0x0A00
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE service = OpenServiceW(scm, PeerBlockFilterService, SERVICE_QUERY_STATUS);
    bool missing = !service && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
    if (service) CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return missing;
#else
    return false;
#endif
}

static int StartElevatedFilter(int show) {
    std::wstring exe(32768, L'\0');
    DWORD length = GetModuleFileNameW(nullptr, &exe[0], static_cast<DWORD>(exe.size()));
    if (!length || length >= exe.size()) return ERROR_BAD_PATHNAME;
    exe.resize(length);
    SHELLEXECUTEINFOW launch{};
    launch.cbSize = sizeof(launch);
    launch.fMask = SEE_MASK_NOASYNC;
    launch.lpVerb = L"runas";
    launch.lpFile = exe.c_str();
    launch.lpParameters = L"--filter";
    launch.nShow = show;
    if (ShellExecuteExW(&launch)) return 0;
    DWORD error = GetLastError();
    MessageBoxW(nullptr, ui::Text(L"Filtering did not start. Open PeerBlock with --view to browse without administrator access."),
                ui::Text(L"PeerBlock - Filtering inactive"), MB_OK | MB_ICONINFORMATION);
    return static_cast<int>(error);
}

//================================================================================================
//
//  _tWinMain()
//
//    - Called by Windows when the app is first started
//
/// <summary>
///   Initial starting point of the app.  Performs some quick sanity-checking and then starts up
///   a different thread (serviced by the Main_DlgProc() routine in mainproc.cpp) to handle all
///   the "real" work.
/// </summary>
//
int WINAPI _tWinMain(HINSTANCE hInstance, HINSTANCE, LPTSTR, int nCmdShow)
{
	int exitCode = 0;
	hPeerBlockInstance = hInstance;
    ui::InitializeLanguage();

    int argc = 0;
    LPWSTR *args = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!args) return static_cast<int>(GetLastError());
    bool view = false, strict = false;
    for (int i = 1; i < argc; ++i) {
        if (!_wcsicmp(args[i], L"--view")) view = true;
        if (!_wcsicmp(args[i], L"--filter")) strict = true;
    }
    LocalFree(args);
    if (view) return RunViewer(hInstance, false);
    if (!strict && DriverNotRegistered()) return RunViewer(hInstance, true);
    if (!IsUserAnAdmin()) return StartElevatedFilter(nCmdShow);

	// If PeerBlock is already running, bring it to the forefront and exit this new instance.
    using MutexHandle = std::unique_ptr<void, decltype(&CloseHandle)>;
    MutexHandle pbmutex(CreateMutex(NULL, FALSE, g_pbmutex_name), &CloseHandle);
    DWORD mutexStatus = GetLastError();
    if (!pbmutex) return static_cast<int>(mutexStatus);
    if (mutexStatus == ERROR_ALREADY_EXISTS) {
        UINT msg = RegisterWindowMessage(_T("PeerBlockSetVisible"));
        if (msg) SendNotifyMessage(HWND_BROADCAST, msg, 0, TRUE);
        return 0;
    }

	path pathLog = path::base_dir()/L"peerblock.log";	// TODO: This should be a config-string!
	g_tlog.SetLogfile(pathLog.c_str());

	TRACEC("PeerBlock Starting");

	TCHAR buf[64];
	swprintf_s(buf, _countof(buf), L"%S", PB_BLDSTR);
	TRACEBUFC(buf);


	if(!CheckOS())
	{
		TRACEE("ERROR:  Failed checking for OS rev!");
		return -1;
	}

	// If PeerGuardian2 is already running, warn the user and then exit.
    MutexHandle pgmutex(CreateMutex(NULL, FALSE, g_pgmutex_name), &CloseHandle);
    mutexStatus = GetLastError();
    if (!pgmutex) return static_cast<int>(mutexStatus);
    if (mutexStatus == ERROR_ALREADY_EXISTS) {
        MessageBox(NULL, IDS_PGALREADYRUNNINGTEXT, IDS_PGALREADYRUNNING, MB_ICONWARNING|MB_OK);
        return 0;
    }

    const HRESULT com = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(com)) return static_cast<int>(com);

	{
		INITCOMMONCONTROLSEX icx={0};
		icx.dwSize=sizeof(icx);
		icx.dwICC=ICC_DATE_CLASSES|ICC_INTERNET_CLASSES|ICC_LISTVIEW_CLASSES|ICC_PROGRESS_CLASS|ICC_TAB_CLASSES|ICC_UPDOWN_CLASS|ICC_USEREX_CLASSES|ICC_WIN95_CLASSES;

		InitCommonControlsEx(&icx);
	}
	TRACES("Initialized common controls");

	RegisterColorPicker(hInstance);
	TRACES("Registered color picker");

    WSADATA data;
    int winsock = WSAStartup(WINSOCK_VERSION, &data);
    if (winsock) {
        CoUninitialize();
        return winsock;
    }
    InstallCrashHandler();

	try
	{
		// Spawn a new thread to handle the UI Dialog; this thread becomes the main workhorse of the program
		TRACEI("Creating main UI window");
        int initError = ERROR_GEN_FAILURE;
        HWND hwnd = CreateDialogParam(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_MAIN), NULL,
                                      Main_DlgProc, reinterpret_cast<LPARAM>(&initError));
        if (!hwnd) {
            DWORD error = GetLastError();
            exitCode = error ? static_cast<int>(error) : initError;
        } else if (initError) {
            exitCode = initError;
            DestroyWindow(hwnd);
        } else {
            g_config.Save(_T("peerblock.conf.bak"));
            TCHAR caption[256];
            swprintf_s(caption, _countof(caption), L"%S", PB_BLDSTR);
            SetWindowText(hwnd, caption);
            MSG msg = {};
            BOOL result;
            while ((result = GetMessage(&msg, NULL, 0, 0)) > 0) {
                TranslateMessage(&msg);
                DispatchMessage(&msg);
            }
            exitCode = result < 0 ? static_cast<int>(GetLastError()) : static_cast<int>(msg.wParam);
        }
		TRACES("Message loop ended, shutting down PeerBlock");
	}
	catch(exception &ex)
	{
		exitCode = 1;
		UncaughtExceptionBox(NULL, ex, __FILE__, __LINE__);
	}
	catch(...)
	{
		exitCode = 1;
		UncaughtExceptionBox(NULL, __FILE__, __LINE__);
	}


	Shutdown();
	WSACleanup();
	CoUninitialize();

	TRACES("PeerBlock is now exiting, due to user request.  Have a nice day!");
	return exitCode;

} // End of _tWinMain()
