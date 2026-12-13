/*
	Original code copyright (C) 2004-2005 Cory Nelson
	PeerBlock modifications copyright (C) 2010 PeerBlock, LLC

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
using namespace std;

static const UINT DESTROY_TIMER=1;

static IPicture *g_img;

static void Splash_OnDestroy(HWND) {
    if (g_img) { g_img->Release(); g_img = NULL; }
}

static BOOL Splash_OnInitDialog(HWND hwnd, HWND, LPARAM) {
    HMODULE module = GetModuleHandle(NULL);
    HRSRC resource = FindResource(module, MAKEINTRESOURCE(IDR_SPLASH), _T("BINARY"));
    const DWORD size = resource ? SizeofResource(module, resource) : 0;
    const BYTE *data = size ? static_cast<const BYTE*>(LockResource(LoadResource(module, resource))) : NULL;
    IStream *stream = data ? SHCreateMemStream(data, size) : NULL;
    if (stream) {
        OleLoadPicture(stream, 0, FALSE, IID_IPicture, reinterpret_cast<void**>(&g_img));
        stream->Release();
    }
    OLE_XSIZE_HIMETRIC imageWidth;
    OLE_YSIZE_HIMETRIC imageHeight;
    OLE_HANDLE bitmap = 0;
    if (!g_img || FAILED(g_img->get_Width(&imageWidth)) || FAILED(g_img->get_Height(&imageHeight)) ||
        FAILED(g_img->get_Handle(&bitmap))) {
        EndDialog(hwnd, 0);
        return FALSE;
    }
    MONITORINFO monitor = {sizeof(monitor)};
    GetMonitorInfo(MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY), &monitor);
#if _WIN32_WINNT >= 0x0A00
    const UINT dpi = GetDpiForWindow(hwnd);
#else
    HDC dc = GetDC(hwnd);
    const UINT dpi = dc ? GetDeviceCaps(dc, LOGPIXELSX) : 96;
    if (dc) ReleaseDC(hwnd, dc);
#endif
    const int width = MulDiv(imageWidth, dpi, 2540);
    const int height = MulDiv(imageHeight, dpi, 2540);
    const RECT &work = monitor.rcWork;
    MoveWindow(hwnd, work.left + (work.right - work.left - width) / 2,
        work.top + (work.bottom - work.top - height) / 2, width, height, TRUE);
    MoveWindow(GetDlgItem(hwnd, IDC_PICTURE), 0, 0, width, height, TRUE);
    SendDlgItemMessage(hwnd, IDC_PICTURE, STM_SETIMAGE, IMAGE_BITMAP, (LPARAM)bitmap);
    SetTimer(hwnd, DESTROY_TIMER, 1000, NULL);
    return FALSE;
}

static void Splash_OnTimer(HWND hwnd, UINT id) {
	if(id==DESTROY_TIMER) {
		AnimateWindow(hwnd, 500, AW_HIDE|AW_BLEND);
		EndDialog(hwnd, 0);
	}
}

INT_PTR CALLBACK Splash_DlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_INITDIALOG) ui::BindDialog(hwnd);
	try {
		switch(msg) {
			HANDLE_MSG(hwnd, WM_DESTROY, Splash_OnDestroy);
			HANDLE_MSG(hwnd, WM_INITDIALOG, Splash_OnInitDialog);
			HANDLE_MSG(hwnd, WM_TIMER, Splash_OnTimer);
			default: return 0;
		}
	}
	catch(exception &ex) {
		UncaughtExceptionBox(hwnd, ex, __FILE__, __LINE__);
		return 0;
	}
	catch(...) {
		UncaughtExceptionBox(hwnd, __FILE__, __LINE__);
		return 0;
	}
}
