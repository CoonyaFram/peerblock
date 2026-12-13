/*
	Original code copyright (C) 2004-2005 Cory Nelson
	PeerBlock modifications copyright (C) 2009-2010 PeerBlock, LLC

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

#include "loadingproc.h"
#include "resource.h"
#include "ui_language.h"
#include <commctrl.h>
#include <atomic>
#include <cstdint>
#include <thread>

namespace {
constexpr UINT LoadingDone = WM_APP + 1;
struct LoadingJob {
    HWND window, bar;
    LoadingData &data;
    std::atomic<bool> stopping{false};
    std::thread worker;

    LoadingJob(HWND hwnd, LoadingData &d)
        : window(hwnd), bar(GetDlgItem(hwnd, IDC_PROGRESS)), data(d), worker([this] { Run(); }) {}

    void Run() {
        unsigned last = 0;
        try {
            PostMessageW(bar, PBM_SETRANGE32, 0, 1000);
            data.Run([&](size_t done, size_t total) {
                if (stopping) return false;
                unsigned value = total && done < total ? static_cast<unsigned>(std::uint64_t(done) * 1000 / total) : 1000;
                if (value != last) {
                    PostMessageW(bar, PBM_SETPOS, value, 0);
                    last = value;
                }
                return true;
            });
            data.Completed = !stopping;
        } catch (...) { if (!stopping) data.Error = std::current_exception(); }
        PostMessageW(window, LoadingDone, data.Error ? 1 : 0, 0);
    }
    ~LoadingJob() {
        stopping = true;
        // Export reads dialog controls on the worker. Dispatch outstanding synchronous control messages.
        HANDLE handle = worker.native_handle();
        while (MsgWaitForMultipleObjects(1, &handle, FALSE, INFINITE, QS_SENDMESSAGE) == WAIT_OBJECT_0 + 1) {
            MSG message;
            PeekMessageW(&message, nullptr, 0, 0, PM_NOREMOVE | PM_QS_SENDMESSAGE);
        }
        worker.join();
    }
};
}

INT_PTR CALLBACK Loading_DlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_INITDIALOG) ui::BindDialog(hwnd);
    switch (msg) {
    case WM_INITDIALOG: {
        auto &data = *reinterpret_cast<LoadingData*>(lParam);
        if (data.Title) SetWindowText(hwnd, data.Title);
        if (data.Cancellable) {
            SetWindowLongPtrW(hwnd, GWL_STYLE, GetWindowLongPtrW(hwnd, GWL_STYLE) | WS_SYSMENU);
            SetWindowPos(hwnd, nullptr, 0,0,0,0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_FRAMECHANGED);
            auto bar = GetDlgItem(hwnd, IDC_PROGRESS);
            SetWindowLongPtrW(bar, GWL_STYLE, GetWindowLongPtrW(bar, GWL_STYLE) | PBS_MARQUEE);
            SendMessageW(bar, PBM_SETMARQUEE, TRUE, 50);
        }
        try {
            auto *job = new LoadingJob(hwnd, data);
            SetWindowLongPtr(hwnd, DWLP_USER, reinterpret_cast<LONG_PTR>(job));
        } catch (...) {
            data.Error = std::current_exception();
            EndDialog(hwnd, -1);
        }
        return TRUE;
    }
    case WM_COMMAND:
        if (LOWORD(wParam) != IDCANCEL) return FALSE;
        // fall through
    case WM_CLOSE: {
        auto *job = reinterpret_cast<LoadingJob*>(GetWindowLongPtr(hwnd, DWLP_USER));
        if (job && job->data.Cancellable) job->stopping = true;
        return TRUE;
    }
    case LoadingDone:
        EndDialog(hwnd, wParam ? -1 : 0);
        return TRUE;
    case WM_DESTROY: {
        auto *job = reinterpret_cast<LoadingJob*>(GetWindowLongPtr(hwnd, DWLP_USER));
        SetWindowLongPtr(hwnd, DWLP_USER, 0);
        delete job;
        return TRUE;
    }
    default:
        return FALSE;
    }
}
