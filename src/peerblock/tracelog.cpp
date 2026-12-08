/*
	Copyright (C) 2009-2011 PeerBlock, LLC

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
#include "tracelog.h"

TraceLog::TraceLog() : level(TRACELOG_LEVEL_INFO) {}

void TraceLog::LogMessage(const TCHAR *message, TracelogLevel severity)
{
    if (severity > level.load(std::memory_order_relaxed)) return;
    ::mutex::scoped_lock guard(lock);
    if (!file.is_open()) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    file << boost::str(tformat(_T("[%1%/%2%/%3%] [%|4$0+2|:%|5$0+2|:%|6$0+2|.%|7$0+3|] [%|8$0+5|]  %9%\n"))
        % st.wMonth % st.wDay % st.wYear % st.wHour % st.wMinute % st.wSecond
        % st.wMilliseconds % GetCurrentThreadId() % message);
    if (severity <= TRACELOG_LEVEL_WARNING) file.flush();
}

void TraceLog::LogErrorMessage(tstring location, tstring message, DWORD error)
{
    LogMessage(location + L"  * Error:  " + message, TRACELOG_LEVEL_ERROR);
    wchar_t description[1024] = {};
    FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, error, 0, description, _countof(description), NULL);
    LogMessage(boost::str(tformat(L"%1%    - err:[%2%], desc:[%3%]") %
        location % error % description), TRACELOG_LEVEL_ERROR);
}

void TraceLog::SetLoglevel(TracelogLevel severity)
{
    level.store(severity, std::memory_order_relaxed);
}

void TraceLog::SetLogfile(tstring name)
{
    ::mutex::scoped_lock guard(lock);
    if (file.is_open()) file.close();
    filename = name;
    file.clear();
    file.open(filename.c_str(), std::ios::app);
    if (file) file << L"\n\nLogging Started...\n" << std::flush;
}

void TraceLog::StartLogging()
{
    ::mutex::scoped_lock guard(lock);
    SetLogfile(filename); // The process-local critical section is recursive.
}

void TraceLog::StopLogging()
{
    ::mutex::scoped_lock guard(lock);
    if (file.is_open()) file.close();
}
