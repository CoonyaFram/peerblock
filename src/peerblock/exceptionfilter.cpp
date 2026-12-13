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
#include "exceptionfilter.h"

namespace {
WCHAR dumpPath[MAX_PATH];

LONG WINAPI WriteCrashDump(EXCEPTION_POINTERS *exception)
{
    HMODULE library = LoadLibraryExW(L"dbghelp.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!library) return EXCEPTION_CONTINUE_SEARCH;

    auto writeDump = reinterpret_cast<decltype(&MiniDumpWriteDump)>(
        GetProcAddress(library, "MiniDumpWriteDump"));
    BOOL written = FALSE;
    if (writeDump) {
        HANDLE file = CreateFileW(dumpPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                                  FILE_ATTRIBUTE_NORMAL, NULL);
        if (file != INVALID_HANDLE_VALUE) {
            MINIDUMP_EXCEPTION_INFORMATION info = {GetCurrentThreadId(), exception, FALSE};
            written = writeDump(GetCurrentProcess(), GetCurrentProcessId(), file, MiniDumpNormal,
                                &info, NULL, NULL);
            CloseHandle(file);
        }
    }
    FreeLibrary(library);
    return written ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}
}

void InstallCrashHandler()
{
    DWORD length = GetModuleFileNameW(NULL, dumpPath, _countof(dumpPath));
    if (!length || length >= _countof(dumpPath)) return;
    WCHAR *name = wcsrchr(dumpPath, L'\\');
    if (!name) return;
    ++name;
    if (wcscpy_s(name, _countof(dumpPath) - (name - dumpPath), L"peerblock.dmp") == 0)
        SetUnhandledExceptionFilter(WriteCrashDump);
}
