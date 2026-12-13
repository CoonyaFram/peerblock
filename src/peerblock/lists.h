/*
	Copyright (C) 2004-2005 Cory Nelson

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

#pragma once

#include "resource.h"
#include <p2p/list.hpp>
#include <windows.h>
#include "pathx.hpp"
#include "ui_language.h"
#include "exception_file.h"

void LoadLists(HWND parent, bool requireSuccess = false, bool readLocal = false);
bool RuntimeRefreshNeeded();
void RefreshRuntimeRules();
bool LoadList(path file, p2p::list &list);
struct FileVersion;
void SaveList(const std::wstring &file, const p2p::list &rows, p2p::list::file_type format, const FileVersion *expected = nullptr);
void AddPermanent(const p2p::list &entries, bool allow);
void ReplaceRuleExceptions(HWND owner, exception_file::Rows rows, bool saveToDisk);
void ShowExceptionList(HWND owner, const std::vector<const List*> &lists);
vector<DynamicList>::size_type FindUrl(tstring _url, vector<DynamicList> &_list);

extern p2p::list g_tempallow;
extern p2p::list g_tempblock;

inline void InitListDirection(HWND hwnd, unsigned direction, int id = IDC_RULE_DIRECTION) {
    HWND combo = GetDlgItem(hwnd, id);
    SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(ui::Text(L"Inbound")));
    SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(ui::Text(L"Outbound")));
    SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(ui::Text(L"Both")));
    SendMessageW(combo, CB_SETCURSEL, direction - 1, 0);
}
inline unsigned ReadListDirection(HWND hwnd, int id = IDC_RULE_DIRECTION) {
    LRESULT row = SendDlgItemMessageW(hwnd, id, CB_GETCURSEL, 0, 0);
    return row >= 0 && row <= 2 ? static_cast<unsigned>(row+1) : rules::Both;
}
