//================================================================================================
//  portprofile.cpp
//
//  This file contains all the routines used to handle the editing of port sets: the window that
//  pops up after you click the "Ports" button on the Settings screen.
//================================================================================================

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
#include <boost/algorithm/string/trim.hpp>
#include "resource.h"
using namespace std;

HWND g_hPortProfileDlg = NULL;


static void PortProfile_OnClose(HWND hwnd)
{
	TRACEI("[portprofileproc] [PortProfile_OnClose]  > Entering routine.");
	EndDialog(hwnd, IDCANCEL);
	TRACEI("[portprofileproc] [PortProfile_OnClose]  < Leaving routine.");

} // End of PortProfile_OnClose()

static void PortProfile_OnDestroy(HWND hwnd) {
	g_hPortProfileDlg = NULL;
}

static BOOL PortProfile_OnInitDialog(HWND hwnd, HWND hwndFocus, LPARAM lParam)
{
	TRACEI("[portprofileproc] [PortProfile_OnInitDialog]  > Entering routine.");

	g_hPortProfileDlg = hwnd;

	PortProfile *profile = (PortProfile*) lParam;

	SetWindowLongPtr(hwnd, DWLP_USER, (LONG_PTR)profile);

	HWND hname = GetDlgItem(hwnd, IDC_PORTNAME);
	Edit_SetText(hname, profile->Name.c_str());

	if (profile->Type == Source) {
		CheckDlgButton(hwnd, IDC_SOURCEPORT, BST_CHECKED);
	}
	else if (profile->Type == Both){
		CheckDlgButton(hwnd, IDC_BOTHPORT, BST_CHECKED);
	}
	else {
		CheckDlgButton(hwnd, IDC_DESTINATIONPORT, BST_CHECKED);
	}

	tstringstream ports;
	for (vector<PortRange>::const_iterator iter = profile->Ports.begin(); iter != profile->Ports.end(); ++iter)
	{
		PortRange pr = (PortRange) *iter;

		ports << pr.Start;

		if (pr.End > pr.Start)
			ports << "-" << pr.End;

		ports << _T("\r\n");
	}

	HWND hports = GetDlgItem(hwnd, IDC_PORTPORTS);
	Edit_SetText(hports, ports.str().c_str());

	// Load peerblock icon in the windows titlebar
	RefreshDialogIcon(hwnd);

	TRACEI("[portprofileproc] [PortProfile_OnInitDialog]  < Leaving routine.");
	return TRUE;

} // End of PortProfile_OnInitDialog()



static void PortProfile_OnCommand(HWND hwnd, int id, HWND hwndCtl, UINT codeNotify)
{
	switch (id)
	{
		case IDOK:
		{
			TRACEI("[portprofileproc] [PortProfile_OnCommand]  > IDOK");
			PortProfile *pp = (PortProfile*)(LONG_PTR)GetWindowLongPtr(hwnd, DWLP_USER);

			tstring name = GetDlgItemText(hwnd, IDC_PORTNAME);
			PortProfile candidate;
            candidate.Name = name;
            candidate.Enabled = pp->Enabled;
            candidate.Type = IsDlgButtonChecked(hwnd, IDC_SOURCEPORT) == BST_CHECKED ? Source :
                IsDlgButtonChecked(hwnd, IDC_BOTHPORT) == BST_CHECKED ? Both : Destination;

            std::vector<tstring> lines;
            auto raw = GetDlgItemText(hwnd, IDC_PORTPORTS);
            boost::split(lines, raw, boost::is_any_of("\t\n\r,|"));
            auto port = [](tstring text, USHORT &out) {
                boost::trim(text);
                if (text.empty() || text.size() > 5 || text.find_first_not_of(L"0123456789") != tstring::npos) return false;
                const auto number = std::stoul(text);
                if (number > 65535) return false;
                out = static_cast<USHORT>(number);
                return true;
            };
            for (auto &line : lines) {
                boost::trim(line);
                if (line.empty()) continue;
                PortRange range{};
                const auto dash = line.find(L'-');
                if (!port(line.substr(0, dash), range.Start) ||
                    (dash != tstring::npos && (!port(line.substr(dash+1), range.End) || range.Start > range.End))) {
                    candidate.Ports.clear();
                    break;
                }
                if (dash == tstring::npos) range.End = range.Start;
                candidate.Ports.push_back(range);
            }
            if (candidate.Ports.empty()) {
                MessageBox(hwnd, ui::Text(L"Enter TCP ports from 0 to 65535 or ascending ranges."), L"PeerBlock", MB_ICONWARNING);
                SetFocus(GetDlgItem(hwnd, IDC_PORTPORTS));
                break;
            }
            *pp = std::move(candidate);
            EndDialog(hwnd, IDOK);

		} break; // End of IDOK

		case IDCANCEL:
		{
			TRACEI("[portprofileproc] [PortProfile_OnCommand]  > IDCANCEL");
			EndDialog(hwnd, IDCANCEL);
			TRACEI("[portprofileproc] [PortProfile_OnCommand]  < IDCANCEL");
		}
	}

} // End of PortProfile_OnCommand()



INT_PTR CALLBACK PortProfile_DlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == WM_INITDIALOG) ui::BindDialog(hwnd);
	try
	{
		switch(msg)
		{
			HANDLE_MSG(hwnd, WM_CLOSE, PortProfile_OnClose);
			HANDLE_MSG(hwnd, WM_COMMAND, PortProfile_OnCommand);
			HANDLE_MSG(hwnd, WM_INITDIALOG, PortProfile_OnInitDialog);
			HANDLE_MSG(hwnd, WM_DESTROY, PortProfile_OnDestroy);
			case WM_DIALOG_ICON_REFRESH:
				RefreshDialogIcon(hwnd);
				return 1;
			default: return 0;
		}
		return 0;
	}
	catch(exception &ex)
	{
		UncaughtExceptionBox(hwnd, ex, __FILE__, __LINE__);
		return 0;
	}
	catch(...)
	{
		UncaughtExceptionBox(hwnd, __FILE__, __LINE__);
		return 0;
	}

} // End of PortProfile_DlgProc()
