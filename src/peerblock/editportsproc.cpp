/*
	Copyright (C) 2009-2014 PeerBlock, LLC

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

#include "mainproc.h"

// flag so that populating the list wont trigger any unnecessary notifications
// which may cause the checkboxes to be in an incorrect state
static bool finishedloading = false;

static TCHAR* GetPortTypeString(PortType type)
{
	const auto text = ui::Text(type == Destination ? L"Remote TCP" : type == Source ? L"Local TCP" : L"Both");
	return const_cast<TCHAR*>(text);
}

static void RestorePortControls(HWND hwnd) {
    finishedloading = false;
    CheckDlgButton(hwnd, IDC_HTTPPORT, g_config.PortSet.AllowHttp);
    CheckDlgButton(hwnd, IDC_FTPPORT, g_config.PortSet.AllowFtp);
    CheckDlgButton(hwnd, IDC_SMTPPORT, g_config.PortSet.AllowSmtp);
    CheckDlgButton(hwnd, IDC_POP3PORT, g_config.PortSet.AllowPop3);
    HWND list = GetDlgItem(hwnd, IDC_PORTS);
    ListView_DeleteAllItems(list);
    int idx = 0;
	for (vector<PortProfile>::size_type i = 0; i < g_config.PortSet.Profiles.size(); i++) {
		PortProfile profile = g_config.PortSet.Profiles[i];

		LVITEM lvi = {0};
		lvi.mask = LVIF_TEXT;
		lvi.iItem = idx++;

		lvi.iSubItem = 0;
		lvi.pszText = (LPTSTR) profile.Name.c_str();

		ListView_InsertItem(list, &lvi);

		lvi.iSubItem = 1;
		lvi.pszText = GetPortTypeString(profile.Type);
		ListView_SetItem(list, &lvi);

		ListView_SetCheckState(list, i, profile.Enabled);
	}
    EnableWindow(GetDlgItem(hwnd, IDC_EDIT), FALSE);
    EnableWindow(GetDlgItem(hwnd, IDC_REMOVE), FALSE);
    finishedloading = true;
}

static void SavePorts(HWND hwnd, PortSet next, bool redraw = true) {
    try {
        next.Merge();
        g_filter->setports(next.SourcePorts, next.DestinationPorts);
        g_config.PortSet = std::move(next);
    } catch (const std::exception &ex) {
        // Restore controls outside LVN_ITEMCHANGED to avoid recursive notifications.
        PostMessage(hwnd, WM_APP+150, 0, 0);
        ExceptionBox(hwnd, ex, __FILE__, __LINE__);
        return;
    }
    if (redraw) RestorePortControls(hwnd);
}

static void EditPorts_OnCommand(HWND hwnd, int id, HWND, UINT) {
    if (!finishedloading) return;
    if (id == IDC_HTTPPORT) {
        try { SetBlockHttp(IsDlgButtonChecked(hwnd, IDC_HTTPPORT) != BST_CHECKED); }
        catch (...) { RestorePortControls(hwnd); throw; }
        return;
    }
    HWND list = GetDlgItem(hwnd, IDC_PORTS);
    switch (id) {
    case IDC_FTPPORT: case IDC_SMTPPORT: case IDC_POP3PORT: {
        auto next = g_config.PortSet;
        next.AllowFtp = IsDlgButtonChecked(hwnd, IDC_FTPPORT) == BST_CHECKED;
        next.AllowSmtp = IsDlgButtonChecked(hwnd, IDC_SMTPPORT) == BST_CHECKED;
        next.AllowPop3 = IsDlgButtonChecked(hwnd, IDC_POP3PORT) == BST_CHECKED;
        SavePorts(hwnd, std::move(next), false);
        break;
    }
    case IDC_EDIT: case IDC_ADD: {
        const int idx = ListView_GetNextItem(list, -1, LVNI_SELECTED);
        if (id == IDC_EDIT && idx < 0) return;
        PortProfile p;
        if (id == IDC_EDIT) p = g_config.PortSet.Profiles.at(idx);
        else p.Enabled = true;
        if (DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_PORTPROFILE), hwnd,
                PortProfile_DlgProc, reinterpret_cast<LPARAM>(&p)) != IDOK) return;
        auto next = g_config.PortSet;
        if (id == IDC_EDIT) next.Profiles.at(idx) = std::move(p);
        else next.Profiles.push_back(std::move(p));
        SavePorts(hwnd, std::move(next));
        break;
    }
    case IDC_REMOVE: {
        if (MessageBox(hwnd, ui::Text(L"Are you sure you want to delete the selected profiles?"),
                       ui::Text(L"Delete profiles"), MB_YESNO | MB_DEFBUTTON2) != IDYES) return;
        auto next = g_config.PortSet;
        for (int i = ListView_GetItemCount(list)-1; i >= 0; --i)
            if (ListView_GetItemState(list, i, LVIS_SELECTED)) next.Profiles.erase(next.Profiles.begin()+i);
        SavePorts(hwnd, std::move(next));
        break;
    }
    }
}

static void EditPorts_OnSize(HWND hwnd, UINT state, int cx, int cy)
{
	HWND add=GetDlgItem(hwnd, IDC_ADD);
	HWND edit=GetDlgItem(hwnd, IDC_EDIT);
	HWND remove=GetDlgItem(hwnd, IDC_REMOVE);

	HWND ports=GetDlgItem(hwnd, IDC_PORTS);
	HWND defgroup=GetDlgItem(hwnd, IDC_DEFGROUP);

	RECT addRect;
	GetWindowRect(add, &addRect);
    int buttonWidth = addRect.right - addRect.left;
    int buttonHeight = addRect.bottom - addRect.top;
    int padding = 7;

    RECT groupRect;
    GetWindowRect(defgroup, &groupRect);
    int groupHeight = groupRect.bottom - groupRect.top; 

	HDWP dwp=BeginDeferWindowPos(8);

	DeferWindowPos(dwp, defgroup, NULL, padding, 5, cx-14, groupHeight, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER);
	DeferWindowPos(dwp, ports, NULL, padding, groupHeight+(padding*2), cx-14, cy-groupHeight-(padding*4)-buttonHeight, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER);
	DeferWindowPos(dwp, add, NULL, cx-((buttonWidth+padding)*3), cy-padding-buttonHeight, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, edit, NULL, cx-((buttonWidth+padding)*2), cy-padding-buttonHeight, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, remove, NULL, cx-(buttonWidth+padding), cy-padding-buttonHeight, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);

	EndDeferWindowPos(dwp);
}


static BOOL EditPorts_OnInitDialog(HWND hwnd, HWND hwndFocus, LPARAM lParam)
{
	CheckDlgButton(hwnd, IDC_HTTPPORT, g_config.PortSet.AllowHttp);
	CheckDlgButton(hwnd, IDC_FTPPORT, g_config.PortSet.AllowFtp);
	CheckDlgButton(hwnd, IDC_SMTPPORT, g_config.PortSet.AllowSmtp);
	CheckDlgButton(hwnd, IDC_POP3PORT, g_config.PortSet.AllowPop3);

	HWND list = GetDlgItem(hwnd, IDC_PORTS);
	ListView_SetExtendedListViewStyle(list, LVS_EX_CHECKBOXES|LVS_EX_FULLROWSELECT|LVS_EX_LABELTIP);

	LVCOLUMN lvc = {0};

	lvc.mask = LVCF_FMT|LVCF_WIDTH|LVCF_TEXT|LVCF_SUBITEM;
	lvc.fmt = LVCFMT_LEFT;
	lvc.cx = 300;
	lvc.iSubItem = 0;
	lvc.pszText = const_cast<TCHAR*>(ui::Text(L"Name"));

	ListView_InsertColumn(list, 0, &lvc);

	lvc.pszText = const_cast<TCHAR*>(ui::Text(L"TCP port"));
	lvc.cx = 100;

	ListView_InsertColumn(list, 1, &lvc);

	RestorePortControls(hwnd);
	finishedloading = true;

	return TRUE;
}


static INT_PTR EditPorts_OnNotify(HWND hwnd, int idCtrl, NMHDR *nmh) {
	if (finishedloading && (nmh->idFrom == IDC_PORTS))
	{
		switch(nmh->code)
		{
			case LVN_ITEMCHANGED:
			{
				unsigned int num = ListView_GetSelectedCount(nmh->hwndFrom);

				BOOL edit, remove;

				switch(num)
				{
					case 0:
						edit=FALSE;
						remove=FALSE;
						break;
					case 1:
						edit=TRUE;
						remove=TRUE;
					break;
					default:
						edit=FALSE;
						remove=TRUE;
				}

				EnableWindow(GetDlgItem(hwnd, IDC_EDIT), edit);
				EnableWindow(GetDlgItem(hwnd, IDC_REMOVE), remove);

				const auto *changed = reinterpret_cast<NMLISTVIEW*>(nmh);
                if (changed->iItem >= 0 && (changed->uChanged & LVIF_STATE) &&
                    ((changed->uNewState ^ changed->uOldState) & LVIS_STATEIMAGEMASK)) {
                    auto next = g_config.PortSet;
                    next.Profiles.at(changed->iItem).Enabled = ListView_GetCheckState(nmh->hwndFrom, changed->iItem) != 0;
                    SavePorts(hwnd, std::move(next), false);
                }
			} break;
			case NM_DBLCLK: {
				if (ListView_GetSelectedCount(nmh->hwndFrom) == 1) {
					SendMessage(GetDlgItem(hwnd, IDC_EDIT), BM_CLICK, 0, 0);
				}
			} break;
		}
	}

	return 0;
}


INT_PTR CALLBACK EditPorts_DlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == WM_INITDIALOG) ui::BindDialog(hwnd);
	try
	{
		switch(msg)
		{
			case WM_APP+150: RestorePortControls(hwnd); return TRUE;
			HANDLE_MSG(hwnd, WM_COMMAND, EditPorts_OnCommand);
			HANDLE_MSG(hwnd, WM_INITDIALOG, EditPorts_OnInitDialog);
			HANDLE_MSG(hwnd, WM_NOTIFY, EditPorts_OnNotify);
			HANDLE_MSG(hwnd, WM_SIZE, EditPorts_OnSize);
            case ui::LanguageChanged: {
                HWND list = GetDlgItem(hwnd, IDC_PORTS);
                ui::SetColumns(list, {ui::Text(L"Name"), ui::Text(L"Allow from")});
                int row = 0;
                for (const auto &profile : g_config.PortSet.Profiles) {
                    ListView_SetItemText(list, row, 1, GetPortTypeString(profile.Type));
                    ++row;
                }
                return TRUE;
            }
			case WM_PORTSETTINGSCHANGE:
				CheckDlgButton(hwnd, IDC_HTTPPORT, g_config.PortSet.AllowHttp);
				return 1;
			default: return 0;
		}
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

}
