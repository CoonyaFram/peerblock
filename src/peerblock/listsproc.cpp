//================================================================================================
//  listsproc.cpp
//
//  This file contains all the routines used to handle the List Manager window.
//================================================================================================

/*
	Original code copyright (C) 2004-2005 Cory Nelson
	PeerBlock modifications copyright (C) 2009-2014 PeerBlock, LLC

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
#include "viewer.h"
#include "rule_browser.h"
#include "resource.h"
using namespace std;


static INT_PTR g_ret;
static const UINT ID_CONTEXT_MAKESTATIC=200;
vector<DynamicList> g_deflists; // temporary storage of default lists

HWND g_hListsDlg = NULL;

//------------------------------------------------------------
// Internal routines.  If this were a class, these routines would be marked as Private.

struct DefaultList {
    LPCTSTR url, name;
    int check, view, direction, internet;
};
static const DefaultList defaults[] = {
    {L"http://list.iblocklist.com/lists/bluetack/level-1", L"Default P2P List", IDC_P2PLIST, IDC_OPENP2P, IDC_DIR_P2P, IDC_INTERNET_P2P},
    {L"http://list.iblocklist.com/lists/bluetack/spyware", L"Default Spy List", IDC_SPYLIST, IDC_OPENSPY, IDC_DIR_SPY, IDC_INTERNET_SPY},
    {L"http://list.iblocklist.com/lists/bluetack/ads-trackers-and-bad-pr0n", L"Default Ads List", IDC_ADSLIST, IDC_OPENADS, IDC_DIR_ADS, IDC_INTERNET_ADS},
    {L"http://list.iblocklist.com/lists/bluetack/edu", L"Default Edu List", IDC_EDULIST, IDC_OPENEDU, IDC_DIR_EDU, IDC_INTERNET_EDU}
};
static const DefaultList *DefaultFor(const tstring &url) {
    for (const auto &d : defaults)
        if (url == d.url || (url.compare(0, 8, L"https://") == 0 && url.compare(8, tstring::npos, d.url+7) == 0)) return &d;
    return nullptr;
}
static DynamicList *ConfiguredDefault(const DefaultList &d) {
    for (auto &l : g_deflists) if (DefaultFor(l.Url) == &d) return &l;
    return nullptr;
}
static void DisplayDefault(HWND hwnd, const DefaultList &d, bool enabled) {
    CheckDlgButton(hwnd, d.check, enabled ? BST_CHECKED : BST_UNCHECKED);
    EnableWindow(GetDlgItem(hwnd, d.view), enabled);
    EnableWindow(GetDlgItem(hwnd, d.direction), enabled);
    EnableWindow(GetDlgItem(hwnd, d.internet), enabled);
}

static void Lists_OnClose(HWND hwnd)
{
	TRACEI("[listsproc] [Lists_OnClose]  > Entering routine.");

	HWND list=GetDlgItem(hwnd, IDC_LIST);
	int count=ListView_GetItemCount(list);

	for(int i=0; i<count; i++)
	{
		LVITEM lvi={0};
		lvi.mask=LVIF_PARAM;
		lvi.iItem=i;
		ListView_GetItem(list, &lvi);

		List *l=(List*)lvi.lParam;

		if (!l) continue; // The built-in exception list has per-entry scope and direction.
		bool checked=(ListView_GetCheckState(list, i)!=0);

		if(l->Enabled!=checked)
		{
			l->Enabled=checked;
            if (const auto *feed = dynamic_cast<const DynamicList*>(l))
                if (checked && !path::exists(feed->File())) g_ret |= LISTS_NEEDUPDATE;
			g_ret|=LISTS_NEEDRELOAD;
		}
	}

	for (const auto &d : defaults) if (auto *item = ConfiguredDefault(d)) {
        const auto direction = ReadListDirection(hwnd, d.direction);
        if (item->Direction != direction) g_ret |= LISTS_NEEDRELOAD;
        item->Direction = direction;
    }
    EndDialog(hwnd, g_ret);
	TRACEI("[listsproc] [Lists_OnClose]  < Leaving routine.");

} // End of Lists_OnClose()



//================================================================================================
//
//  InsertItem(*plist)
//
//    - Called by lots of people
//
/// <summary>
///   Inserts a list into our Lists ListView.
/// </summary>
/// <remarks>
///   Note that there are two InsertItem routines.  This one takes a List pointer as the third arg.
/// </remarks>
//
static tstring ListTypeText(const List &item) {
    tstring text = LoadString(item.Type == List::Allow ? IDS_ALLOW : IDS_BLOCK);
    return text + L" / " + ui::Text(item.Direction == rules::Inbound ? L"Inbound" : item.Direction == rules::Outbound ? L"Outbound" : L"Both");
}
static tstring UpdateState(const List &item) {
    const auto *feed = dynamic_cast<const DynamicList*>(&item);
    if (!item.Enabled) return ui::Text(L"Disabled");
    tstring applied;
    if (auto index = ActiveRules()) {
        for (const auto &source : index->sources) {
            if (source.key != item.Key || !source.modified || !source.enabled) continue;
            if (item.InternetOnly && source.coverage.excluded) {
                applied = ui::Text(source.coverage.internet ? L"Internet only" :
                    L"0 in scope. For a LAN list, clear 'Apply only to Internet IPs' in Edit.");
                applied += L"  ";
            }
            if (feed) {
                const bool rawCount = IsViewerMode() || (item.InternetOnly && source.coverage.excluded);
                applied += ui::Format(rawCount ? L"Loaded %1%" : L"Applied %1%", {std::to_wstring(source.rowCount)}) + L"  ";
            }
            break;
        }
    }
    if (!feed) return applied + ui::Text(L"Local file");
    bool cached = path::exists(feed->File());
    if (!cached && !applied.empty()) return applied + ui::Text(L"Missing on disk");
    if (feed->FailedUpdate) return applied + (cached ? ui::Text(L"Update failed or on hold") : ui::Text(L"Update failed; no saved list"));
    if (!cached) return IsViewerMode() ? ui::Text(L"No cached download") : ui::Text(L"Awaiting download");
    tm checked{};
    wchar_t time[48]{};
    if (feed->LastUpdate && localtime_s(&checked, &feed->LastUpdate) == 0 &&
        wcsftime(time, 48, L"%Y-%m-%d %H:%M", &checked)) return applied + ui::Format(L"Checked %1%", {time});
    return applied + ui::Text(L"Saved list");
}

static void InsertItem(HWND list, int index, List *plist)
{
	LVITEM lvi={0};
	lvi.mask=LVIF_TEXT|LVIF_PARAM;
	lvi.iItem=index;

	lvi.iSubItem=0;
	lvi.lParam=(LPARAM)plist;

	tstring displayed;
	if(StaticList *l=dynamic_cast<StaticList*>(plist))
		lvi.pszText=(LPTSTR)l->File.c_str();
	else if(DynamicList *l=dynamic_cast<DynamicList*>(plist))
		{
        displayed = l->DisplayUrl();
        lvi.pszText=(LPTSTR)displayed.c_str();
    }

	ListView_InsertItem(list, &lvi);

	lvi.mask=LVIF_TEXT;

	tstring buf=ListTypeText(*plist);

	lvi.iSubItem=1;
	lvi.pszText=(LPTSTR)buf.c_str();
	ListView_SetItem(list, &lvi);

	lvi.iSubItem=2;
	lvi.pszText=(LPTSTR)plist->Description.c_str();
	ListView_SetItem(list, &lvi);

	tstring status = UpdateState(*plist);
    ListView_SetItemText(list, index, 3, &status[0]);

    ListView_SetCheckState(list, index, plist->Enabled?TRUE:FALSE);

} // End of InsertItem()



//================================================================================================
//
//  InsertItem(&plist)
//
//    - Called by lots of people
//
/// <summary>
///   Inserts a list into our Lists ListView.
/// </summary>
/// <remarks>
///   Note that there are two InsertItem routines.  This one takes a List ref as the third arg.
/// </remarks>
//
static void InsertItem(HWND list, int index, List &plist)
{
	List *nlist = {0};

	if(StaticList *l=dynamic_cast<StaticList*>(&plist))
		nlist=new StaticList(*l);
	else if(DynamicList *l=dynamic_cast<DynamicList*>(&plist))
		nlist=new DynamicList(*l);

	if (nlist)
		InsertItem(list, index, nlist);

} // End of InsertItem()



//================================================================================================
//
//  InsertColumn()
//
//    - Called from Lists_OnInitDialog()
//
/// <summary>
///   Inserts a new column into our Lists ListView.
/// </summary>
//
static void InsertColumn(HWND hList, INT iSubItem, INT iWidth, UINT idText)
{
	LVCOLUMN lvc={0};

	lvc.mask=LVCF_FMT|LVCF_WIDTH|LVCF_TEXT|LVCF_SUBITEM;
	lvc.fmt=LVCFMT_LEFT;
	lvc.cx=iWidth;
	lvc.iSubItem=iSubItem;

	tstring buf=LoadString(idText);
	lvc.pszText=(LPTSTR)buf.c_str();

	ListView_InsertColumn(hList, iSubItem, &lvc);

} // End of InsertColumn()



//================================================================================================
//
//  Lists_OnCommand()
//
//    - Called by Lists_DlgProc()
//
/// <summary>
///   Handles clicks on buttons/items on List Manager window.
/// </summary>
//
// A fixed first row is owned by the application. Ordinary file/feed rows have a List pointer.
static void UpdateExceptionRow(HWND list) {
    const auto count = ui::Format(L"%1% entries", {std::to_wstring(g_config.Exceptions.size())});
    ListView_SetItemText(list, 0, 3, const_cast<wchar_t*>(count.c_str()));
}
static void OpenExceptions(HWND hwnd, HWND list) {
    std::vector<const List*> sources;
    for (const auto &item : g_deflists) sources.push_back(&item);
    for (int row = 1; row < ListView_GetItemCount(list); ++row) {
        LVITEM item{};
        item.mask = LVIF_PARAM;
        item.iItem = row;
        if (ListView_GetItem(list, &item) && item.lParam) sources.push_back(reinterpret_cast<const List*>(item.lParam));
    }
    ShowExceptionList(hwnd, sources);
    UpdateExceptionRow(list);
}

static void OpenList(HWND hwnd, List &list) {
    if (g_viewer) {
        // Commit the manager's pending choices to this session before opening its index.
        g_viewer->browseSource = list.Key;
        g_ret |= LISTS_BROWSE;
        Lists_OnClose(hwnd);
    } else {
        const auto before = g_config.StaticLists.size();
        if (DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_LIST), hwnd,
                              List_DlgProc, reinterpret_cast<LPARAM>(&list)) == IDOK) g_ret |= LISTS_NEEDRELOAD;
        HWND rows = GetDlgItem(hwnd, IDC_LIST);
        for (size_t i = before; i < g_config.StaticLists.size(); ++i) {
            InsertItem(rows, ListView_GetItemCount(rows), g_config.StaticLists[i]);
            g_ret |= LISTS_NEEDRELOAD;
        }
    }
}

static void Lists_OnCommand(HWND hwnd, int id, HWND hwndCtl, UINT codeNotify)
{
    HWND rows = GetDlgItem(hwnd, IDC_LIST);
    if (ListView_GetItemState(rows, 0, LVIS_SELECTED)) {
        if (id == IDC_OPEN || id == IDC_EDIT) {
            if (ListView_GetSelectedCount(rows) == 1) OpenExceptions(hwnd, rows);
            return;
        }
        if (id == IDC_REMOVE || id == ID_CONTEXT_EXPORTTO || id == ID_CONTEXT_MAKESTATIC) return;
    }
    if (g_viewer && (id == IDC_CREATE || id == ID_CONTEXT_MAKESTATIC || id == ID_CONTEXT_EXPORTTO)) return;
	for (const auto &d : defaults) {
        if (id == d.internet) {
            // The wizard also hosts this page and can finish without WM_CLOSE.
            if (auto *item = ConfiguredDefault(d)) {
                item->InternetOnly = IsDlgButtonChecked(hwnd, d.internet) == BST_CHECKED;
                g_ret |= LISTS_NEEDRELOAD;
            }
            return;
        }
        if (id == d.check) {
            bool enabled = IsDlgButtonChecked(hwnd, d.check) == BST_CHECKED;
            auto *item = ConfiguredDefault(d);
            if (!item && enabled) {
                g_deflists.emplace_back();
                item = &g_deflists.back();
                item->Url = d.url;
                item->InternetOnly = true;
                item->Description = ui::Text(d.name);
            }
            if (item) item->Enabled = enabled;
            DisplayDefault(hwnd, d, enabled);
            g_ret |= enabled ? LISTS_NEEDUPDATE : LISTS_NEEDRELOAD;
            return;
        }
        if (id == d.view) {
            auto *item = ConfiguredDefault(d);
            if (item) OpenList(hwnd, *item);
            return;
        }
    }
    switch(id) {
        case IDC_BROWSE_RULES:
            g_ret |= LISTS_BROWSE;
            Lists_OnClose(hwnd);
            break;
        case IDC_ADD:
		{
			List *l = {0};
			if(DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_ADDLIST), hwnd, AddList_DlgProc, (LPARAM)&l)==IDOK)
			{
				tstring s;

				if(DynamicList *dl=dynamic_cast<DynamicList*>(l))
					s=dl->Url;
				else if(StaticList *sl=dynamic_cast<StaticList*>(l))
					s=sl->File.file_str();

				if (s.empty())
				{
					TRACEW("[listsproc] [Lists_OnCommand]    no list to add");
					delete l;
					break;
				}

				if (const auto *d = dynamic_cast<DynamicList*>(l) ? DefaultFor(s) : nullptr) {
                    auto *item = ConfiguredDefault(*d);
                    if (!item) {
                        g_deflists.push_back(*static_cast<DynamicList*>(l));
                        item = &g_deflists.back();
                        if (item->Description.empty()) item->Description = ui::Text(d->name);
                        SendDlgItemMessageW(hwnd, d->direction, CB_SETCURSEL, item->Direction-1, 0);
                        CheckDlgButton(hwnd, d->internet, item->InternetOnly ? BST_CHECKED : BST_UNCHECKED);
                    }
                    item->Enabled = true;
                    DisplayDefault(hwnd, *d, true);
                    g_ret |= LISTS_NEEDUPDATE;
                    delete l;
                    break;
                }

                HWND list=GetDlgItem(hwnd, IDC_LIST);

				int index = -1;
                for (int pos = 0; pos < ListView_GetItemCount(list); ++pos) {
                    LVITEM row{};
                    row.iItem = pos;
                    row.mask = LVIF_PARAM;
                    if (!ListView_GetItem(list, &row)) continue;
                    auto *existing = reinterpret_cast<List*>(row.lParam);
                    auto *remote = dynamic_cast<DynamicList*>(existing);
                    auto *local = dynamic_cast<StaticList*>(existing);
                    if ((remote && remote->Url == s) || (local && local->File.file_str() == s)) {
                        index = pos;
                        break;
                    }
                }
                if(index==-1)
				{
					InsertItem(list, ListView_GetItemCount(list), l);

					if(typeid(*l)==typeid(DynamicList))
						g_ret|=LISTS_NEEDUPDATE;
					g_ret|=LISTS_NEEDRELOAD;
				}
				else
				{
					delete l;

					int count=ListView_GetItemCount(list);
					for(int i=0; i<count; i++)
					{
						if(i==index)
						{
							ListView_EnsureVisible(list, i, FALSE);
							ListView_SetItemState(list, i, LVIS_SELECTED|LVIS_FOCUSED, LVIS_SELECTED|LVIS_FOCUSED);
						}
						else ListView_SetItemState(list, i, 0, LVIS_SELECTED);
					}
				}
			}
		} break;


		case IDC_EDIT:
		{
			HWND list=GetDlgItem(hwnd, IDC_LIST);
			int index=ListView_GetNextItem(list, -1, LVNI_SELECTED);

			if(index!=-1)
			{
				LVITEM lvi={0};
				lvi.iItem=index;
				lvi.mask=LVIF_PARAM;
				ListView_GetItem(list, &lvi);

				List *plist=(List*)lvi.lParam;

				INT_PTR ret=DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_EDITLIST), hwnd, EditList_DlgProc, (LPARAM)&plist);
				if(ret)
				{
					g_ret|=ret;

					lvi.lParam=(LPARAM)plist;
					ListView_SetItem(list, &lvi);

					tstring type=ListTypeText(*plist);
                    tstring status=UpdateState(*plist);
                    ListView_SetItemText(list, index, 3, &status[0]);

					ListView_SetItemText(list, index, 1, (LPTSTR)type.c_str());
					ListView_SetItemText(list, index, 2, (LPTSTR)plist->Description.c_str());

					if(StaticList *l=dynamic_cast<StaticList*>(plist))
					{
						ListView_SetItemText(list, index, 0, (LPTSTR)l->File.c_str());
					}
					else if(DynamicList *l=dynamic_cast<DynamicList*>(plist))
					{
						const auto displayed = l->DisplayUrl();
                        ListView_SetItemText(list, index, 0, (LPTSTR)displayed.c_str());

						if(!path::exists(l->File()))
							g_ret|=LISTS_NEEDUPDATE;
					}
				}
			}
		} break;


		case IDC_REMOVE:
		{
			HWND list=GetDlgItem(hwnd, IDC_LIST);

			stack<int> items;

			for(int index=ListView_GetNextItem(list, -1, LVNI_SELECTED); index!=-1; index=ListView_GetNextItem(list, index, LVNI_SELECTED))
				items.push(index);

			if(!items.empty())
				g_ret|=LISTS_NEEDRELOAD;

			while(!items.empty())
			{
				int index=items.top(); items.pop();

				LVITEM lvi={0};
				lvi.iItem=index;
				lvi.mask=LVIF_PARAM;
				ListView_GetItem(list, &lvi);
				ListView_DeleteItem(list, index);

				List *l=(List*)lvi.lParam;
				delete l;
			}
		} break;


		case IDC_OPEN:
		{
			HWND list=GetDlgItem(hwnd, IDC_LIST);
			int index=ListView_GetNextItem(list, -1, LVNI_SELECTED);

			if(index!=-1)
			{
				LVITEM lvi={0};
				lvi.iItem=index;
				lvi.mask=LVIF_PARAM;
				ListView_GetItem(list, &lvi);

				if (lvi.lParam) OpenList(hwnd, *reinterpret_cast<List*>(lvi.lParam));
			}
		} break;


		case IDC_CREATE:
		{
			StaticList *sl = {0};

			if(DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_CREATELIST), hwnd, CreateList_DlgProc, (LPARAM)&sl)==IDOK)
			{
				if(DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_LIST), hwnd, List_DlgProc, (LPARAM)sl)==IDOK)
				{
					HWND list=GetDlgItem(hwnd, IDC_LIST);
					InsertItem(list, ListView_GetItemCount(list), sl);

					g_ret|=LISTS_NEEDRELOAD;
				}
				else delete sl;
			}
		} break;


		case ID_CONTEXT_EXPORTTO:
		{
			HWND list=GetDlgItem(hwnd, IDC_LIST);

			if(ListView_GetSelectedCount(list)>0)
			{
				TCHAR file[MAX_PATH]={0};

				OPENFILENAME ofn={0};
				ofn.lStructSize=sizeof(ofn);
				ofn.hwndOwner=hwnd;
				ofn.lpstrFile=file;
				const auto fileTypes = ui::FileTypes(_T("PeerBlock Text Lists (*.p2p)\0*.p2p\0PeerBlock Binary Lists (*.p2b)\0*.p2b\0"));
				ofn.lpstrFilter = fileTypes.c_str();
				ofn.lpstrDefExt=_T("p2p");
				ofn.nMaxFile=MAX_PATH;
				ofn.Flags=OFN_HIDEREADONLY|OFN_PATHMUSTEXIST|OFN_OVERWRITEPROMPT;

				if(GetSaveFileName(&ofn))
				{
					p2p::list l;

					for(int index=ListView_GetNextItem(list, -1, LVNI_SELECTED); index!=-1; index=ListView_GetNextItem(list, index, LVNI_SELECTED))
					{
						LVITEM lvi={0};
						lvi.iItem=index;
						lvi.mask=LVIF_PARAM;
						ListView_GetItem(list, &lvi);

						List *list=(List*)lvi.lParam;

						if(StaticList *lp=dynamic_cast<StaticList*>(list))
							LoadList(lp->File, l);
						else if(DynamicList *lp=dynamic_cast<DynamicList*>(list))
							LoadList(lp->File(), l);
					}

					SaveList(file, l, (ofn.nFilterIndex==1)?p2p::list::file_p2p:p2p::list::file_p2b);
				}
			}
		} break;


		case ID_CONTEXT_MAKESTATIC:
		{
			HWND list=GetDlgItem(hwnd, IDC_LIST);

			if(ListView_GetSelectedCount(list)==1 && MessageBox(hwnd, IDS_MAKESTATICTEXT, IDS_WARNING, MB_ICONQUESTION|MB_YESNO|MB_DEFBUTTON2)==IDYES)
			{
				TCHAR file[MAX_PATH]={0};

				OPENFILENAME ofn={0};
				ofn.lStructSize=sizeof(ofn);
				ofn.hwndOwner=hwnd;
				ofn.lpstrFile=file;

				const auto fileTypes = ui::FileTypes(_T("PeerBlock Text Lists (*.p2p)\0*.p2p\0PeerBlock Binary Lists (*.p2b)\0*.p2b\0"));

				ofn.lpstrFilter = fileTypes.c_str();
				ofn.lpstrDefExt=_T("p2p");

				ofn.nMaxFile=MAX_PATH;
				ofn.Flags=OFN_HIDEREADONLY|OFN_PATHMUSTEXIST|OFN_OVERWRITEPROMPT;

				if(GetSaveFileName(&ofn))
				{
					path p=path::relative_to(path::base_dir(), file);
					tstring fs=p.file_str();

					LVITEM lvi={0};
					lvi.mask=LVIF_PARAM;
					lvi.iItem=ListView_GetNextItem(list, -1, LVNI_SELECTED);
					ListView_GetItem(list, &lvi);

					auto *dl=dynamic_cast<DynamicList*>(reinterpret_cast<List*>(lvi.lParam));
					if (!dl) return;

					p2p::list l;
					LoadList(dl->File(), l);

					SaveList(file, l, (ofn.nFilterIndex==1)?p2p::list::file_p2p:p2p::list::file_p2b);

					StaticList *sl=new StaticList;
					sl->File=p;
					sl->Key = dl->Key;
                    sl->Direction = dl->Direction;
                    sl->InternetOnly = dl->InternetOnly;
                    sl->Enabled = dl->Enabled;
                    sl->Type=dl->Type;
					sl->Description=dl->Description;

					delete dl;

					lvi.mask=LVIF_TEXT|LVIF_PARAM;
					lvi.lParam=(LPARAM)sl;
					lvi.pszText=(LPTSTR)fs.c_str();
					ListView_SetItem(list, &lvi);
                    tstring status = UpdateState(*sl);
                    ListView_SetItemText(list, lvi.iItem, 3, &status[0]);

					g_ret|=LISTS_NEEDRELOAD;
				}
			}
		} break;
	}

} // End of Lists_OnCommand()



//================================================================================================
//
//  Lists_OnDestroy()
//
//    - Called by Windows
//
/// <summary>
///   Handles List Manager window destruction, and saves current set of lists to g_config.
/// </summary>
//
static void Lists_OnDestroy(HWND hwnd)
{
	// A background download may have finished while the manager was open.
    auto latest = std::move(g_config.DynamicLists);
    auto copyList = [&](DynamicList item) {
        auto found = std::find_if(latest.begin(), latest.end(), [&](const DynamicList &l) { return l.Key == item.Key && l.Url == item.Url; });
        if (found != latest.end()) {
            item.LastUpdate = found->LastUpdate;
            item.LastDownload = found->LastDownload;
            item.FailedUpdate = found->FailedUpdate;
            item.CacheByKey = found->CacheByKey;
        }
        g_config.DynamicLists.push_back(std::move(item));
    };
    g_config.StaticLists.clear();
	g_config.DynamicLists.clear();

	// Check default-lists first
	for(vector<DynamicList>::size_type i=0; i<g_deflists.size(); i++)
	{
		copyList(g_deflists[i]);
	}
	g_deflists.clear();

	// Now check non-standard lists
	HWND list=GetDlgItem(hwnd, IDC_LIST);
	int count=ListView_GetItemCount(list);

	for(int i=0; i<count; i++)
	{
		LVITEM lvi={0};
		lvi.iItem=i;
		lvi.mask=LVIF_PARAM;
		ListView_GetItem(list, &lvi);

		List *plist=(List*)lvi.lParam;

		if(StaticList *l=dynamic_cast<StaticList*>(plist))
			g_config.StaticLists.push_back(*l);
		else if(DynamicList *l=dynamic_cast<DynamicList*>(plist))
			copyList(*l);

		delete plist;
	}

	SaveListColumns(list, g_config.ListManagerColumns);

	SaveWindowPosition(hwnd, g_config.ListManagerWindowPos);

	std::sort(g_config.DynamicLists.begin(), g_config.DynamicLists.end());

	g_hListsDlg = NULL;

} // End of Lists_OnDestroy()



//================================================================================================
//
//  Lists_OnGetMinMaxInfo()
//
//    - Called by ???
//
/// <summary>
///   Returns size of the client area of our window.
/// </summary>
//
static void Lists_OnGetMinMaxInfo(HWND hwnd, LPMINMAXINFO lpMinMaxInfo)
{
	RECT rc={0};
	rc.right=349;
	rc.bottom=219;

	MapDialogRect(hwnd, &rc);

	lpMinMaxInfo->ptMinTrackSize.x=rc.right;
	lpMinMaxInfo->ptMinTrackSize.y=rc.bottom;

} // End of Lists_OnGetMinMaxInfo()



static void Lists_OnSize(HWND hwnd, UINT state, int cx, int cy);



//================================================================================================
//
//  Lists_OnInitDialog()
//
//    - Called by Lists_DlgProc()
//
/// <summary>
///   Sets up our List Manager window.  Configures our Lists ListView, reading in the master "list
///   of lists" from g_config.
/// </summary>
//
static BOOL Lists_OnInitDialog(HWND hwnd, HWND hwndFocus, LPARAM lParam)
{
	TRACEI("[listsproc] [Lists_OnInitDialog]  > Entering routine.");

	g_hListsDlg = hwnd;
    g_ret = 0;
    if (g_viewer) {
        SetWindowTextW(hwnd, ui::Text(L"List Manager - Viewer session"));
        EnableWindow(GetDlgItem(hwnd, IDC_CREATE), FALSE);
    }

	HWND list=GetDlgItem(hwnd, IDC_LIST);
	ListView_SetExtendedListViewStyle(list, LVS_EX_CHECKBOXES|LVS_EX_FULLROWSELECT|LVS_EX_LABELTIP);

	InsertColumn(list, 0, g_config.ListManagerColumns[0], IDS_FILE);
	InsertColumn(list, 1, g_config.ListManagerColumns[1], IDS_TYPE);
	InsertColumn(list, 2, g_config.ListManagerColumns[2], IDS_DESCRIPTION);
    InsertColumn(list, 3, g_config.ListManagerColumns[3], IDS_STATUS);

    LVITEM builtin{};
    builtin.mask = LVIF_TEXT;
    builtin.pszText = const_cast<wchar_t*>(ui::Text(L"Allow and exclusion list"));
    ListView_InsertItem(list, &builtin);
    ListView_SetItemState(list, 0, 0, LVIS_STATEIMAGEMASK);
    ListView_SetItemText(list, 0, 1, const_cast<wchar_t*>(ui::Text(L"Per-entry rules")));
    ListView_SetItemText(list, 0, 2, const_cast<wchar_t*>(exception_file::RelativePath));
    UpdateExceptionRow(list);
    int index=1;

	for(vector<StaticList>::size_type i=0; i<g_config.StaticLists.size(); i++)
		InsertItem(list, index++, g_config.StaticLists[i]);

	g_deflists.clear();
    for (auto &item : g_config.DynamicLists) {
        if (DefaultFor(item.Url)) g_deflists.push_back(item);
        else InsertItem(list, index++, item);
    }
    for (const auto &d : defaults) {
        auto *item = ConfiguredDefault(d);
        InitListDirection(hwnd, item ? item->Direction : rules::Both, d.direction);
        CheckDlgButton(hwnd, d.internet, !item || item->InternetOnly ? BST_CHECKED : BST_UNCHECKED);
        DisplayDefault(hwnd, d, item && item->Enabled);
    }
    if(	g_config.ListManagerWindowPos.left!=0 || g_config.ListManagerWindowPos.top!=0 ||
		g_config.ListManagerWindowPos.right!=0 || g_config.ListManagerWindowPos.bottom!=0 )
	{
		SetWindowPos(hwnd, NULL,
			g_config.ListManagerWindowPos.left,
			g_config.ListManagerWindowPos.top,
			g_config.ListManagerWindowPos.right-g_config.ListManagerWindowPos.left,
			g_config.ListManagerWindowPos.bottom-g_config.ListManagerWindowPos.top,
			SWP_NOACTIVATE|SWP_NOOWNERZORDER|SWP_NOZORDER );
	}

	RECT rc;
	GetClientRect(hwnd, &rc);
	Lists_OnSize(hwnd, 0, rc.right, rc.bottom);

	// Load peerblock icon in the windows titlebar
	RefreshDialogIcon(hwnd);

	TRACEI("[listsproc] [Lists_OnInitDialog]  < Exiting routine.");
	return TRUE;

} // End of Lists_OnInitDialog()



//================================================================================================
//
//  Lists_OnNotify()
//
//    - Called by Lists_DlgProc()
//
/// <summary>
///   Handles list-selection and right-clicking.
/// </summary>
//
static INT_PTR Lists_OnNotify(HWND hwnd, int idCtrl, NMHDR *nmh)
{
	if(nmh->idFrom==IDC_LIST)
	{
        if (nmh->code == LVN_ITEMCHANGING) {
            const auto *change = reinterpret_cast<NMLISTVIEW*>(nmh);
            if (change->iItem == 0 && ((change->uOldState ^ change->uNewState) & LVIS_STATEIMAGEMASK) &&
                (change->uNewState & LVIS_STATEIMAGEMASK)) {
                SetWindowLongPtr(hwnd, DWLP_MSGRESULT, TRUE);
                return TRUE;
            }
        }
		if(nmh->code==LVN_ITEMCHANGED)
		{
			unsigned int num=ListView_GetSelectedCount(nmh->hwndFrom);

			BOOL open, edit, remove;

			switch(num)
			{
				case 0:
					open=FALSE;
					edit=FALSE;
					remove=FALSE;
					break;
				case 1:
					open=TRUE;
					edit=TRUE;
					remove=TRUE;
				break;
				default:
					open=FALSE;
					edit=FALSE;
					remove=TRUE;
			}

			EnableWindow(GetDlgItem(hwnd, IDC_OPEN), open);
			EnableWindow(GetDlgItem(hwnd, IDC_EDIT), edit);
			EnableWindow(GetDlgItem(hwnd, IDC_REMOVE), remove && !ListView_GetItemState(nmh->hwndFrom, 0, LVIS_SELECTED));
		}
		else if(nmh->code==NM_RCLICK)
		{
			int count=ListView_GetSelectedCount(nmh->hwndFrom);

			if(count>0)
			{
				NMITEMACTIVATE *nmia=(NMITEMACTIVATE*)nmh;

				HMENU menu=LoadMenu(GetModuleHandle(NULL), MAKEINTRESOURCE(IDR_LISTSCONTEXT));
				ui::TranslateMenu(menu);
				HMENU context=GetSubMenu(menu, 0);
                const bool managed = ListView_GetItemState(nmh->hwndFrom, 0, LVIS_SELECTED) != 0;
                if (g_viewer || managed) EnableMenuItem(context, ID_CONTEXT_EXPORTTO, MF_BYCOMMAND | MF_GRAYED);
                if (managed) EnableMenuItem(context, IDC_REMOVE, MF_BYCOMMAND | MF_GRAYED);

				if(count==1)
				{
					tstring buf;
					MENUITEMINFO info={0};

					info.cbSize=sizeof(info);
					info.fMask=MIIM_ID|MIIM_TYPE;
					info.fType=MFT_STRING;

					{
						LVITEM lvi={0};
						lvi.mask=LVIF_PARAM;
						lvi.iItem=nmia->iItem;
						ListView_GetItem(nmh->hwndFrom, &lvi);

						List *l=(List*)lvi.lParam;

						if(!g_viewer && dynamic_cast<DynamicList*>(l))
						{
							buf=LoadString(IDS_MAKESTATIC);
							info.wID=ID_CONTEXT_MAKESTATIC;
							info.dwTypeData=(LPTSTR)buf.c_str();
							InsertMenuItem(context, 1, TRUE, &info);
						}
					}

					InsertMenu(context, 0, MF_BYPOSITION|MF_SEPARATOR, 0, NULL);

					buf=LoadString(IDS_OPEN);
					info.wID=IDC_OPEN;
					info.dwTypeData=(LPTSTR)buf.c_str();
					InsertMenuItem(context, 0, TRUE, &info);
				}

				RECT rect;
				GetWindowRect(nmh->hwndFrom, &rect);

				SetForegroundWindow(hwnd);
				TrackPopupMenuEx(context, TPM_TOPALIGN, rect.left+nmia->ptAction.x, rect.top+nmia->ptAction.y, hwnd, NULL);
				DestroyMenu(menu);
			}
		}
		else if(nmh->code==NM_DBLCLK && ListView_GetSelectedCount(nmh->hwndFrom)==1)
			SendMessage(GetDlgItem(hwnd, IDC_EDIT), BM_CLICK, 0, 0);
	}
	else if(nmh->code==PSN_SETACTIVE)
		PropSheet_SetWizButtons(nmh->hwndFrom, PSWIZB_BACK|PSWIZB_NEXT);
	return FALSE;

} // End of Lists_OnNotify()



//================================================================================================
//
//  Lists_OnSize()
//
//    - Called by Lists_DlgProc()
//
/// <summary>
///   Handles resizing of the List Manager window.
/// </summary>
//
static void Lists_OnSize(HWND hwnd, UINT state, int cx, int cy)
{
	HWND list=GetDlgItem(hwnd, IDC_LIST);
	HWND open=GetDlgItem(hwnd, IDC_OPEN);
	HWND create=GetDlgItem(hwnd, IDC_CREATE);
	HWND add=GetDlgItem(hwnd, IDC_ADD);
	HWND edit=GetDlgItem(hwnd, IDC_EDIT);
	HWND remove=GetDlgItem(hwnd, IDC_REMOVE);
	HWND morelists=GetDlgItem(hwnd, IDC_BROWSE_RULES);
	HWND defgroup=GetDlgItem(hwnd, IDC_DEFGROUP);

	RECT openRect;
	GetWindowRect(open, &openRect);
    int buttonWidth = openRect.right - openRect.left;
    int buttonHeight = openRect.bottom - openRect.top;
    int padding = 7;

    RECT groupRect;
    GetWindowRect(defgroup, &groupRect);
    int groupHeight = groupRect.bottom - groupRect.top; 

    RECT morelistsRect;
    GetWindowRect(morelists, &morelistsRect);
    int morelistsHeight = morelistsRect.bottom - morelistsRect.top;

	HDWP dwp=BeginDeferWindowPos(8);

	DeferWindowPos(dwp, defgroup, NULL, padding, 2, cx-(2*padding), groupHeight, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER);
	DeferWindowPos(dwp, list, NULL, padding, groupHeight+(padding*2), cx-(2*padding), cy-groupHeight-(padding*5)-buttonHeight-morelistsHeight, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER);
	DeferWindowPos(dwp, open, NULL, padding, cy-padding-buttonHeight, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, create, NULL, buttonWidth+(padding*2), cy-padding-buttonHeight, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, add, NULL, cx-((buttonWidth+padding)*3), cy-padding-buttonHeight, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, edit, NULL, cx-((buttonWidth+padding)*2), cy-padding-buttonHeight, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, remove, NULL, cx-(buttonWidth+padding), cy-padding-buttonHeight, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, morelists, NULL, (cx-(morelistsRect.right-morelistsRect.left))/2, cy-2*padding-buttonHeight-morelistsHeight, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);

	EndDeferWindowPos(dwp);

	if(state==SIZE_RESTORED)
	{
		SaveWindowPosition(hwnd, g_config.ListManagerWindowPos);
	}

} // End of Lists_OnSize()



//================================================================================================
//
//  Lists_DlgProc()
//
//    - Called by Windows
//
/// <summary>
///   The List Manager's messageproc, it simply passes off handleable messages to the appropriate
///   subroutine.
/// </summary>
//
INT_PTR CALLBACK Lists_DlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (msg == WM_INITDIALOG) ui::BindDialog(hwnd);
	try
	{
		switch(msg)
		{
			HANDLE_MSG(hwnd, WM_CLOSE, Lists_OnClose);
			HANDLE_MSG(hwnd, WM_COMMAND, Lists_OnCommand);
			HANDLE_MSG(hwnd, WM_DESTROY, Lists_OnDestroy);
			HANDLE_MSG(hwnd, WM_GETMINMAXINFO, Lists_OnGetMinMaxInfo);
			HANDLE_MSG(hwnd, WM_INITDIALOG, Lists_OnInitDialog);
			HANDLE_MSG(hwnd, WM_NOTIFY, Lists_OnNotify);
			HANDLE_MSG(hwnd, WM_SIZE, Lists_OnSize);
			case WM_DIALOG_ICON_REFRESH:
				RefreshDialogIcon(hwnd);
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

} // End of Lists_DlgProc()
