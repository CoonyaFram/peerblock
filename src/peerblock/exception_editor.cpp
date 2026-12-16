#include "stdafx.h"
#include "resource.h"
#include "viewer.h"
#include <map>

namespace {
using rules::Exception;
using std::wstring;

const wchar_t *Direction(unsigned direction) {
    return ui::Text(direction == rules::Inbound ? L"Inbound" : direction == rules::Outbound ? L"Outbound" : L"Both");
}
using Targets = std::map<wstring, wstring>;
struct EntryDialog {
    const Targets &targets;
    Exception row;
    bool existing;
};
INT_PTR CALLBACK EntryProc(HWND hwnd, UINT msg, WPARAM w, LPARAM l) {
    try {
        auto *entry = reinterpret_cast<EntryDialog*>(GetWindowLongPtrW(hwnd, DWLP_USER));
        if (msg == WM_INITDIALOG) {
            ui::BindDialog(hwnd);
            entry = reinterpret_cast<EntryDialog*>(l);
            SetWindowLongPtrW(hwnd, DWLP_USER, l);
            HWND combo = GetDlgItem(hwnd, IDC_EXCEPTION_TARGET);
            for (const auto &target : entry->targets) {
                auto item = SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(target.second.c_str()));
                if (item < 0) throw std::bad_alloc();
                SendMessageW(combo, CB_SETITEMDATA, item, reinterpret_cast<LPARAM>(&target.first));
                if (target.first == entry->row.target) SendMessageW(combo, CB_SETCURSEL, item, 0);
            }
            InitListDirection(hwnd, entry->row.direction);
            if (entry->existing) {
                SetDlgItemTextW(hwnd, IDC_EXCEPTION_FIRST, entry->row.firstText().c_str());
                if (entry->row.firstText()!=entry->row.lastText())
                    SetDlgItemTextW(hwnd, IDC_EXCEPTION_LAST, entry->row.lastText().c_str());
            }
            return TRUE;
        }
        if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD(w) == IDCANCEL)) { EndDialog(hwnd, IDCANCEL); return TRUE; }
        if (!entry || msg != WM_COMMAND || LOWORD(w) != IDOK) return FALSE;
        wchar_t start[46]{}, end[46]{};
        GetDlgItemTextW(hwnd, IDC_EXCEPTION_FIRST, start, 46);
        GetDlgItemTextW(hwnd, IDC_EXCEPTION_LAST, end, 46);
        rules::Span range{};
        rules::Span6 v6{};
        const bool ipv6=p2p::parse6(start,v6.first);
        if (GetWindowTextLengthW(GetDlgItem(hwnd, IDC_EXCEPTION_FIRST)) > 45 ||
            GetWindowTextLengthW(GetDlgItem(hwnd, IDC_EXCEPTION_LAST)) > 45 ||
            (ipv6 ? (!p2p::parse6(*end ? end : start,v6.last) || v6.first>v6.last) :
                    !rules::ParseEditorRange(start,*end ? end : start,range))) {
            MessageBoxW(hwnd, ui::Text(L"Enter an IPv4 or IPv6 address, or two ordered addresses of the same family."),
                        ui::Text(L"Invalid list entry"), MB_OK | MB_ICONWARNING);
            return TRUE;
        }
        HWND combo = GetDlgItem(hwnd, IDC_EXCEPTION_TARGET);
        auto selected = SendMessageW(combo, CB_GETCURSEL, 0, 0);
        if (selected == CB_ERR) return TRUE;
        auto item = SendMessageW(combo, CB_GETITEMDATA, selected, 0);
        if (!item || item == CB_ERR) return TRUE;
        const auto &key = *reinterpret_cast<const wstring*>(item);
        const unsigned direction = ReadListDirection(hwnd);
        Exception proposed{key, range, direction,ipv6,v6};
        proposed.normalizeMapped();
        if (proposed.firstText()!=proposed.lastText() && (!entry->existing || !(entry->row == proposed))) {
            rules::Count6 number;
            if (ipv6) number.include(v6);
            const auto count = ipv6 ? number.text() : std::to_wstring(static_cast<std::uint64_t>(range.last) - range.first + 1);
            const auto message = ui::Format(L"This change applies to %1% addresses. Save this entry for %2% (%3%)?",
                                             {count, entry->targets.at(key), Direction(direction)});
            if (MessageBoxW(hwnd, message.c_str(), ui::Text(L"Confirm exception"), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES)
                return TRUE;
        }
        entry->row = std::move(proposed);
        EndDialog(hwnd, IDOK);
        return TRUE;
    } catch (const std::exception &e) {
        MessageBoxW(hwnd, ui::Diagnostic(e.what()).c_str(), L"PeerBlock", MB_OK | MB_ICONERROR);
        if (msg == WM_INITDIALOG) EndDialog(hwnd, IDCANCEL);
        return TRUE;
    }
}

struct Editor {
    const exception_file::Rows original = g_config.Exceptions;
    const exception_file::Snapshot openedFile = g_config.SavedExceptions;
    exception_file::Rows rows = original;
    Targets targets;
    wstring Cell(int row, int column) const {
        const auto &ex = rows.at(row);
        switch (column) {
        case 0: return targets.at(ex.target);
        case 1: return ex.firstText();
        case 2: return ex.lastText();
        default: return Direction(ex.direction);
        }
    }
    void Edit(HWND hwnd, int row) {
        EntryDialog entry{targets, row < 0 ? Exception{L"", {}, rules::Both} : rows.at(row), row >= 0};
        auto result = DialogBoxParamW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDD_EXCEPTION_ENTRY), hwnd,
                                      EntryProc, reinterpret_cast<LPARAM>(&entry));
        if (result == -1) throw std::runtime_error("Cannot open the allow and exclusion list.");
        if (result != IDOK) return;
        auto found = std::find(rows.begin(), rows.end(), entry.row);
        if (found != rows.end() && (row < 0 || found != rows.begin() + row)) {
            MessageBoxW(hwnd, ui::Text(L"This entry already exists."), ui::Text(L"Invalid list entry"), MB_OK);
            return;
        }
        if (row < 0) {
            row = static_cast<int>(rows.size());
            rows.push_back(std::move(entry.row));
        } else rows[row] = std::move(entry.row);
        HWND list = GetDlgItem(hwnd, IDC_LIST);
        ListView_SetItemCountEx(list, static_cast<int>(rows.size()), 0);
        ListView_SetItemState(list, row, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
        ListView_EnsureVisible(list, row, FALSE);
        InvalidateRect(list, nullptr, FALSE);
    }
};

INT_PTR CALLBACK EditorProc(HWND hwnd, UINT msg, WPARAM w, LPARAM l) {
    try {
        auto *editor = reinterpret_cast<Editor*>(GetWindowLongPtrW(hwnd, DWLP_USER));
        HWND list = GetDlgItem(hwnd, IDC_LIST);
        if (msg == WM_INITDIALOG) {
            ui::BindDialog(hwnd);
            editor = reinterpret_cast<Editor*>(l);
            SetWindowLongPtrW(hwnd, DWLP_USER, l);
            SetDlgItemTextW(hwnd, IDC_EXCEPTION_NOTICE, ui::Text(IsViewerMode() ?
                L"Save list writes only this list for future sessions, including filtering mode." :
                L"Changes are kept in lists\\exceptions.tsv when you select Save list."));
            ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
            const wchar_t *titles[] = {L"Rule applies to", L"From IP", L"To IP", L"Direction"};
            const int widths[] = {211, 119, 119, 80};
            for (int i = 0; i < 4; ++i) {
                LVCOLUMNW col{};
                col.mask = LVCF_TEXT | LVCF_WIDTH;
                col.pszText = const_cast<wchar_t*>(ui::Text(titles[i]));
                col.cx = MulDiv(widths[i], GetDpiForWindow(hwnd), 96);
                ListView_InsertColumn(list, i, &col);
            }
            ListView_SetItemCountEx(list, static_cast<int>(editor->rows.size()), 0);
            return TRUE;
        }
        if (!editor) return FALSE;
        if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD(w) == IDCANCEL)) { EndDialog(hwnd, IDCANCEL); return TRUE; }
        if (msg == WM_NOTIFY) {
            auto *n = reinterpret_cast<NMHDR*>(l);
            if (n->hwndFrom != list) return FALSE;
            if (n->code == LVN_GETDISPINFOW) {
                auto &item = reinterpret_cast<NMLVDISPINFOW*>(l)->item;
                if ((item.mask & LVIF_TEXT) && item.iItem >= 0 && static_cast<size_t>(item.iItem) < editor->rows.size())
                    lstrcpynW(item.pszText, editor->Cell(item.iItem, item.iSubItem).c_str(), item.cchTextMax);
            } else if (n->code == LVN_ITEMCHANGED) {
                bool selected = ListView_GetNextItem(list, -1, LVNI_SELECTED) >= 0;
                EnableWindow(GetDlgItem(hwnd, IDC_EDIT), selected);
                EnableWindow(GetDlgItem(hwnd, IDC_REMOVE), selected);
            } else if (n->code == NM_DBLCLK) {
                int row = reinterpret_cast<NMITEMACTIVATE*>(l)->iItem;
                if (row >= 0) editor->Edit(hwnd, row);
            }
            return FALSE;
        }
        if (msg != WM_COMMAND) return FALSE;
        int row = ListView_GetNextItem(list, -1, LVNI_SELECTED);
        switch (LOWORD(w)) {
        case IDC_ADD: editor->Edit(hwnd, -1); return TRUE;
        case IDC_EDIT: if (row >= 0) editor->Edit(hwnd, row); return TRUE;
        case IDC_REMOVE:
            if (row >= 0 && MessageBoxW(hwnd, ui::Text(L"Remove the selected entry from this list?"), ui::Text(L"Remove exception"),
                                       MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES) {
                ListView_SetItemState(list, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
                editor->rows.erase(editor->rows.begin() + row);
                ListView_SetItemCountEx(list, static_cast<int>(editor->rows.size()), 0);
                InvalidateRect(list, nullptr, FALSE);
            }
            return TRUE;
        case IDOK:
            if (editor->openedFile != g_config.SavedExceptions || editor->original != g_config.Exceptions)
                throw std::runtime_error("The entries changed while this window was open. Reopen the list before saving.");
            ReplaceRuleExceptions(hwnd, editor->rows, true);
            EndDialog(hwnd, IDOK);
            return TRUE;
        default: return FALSE;
        }
    } catch (const std::exception &e) {
        MessageBoxW(hwnd, ui::Diagnostic(e.what()).c_str(), ui::Text(L"List editor error"), MB_OK | MB_ICONERROR);
        if (msg == WM_INITDIALOG) EndDialog(hwnd, IDCANCEL);
        return TRUE;
    }
}
}

void ShowExceptionList(HWND owner, const std::vector<const List*> &lists) {
    Editor editor;
    editor.targets.emplace(L"", ui::Text(L"Allow across all lists (global)"));
    editor.targets.emplace(L"@block", ui::Text(L"Temporary blocks"));
    for (const auto *list : lists) if (list->Type == List::Block) {
        wstring title = list->Description;
        if (title.empty()) {
            if (auto *local = dynamic_cast<const StaticList*>(list)) title = local->File.file_str();
            else if (auto *feed = dynamic_cast<const DynamicList*>(list)) title = feed->DisplayUrl();
            if (title.empty()) title = list->Key;
        }
        if (g_viewer && !g_viewer->savedSourceKeys.count(list->Key)) title = ui::Format(L"Session-only source: %1%", {title});
        editor.targets.emplace(list->Key, std::move(title));
    }
    for (const auto &ex : editor.rows) if (!editor.targets.count(ex.target))
        editor.targets.emplace(ex.target, ui::Format(L"Unregistered source: %1%", {ex.target}));
    std::map<wstring, unsigned> counts;
    for (const auto &item : editor.targets) ++counts[item.second];
    for (auto &item : editor.targets) if (!item.first.empty() && counts[item.second] > 1) item.second += L" [" + item.first + L"]";
    if (DialogBoxParamW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDD_EXCEPTION_LIST), owner,
                        EditorProc, reinterpret_cast<LPARAM>(&editor)) == -1)
        throw std::runtime_error("Cannot open the allow and exclusion list.");
}
