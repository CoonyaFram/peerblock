#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "rule_browser.h"
#include "resource.h"
#include "ui_language.h"
#include "viewer.h"
#include <commctrl.h>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cwctype>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace {
using namespace rules;
using std::wstring;
constexpr UINT ShowSources = 5200, GlobalIP = 5201, FirstSource = 5210;
constexpr UINT Ready = WM_APP + 71;
const wchar_t *DirectionName(unsigned dir) {
    return ui::Text(dir == Inbound ? L"Inbound" : dir == Outbound ? L"Outbound" : L"Both");
}
wstring RangeName(Span range) {
    auto first = FormatIP(range.first);
    return range.first == range.last ? first : first + L" - " + FormatIP(range.last);
}
wstring RangeName6(const Span6 &range) {
    const auto first=p2p::format6w(range.first);
    return range.first==range.last ? first : first+L" - "+p2p::format6w(range.last);
}
bool Permit(HWND owner, const Hit &hit, unsigned ip, unsigned direction, bool whole, bool global,
            const Span6 *v6=nullptr) {
    Exception ex{global ? L"" : hit.key, whole ? hit.range : Span{ip, ip}, direction};
    if (!global) {
        const auto current = ActiveRules();
        if (!current || std::none_of(current->sources.begin(), current->sources.end(), [&](const Source &s) {
                return s.key == hit.key && (s.kind == Kind::Block || s.kind == Kind::TemporaryBlock); })) {
            MessageBoxW(owner, ui::Text(L"This source is no longer configured as a block list."), L"PeerBlock", MB_OK);
            return false;
        }
    }
    wstring count;
    if (v6) {
        ex.ipv6=true;
        ex.range6=*v6;
        Count6 size;
        size.include(*v6);
        count=size.text();
    } else count=std::to_wstring(static_cast<uint64_t>(ex.range.last)-ex.range.first+1);
    wstring message = global ? ui::Text(L"Allow across all lists") : ui::Format(L"Exclude from %1%", {hit.source});
    message += L"\n\n" + (v6 ? RangeName6(*v6) : RangeName(ex.range)) + L"\n";
    message += ui::Format(L"%1% address(es), %2%", {count, DirectionName(direction)});
    message += L"\n\n";
    message += ui::Text(IsViewerMode() ? L"Try this exception? To keep it, open the allow and exclusion list in List Manager and select Save list." : L"Save this exception to the allow and exclusion list?");
    if (MessageBoxW(owner, message.c_str(), ui::Text(L"Confirm exception"), MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES) return false;
    SaveRuleException(owner, ex, false);
    return true;
}
void AddActions(HMENU menu, UINT base, bool single, bool range) {
    if (single) AppendMenuW(menu, MF_STRING, base, ui::Text(L"Exclude only this IP from this list..."));
    if (range) {
        AppendMenuW(menu, MF_STRING, base+1, ui::Text(L"Exclude this entire entry from this list..."));
        AppendMenuW(menu, MF_STRING, base+2, ui::Text(L"Allow this entire entry across all lists..."));
    }
}
wstring Text(HWND control) {
    const int length = GetWindowTextLengthW(control);
    wstring text(length+1, L'\0');
    int copied = GetWindowTextW(control, &text[0], length+1);
    text.resize(copied);
    return text;
}
bool ContainsText(const wstring &value, const wstring &needle) {
    return std::search(value.begin(), value.end(), needle.begin(), needle.end(),
        [](wchar_t a, wchar_t b) { return std::towlower(a) == std::towlower(b); }) != value.end();
}
bool IsBlock(Kind k) { return k == Kind::Block || k == Kind::TemporaryBlock; }
bool IsException(const Source &s) { return s.kind == Kind::Exception || (s.kind == Kind::OverrideAllow && s.key.empty()); }
wstring SourceTitle(const Source &s) {
    if (s.kind == Kind::TemporaryBlock || s.kind == Kind::OverrideAllow) return ui::Text(s.name.c_str());
    if (s.kind == Kind::Exception && s.name.empty()) return ui::Text(L"Removed source");
    return s.name;
}
const wchar_t *State(const Source &s) {
    if (!s.enabled) return ui::Text(L"Disabled");
    if (IsException(s)) return s.key.empty() ? ui::Text(L"Global permit") : ui::Text(L"Source exception");
    return IsBlock(s.kind) ? ui::Text(L"Block") : ui::Text(L"Allow");
}
int Combo(HWND hwnd, int id) { return static_cast<int>(SendDlgItemMessageW(hwnd, id, CB_GETCURSEL, 0, 0)); }
void Fill(HWND hwnd, int id, std::initializer_list<const wchar_t*> choices) {
    for (auto s : choices) SendDlgItemMessageW(hwnd, id, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(ui::Text(s)));
    SendDlgItemMessageW(hwnd, id, CB_SETCURSEL, 0, 0);
}
struct Query {
    std::shared_ptr<const Index> index;
    wstring text;
    int state = 0, dir = 0;
    unsigned version = 0;
};
struct Result {
    Query query;
    std::vector<unsigned> rows;
    std::array<std::vector<unsigned>, 2> contributors;
    bool identity = false, byIP = false, byIPv6=false;
    IP6 ip6{};
    size_t unavailable = 0;
    unsigned ip = 0;
};
struct Browser {
    HWND hwnd = nullptr, list = nullptr;
    const Trace *event = nullptr;
    wstring sourceKey;
    bool example = false;
    void SetBrowseTitle() const {
        wstring title = ui::Text(L"Browse filter lists");
        if (!sourceKey.empty()) {
            const auto index = ActiveRules();
            if (index) for (const auto &s : index->sources)
                if (s.key == sourceKey) { title = SourceTitle(s); break; }
        }
        if (IsViewerMode()) title = ui::Format(L"%1% - Viewer session", {title});
        SetWindowTextW(hwnd, title.c_str());
    }
    std::atomic<unsigned> version{0};
    std::atomic<bool> closing{false};
    std::mutex lock;
    std::condition_variable changed;
    Query requested;
    std::shared_ptr<const Index> watched;
    Result ready, shown;
    std::thread worker;
    std::string error;
    void Search() {
        if (event) return;
        Query query;
        query.index = watched = ActiveRules();
        query.text = Text(GetDlgItem(hwnd, IDC_RULE_SEARCH));
        query.state = Combo(hwnd, IDC_RULE_STATE);
        query.dir = Combo(hwnd, IDC_RULE_DIRECTION);
        {
            std::lock_guard<std::mutex> guard(lock);
            query.version = ++version;
            requested = std::move(query);
        }
        SetDlgItemTextW(hwnd, IDC_RULE_COUNT, ui::Text(L"Searching..."));
        changed.notify_one();
    }
    void Work() {
        unsigned last = 0;
        std::shared_ptr<const Index> owner, expanded;
        size_t unavailable = 0;
        while (!closing) {
            Query q;
            {
                std::unique_lock<std::mutex> guard(lock);
                changed.wait(guard, [&] { return closing || requested.version != last; });
                if (closing) return;
                q = requested;
            }
            last = q.version;
            try {
                Result result;
                // Disabled data never enters the WFP policy. Load once per active
                // generation and release it when this window closes.
                if (q.index && (q.state == 0 || q.state == 4)) {
                    if (owner != q.index) {
                        std::shared_ptr<Index> view;
                        size_t failed = 0;
                        for (unsigned id=0; id<q.index->sources.size(); ++id) {
                            const auto &source = q.index->sources[id];
                            if (source.enabled || !source.deferred ||
                                (!sourceKey.empty() && source.key != sourceKey)) continue;
                            if (closing) return;
                            if (!view) view = std::make_shared<Index>(*q.index);
                            if (!LoadDisabledRows(*view, id)) ++failed;
                        }
                        if (view) view->SortForLookup();
                        expanded = std::move(view);
                        owner = q.index;
                        unavailable = failed;
                    }
                    if (expanded) q.index = expanded;
                    result.unavailable = unavailable;
                }
                result.query = q;
                result.byIPv6=p2p::parse6(q.text,result.ip6);
                result.byIP = result.byIPv6 || ParseIP(q.text, result.ip);
                result.identity = q.text.empty() && !q.dir && !q.state && sourceKey.empty();
                if (q.index && !result.identity) {
                    const Index &index = *q.index;
                    std::vector<bool> sources(index.sources.size()), named(sources.size());
                    for (size_t i = 0; i < sources.size(); ++i) {
                        const auto &s = index.sources[i];
                        sources[i] = (sourceKey.empty() || sourceKey == s.key) && (!q.dir || (s.direction & q.dir)) && (!q.state ||
                            (q.state == 1 && s.enabled && IsBlock(s.kind)) ||
                            (q.state == 2 && s.enabled && !IsBlock(s.kind) && !IsException(s)) ||
                            (q.state == 3 && IsException(s)) || (q.state == 4 && !s.enabled));
                        named[i] = q.text.empty() || result.byIP || ContainsText(SourceTitle(s), q.text);
                        if (!named[i] && IsException(s))
                            named[i] = ContainsText(ui::Text(s.key.empty() ? L"Global exception" : L"Source exception"), q.text);
                    }
                    std::vector<bool> labels;
                    if (!q.text.empty() && !result.byIP) {
                        labels.resize(index.labels.size());
                        for (size_t i = 0; i < labels.size(); ++i) {
                            if (!(i % 256) && (version != last || closing)) break;
                            labels[i] = ContainsText(index.labels[i], q.text);
                        }
                    }
                    const auto offset=static_cast<unsigned>(index.entries.size());
                    auto accept=[&](unsigned id) {
                        auto test=[&](const auto &e) {
                            if (sources[e.source] && (named[e.source] || (!labels.empty() && labels[e.label])))
                                result.rows.push_back(id);
                        };
                        if (id<offset) test(index.entries[id]);
                        else test(index.entries6[id-offset]);
                    };
                    if (result.byIPv6) {
                        for (auto id : index.Containing6(result.ip6)) accept(offset+id);
                        for (unsigned d=0;d<2;++d)
                            for (auto id : index.Contributors6(result.ip6,1u<<d))
                                result.contributors[d].push_back(offset+id);
                    } else if (result.byIP) {
                        for (unsigned id : index.Containing(result.ip)) accept(id);
                        result.contributors[0] = index.Contributors(result.ip, Inbound);
                        result.contributors[1] = index.Contributors(result.ip, Outbound);
                    } else for (unsigned id=0;id<index.totalEntries();++id) {
                        if (!(id % 512) && (version!=last || closing)) break;
                        accept(id);
                    }
                }
                std::lock_guard<std::mutex> guard(lock);
                if (version != last || closing) continue;
                ready = std::move(result);
                error.clear();
            } catch (const std::exception &e) {
                std::lock_guard<std::mutex> guard(lock);
                error = e.what();
            }
            PostMessageW(hwnd, Ready, 0, 0);
        }
    }
    void Display() {
        size_t count;
        if (event) count = event->hits.size();
        else {
            std::lock_guard<std::mutex> guard(lock);
            if (!error.empty()) { SetDlgItemTextW(hwnd, IDC_RULE_COUNT, ui::Text(L"Search failed; narrow the search and retry.")); return; }
            if (ready.query.version != version || !ready.query.index) return;
            shown = std::move(ready);
            count = shown.identity ? shown.query.index->totalEntries() : shown.rows.size();
        }
        ListView_SetItemState(list, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
        ListView_SetItemCountEx(list, static_cast<int>(count), 0);
        InvalidateRect(list, nullptr, FALSE);
        const auto text = (!event && shown.unavailable) ?
            ui::Format(L"%1% entries, %2% disabled lists unavailable", {std::to_wstring(count), std::to_wstring(shown.unavailable)}) :
            ui::Format(L"%1% entries", {std::to_wstring(count)});
        SetDlgItemTextW(hwnd, IDC_RULE_COUNT, text.c_str());
    }
    struct DisplayRow { unsigned source,label; Span range; bool ipv6; Span6 range6; };
    DisplayRow At(size_t row) const {
        const auto id=shown.identity ? row : shown.rows[row];
        const auto &index=*shown.query.index;
        if (id<index.entries.size()) {
            const auto &e=index.entries[id];
            return {e.source,e.label,e.range,false,{}};
        }
        const auto &e=index.entries6.at(id-index.entries.size());
        return {e.source,e.label,{},true,e.range};
    }
    wstring Cell(size_t row, int col) const {
        if (event) {
            const auto &hit = event->hits.at(row);
            switch (col) {
            case 0: return hit.source;
            case 1: return hit.label;
            case 2: return RangeName(hit.range);
            case 3: return example ? ui::Text(L"Example block") : ui::Text(L"Blocked at event");
            default: return DirectionName(hit.direction);
            }
        }
        const auto &e = At(row);
        const auto &index = *shown.query.index;
        const auto &s = index.sources[e.source];
        switch (col) {
        case 0: return SourceTitle(s);
        case 1: return IsException(s) ? ui::Text(index.labels[e.label].c_str()) : index.labels[e.label];
        case 2: return e.ipv6 ? RangeName6(e.range6) : RangeName(e.range);
        case 3:
            if (s.enabled && s.internetOnly) {
                InternetCoverage scope;
                if (e.ipv6) scope.Include6(shown.byIPv6 ? Span6{shown.ip6,shown.ip6} : e.range6);
                else scope.Include(shown.byIP ? Span{shown.ip, shown.ip} : e.range);
                if (!scope.internet) return ui::Text(L"Outside scope");
                if (scope.excluded) return wstring(State(s)) + L" / " + ui::Text(L"Internet only");
            }
            if (shown.byIP && s.enabled && IsBlock(s.kind)) {
                unsigned effective = 0;
                for (unsigned d = 0; d < 2; ++d) {
                    const auto &ids = shown.contributors[d];
                    if (std::binary_search(ids.begin(), ids.end(), shown.rows[row])) effective |= 1u << d;
                }
                return effective ? ui::Format(L"Block: %1%", {DirectionName(effective)}) : ui::Text(L"Excepted");
            }
            return State(s);
        default: return DirectionName(s.direction);
        }
    }
    void Actions(int row) {
        if (row < 0) return;
        Hit hit;
        unsigned ip = 0, dir;
        bool single, ipv6=false;
        Span6 span6{};
        if (event) {
            hit = event->hits.at(row);
            ip = event->ip;
            dir = event->direction;
            single = true;
        } else {
            if (!shown.query.index || shown.query.version != version) return;
            const auto &entry = At(row);
            const auto &source = shown.query.index->sources[entry.source];
            if (IsException(source)) {
                Exception ex{source.key,entry.range,source.direction,entry.ipv6,entry.range6};
                if (MessageBoxW(hwnd, ui::Format(L"Remove the exception for %1% (%2%)?", {ex.ipv6 ? RangeName6(ex.range6) : RangeName(ex.range), DirectionName(ex.direction)}).c_str(), ui::Text(L"Remove exception"), MB_YESNO | MB_DEFBUTTON2) == IDYES) {
                    SaveRuleException(hwnd, ex, true);
                    Search();
                }
                return;
            }
            if (!IsBlock(source.kind) || !source.enabled) { SetDlgItemTextW(hwnd, IDC_RULE_COUNT, ui::Text(L"Select an enabled block entry or a saved exception.")); return; }
            hit = {source.key, source.name, shown.query.index->labels[entry.label], entry.range, source.direction};
            dir = shown.query.dir ? shown.query.dir : source.direction;
            ipv6=entry.ipv6;
            span6=entry.range6;
            single=shown.byIP || (ipv6 ? span6.first==span6.last : hit.range.first==hit.range.last);
            ip = shown.byIP ? shown.ip : hit.range.first;
        }
        HMENU menu = CreatePopupMenu();
        AddActions(menu,FirstSource,single,ipv6 ? span6.first!=span6.last : hit.range.first!=hit.range.last);
        if (single) AppendMenuW(menu, MF_STRING, GlobalIP, ui::Text(L"Allow only this IP across all lists..."));
        if (!single) AppendMenuW(menu, MF_GRAYED, 0, ui::Text(L"Search an IP to permit just that address"));
        POINT point;
        GetCursorPos(&point);
        UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, point.x, point.y, 0, hwnd, nullptr);
        DestroyMenu(menu);
        const bool whole=cmd==FirstSource+1 || cmd==FirstSource+2;
        if (ipv6 && !whole && shown.byIPv6) span6={shown.ip6,shown.ip6};
        if (cmd && Permit(hwnd,hit,ip,dir,whole,cmd==GlobalIP || cmd==FirstSource+2,
                          ipv6 ? &span6 : nullptr) && !event) Search();
    }
    ~Browser() {
        { std::lock_guard<std::mutex> guard(lock); closing = true; }
        changed.notify_one();
        if (worker.joinable()) worker.join();
    }
};
INT_PTR CALLBACK Dialog(HWND hwnd, UINT msg, WPARAM w, LPARAM l) {
    if (msg == WM_INITDIALOG) ui::BindDialog(hwnd);
    auto *b = reinterpret_cast<Browser*>(GetWindowLongPtrW(hwnd, DWLP_USER));
    try {
        if (msg == WM_INITDIALOG) {
            b = reinterpret_cast<Browser*>(l);
            SetWindowLongPtrW(hwnd, DWLP_USER, l);
            b->hwnd = hwnd;
            b->list = GetDlgItem(hwnd, IDC_LIST);
            ListView_SetExtendedListViewStyle(b->list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
            const wchar_t *titles[] = {L"List", L"Entry / description", L"IP range", L"State", L"Direction"};
            const int widths[] = {168, 140, 210, 122, 88};
            for (int i = 0; i < 5; ++i) {
                LVCOLUMNW col = {};
                col.mask = LVCF_TEXT | LVCF_WIDTH;
                col.pszText = const_cast<wchar_t*>(ui::Text(titles[i]));
                col.cx = MulDiv(widths[i], GetDpiForWindow(hwnd), 96);
                ListView_InsertColumn(b->list, i, &col);
            }
            Fill(hwnd, IDC_RULE_STATE, {L"All states", L"Block lists", L"Allow lists", L"Saved exceptions", L"Disabled"});
            Fill(hwnd, IDC_RULE_DIRECTION, {L"All directions", L"Inbound", L"Outbound"});
            if (b->event) {
                SetWindowTextW(hwnd, b->example ? ui::Text(L"Example block - matching lists") :
                              IsViewerMode() ? ui::Text(L"Sources at the time of blocking - Viewer session") : ui::Text(L"Sources at the time of blocking"));
                SetDlgItemTextW(hwnd, IDC_RULE_SEARCH, (FormatIP(b->event->ip) + L"  /  " + DirectionName(b->event->direction)).c_str());
                for (int id : {IDC_RULE_SEARCH, IDC_RULE_STATE, IDC_RULE_DIRECTION}) EnableWindow(GetDlgItem(hwnd,id), FALSE);
                b->Display();
            } else {
                b->SetBrowseTitle();
                ShowWindow(GetDlgItem(hwnd, IDC_BROWSE_RULES), SW_HIDE);
                b->worker = std::thread([b] { b->Work(); });
                b->Search();
            }
            SetTimer(hwnd, 2, 1000, nullptr);
            return TRUE;
        }
        if (!b) return FALSE;
        if (msg == WM_CLOSE || (msg == WM_COMMAND && LOWORD(w) == IDCANCEL)) { EndDialog(hwnd, 0); return TRUE; }
        if (msg == Ready) { b->Display(); return TRUE; }
        if (msg == WM_COMMAND) {
            if (LOWORD(w) == IDC_RULE_SEARCH && HIWORD(w) == EN_CHANGE && !b->event) { SetTimer(hwnd, 1, 140, nullptr); return TRUE; }
            if ((LOWORD(w) == IDC_RULE_STATE || LOWORD(w) == IDC_RULE_DIRECTION) && HIWORD(w) == CBN_SELCHANGE) { b->Search(); return TRUE; }
            if (LOWORD(w) == IDC_RULE_ACTION) { b->Actions(ListView_GetNextItem(b->list,-1,LVNI_SELECTED)); return TRUE; }
            if (LOWORD(w) == IDC_BROWSE_RULES && b->event) {
                auto ip = FormatIP(b->event->ip);
                b->event = nullptr;
                for (int id : {IDC_RULE_SEARCH, IDC_RULE_STATE, IDC_RULE_DIRECTION}) EnableWindow(GetDlgItem(hwnd,id), TRUE);
                ShowWindow(GetDlgItem(hwnd, IDC_BROWSE_RULES), SW_HIDE);
                ListView_SetItemCount(b->list, 0);
                b->SetBrowseTitle();
                SetDlgItemTextW(hwnd, IDC_RULE_SEARCH, ip.c_str());
                b->worker = std::thread([b] { b->Work(); });
                b->Search();
                return TRUE;
            }
        }
        if (msg == WM_TIMER && w == 2 && !b->event && b->watched != ActiveRules()) { b->Search(); return TRUE; }
        if (msg == WM_TIMER && w == 1) { KillTimer(hwnd, 1); b->Search(); return TRUE; }
        if (msg == WM_NOTIFY) {
            auto *n = reinterpret_cast<NMHDR*>(l);
            if (n->hwndFrom == b->list && n->code == LVN_GETDISPINFOW) {
                auto &item = reinterpret_cast<NMLVDISPINFOW*>(l)->item;
                if ((item.mask & LVIF_TEXT) && item.iItem >= 0 && (b->event || b->shown.query.index))
                    lstrcpynW(item.pszText, b->Cell(item.iItem, item.iSubItem).c_str(), item.cchTextMax);
                return TRUE;
            }
            if (n->hwndFrom == b->list && (n->code == NM_RCLICK || n->code == NM_DBLCLK)) {
                b->Actions(reinterpret_cast<NMITEMACTIVATE*>(l)->iItem);
                return TRUE;
            }
        }
        if (msg == WM_SIZE && b->list) {
            RECT scale{0,0,5,5}; MapDialogRect(hwnd, &scale);
            const int gap = scale.right, top = scale.bottom*5, foot = scale.bottom*5;
            MoveWindow(b->list, gap, top, LOWORD(l)-gap*2, std::max(0, HIWORD(l)-top-foot), TRUE);
            for (int id : {IDC_RULE_COUNT, IDC_RULE_ACTION, IDC_BROWSE_RULES, IDCANCEL}) {
                HWND ctl = GetDlgItem(hwnd, id);
                RECT rect; GetWindowRect(ctl, &rect); MapWindowPoints(nullptr, hwnd, reinterpret_cast<POINT*>(&rect), 2);
                int x = id == IDCANCEL ? LOWORD(l)-gap-(rect.right-rect.left) : rect.left;
                SetWindowPos(ctl, nullptr, x, HIWORD(l)-foot+gap, 0,0, SWP_NOSIZE|SWP_NOZORDER);
            }
            return TRUE;
        }
        if (msg == WM_GETMINMAXINFO) {
            RECT rect{0,0,480,200}; MapDialogRect(hwnd, &rect);
            reinterpret_cast<MINMAXINFO*>(l)->ptMinTrackSize = {rect.right,rect.bottom};
            return TRUE;
        }
    } catch (const std::exception &e) {
        MessageBoxW(hwnd, ui::Diagnostic(e.what()).c_str(), L"PeerBlock", MB_OK | MB_ICONERROR);
    }
    return FALSE;
}
}

void ShowRuleBrowser(HWND owner, const rules::Trace *event, HINSTANCE resources, const std::wstring &sourceKey, bool example) {
    Browser browser;
    browser.event = event;
    browser.sourceKey = sourceKey;
    browser.example = example;
    if (DialogBoxParamW(resources, MAKEINTRESOURCEW(IDD_RULE_BROWSER), owner, Dialog, reinterpret_cast<LPARAM>(&browser)) == -1)
        throw std::runtime_error("Cannot open the filter list browser");
}
void AppendRuleMenu(HMENU menu, const rules::Trace &event) {
    if (event.hits.empty()) return;
    AppendMenuW(menu, MF_STRING, ShowSources, ui::Text(L"Show all matching list entries..."));
    AppendMenuW(menu, MF_STRING, GlobalIP, ui::Format(L"Allow only %1% across all lists...", {rules::FormatIP(event.ip)}).c_str());
    if (event.hits.size() <= 12) {
        for (size_t i = 0; i < event.hits.size(); ++i) {
            const auto &hit = event.hits[i];
            HMENU sub = CreatePopupMenu();
            AddActions(sub, FirstSource+static_cast<UINT>(i*3), true, hit.range.first != hit.range.last);
            AppendMenuW(menu, MF_POPUP, reinterpret_cast<UINT_PTR>(sub), (hit.source + L" / " + RangeName(hit.range)).c_str());
        }
    }
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
}
bool RunRuleMenu(HWND hwnd, UINT cmd, const rules::Trace &event) {
    if (event.hits.empty()) return false;
    if (cmd == ShowSources) { ShowRuleBrowser(hwnd, &event); return true; }
    if (cmd == GlobalIP) { Permit(hwnd, event.hits.front(), event.ip, event.direction, false, true); return true; }
    if (cmd < FirstSource || (cmd-FirstSource)/3 >= event.hits.size()) return false;
    const unsigned mode = (cmd-FirstSource)%3;
    Permit(hwnd, event.hits[(cmd-FirstSource)/3], event.ip, event.direction, mode != 0, mode == 2);
    return true;
}
