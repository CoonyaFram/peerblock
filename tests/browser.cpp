#define NOMINMAX
#include "../src/peerblock/rule_browser.h"
#include "../src/peerblock/resource.h"
#include <commctrl.h>
#include <iostream>
#include <thread>

using namespace rules;
static std::shared_ptr<Index> index;
static std::vector<Exception> saved;
static DWORD ui;
bool IsViewerMode() { return false; }
std::shared_ptr<const Index> ActiveRules() { return index; }
void SaveRuleException(HWND, const Exception &ex, bool remove) {
    if (!remove) saved.push_back(ex);
}
static void Check(bool ok, int line) {
    if (!ok) { std::cerr << "Failed at line " << line << std::endl; ExitProcess(1); }
}
#define CHECK(x) Check(!!(x), __LINE__)

static HWND Dialog(const wchar_t *title) {
    for (int i=0; i<240; ++i) {
        HWND h = FindWindowW(L"#32770",title);
        if (h && GetWindowThreadProcessId(h,nullptr) == ui && IsWindowVisible(h)) return h;
        Sleep(25);
    }
    return nullptr;
}
static void WaitRows(HWND dlg, int count) {
    for (int i=0; i<200; ++i) {
        wchar_t status[80]{};
        GetDlgItemTextW(dlg, IDC_RULE_COUNT, status, 80);
        if (ListView_GetItemCount(GetDlgItem(dlg,IDC_LIST)) == count &&
            status == std::to_wstring(count) + L" entries") return;
        Sleep(25);
    }
    CHECK(false);
}
static std::wstring Cell(HWND dlg, int row, int col) {
    wchar_t text[300]{};
    NMLVDISPINFOW info{};
    info.hdr.hwndFrom = GetDlgItem(dlg, IDC_LIST);
    info.hdr.code = LVN_GETDISPINFOW;
    info.item.mask = LVIF_TEXT;
    info.item.pszText = text;
    info.item.cchTextMax = 300;
    info.item.iItem = row;
    info.item.iSubItem = col;
    SendMessageW(dlg, WM_NOTIFY, IDC_LIST, reinterpret_cast<LPARAM>(&info));
    return text;
}
int wmain(int argc, wchar_t **argv) {
    CHECK(argc == 2);
    HMODULE resources = LoadLibraryExW(argv[1], nullptr, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    CHECK(resources);
    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_LISTVIEW_CLASSES};
    CHECK(InitCommonControlsEx(&controls));
    ui = GetCurrentThreadId();
    index = std::make_shared<Index>();
    auto a = index->AddSource({L"first",L"Scanner feed",Kind::Block,Inbound,true});
    auto b = index->AddSource({L"second",L"C2 feed",Kind::Block,Both,true});
    const unsigned ip = 0xc0000207;
    index->Add(a,{ip-7,ip+8},L"Network");
    index->Add(b,{ip,ip},L"Named host");
    for (unsigned i=0; i<250000; ++i) index->Add(b,{i*4,i*4+2},L"Background");
    index->Build();
    Trace event = index->Explain(ip, Inbound);
    CHECK(event.hits.size() == 2);
    std::thread drive([&] {
        HWND h = Dialog(L"Sources at the time of blocking");
        CHECK(h);
        WaitRows(h,2);
        CHECK(Cell(h,0,0) == L"Scanner feed");
        CHECK(Cell(h,0,2) == L"192.0.2.0 - 192.0.2.15");
        SendMessageW(h, WM_COMMAND, IDC_BROWSE_RULES, 0);
        WaitRows(h,2);
        CHECK(Cell(h,1,1) == L"Named host");
        SetDlgItemTextW(h,IDC_RULE_SEARCH,L"");
        WaitRows(h,250002);
        SetDlgItemTextW(h,IDC_RULE_SEARCH,L"scanner");
        WaitRows(h,1);
        CHECK(Cell(h,0,4) == L"Inbound");
        SendDlgItemMessageW(h, IDC_RULE_DIRECTION, CB_SETCURSEL, 2, 0);
        SendMessageW(h, WM_COMMAND, MAKEWPARAM(IDC_RULE_DIRECTION, CBN_SELCHANGE), 0);
        WaitRows(h,0);
        PostMessageW(h,WM_CLOSE,0,0);
    });
    ShowRuleBrowser(nullptr,&event,resources);
    drive.join();
    HMENU menu = CreatePopupMenu();
    AppendRuleMenu(menu,event);
    HMENU first = GetSubMenu(menu,2);
    CHECK(first && GetMenuItemCount(first) == 3);
    auto whole = GetMenuItemID(first,1), single = GetMenuItemID(first,0), global = GetMenuItemID(menu,1);
    DestroyMenu(menu);
    auto choose = [&](UINT cmd, int button) {
        std::thread confirm([=] {
            HWND h = Dialog(L"Confirm exception");
            CHECK(h);
            PostMessageW(h,WM_COMMAND,button,0);
        });
        CHECK(RunRuleMenu(nullptr,cmd,event));
        confirm.join();
    };
    choose(whole,IDNO);
    CHECK(saved.empty());
    choose(single,IDYES);
    CHECK(saved.size()==1 && saved[0].target==L"first" && saved[0].range.first==ip &&
          saved[0].range.last==ip && saved[0].direction==Inbound);
    choose(whole,IDYES);
    CHECK(saved[1].range.last-saved[1].range.first==15);
    choose(global,IDYES);
    CHECK(saved[2].target.empty() && saved[2].range.first==ip && saved[2].range.last==ip);
    FreeLibrary(resources);
    std::cout << "PASS native browser search, event origins, scoped and global permissions\n";
    return 0;
}
