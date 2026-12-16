#define NOMINMAX
#include "ui_language.h"
#include "resource.h"
#include <commctrl.h>
#include <atomic>
#include <cwchar>
#include <memory>
#include <unordered_map>
#include <vector>
#include <boost/format.hpp>

namespace ui {
namespace {
constexpr LANGID English = MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US);
constexpr LANGID Japanese = MAKELANGID(LANG_JAPANESE, SUBLANG_DEFAULT);
constexpr wchar_t Preferences[] = L"Software\\PeerBlock";
constexpr wchar_t Preference[] = L"DisplayLanguage";
std::atomic<LANGID> language{English};

struct Label { const wchar_t *en, *ja; };
const Label labels[] = {
#include "lang/ja_labels.inc"
};
const Label *FindLabel(const std::wstring &english) {
    static const auto lookup = [] {
        std::unordered_map<std::wstring, const Label*> result;
        for (const auto &label : labels) result.emplace(label.en, &label);
        return result;
    }();
    auto it = lookup.find(english);
    return it == lookup.end() ? nullptr : it->second;
}
const wchar_t *Value(const Label &label) { return language == Japanese ? label.ja : label.en; }

void SetLanguage(LANGID selected) {
    language = selected;
#if _WIN32_WINNT >= 0x0600
    ULONG count = 0;
    SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, selected == Japanese ? L"ja-JP\0" : L"en-US\0", &count);
#endif
}

std::wstring Caption(HWND hwnd) {
    int length = GetWindowTextLengthW(hwnd);
    if (!length) return {};
    std::wstring value(length + 1, L'\0');
    value.resize(GetWindowTextW(hwnd, &value[0], length + 1));
    return value;
}

struct Binding { HWND hwnd; const Label *label; };
using Bindings = std::vector<Binding>;

// Capture only the captions present in the dialog template, before application data is loaded.
void Bind(Bindings &items, HWND hwnd) {
    const auto *label = FindLabel(Caption(hwnd));
    if (!label || !wcscmp(label->en, label->ja)) return;
    items.push_back({hwnd, label});
    if (language == Japanese) SetWindowTextW(hwnd, label->ja);
}

LRESULT CALLBACK LanguageProc(HWND hwnd, UINT msg, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref) {
    auto *items = reinterpret_cast<Bindings*>(ref);
    if (msg == LanguageChanged) {
        for (const auto &item : *items) {
            // A dialog may have replaced a template caption with a filename or a status.
            const auto current = Caption(item.hwnd);
            if (current == item.label->en || current == item.label->ja)
                SetWindowTextW(item.hwnd, Value(*item.label));
        }
    } else if (msg == WM_NCDESTROY) {
        RemoveWindowSubclass(hwnd, LanguageProc, id);
        delete items;
    }
    return DefSubclassProc(hwnd, msg, w, l);
}
BOOL CALLBACK RefreshBound(HWND hwnd, LPARAM) {
    DWORD_PTR ref;
    if (GetWindowSubclass(hwnd, LanguageProc, 1, &ref)) SendMessageW(hwnd, LanguageChanged, 0, 0);
    return TRUE;
}
BOOL CALLBACK RefreshThreadWindow(HWND hwnd, LPARAM) {
    RefreshBound(hwnd, 0);
    EnumChildWindows(hwnd, RefreshBound, 0);
    return TRUE;
}
void CheckLanguage(HMENU menu) {
    CheckMenuRadioItem(menu, ID_LANGUAGE_ENGLISH, ID_LANGUAGE_JAPANESE,
                       language == Japanese ? ID_LANGUAGE_JAPANESE : ID_LANGUAGE_ENGLISH, MF_BYCOMMAND);
}
}

void InitializeLanguage() {
    wchar_t name[16]{};
    DWORD size = sizeof(name);
    LANGID selected = PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_JAPANESE ? Japanese : English;
    if (RegGetValueW(HKEY_CURRENT_USER, Preferences, Preference, RRF_RT_REG_SZ, nullptr, name, &size) == ERROR_SUCCESS) {
        if (!wcscmp(name, L"ja")) selected = Japanese;
        else if (!wcscmp(name, L"en")) selected = English;
    }
    SetLanguage(selected);
}

const wchar_t *Text(const wchar_t *english) {
    if (language == Japanese) {
        if (const auto *label = FindLabel(english)) return label->ja;
    }
    return english;
}
std::wstring Format(const wchar_t *pattern, std::initializer_list<std::wstring> arguments) {
    boost::wformat result(Text(pattern));
    for (const auto &arg : arguments) result % arg;
    return result.str();
}

std::wstring String(UINT id, HINSTANCE module) {
    // A Win32 RT_STRING resource contains sixteen length-prefixed UTF-16 strings.
    LPCWSTR block = MAKEINTRESOURCEW((id >> 4) + 1);
    auto resource = FindResourceExW(module, MAKEINTRESOURCEW(6), block, language.load());
    if (!resource) resource = FindResourceExW(module, MAKEINTRESOURCEW(6), block, English);
    if (!resource) return {};
    const auto *str = static_cast<const wchar_t*>(LockResource(LoadResource(module, resource)));
    if (!str) return {};
    for (UINT i = 0; i < (id & 15); ++i) str += 1 + *str;
    return {str + 1, static_cast<size_t>(*str)};
}

void BindDialog(HWND dialog) {
    auto items = std::make_unique<Bindings>();
    Bind(*items, dialog);
    for (HWND child = GetWindow(dialog, GW_CHILD); child; child = GetWindow(child, GW_HWNDNEXT)) {
        wchar_t name[48]{};
        GetClassNameW(child, name, 48);
        if (!_wcsicmp(name, L"Static") || !_wcsicmp(name, L"Button")) Bind(*items, child);
    }
    if (SetWindowSubclass(dialog, LanguageProc, 1, reinterpret_cast<DWORD_PTR>(items.get()))) items.release();
    if (!(GetWindowLongPtrW(dialog, GWL_STYLE) & WS_CHILD)) {
        if (HMENU menu = GetMenu(dialog)) TranslateMenu(menu);
    }
}

void TranslateMenu(HMENU menu) {
    if (language != Japanese) return;
    for (int i = 0; i < GetMenuItemCount(menu); ++i) {
        if (auto child = GetSubMenu(menu, i)) TranslateMenu(child);
        wchar_t name[256]{};
        if (!GetMenuStringW(menu, i, name, 256, MF_BYPOSITION)) continue;
        if (const auto *label = FindLabel(name)) {
            MENUITEMINFOW info{sizeof(info)};
            info.fMask = MIIM_STRING;
            info.dwTypeData = const_cast<wchar_t*>(label->ja);
            SetMenuItemInfoW(menu, i, TRUE, &info);
        }
    }
}

void CheckLanguageMenu(HWND owner) {
    CheckLanguage(GetSubMenu(GetMenu(owner), 0));
}

bool ChooseLanguage(HWND owner, UINT command) {
    if (command != ID_LANGUAGE_ENGLISH && command != ID_LANGUAGE_JAPANESE) return false;
    const LANGID selected = command == ID_LANGUAGE_JAPANESE ? Japanese : English;
    const wchar_t *name = selected == Japanese ? L"ja" : L"en";
    LSTATUS saved = RegSetKeyValueW(HKEY_CURRENT_USER, Preferences, Preference, REG_SZ, name,
                                    static_cast<DWORD>((wcslen(name) + 1) * sizeof(wchar_t)));
    SetLanguage(selected);
    CheckLanguageMenu(owner);
    EnumThreadWindows(GetCurrentThreadId(), RefreshThreadWindow, 0);
    if (saved != ERROR_SUCCESS)
        MessageBoxW(owner, Text(L"The language changed for this session. Windows could not save the preference."),
                    L"PeerBlock", MB_OK | MB_ICONINFORMATION);
    return true;
}

std::wstring Diagnostic(const std::wstring &detail) {
    constexpr wchar_t prefix[] = L"Unsupported or invalid IP list entry at line ";
    constexpr size_t length = sizeof(prefix) / sizeof(*prefix) - 1;
    if (detail.compare(0, length, prefix) == 0) return Format(L"Unsupported or invalid IP list entry at line %1%", {detail.substr(length)});
    constexpr wchar_t invalid[] = L"Invalid IP list entry at line ";
    constexpr size_t invalidLength = sizeof(invalid) / sizeof(*invalid) - 1;
    if (detail.compare(0, invalidLength, invalid) == 0) return Format(L"Invalid IP list entry at line %1%", {detail.substr(invalidLength)});
    return Text(detail.c_str());
}
std::wstring Diagnostic(const char *utf8) {
    int length = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, nullptr, 0);
    if (!length) return {};
    std::wstring detail(length, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8, -1, &detail[0], length);
    detail.pop_back();
    return Diagnostic(detail);
}

std::wstring FileTypes(const wchar_t *pairs) {
    std::wstring result;
    while (*pairs) {
        result += Text(pairs);
        result.push_back(L'\0');
        pairs += wcslen(pairs) + 1;
        result += pairs;
        result.push_back(L'\0');
        pairs += wcslen(pairs) + 1;
    }
    return result; // c_str() supplies the second terminating NUL.
}

void SetColumns(HWND list, std::initializer_list<std::wstring> titles) {
    int i = 0;
    for (const auto &title : titles) {
        LVCOLUMNW column{};
        column.mask = LVCF_TEXT;
        column.pszText = const_cast<wchar_t*>(title.c_str());
        SendMessageW(list, LVM_SETCOLUMNW, i++, reinterpret_cast<LPARAM>(&column));
    }
}
void SetChoices(HWND combo, std::initializer_list<std::wstring> choices) {
    const auto selected = SendMessageW(combo, CB_GETCURSEL, 0, 0);
    SendMessageW(combo, CB_RESETCONTENT, 0, 0);
    for (const auto &choice : choices) SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(choice.c_str()));
    SendMessageW(combo, CB_SETCURSEL, selected, 0);
}
}
