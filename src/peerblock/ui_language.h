#pragma once
#include <windows.h>
#include <initializer_list>
#include <string>

namespace ui {
constexpr UINT LanguageChanged = WM_APP + 91;
void InitializeLanguage();
const wchar_t *Text(const wchar_t *english);
std::wstring Format(const wchar_t *pattern, std::initializer_list<std::wstring> arguments);
std::wstring String(UINT id, HINSTANCE module = GetModuleHandleW(nullptr));
void BindDialog(HWND dialog);
void TranslateMenu(HMENU menu);
void CheckLanguageMenu(HWND dialog);
bool ChooseLanguage(HWND owner, UINT command);
std::wstring Diagnostic(const std::wstring &detail);
std::wstring Diagnostic(const char *utf8);
std::wstring FileTypes(const wchar_t *pairs);
void SetColumns(HWND list, std::initializer_list<std::wstring> titles);
void SetChoices(HWND combo, std::initializer_list<std::wstring> choices);
}
