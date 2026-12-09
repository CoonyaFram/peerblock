#pragma once
#include <windows.h>
#include <memory>
#include "rule_index.h"

std::shared_ptr<const rules::Index> ActiveRules();
void SaveRuleException(HWND owner, const rules::Exception &exception, bool remove);
void ShowRuleBrowser(HWND owner, const rules::Trace *event = nullptr, HINSTANCE resources = GetModuleHandleW(nullptr),
                     const std::wstring &sourceKey = {}, bool example = false);
void AppendRuleMenu(HMENU menu, const rules::Trace &event);
bool RunRuleMenu(HWND owner, UINT command, const rules::Trace &event);
