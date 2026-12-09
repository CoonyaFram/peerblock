#pragma once

#include <memory>
#include <set>
#include <windows.h>
#include "rule_index.h"

// A viewer process owns a local policy snapshot and never opens a filter device.
struct ViewerSession {
    std::shared_ptr<const rules::Index> index;
    std::wstring browseSource;
    std::set<std::wstring> savedSourceKeys;
    const wchar_t *statusMessage = nullptr; // Static UI caption, or the current list summary.
    size_t unavailable = 0;
    std::wstring unavailableSource, firstError;
};
extern ViewerSession *g_viewer;
bool IsViewerMode();
int RunViewer(HINSTANCE instance, bool missingDriver);
