#pragma once
#include "rule_index.h"
#include <functional>
#include <memory>

namespace exception_file {
using Rows = std::vector<rules::Exception>;
using Snapshot = std::shared_ptr<const Rows>; // Null means that the file does not exist.
constexpr wchar_t RelativePath[] = L"lists\\exceptions.tsv";

std::string Encode(const Rows &rows);
Rows Decode(const std::string &data);
#ifdef _WIN32
Snapshot Read(const std::wstring &directory);
void Write(const std::wstring &directory, const Snapshot &expected, const Rows &rows,
           const std::function<void()> &beforeReplace = {});
#endif
}
