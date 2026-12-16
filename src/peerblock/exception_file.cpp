#include "exception_file.h"
#include <p2p/utf8.h>
#include <algorithm>
#include <stdexcept>

namespace exception_file {
namespace {
constexpr size_t MaxBytes = 128u * 1024 * 1024;
const char Header[] = "First IPv4\tLast IPv4\tDirection\tTarget";
const char DualHeader[] = "First IP\tLast IP\tDirection\tTarget";
const char End[] = "# End of PeerBlock exceptions";
const char Invalid[] = "Invalid allow and exclusion list. Check lists\\exceptions.tsv.";
const char TooLarge[] = "The allow and exclusion list exceeds the size limit.";

const char *Direction(unsigned direction) {
    switch (direction) {
    case rules::Inbound: return "inbound";
    case rules::Outbound: return "outbound";
    case rules::Both: return "both";
    default: throw std::runtime_error(Invalid);
    }
}
// Actual list IDs are UUIDs. Escape delimiters so older or orphaned IDs round-trip as well.
std::string Target(const std::wstring &key) {
    if (key.empty()) return "all";
    std::string result = "list:";
    for (char c : wchar_utf8(key)) {
        switch (c) {
        case '\0': throw std::runtime_error(Invalid);
        case '\\': result += "\\\\"; break;
        case '\t': result += "\\t"; break;
        case '\r': result += "\\r"; break;
        case '\n': result += "\\n"; break;
        default: result += c;
        }
    }
    return result;
}
std::wstring ReadTarget(const std::string &text) {
    if (text == "all") return {};
    if (text.compare(0, 5, "list:") || text.size() == 5) throw std::runtime_error(Invalid);
    std::string key;
    for (size_t i = 5; i < text.size(); ++i) {
        char c = text[i];
        if (c == '\\') {
            if (++i == text.size()) throw std::runtime_error(Invalid);
            switch (text[i]) {
            case '\\': c = '\\'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case 'n': c = '\n'; break;
            default: throw std::runtime_error(Invalid);
            }
        } else if (c == '\t' || c == '\r' || !c) throw std::runtime_error(Invalid);
        key += c;
    }
    return utf8_wchar(key);
}
}

std::string Encode(const Rows &rows) {
    std::string result(std::any_of(rows.begin(),rows.end(),[](const rules::Exception &e){ return e.ipv6; }) ? DualHeader : Header);
    result += "\r\n";
    for (const auto &ex : rows) {
        if (ex.ipv6 ? ex.range6.first>ex.range6.last : ex.range.first > ex.range.last) throw std::runtime_error(Invalid);
        result += wchar_utf8(ex.firstText()) + "\t" + wchar_utf8(ex.lastText()) +
                  "\t" + Direction(ex.direction) + "\t" + Target(ex.target) + "\r\n";
        if (result.size() + sizeof(End) + 1 > MaxBytes) throw std::length_error(TooLarge);
    }
    return result + End + "\r\n";
}

Rows Decode(const std::string &data) {
    if (data.size() > MaxBytes) throw std::length_error(TooLarge);
    Rows rows;
    size_t start = data.compare(0, 3, "\xef\xbb\xbf") == 0 ? 3 : 0;
    bool header = false, finished = false, dual = false;
    while (start < data.size()) {
        size_t end = data.find('\n', start);
        if (end == std::string::npos) end = data.size();
        std::string line = data.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        start = end + 1;
        if (!header) {
            dual=line==DualHeader;
            if (!dual && line != Header) throw std::runtime_error(Invalid);
            header = true;
        } else if (line == End && !finished) {
            finished = true;
        } else {
            if (finished) throw std::runtime_error(Invalid);
            const auto a = line.find('\t');
            const auto b = a == line.npos ? a : line.find('\t', a + 1);
            const auto c = b == line.npos ? b : line.find('\t', b + 1);
            rules::Exception ex{};
            if (c==line.npos) throw std::runtime_error(Invalid);
            const auto first=line.substr(0,a),last=line.substr(a+1,b-a-1);
            ex.ipv6=dual && first.find(':')!=std::string::npos;
            if (ex.ipv6) {
                if (!p2p::parse6(first,ex.range6.first) || !p2p::parse6(last,ex.range6.last) ||
                    ex.range6.first>ex.range6.last) throw std::runtime_error(Invalid);
            } else if (!rules::ParseEditorRange(utf8_wchar(first),utf8_wchar(last),ex.range))
                throw std::runtime_error(Invalid);
            const auto direction = line.substr(b + 1, c-b-1);
            if (direction == "inbound") ex.direction = rules::Inbound;
            else if (direction == "outbound") ex.direction = rules::Outbound;
            else if (direction == "both") ex.direction = rules::Both;
            else throw std::runtime_error(Invalid);
            ex.normalizeMapped();
            ex.target = ReadTarget(line.substr(c + 1));
            rows.push_back(std::move(ex));
        }
    }
    if (!finished) throw std::runtime_error(Invalid);
    return rows;
}
}

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <objbase.h>
namespace exception_file {
namespace {
using Handle = std::unique_ptr<void, decltype(&CloseHandle)>;
Handle File(const std::wstring &name, DWORD access, DWORD share, DWORD mode, DWORD flags) {
    HANDLE h = CreateFileW(name.c_str(), access, share, nullptr, mode, flags, nullptr);
    return Handle(h == INVALID_HANDLE_VALUE ? nullptr : h, CloseHandle);
}
}
Snapshot Read(const std::wstring &directory) {
    auto input = File(directory + L"\\" + RelativePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL);
    if (!input) {
        DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return {};
        throw std::runtime_error("Cannot read the allow and exclusion list.");
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(input.get(), &size) || size.QuadPart < 0 || size.QuadPart > MaxBytes)
        throw std::runtime_error(TooLarge);
    std::string data(static_cast<size_t>(size.QuadPart), '\0');
    DWORD read = 0;
    if (!data.empty() && (!ReadFile(input.get(), &data[0], static_cast<DWORD>(data.size()), &read, nullptr) || read != data.size()))
        throw std::runtime_error("Cannot read the allow and exclusion list.");
    return std::make_shared<Rows>(Decode(data));
}

void Write(const std::wstring &directory, const Snapshot &expected, const Rows &rows, const std::function<void()> &beforeReplace) {
    const auto data = Encode(rows);
    const auto folder = directory + L"\\lists", dest = directory + L"\\" + RelativePath;
    if (!CreateDirectoryW(folder.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
        throw std::runtime_error("Cannot create the lists folder.");
    // Multiple viewers and the filter can share a folder. Compare and replace under the same writer lock.
    auto lock = File(dest + L".lock", GENERIC_WRITE | DELETE, 0, OPEN_ALWAYS,
                     FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT);
    if (!lock) throw std::runtime_error("Cannot write the allow and exclusion list. Check folder permissions or retry.");
    const auto current = Read(directory);
    if (bool(current) != bool(expected) || (current && *current != *expected))
        throw std::runtime_error("This list changed on disk. Reopen PeerBlock to load it before saving.");
    GUID id{};
    wchar_t guid[40]{};
    if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, guid, 40)) throw std::runtime_error("Cannot create a temporary list.");
    const auto temp = dest + L"." + guid + L".tmp";
    auto output = File(temp, GENERIC_WRITE, 0, CREATE_NEW, FILE_ATTRIBUTE_NORMAL);
    if (!output) throw std::runtime_error("Cannot create a temporary list.");
    try {
        DWORD written = 0;
        if (!WriteFile(output.get(), data.data(), static_cast<DWORD>(data.size()), &written, nullptr) ||
            written != data.size() || !FlushFileBuffers(output.get()))
            throw std::runtime_error("Cannot write the allow and exclusion list. Check folder permissions or retry.");
        output.reset();
        if (beforeReplace) beforeReplace();
        if (!MoveFileExW(temp.c_str(), dest.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            throw std::runtime_error("Cannot replace the allow and exclusion list.");
    } catch (...) {
        output.reset();
        DeleteFileW(temp.c_str());
        throw;
    }
}
}
#endif
