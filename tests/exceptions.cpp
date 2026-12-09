#include "../src/peerblock/exception_file.h"
#include <iostream>
#include <stdexcept>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <objbase.h>
#endif

using namespace exception_file;
using namespace rules;
#define CHECK(x) do { if (!(x)) throw std::runtime_error("Failed at line " + std::to_string(__LINE__)); } while (false)
template<class F> bool Fails(F run) {
    try { run(); return false; } catch (const std::exception &) { return true; }
}

int main() {
    Rows rules = {{L"", {0, 0xffffffffu}, Outbound}, {L"old\tkey\\id\n\u65e5", {0xc0000207,0xc0000207}, Inbound},
                  {L"all", {1,2}, Both}, {L"@block", {2,2}, Inbound}};
    const auto contents = Encode(rules);
    CHECK(Decode(contents) == rules && Decode("\xef\xbb\xbf" + contents) == rules);
    CHECK(Decode(Encode({})).empty());
    CHECK(Fails([&]{ Decode(contents.substr(0, contents.find("# End"))); }));
    const auto begin = contents.substr(0, contents.find('\n') + 1);
    const auto end = contents.substr(contents.find("# End"));
    for (const char *bad : {"0.0.0.2\t0.0.0.1\tinbound\tall", "0.0.0.0\t0.0.0.1\toutbound\t",
                            "0.0.0.0\t0.0.0.1\tunknown\tall", "0.0.0.0\t0.0.0.1\tboth\tlist:",
                            "300.1.1.1\t0.0.0.2\tinbound\tall", "1.2.3.4\t1.2.3.4\tboth\tlist:a\\x",
                            "1.2.3.4\t1.2.3.4\tboth\tall\tunknown"})
        CHECK(Fails([&]{ Decode(begin + bad + "\n" + end); }));
    CHECK(Fails([&]{ Decode(contents + "trailing"); }));
    CHECK(Fails([&]{ Encode({{L"", {3,1}, Both}}); }));
    CHECK(Fails([&]{ Encode({{L"", {1,1}, 0}}); }));
#ifdef _WIN32
    wchar_t temp[MAX_PATH]{}, suffix[40]{};
    GUID guid{};
    CHECK(GetTempPathW(MAX_PATH, temp) && SUCCEEDED(CoCreateGuid(&guid)) && StringFromGUID2(guid,suffix,40));
    std::wstring folder = std::wstring(temp) + suffix, dest = folder + L"\\" + RelativePath;
    CHECK(CreateDirectoryW(folder.c_str(),nullptr));
    CHECK(!Read(folder));
    Write(folder, {}, rules);
    auto first = Read(folder);
    CHECK(first && *first == rules);
    bool applied = false;
    CHECK(Fails([&]{ Write(folder, {}, {}, [&]{ applied = true; }); }) && !applied);
    CHECK(Fails([&]{ Write(folder, first, {}, []{ throw std::runtime_error("policy rejected"); }); }));
    CHECK(*Read(folder) == rules);
    HANDLE busy = CreateFileW(dest.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(busy != INVALID_HANDLE_VALUE);
    CHECK(Fails([&]{ Write(folder, first, {}, [&]{ applied = true; }); }) && applied);
    CHECK(CloseHandle(busy) && *Read(folder) == rules);
    applied = false;
    Write(folder, first, {}, [&]{ applied = true; });
    CHECK(applied && Read(folder) && Read(folder)->empty());
    CHECK(Fails([&]{ Write(folder, first, rules); }));
    CHECK(DeleteFileW(dest.c_str()) && RemoveDirectoryW((folder + L"\\lists").c_str()) && RemoveDirectoryW(folder.c_str()));
#endif
    std::cout << "PASS exception list scopes, directions, bounds, round trip and invalid input\n";
}
