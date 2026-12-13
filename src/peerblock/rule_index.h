#pragma once
#include <array>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>
#include "../pbfilter/policy.h"

namespace rules {
enum Direction : unsigned { Inbound = 1, Outbound = 2, Both = 3 };
enum class Kind { Block, Allow, TemporaryBlock, OverrideAllow, Exception };
struct Span { unsigned first, last; };
struct Exception {
    std::wstring target; // Empty for an exception across all lists.
    Span range;
    unsigned direction;
};
inline bool operator==(const Exception &a, const Exception &b) {
    return a.target == b.target && a.range.first == b.range.first && a.range.last == b.range.last && a.direction == b.direction;
}
struct Source {
    std::wstring key, name;
    Kind kind;
    unsigned direction;
    bool enabled;
    std::wstring file;
    std::uint64_t modified = 0, bytes = 0;
};
struct Entry {
    Span range;
    unsigned source, label, maxEnd;
};
struct Hit {
    std::wstring key, source, label;
    Span range;
    unsigned direction;
};
struct Trace {
    unsigned ip = 0, direction = 0;
    std::vector<Hit> hits;
};
std::wstring EncodeHits(const Trace &trace);
Trace DecodeHits(const std::wstring &data, unsigned sourceIp, unsigned destIp);
std::wstring FormatIP(unsigned ip);
bool ParseIP(const std::wstring &text, unsigned &ip);
inline bool ParseEditorRange(const std::wstring &start, const std::wstring &end, Span &result) {
    Span range{};
    if (!ParseIP(start, range.first) || !ParseIP(end, range.last) || range.first > range.last) return false;
    result = range;
    return true;
}

class Index {
public:
    std::vector<Source> sources;
    std::vector<Entry> entries;
    std::vector<std::wstring> labels;
    std::vector<Exception> exceptions;
    std::vector<PBIPRANGE> policy; // Sorted, disjoint effective ranges. label is a direction mask.
    std::uint64_t addressCount = 0;
    unsigned AddSource(Source source);
    void Add(unsigned source, Span range, const std::wstring &name);
    void Build();
    std::vector<unsigned> Containing(unsigned ip) const;
    std::vector<unsigned> Contributors(unsigned ip, unsigned direction) const;
    Trace Explain(unsigned ip, unsigned direction) const;
    bool Excluded(unsigned source, unsigned ip, unsigned direction) const;
private:
    std::unordered_map<std::wstring, unsigned> names;
    std::vector<std::array<std::vector<Span>, 2>> exclusions;
    unsigned BuildTree(size_t begin, size_t end);
    void Find(size_t begin, size_t end, unsigned ip, std::vector<unsigned> &found) const;
};
}
