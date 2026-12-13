#pragma once
#include <array>
#include <memory>
#include <map>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>
#include "../pbfilter/policy.h"
#include "internet_scope.h"

namespace rules {
enum Direction : unsigned { Inbound = 1, Outbound = 2, Both = 3 };
enum class Kind { Block, Allow, TemporaryBlock, OverrideAllow, Exception };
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
    size_t rowCount = 0;
    bool deferred = false;
    bool internetOnly = false;
    InternetCoverage coverage;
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

// Immutable label values are shared by reloads. The temporary interning table
// indexes them by value without storing a second copy of the string.
class Labels {
    friend class Index;
    std::vector<std::shared_ptr<const std::wstring>> values;
public:
    const std::wstring &operator[](size_t i) const { return *values[i]; }
    size_t size() const { return values.size(); }
};

class Index {
public:
    std::vector<Source> sources;
    std::vector<Entry> entries;
    Labels labels;
    std::map<unsigned, unsigned> localAddresses;
    std::vector<Exception> exceptions;
    std::vector<PBIPRANGE> policy; // Sorted, disjoint effective ranges. label is a direction mask.
    std::uint64_t addressCount = 0;
    unsigned AddSource(Source source);
    void Add(unsigned source, Span range, const std::wstring &name);
    void Reuse(const Index &previous, const std::vector<int> &remap);
    void Build();
    void SortForLookup();
    std::vector<unsigned> Containing(unsigned ip) const;
    std::vector<unsigned> Contributors(unsigned ip, unsigned direction) const;
    Trace Explain(unsigned ip, unsigned direction) const;
    bool Excluded(unsigned source, unsigned ip, unsigned direction) const;
private:
    struct Hash {
        size_t operator()(const std::wstring *s) const { return std::hash<std::wstring>()(*s); }
    };
    struct Equal {
        bool operator()(const std::wstring *a, const std::wstring *b) const { return *a == *b; }
    };
    std::unordered_map<const std::wstring*, unsigned, Hash, Equal> names;
    unsigned Intern(const std::wstring &name);
    std::vector<std::array<std::vector<Span>, 2>> exclusions;
    unsigned BuildTree(size_t begin, size_t end);
    void Find(size_t begin, size_t end, unsigned ip, std::vector<unsigned> &found) const;
};
}
