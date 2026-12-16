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
#include "ipv6_scope.h"

namespace rules {
enum Direction : unsigned { Inbound = 1, Outbound = 2, Both = 3 };
std::wstring FormatIP(unsigned ip);
enum class Kind { Block, Allow, TemporaryBlock, OverrideAllow, Exception };
struct Exception {
    std::wstring target; // Empty for an exception across all lists.
    Span range;
    unsigned direction;
    bool ipv6=false;
    Span6 range6{};
    void normalizeMapped() {
        if (ipv6 && p2p::mapped6(range6.first) && p2p::mapped6(range6.last)) {
            range = {p2p::mappedAddress(range6.first), p2p::mappedAddress(range6.last)};
            ipv6 = false;
            range6 = {};
        }
    }
    std::wstring firstText() const { return ipv6 ? p2p::format6w(range6.first) : FormatIP(range.first); }
    std::wstring lastText() const { return ipv6 ? p2p::format6w(range6.last) : FormatIP(range.last); }
};
inline bool operator==(const Exception &a, const Exception &b) {
    return a.target==b.target && a.direction==b.direction && a.ipv6==b.ipv6 &&
        (a.ipv6 ? a.range6.first==b.range6.first && a.range6.last==b.range6.last :
                  a.range.first==b.range.first && a.range.last==b.range.last);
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
struct Entry6 {
    Span6 range;
    unsigned source, label;
    IP6 maxEnd;
};
struct Segment6 {
    Span6 ip;
    unsigned direction;
    bool operator<(const Segment6 &b) const {
        return direction!=b.direction ? direction<b.direction : Before6(ip,b.ip);
    }
    bool operator==(const Segment6 &b) const {
        return direction==b.direction && ip.first==b.ip.first && ip.last==b.ip.last;
    }
};
using Plan6=std::vector<Segment6>;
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
bool ParseIP(const std::wstring &text, unsigned &ip);
// Keep address searches consistent with how mapped endpoints are imported.
inline bool ParseSearchIP(const std::wstring &text, unsigned &ip, IP6 &ip6, bool &ipv6) {
    ipv6 = p2p::parse6(text, ip6);
    if (!ipv6) return ParseIP(text, ip);
    if (p2p::mapped6(ip6)) {
        ip = p2p::mappedAddress(ip6);
        ipv6 = false;
    }
    return true;
}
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
    std::vector<Entry6> entries6;
    Plan6 policy6;
    size_t totalEntries() const { return entries.size()+entries6.size(); }
    void Add6(unsigned source,Span6 range,const std::wstring &name);
    std::vector<unsigned> Containing6(const IP6 &ip) const;
    std::vector<unsigned> Contributors6(const IP6 &ip,unsigned direction) const;
    Labels labels;
    std::map<unsigned, unsigned> localAddresses;
    std::map<IP6,unsigned> localAddresses6;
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
    std::vector<std::array<Spans6,2>> exclusions6;
    void Build6();
    IP6 BuildTree6(size_t begin,size_t end);
    void Find6(size_t begin,size_t end,const IP6 &ip,std::vector<unsigned> &found) const;
    unsigned BuildTree(size_t begin, size_t end);
    void Find(size_t begin, size_t end, unsigned ip, std::vector<unsigned> &found) const;
};
}
