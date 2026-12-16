#pragma once
#include <algorithm>
#include "ipv6_scope.h"
#include <cstdint>
#include <vector>

namespace rules {
struct Span { unsigned first, last; };

// In the same numeric order as the list parser and the policy index.
constexpr unsigned IPv4(unsigned a, unsigned b, unsigned c, unsigned d) {
    return (a << 24) | (b << 16) | (c << 8) | d;
}

// IANA IPv4 Special-Purpose Address Registry, Globally Reachable = False,
// most-specific prefix first, plus IPv4 multicast. Keep sorted and coalesced.
// https://www.iana.org/assignments/iana-ipv4-special-registry/
inline const std::vector<Span> &NonInternetRanges() {
    static const std::vector<Span> ranges = {
        {IPv4(0,0,0,0),     IPv4(0,255,255,255)},
        {IPv4(10,0,0,0),    IPv4(10,255,255,255)},
        {IPv4(100,64,0,0),  IPv4(100,127,255,255)},
        {IPv4(127,0,0,0),   IPv4(127,255,255,255)},
        {IPv4(169,254,0,0), IPv4(169,254,255,255)},
        {IPv4(172,16,0,0),  IPv4(172,31,255,255)},
        {IPv4(192,0,0,0),   IPv4(192,0,0,8)}, // .9 and .10 are globally reachable anycast
        {IPv4(192,0,0,11),  IPv4(192,0,0,255)},
        {IPv4(192,0,2,0),   IPv4(192,0,2,255)},
        {IPv4(192,88,99,2), IPv4(192,88,99,2)},
        {IPv4(192,168,0,0), IPv4(192,168,255,255)},
        {IPv4(198,18,0,0),  IPv4(198,19,255,255)},
        {IPv4(198,51,100,0),IPv4(198,51,100,255)},
        {IPv4(203,0,113,0), IPv4(203,0,113,255)},
        {IPv4(224,0,0,0),   IPv4(255,255,255,255)}
    };
    return ranges;
}

// Count the in-scope part of an inclusive range, including /0 and rows
// straddling several reserved prefixes. Callers counting a union merge first.
inline std::uint64_t InternetAddressCount(Span range) {
    const auto &gaps = NonInternetRanges();
    auto it = std::lower_bound(gaps.begin(), gaps.end(), range.first,
        [](Span gap, unsigned ip) { return gap.last < ip; });
    std::uint64_t count = 1ULL + range.last - range.first;
    for (; it != gaps.end() && it->first <= range.last; ++it)
        count -= 1ULL + (std::min)(range.last, it->last) - (std::max)(range.first, it->first);
    return count;
}

// Describe the original rows before explicit exceptions or competing rules.
struct InternetCoverage {
    bool internet = false, excluded = false;
    void Include6(Span6 span) {
        if (internet && excluded) return;
        const auto &holes=ScopeHoles6(true);
        const auto h=EndingAt6(holes,span.first);
        const bool overlaps=h!=holes.end() && h->first<=span.last;
        excluded |= overlaps;
        internet |= !overlaps || span.first<h->first || span.last>h->last;
    }
    void Include(Span range) {
        if (internet && excluded) return;
        const auto included = InternetAddressCount(range);
        internet |= included != 0;
        excluded |= included != 1ULL + range.last - range.first;
    }
};
}
