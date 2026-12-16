#pragma once
#include "rule_index.h"
#include <algorithm>
#include <stdexcept>

namespace rules {
// WFP registers one IPv4 and two IPv6 representations per directional span.
struct Segment {
    Span ip;
    unsigned direction;
    bool operator<(const Segment &b) const {
        if (direction != b.direction) return direction < b.direction;
        if (ip.first != b.ip.first) return ip.first < b.ip.first;
        return ip.last < b.ip.last;
    }
    bool operator==(const Segment &b) const {
        return direction == b.direction && ip.first == b.ip.first && ip.last == b.ip.last;
    }
};
using Plan = std::vector<Segment>;

inline Plan MakePlan(const Index *index) {
    Plan plan;
    if (!index) return plan;
    for (unsigned direction : {Inbound, Outbound}) {
        for (const auto &row : index->policy) {
            if (!(row.label & direction)) continue;
            if (row.start > row.end) throw std::invalid_argument("Invalid filter range");
            if (!plan.empty() && plan.back().direction == direction &&
                std::uint64_t(plan.back().ip.last)+1 == row.start)
                plan.back().ip.last = row.end;
            else plan.push_back({{row.start, row.end}, direction});
        }
    }
    return plan;
}

// Both sequences are in direction/start/end order. The callbacks are the only
// operations touching Windows, so the diff can also be exercised off Windows.
template<class Erase, class Insert, class Retain, class T=Plan>
void ComparePlans(const T &before, const T &after, Erase erase, Insert insert, Retain retain) {
    size_t i = 0, j = 0;
    while (i != before.size() || j != after.size()) {
        if (j == after.size() || (i != before.size() && before[i] < after[j])) erase(i++);
        else if (i == before.size() || after[j] < before[i]) insert(after[j++]);
        else { retain(i++); ++j; }
    }
}
}
