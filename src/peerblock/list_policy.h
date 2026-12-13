#pragma once
#include <p2p/list.hpp>
#include <algorithm>
#include <ctime>
#include <list>
#include <utility>

// Rebuild before removing a timer. Allocation failure leaves the entire
// previous state available for retry, including overlapping deadlines.
inline bool ExpireTimedRanges(std::list<std::pair<std::time_t, p2p::range>> &timers,
                              p2p::list &active, std::time_t now)
{
    const auto expired = [now](const std::pair<std::time_t, p2p::range> &r) { return r.first <= now; };
    if (std::none_of(timers.begin(), timers.end(), expired)) return false;
    p2p::list remaining;
    for (const auto &entry : timers)
        if (!expired(entry)) remaining.insert(entry.second);
    timers.remove_if(expired);
    active.clear();
    active.append(remaining);
    return true;
}

inline void ApplyListOverrides(p2p::list &blocked, const p2p::list &temporaryBlocks, const p2p::list &allowed)
{
    blocked.insert(temporaryBlocks);
    if (blocked.size() && allowed.size()) blocked.erase(allowed);
    if (blocked.size()) blocked.optimize();
}
