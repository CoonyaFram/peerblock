#pragma once
#include <p2p/list.hpp>

inline void ApplyListOverrides(p2p::list &blocked, const p2p::list &temporaryBlocks, const p2p::list &allowed)
{
    blocked.insert(temporaryBlocks);
    if (blocked.size() && allowed.size()) blocked.erase(allowed);
    if (blocked.size()) blocked.optimize();
}
