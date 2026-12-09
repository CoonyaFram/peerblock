#pragma once
#include <stddef.h>

/* The label is an opaque user-mode token. The driver never dereferences it. */
typedef struct TAG_PBIPRANGE {
    size_t label;
    unsigned int start, end;
} PBIPRANGE;

typedef struct {
    PBIPRANGE *ranges;
    unsigned int count, labelsid;
    int directional;
    unsigned int ownerPid; /* Temporary downloader permits belong to the requesting process. */
} PB_RANGE_TABLE;

typedef struct { unsigned char bits[65536 / 8]; } PB_PORT_MAP;

typedef struct {
    PB_RANGE_TABLE allowed, blocked;
    PB_PORT_MAP *sourceports, *destinationports;
} PB_POLICY;

typedef struct {
    unsigned int action; /* 0 blocked, 1 explicitly allowed, 2 no range match */
    unsigned int labelsid;
    size_t label;
} PB_MATCH;

static __inline const PBIPRANGE *inranges(const PBIPRANGE *ranges, unsigned int count, unsigned int ip)
{
    unsigned int lo = 0, hi = count;
    while (lo < hi) {
        unsigned int mid = lo + (hi - lo) / 2;
        if (ranges[mid].end < ip) lo = mid + 1;
        else hi = mid;
    }
    return lo < count && ranges[lo].start <= ip ? &ranges[lo] : NULL;
}

static __inline void PbAddPort(PB_PORT_MAP *map, unsigned short port)
{
    map->bits[port / 8] |= (unsigned char)(1u << (port % 8));
}

static __inline int PbHasPort(const PB_PORT_MAP *map, unsigned short port)
{
    return map && (map->bits[port / 8] & (1u << (port % 8)));
}

static __inline PB_MATCH PbClassifyRemote(const PB_POLICY *policy, unsigned int ip, int tcp,
                                         unsigned short localPort, unsigned short remotePort, unsigned int direction, unsigned int processId)
{
    PB_MATCH result = {2, 0, 0};
    const PBIPRANGE *range;
    if (tcp && (PbHasPort(policy->destinationports, remotePort) || PbHasPort(policy->sourceports, localPort)))
        return result;
    range = NULL;
    if (!policy->allowed.ownerPid || (direction == 2 && processId == policy->allowed.ownerPid))
        range = inranges(policy->allowed.ranges, policy->allowed.count, ip);
    if (range) {
        result.action = 1;
        result.labelsid = policy->allowed.labelsid;
    } else {
        range = inranges(policy->blocked.ranges, policy->blocked.count, ip);
        if (!range || (policy->blocked.directional && !(range->label & direction))) return result;
        result.action = 0;
        result.labelsid = policy->blocked.labelsid;
    }
    result.label = range->label;
    return result;
}

/* These two transition formats carry an IPv4 address in network byte order. */
static __inline int PbTunnelIPv4(const unsigned char address[16], unsigned int *ip)
{
    const unsigned char *p;
    int teredo = address[0] == 0x20 && address[1] == 1 && !address[2] && !address[3];
    if (teredo) p = address + 12;
    else if (address[0] == 0x20 && address[1] == 2) p = address + 2;
    else return 0;
    *ip = ((unsigned int)p[0] << 24) | ((unsigned int)p[1] << 16) | ((unsigned int)p[2] << 8) | p[3];
    if (teredo) *ip = ~*ip;
    return 1;
}
