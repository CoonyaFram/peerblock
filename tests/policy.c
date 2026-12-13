#include "policy.h"
#include <stdio.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "Failed at line %d: %s\n", __LINE__, #test); return 1; } } while (0)

int main(void)
{
    PBIPRANGE blocks[] = {{10, 0, 0}, {11, 100, 199}, {12, 0xffffffffu, 0xffffffffu}};
    PBIPRANGE allows[] = {{20, 120, 129}};
    PB_PORT_MAP local = {0}, remote = {0};
    PB_POLICY rules = {{allows, 1, 3}, {blocks, 3, 7}, &local, &remote};
    unsigned char tunnel[16] = {0x20, 2, 192, 0, 2, 9};
    unsigned int i, ip = 0;
    PB_MATCH match;
    CHECK(!inranges(NULL, 0, 0));
    CHECK(PbClassifyRemote(&rules, 0, 0, 0, 0, 3, 0).action == 0);
    CHECK(PbClassifyRemote(&rules, 0xffffffffu, 0, 0, 0, 3, 0).action == 0);
    for (i = 1; i <= 255; ++i) {
        unsigned int expected = i >= 120 && i <= 129 ? 1 : i >= 100 && i <= 199 ? 0 : 2;
        match = PbClassifyRemote(&rules, i, 1, 49152, 443, 3, 0);
        CHECK(match.action == expected);
        if (expected == 0) CHECK(match.label == 11 && match.labelsid == 7);
        if (expected == 1) CHECK(match.label == 20 && match.labelsid == 3);
    }
    rules.blocked.directional = 1;
    blocks[1].label = 1;
    CHECK(PbClassifyRemote(&rules, 110, 1, 443, 54321, 1, 0).action == 0);
    CHECK(PbClassifyRemote(&rules, 110, 1, 54321, 443, 2, 0).action == 2);
    CHECK(PbClassifyRemote(&rules, 125, 1, 443, 54321, 1, 0).action == 1);
    blocks[1].label = 2;
    CHECK(PbClassifyRemote(&rules, 110, 0, 1234, 53, 2, 0).action == 0);
    CHECK(PbClassifyRemote(&rules, 110, 0, 1234, 53, 1, 0).action == 2);
    rules.allowed.ownerPid = 42;
    CHECK(PbClassifyRemote(&rules, 125, 1, 12345, 443, 2, 42).action == 1);
    CHECK(PbClassifyRemote(&rules, 125, 1, 12345, 443, 2, 24).action == 0);
    blocks[1].label = 3;
    CHECK(PbClassifyRemote(&rules, 125, 1, 443, 12345, 1, 42).action == 0);
    rules.allowed.ownerPid = 0;
    rules.blocked.directional = 0;
    PbAddPort(&local, 0);
    PbAddPort(&remote, 65535);
    CHECK(PbClassifyRemote(&rules, 110, 1, 0, 9, 3, 0).action == 2);
    CHECK(PbClassifyRemote(&rules, 110, 1, 9, 65535, 3, 0).action == 2);
    CHECK(PbClassifyRemote(&rules, 110, 1, 65535, 0, 3, 0).action == 0);
    CHECK(PbClassifyRemote(&rules, 110, 0, 0, 65535, 3, 0).action == 0);
    for (i = 0; i < 65536; i += 3) PbAddPort(&local, (unsigned short)i);
    for (i = 0; i < 65536; ++i) CHECK(!!PbHasPort(&local, (unsigned short)i) == (i % 3 == 0));
    CHECK(PbTunnelIPv4(tunnel, &ip) && ip == 0xc0000209u);
    tunnel[1] = 1; tunnel[2] = tunnel[3] = 0;
    tunnel[12] = 63; tunnel[13] = 255; tunnel[14] = 253; tunnel[15] = 246;
    CHECK(PbTunnelIPv4(tunnel, &ip) && ip == 0xc0000209u);
    tunnel[2] = 0x0d; tunnel[3] = 0xb8;
    CHECK(!PbTunnelIPv4(tunnel, &ip));
    puts("PASS policy: precedence, bounds, TCP ports, IPv6 tunnel addresses");
    return 0;
}
