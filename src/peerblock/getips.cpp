/*
	Copyright (C) 2004-2005 Cory Nelson

	This software is provided 'as-is', without any express or implied
	warranty.  In no event will the authors be held liable for any damages
	arising from the use of this software.

	Permission is granted to anyone to use this software for any purpose,
	including commercial applications, and to alter it and redistribute it
	freely, subject to the following restrictions:

	1. The origin of this software must not be misrepresented; you must not
		claim that you wrote the original software. If you use this software
		in a product, an acknowledgment in the product documentation would be
		appreciated but is not required.
	2. Altered source versions must be plainly marked as such, and must not be
		misrepresented as being the original software.
	3. This notice may not be removed or altered from any source distribution.

*/

#include "stdafx.h"
using namespace std;

// Collect a single consistent snapshot. A second call can need a larger
// buffer when a VPN or DHCP lease changes between calls.
void GetLocalIps(std::set<unsigned int> &ips, unsigned int types, std::map<unsigned, unsigned> *reasons,
                 std::map<p2p::ip6,unsigned> *v6) {
    ULONG length = 15 * 1024;
    std::vector<unsigned char> data;
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_FRIENDLY_NAME | GAA_FLAG_SKIP_MULTICAST;
    if (types & LOCALIP_GATEWAY) flags |= GAA_FLAG_INCLUDE_GATEWAYS;
    if (!(types & LOCALIP_DNS)) flags |= GAA_FLAG_SKIP_DNS_SERVER;
    auto add = [&](const SOCKET_ADDRESS &address, unsigned reason) {
        if (v6 && address.lpSockaddr && address.lpSockaddr->sa_family==AF_INET6 &&
            address.iSockaddrLength>=int(sizeof(sockaddr_in6))) {
            p2p::ip6 ip;
            memcpy(ip.data(),&reinterpret_cast<sockaddr_in6*>(address.lpSockaddr)->sin6_addr,16);
            if (ip!=p2p::ip6{}) (*v6)[ip]|=reason;
        }
        if (address.lpSockaddr && address.lpSockaddr->sa_family == AF_INET &&
            address.iSockaddrLength >= int(sizeof(sockaddr_in))) {
            const auto ip = ntohl(reinterpret_cast<sockaddr_in*>(address.lpSockaddr)->sin_addr.s_addr);
            if (ip) {
                ips.insert(ip);
                if (reasons) (*reasons)[ip] |= reason;
            }
        }
    };
    for (int attempt = 0; attempt < 4; ++attempt) {
        data.resize(length);
        auto *first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(data.data());
        const auto result = GetAdaptersAddresses(v6 ? AF_UNSPEC : AF_INET, flags, nullptr, first, &length);
        if (result == ERROR_BUFFER_OVERFLOW) continue;
        if (result == ERROR_NO_DATA) return;
        if (result != NO_ERROR) throw std::runtime_error("Cannot read network interface addresses");
        for (auto *it = first; it; it = it->Next) {
            if (it->OperStatus != IfOperStatusUp) continue;
            if (types & LOCALIP_ADAPTER)
                for (auto *ip = it->FirstUnicastAddress; ip; ip = ip->Next) add(ip->Address, LOCALIP_ADAPTER);
            if (types & LOCALIP_DNS)
                for (auto *ip = it->FirstDnsServerAddress; ip; ip = ip->Next) add(ip->Address, LOCALIP_DNS);
            if (types & LOCALIP_GATEWAY)
                for (auto *ip = it->FirstGatewayAddress; ip; ip = ip->Next) add(ip->Address, LOCALIP_GATEWAY);
            if (types & LOCALIP_DHCP) {
                add(it->Dhcpv4Server, LOCALIP_DHCP);
                if (v6) add(it->Dhcpv6Server, LOCALIP_DHCP);
            }
        }
        return;
    }
    throw std::runtime_error("Network interfaces are changing. Retry the operation.");
}
