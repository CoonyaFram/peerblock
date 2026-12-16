#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <functional>
#include <memory>
#include <set>
#include <p2p/list.hpp>
#include "rule_index.h"

// Windows 11 backend. All enforcement objects belong to one dynamic BFE session.
class NativeWfp {
public:
    union Endpoint { sockaddr addr; sockaddr_in addr4; sockaddr_in6 addr6; };
    struct action {
        std::wstring label;
        std::shared_ptr<const rules::Trace> trace;
        Endpoint src{}, dest{};
        int protocol = 0;
        unsigned remoteIp = 0;
        bool hasRemote = true;
        enum { allowed, blocked, none } type = none;
    };
    using action_function = std::function<void(const action&)>;

    NativeWfp();
    ~NativeWfp();
    NativeWfp(const NativeWfp&) = delete;
    NativeWfp& operator=(const NativeWfp&) = delete;
    void setblock(bool enabled);
    bool setpolicy(std::shared_ptr<const rules::Index> policy);
    std::shared_ptr<const rules::Index> currentPolicy() const;
    void setports(std::set<USHORT> local, std::set<USHORT> remote);
    void addUpdateAddress(unsigned ip);
    void addUpdateAddress6(const rules::IP6 &ip);
    void setUpdateAddresses(const p2p::list &ranges);
    void setactionfunc(const action_function &callback = {});
    std::uint64_t blockcount() const;
    HANDLE stop_event() const;
    DWORD health() const;
    bool collectsEvents() const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl;
};
