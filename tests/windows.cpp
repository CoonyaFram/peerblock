#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "../src/peerblock/native_wfp.h"
#include "../src/peerblock/win32_error.h"
#include <fwpmu.h>
#include <chrono>
#include <iostream>
#include <stdexcept>

namespace {
constexpr unsigned Base = 0x7f4d0000;
struct Socket {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    Socket() { if (s == INVALID_SOCKET) throw std::runtime_error("socket"); }
    ~Socket() { closesocket(s); }
};
sockaddr_in Address(unsigned ip, USHORT port = 0) {
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(ip);
    addr.sin_port = htons(port);
    return addr;
}
struct Listener {
    Socket server;
    sockaddr_in addr;
    explicit Listener(unsigned ip) : addr(Address(ip)) {
        int len = sizeof(addr);
        if (bind(server.s, reinterpret_cast<sockaddr*>(&addr), len) || listen(server.s, 16) ||
            getsockname(server.s, reinterpret_cast<sockaddr*>(&addr), &len))
            throw std::runtime_error("listen " + std::to_string(WSAGetLastError()));
    }
    bool connectFrom(unsigned ip, USHORT port = 0) {
        Socket client;
        auto local = Address(ip, port);
        if (bind(client.s, reinterpret_cast<sockaddr*>(&local), sizeof(local)))
            throw std::runtime_error("bind client " + std::to_string(WSAGetLastError()));
        u_long nonblock = 1;
        if (ioctlsocket(client.s, FIONBIO, &nonblock)) throw std::runtime_error("ioctlsocket");
        if (connect(client.s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr))) {
            const int error = WSAGetLastError();
            if (error != WSAEWOULDBLOCK) {
                if (error == WSAEACCES || error == WSAECONNREFUSED) return false;
                throw std::runtime_error("unexpected connect result " + std::to_string(error));
            }
        }
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(server.s, &ready);
        timeval timeout{1,0};
        int n = select(0, &ready, nullptr, nullptr, &timeout);
        if (n < 0) throw std::runtime_error("select");
        if (!n) return false;
        SOCKET accepted = accept(server.s, nullptr, nullptr);
        if (accepted == INVALID_SOCKET) throw std::runtime_error("accept");
        closesocket(accepted);
        return true;
    }
};
void Require(bool pass, const char *message) { if (!pass) throw std::runtime_error(message); }
// An independent block in the standard sublayer must survive PeerBlock permits and pauses.
struct IndependentFirewall {
    HANDLE engine = nullptr;
    IndependentFirewall() {
        FWPM_SESSION0 session{};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        Require(FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, &session, &engine) == ERROR_SUCCESS,
                "Cannot open independent firewall session");
    }
    ~IndependentFirewall() { FwpmEngineClose0(engine); }
    void block(unsigned address) {
        FWPM_FILTER_CONDITION0 remote{};
        remote.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
        remote.matchType = FWP_MATCH_EQUAL;
        remote.conditionValue.type = FWP_UINT32;
        remote.conditionValue.uint32 = address;
        FWPM_FILTER0 rule{};
        rule.displayData.name = const_cast<wchar_t*>(L"PeerBlock test independent block");
        rule.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
        rule.subLayerKey = FWPM_SUBLAYER_UNIVERSAL;
        rule.action.type = FWP_ACTION_BLOCK;
        rule.numFilterConditions = 1;
        rule.filterCondition = &remote;
        Require(FwpmFilterAdd0(engine, &rule, nullptr, nullptr) == ERROR_SUCCESS, "Cannot add independent firewall rule");
    }
};
std::shared_ptr<rules::Index> Policy() {
    using namespace rules;
    auto index = std::make_shared<Index>();
    auto out = index->AddSource({L"out", L"Server", Kind::Block, Outbound, true});
    auto in = index->AddSource({L"in", L"Scanner", Kind::Block, Inbound, true});
    index->Add(out, {Base+2,Base+6}, L"Server range");
    index->Add(in, {Base+8,Base+12}, L"Scanner range");
    index->exceptions.push_back({L"in", {Base+9,Base+9}, Inbound});
    index->Build();
    return index;
}
void Run() {
    Listener server(Base+3), neutral(Base+15), sourceException(Base+9), external(Base+14);
    Require(server.connectFrom(Base+1) && neutral.connectFrom(Base+8), "Baseline local TCP failed");
    Require(external.connectFrom(Base+1), "Baseline independent TCP failed");
    IndependentFirewall firewall;
    firewall.block(Base+14);
    Require(!external.connectFrom(Base+1), "Independent provider did not block");
    {
        NativeWfp filter;
        auto index = Policy();
        filter.setpolicy(index);
        filter.setblock(true);
        auto renamed = Policy();
        renamed->sources[0].name = L"New name";
        Require(!filter.setpolicy(renamed) && filter.currentPolicy()==renamed, "Metadata-only change reinstalled filters");
        Require(!server.connectFrom(Base+1), "Outbound block missing");
        Require(!neutral.connectFrom(Base+8), "Inbound block missing");
        Require(neutral.connectFrom(Base+3) && sourceException.connectFrom(Base+1), "Direction was broadened");
        Require(neutral.connectFrom(Base+9), "Source exception ignored");
        filter.setblock(false);
        Require(server.connectFrom(Base+1) && neutral.connectFrom(Base+8), "Disabling did not release both directions");
        Require(!external.connectFrom(Base+1), "PeerBlock Disable bypassed an independent firewall");
        filter.setpolicy(Policy());
        filter.setblock(true);
        Require(!server.connectFrom(Base+1) && !neutral.connectFrom(Base+8), "Re-enable did not reinstate both directions");
        filter.setports({ntohs(neutral.addr.sin_port)}, {ntohs(server.addr.sin_port), ntohs(external.addr.sin_port)});
        Require(neutral.connectFrom(Base+8), "Inbound TCP local port exception ignored");
        Require(!external.connectFrom(Base+1), "PeerBlock port exception bypassed an independent firewall");
        Require(server.connectFrom(Base+1), "TCP remote port exception ignored");
        filter.setports({}, {});
        Require(!neutral.connectFrom(Base+8), "Removed TCP local port exception still permits");
        Require(!server.connectFrom(Base+1), "Removed TCP exception still permits");
        p2p::list updater;
        updater.insert(p2p::range(L"test",Base+3,Base+3));
        filter.setUpdateAddresses(updater);
        filter.addUpdateAddress(Base+3);
        filter.addUpdateAddress(Base+2);
        filter.addUpdateAddress(Base+8);
        Require(!neutral.connectFrom(Base+8), "Updater permit leaked into inbound filtering");
        Require(!external.connectFrom(Base+1), "Updater permit bypassed independent firewall");
        Require(server.connectFrom(Base+1) && !neutral.connectFrom(Base+8), "Scoped updater exception failed");
        filter.setUpdateAddresses({});
        Require(!server.connectFrom(Base+1), "Expired updater exception still permits");
        auto previous = filter.currentPolicy();
        auto malformed = Policy();
        malformed->policy.push_back({rules::Outbound, 0xffee1250, 0xffee1100});
        bool failed = false;
        try { filter.setpolicy(malformed); } catch (const std::exception &) { failed = true; }
        Require(failed && filter.currentPolicy() == previous && !server.connectFrom(Base+1), "Failed update lost installed rules");
        auto scale = Policy();
        auto feed = scale->AddSource({L"scale", L"Fixture", rules::Kind::Block, rules::Outbound, true});
        constexpr unsigned count = 24000;
        constexpr unsigned startIp = 0x7f580000;
        for (unsigned n = 0; n < count; ++n) scale->Add(feed, {startIp + n*4, startIp + n*4}, L"fixture");
        Listener last(startIp + (count-1)*4), gap(startIp + (count-1)*4-1);
        Require(last.connectFrom(Base+1) && gap.connectFrom(Base+1), "Fixture endpoint preflight failed");
        scale->Build();
        auto start = std::chrono::steady_clock::now();
        filter.setpolicy(scale);
        auto loaded = std::chrono::steady_clock::now();
        filter.setblock(false);
        auto paused = std::chrono::steady_clock::now();
        Require(server.connectFrom(Base+1), "Large policy was not paused");
        auto resuming = std::chrono::steady_clock::now();
        filter.setblock(true);
        auto resumed = std::chrono::steady_clock::now();
        using std::chrono::duration_cast;
        using std::chrono::milliseconds;
        Require(filter.health() == ERROR_SUCCESS, "Installed session health failed");
        auto revised = Policy();
        auto revisedFeed = revised->AddSource({L"scale", L"Fixture 2", rules::Kind::Block, rules::Outbound, true});
        for (unsigned n = 0; n < count-1; ++n)
            revised->Add(revisedFeed, {startIp + n*4, startIp + n*4}, L"renamed");
        revised->Build();
        auto diffStart = std::chrono::steady_clock::now();
        Require(filter.setpolicy(revised), "Changed plan ignored");
        auto diffEnd = std::chrono::steady_clock::now();
        Require(last.connectFrom(Base+1) && !server.connectFrom(Base+1), "Partial update changed wrong range");
        Require(filter.setpolicy(scale), "Restoring removed range failed");
        std::cout << "WFP fixture: " << count << " disjoint outbound ranges, apply "
                  << duration_cast<milliseconds>(loaded-start).count() << " ms, disable "
                  << duration_cast<milliseconds>(paused-loaded).count() << " ms, enable "
                  << duration_cast<milliseconds>(resumed-resuming).count() << " ms, one removal "
                  << duration_cast<milliseconds>(diffEnd-diffStart).count() << " ms\n";
        Require(!server.connectFrom(Base+1), "Larger update lost block");
        Require(!last.connectFrom(Base+1) && gap.connectFrom(Base+1), "Wrong coverage at end of large feed");
    }
    Require(server.connectFrom(Base+1) && neutral.connectFrom(Base+8), "Session close leaked filters");
    Require(!external.connectFrom(Base+1), "Session close affected an independent firewall");
}
}
int main() {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2,2), &wsa)) return 1;
    try {
        Run();
        std::cout << "PASS actual TCP direction, toggles, exceptions, WFP transaction rollback, session cleanup\n";
    } catch (const win32_error &e) {
        std::cerr << e.func() << " " << e.error() << ": " << e.what() << '\n'; return 1;
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n'; return 1;
    }
    WSACleanup();
}
