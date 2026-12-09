#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "../src/peerblock/native_wfp.h"
#include "../src/peerblock/win32_error.h"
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
    Listener server(Base+3), neutral(Base+15), sourceException(Base+9);
    Require(server.connectFrom(Base+1) && neutral.connectFrom(Base+8), "Baseline local TCP failed");
    {
        NativeWfp filter;
        auto index = Policy();
        filter.setpolicy(index);
        filter.setblock(true);
        Require(!server.connectFrom(Base+1), "Outbound block missing");
        Require(!neutral.connectFrom(Base+8), "Inbound block missing");
        Require(neutral.connectFrom(Base+3) && sourceException.connectFrom(Base+1), "Direction was broadened");
        Require(neutral.connectFrom(Base+9), "Source exception ignored");
        filter.setblock(false);
        Require(server.connectFrom(Base+1) && neutral.connectFrom(Base+8), "Disabling did not release both directions");
        filter.setpolicy(Policy());
        filter.setblock(true);
        Require(!server.connectFrom(Base+1) && !neutral.connectFrom(Base+8), "Re-enable did not reinstate both directions");
        filter.setdestinationports({ntohs(server.addr.sin_port)});
        Require(server.connectFrom(Base+1), "TCP remote port exception ignored");
        filter.setdestinationports({});
        Require(!server.connectFrom(Base+1), "Removed TCP exception still permits");
        p2p::list updater;
        updater.insert(p2p::range(L"test",Base+3,Base+3));
        filter.setUpdateAddresses(updater);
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
        for (unsigned n = 0; n < 1024; ++n) scale->Add(feed, {0xc6120000 + n*4, 0xc6120000 + n*4}, L"fixture");
        scale->Build();
        auto start = std::chrono::steady_clock::now();
        filter.setpolicy(scale);
        std::cout << "Applied 1024 disjoint feed addresses in "
                  << std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count() << " ms\n";
        Require(!server.connectFrom(Base+1), "Larger update lost block");
    }
    Require(server.connectFrom(Base+1) && neutral.connectFrom(Base+8), "Session close leaked filters");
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
