#include "../src/peerblock/zipfile.h"
#include <fstream>
#include <stdexcept>

static void check(bool ok) { if (!ok) throw std::runtime_error("unexpected update result"); }

int main() {
    using namespace feeds;
#ifdef _WIN32
    const Path src = L"rollback.tmp", dst = L"rollback.list";
#else
    const Path src = "rollback.tmp", dst = "rollback.list";
#endif
    {
        std::ofstream old(dst.c_str());
        for (int i=0; i<100; ++i) old << "192.0.2." << i << '\n';
    }
    std::ofstream(src.c_str()) << "192.0.2.7\n";
    auto change = Inspect(src, dst, false, false);
    check(change.review && change.previous.entries == 100 && change.next.entries == 1);
    Publish(src, dst, true);
    p2p::list current;
    Read(dst, current);
    check(current.size() == 1);
    Restore(dst, true);
    std::ofstream(src.c_str()) << "0.0.0.0/0\n";
    change = Inspect(src, dst, false, true);
    check(change.review && change.previous.addresses == 100 && change.next.addresses == 4294967296ULL);
    std::ofstream(src.c_str()) << "192.0.2.0/24\n192.0.2.1\n";
    change = Inspect(src, dst, false, true);
    check(!change.review && change.next.addresses == 256);
    bool failed = false;
    try { Publish(src + src, dst, true); }
    catch (const std::exception &) { failed = true; }
    check(failed);
    p2p::list retained;
    Read(dst, retained);
    check(retained.size() == 100);
    // Equal-size, valid lists can still lose every address in scope.
    std::ofstream(dst.c_str()) << "203.0.112.0/23\n10.0.0.1\n";
    std::ofstream(src.c_str()) << "192.168.1.0/24\n224.0.0.251\n";
    for (bool allow : {false, true}) {
        change = Inspect(src, dst, false, allow, true);
        check(change.review && change.lostInternet && !change.unreadable);
        check(!Inspect(src, dst, false, allow).review);
        check(!Inspect(src, {}, false, allow, true).review);
        check(!Inspect(src, src, false, allow, true).review);
    }
    std::ofstream(src.c_str()) << "192.0.0.8-192.0.0.11\n10.0.0.1\n";
    check(!Inspect(src, dst, false, false, true).review);
    std::ofstream(dst.c_str()) << "invalid list\n";
    change = Inspect(src, dst, false, false);
    check(change.review && change.unreadable && change.next.entries == 2);
    std::ofstream(src.c_str()) << "invalid download\n";
    try { Inspect(src, dst, false, false); return 1; }
    catch (const std::runtime_error &) {}
}
