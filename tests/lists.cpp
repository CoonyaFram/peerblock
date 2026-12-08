#include "../src/peerblock/list_policy.h"
#include <iostream>
#include <sstream>
#include <stdexcept>

#define CHECK(test) do { if (!(test)) { std::cerr << "Failed at line " << __LINE__ << ": " #test "\n"; return 1; } } while (0)

int main()
{
    std::istringstream text("A:192.0.2.1-192.0.2.4\nA:192.0.2.3-192.0.2.5\nB:192.0.2.9-192.0.2.9\n");
    p2p::list list(text);
    CHECK(list.size() == 3);
    list.optimize();
    p2p::compact_list index(list);
    CHECK(index.size() == 2 && index.ip_count() == 6);
    CHECK(index(0xc0000201) && index(0xc0000205) && !index(0xc0000206));
    list.begin()->name = L"\u65e5\u672c\U0001f30f";
    std::stringstream binary;
    list.save(binary, p2p::list::file_p2b);
    p2p::list restored(binary);
    CHECK(restored.size() == 2 && restored.begin()->name == list.begin()->name);
    CHECK(restored.begin()->start == list.begin()->start && restored.begin()->end == list.begin()->end);
    std::string incomplete = binary.str();
    incomplete.pop_back();
    std::istringstream truncated(incomplete);
    try { restored.load(truncated); return 1; } catch (const std::runtime_error &) {}
    CHECK(restored.size() == 2);
    p2p::list all;
    all.insert(p2p::range(L"all", 0u, 0xffffffffu));
    CHECK(p2p::compact_list(all).ip_count() == 4294967296ull);
    all.erase(p2p::range(L"", 1, 0xfffffffeu));
    CHECK(p2p::compact_list(all).ip_count() == 2);
    p2p::list active, temporary, allowed;
    temporary.insert(p2p::range(L"temporary", 10, 20));
    allowed.insert(p2p::range(L"exception", 13, 15));
    ApplyListOverrides(active, temporary, allowed);
    p2p::compact_list effective(active);
    CHECK(effective(10) && effective(20) && !effective(13) && !effective(15) && !effective(21));
    p2p::list disjoint;
    disjoint.insert(p2p::range(L"", 2, 3));
    disjoint.insert(p2p::range(L"", 5, 5));
    disjoint.insert(p2p::range(L"", 8, 10));
    p2p::list covered;
    covered.insert(p2p::range(L"covered", 0, 12));
    covered.erase(disjoint);
    p2p::compact_list remaining(covered);
    for (unsigned ip = 0; ip <= 12; ++ip)
        CHECK((remaining(ip) != NULL) == (ip <= 1 || ip == 4 || ip == 6 || ip == 7 || ip >= 11));
    std::istringstream latin("Caf\xe9:192.0.2.1-192.0.2.1\n");
    CHECK(p2p::list(latin).begin()->name == L"Caf\u00e9");
    std::cout << "PASS lists: formats, Unicode, lookup, removal, atomic loads and 64-bit counts\n";
}
