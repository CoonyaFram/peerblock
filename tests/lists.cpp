#include "../src/peerblock/list_policy.h"
#include <iostream>
#include <sstream>
#include <stdexcept>

#define CHECK(test) do { if (!(test)) { std::cerr << "Failed at line " << __LINE__ << ": " #test "\n"; return 1; } } while (0)

int main(int argc, char **argv)
{
    if (argc == 2) {
        p2p::list feed(argv[1], p2p::list::file_auto);
        std::cout << feed.size() << " parsed entries\n";
        return feed.size() ? 0 : 1;
    }
    std::istringstream mixed("\xef\xbb\xbf# source\r\n\n192.0.2.9\n192.0.2.19/28 # subnet\n"
                             "192.0.2.33 - 192.0.2.41\n192.000.002.042 - 192.000.002.044 , 000 , DAT label\n"
                             "192.0.2.1 - 192.0.2.9,127,skip\ncreate\texample hash:net family inet maxelem 100 # source\n"
                             "add\texample 198.51.100.7/31 packets 1 bytes 90 comment \"two addresses\" # update\n"
                             "legacy:with:colon:203.0.113.1-203.0.113.1\n0.0.0.1/0\n255.255.255.255/32\n");
    p2p::list parsed(mixed);
    CHECK(parsed.size() == 8);
    auto row = ++parsed.begin();
    CHECK(row->start.ipl == 0xc0000210 && row->end.ipl == 0xc000021f && row->name == L"subnet");
    ++row; ++row;
    CHECK(row->name == L"DAT label" && row->start.ipl == 0xc000022a);
    ++row;
    CHECK(row->name == L"two addresses" && row->start.ipl == 0xc6336406 && row->end.ipl == 0xc6336407);
    ++row; ++row;
    CHECK(row->start.ipl == 0 && row->end.ipl == 0xffffffffu);
    for (const char *bad : {"1.2.3.256", "1.2.3.4/33", "1.2.3", "::1", "example.invalid",
                            "add sample 192.0.2.1 nomatch", "create sample hash:ip family inet6",
                            "1.2.3.4 trailing", "<html>", "1.2.3.4, junk", "0.0.0.0/0x"}) {
        std::istringstream invalid(std::string("192.0.2.1\n") + bad);
        try { parsed.load(invalid); return 1; } catch (const std::runtime_error &) {}
        CHECK(parsed.size() == 8);
    }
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
    std::istringstream hashes("192.0.2.9#group:192.0.2.2-192.0.2.4\n");
    p2p::list legacy(hashes);
    CHECK(legacy.begin()->name == L"192.0.2.9#group" && legacy.begin()->start.ipl == 0xc0000202);
    p2p::list labels;
    for (auto label : {L"\u4e00\u6642\u8a31\u53ef", L"\u65e5\u672c\u8a9e", L"#tag", L"#group:192.0.2.2-192.0.2.4", L"//tag", L";tag", L"add group", L"foo", L"bar"})
        labels.insert(p2p::range(label, 1, 3));
    for (auto format : {p2p::list::file_p2p, p2p::list::file_p2b}) {
        std::stringstream saved;
        labels.save(saved, format);
        p2p::list read(saved);
        CHECK(read.size() == labels.size());
        auto it = read.begin();
        for (const auto &original : labels) CHECK(original.name == (it++)->name);
        std::ostringstream failed;
        failed.setstate(std::ios::badbit);
        try { labels.save(failed, format); return 1; } catch (const std::exception &) {}
    }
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
    p2p::list timed;
    std::list<std::pair<std::time_t, p2p::range>> timers{
        {100, {L"short", 8, 8}}, {110, {L"long", 8, 8}}, {100, {L"other", 9, 10}}};
    for (const auto &entry : timers) timed.insert(entry.second);
    CHECK(!ExpireTimedRanges(timers, timed, 99) && timed.size() == 3);
    CHECK(ExpireTimedRanges(timers, timed, 100) && timers.size() == 1);
    CHECK(timed.size() == 1 && timed.begin()->name == L"long" && timed.begin()->start.ipl == 8);
    CHECK(!ExpireTimedRanges(timers, timed, 109));
    CHECK(ExpireTimedRanges(timers, timed, 110) && timed.size() == 0 && timers.empty());
    CHECK(!ExpireTimedRanges(timers, timed, 111));
    AddTimedRanges(timers, timed, temporary, 125, []{});
    CHECK(timed.size() == 1 && timers.size() == 1);
    bool attempted = false;
    try {
        AddTimedRanges(timers, timed, allowed, 150, [&] {
            attempted = timed.size() == 2;
            throw std::runtime_error("policy failed");
        });
        return 1;
    } catch (const std::runtime_error &) {}
    CHECK(attempted && timed.size() == 1 && timers.size() == 1 && timed.begin()->name == L"temporary");
    CHECK(ExpireTimedRanges(timers, timed, 125) && !timed.size() && timers.empty());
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
