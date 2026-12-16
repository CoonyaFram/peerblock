#include "../src/peerblock/rule_index.h"
#include <chrono>
#include <iostream>
#include <random>
#include "../src/peerblock/filter_plan.h"
#include <set>

using namespace rules;
#define CHECK(x) do { if (!(x)) { std::cerr << "Failed at line " << __LINE__ << ": " #x "\n"; return 1; } } while (0)
static int TestInternetScope() {
    Index all;
    auto id = all.AddSource({L"feed", L"Internet", Kind::Block, Both, true});
    all.sources[id].internetOnly = true;
    all.Add(id, {0, ~0u}, L"all IPv4");
    all.Build();
    CHECK(InternetAddressCount({0, ~0u}) == all.addressCount);
    CHECK(InternetAddressCount({IPv4(192,0,0,8), IPv4(192,0,0,11)}) == 2);
    CHECK(InternetAddressCount({~0u, ~0u}) == 0);
    CHECK(all.sources[id].coverage.internet && all.sources[id].coverage.excluded);
    CHECK(all.entries.size() == 1 && all.entries.front().range.last == ~0u);
    for (const auto *text : {L"0.0.0.0", L"0.255.255.255", L"10.1.1.1", L"100.64.0.0", L"100.127.255.255",
             L"127.0.0.1", L"169.254.0.1", L"172.16.0.0", L"172.31.255.255", L"192.0.0.8", L"192.0.0.11",
             L"192.0.2.1", L"192.88.99.2", L"192.168.0.9", L"192.168.167.255", L"198.18.0.0",
             L"198.19.255.255", L"198.51.100.7", L"203.0.113.255", L"224.0.0.251", L"224.0.0.252",
             L"239.255.255.255", L"240.0.0.0", L"255.255.255.255"}) {
        unsigned ip;
        CHECK(ParseIP(text, ip));
        CHECK(!inranges(all.policy.data(), static_cast<unsigned>(all.policy.size()), ip));
        CHECK(all.Containing(ip).size() == 1 && all.Explain(ip, Inbound).hits.empty());
    }
    for (const auto *text : {L"1.0.0.0", L"8.8.8.8", L"100.63.255.255", L"100.128.0.0", L"172.15.255.255",
             L"172.32.0.0", L"192.0.0.9", L"192.0.0.10", L"192.88.99.1", L"192.88.99.3", L"198.20.0.0",
             L"203.0.112.255", L"203.0.114.0", L"223.255.255.255"}) {
        unsigned ip;
        CHECK(ParseIP(text, ip));
        CHECK(all.Explain(ip, Inbound).hits.size() == 1 && all.Explain(ip, Outbound).hits.size() == 1);
    }

    Index mixed;
    const auto lan = IPv4(192,168,0,9), publicIp = IPv4(203,0,112,0);
    auto feed = mixed.AddSource({L"f", L"Downloaded", Kind::Block, Both, true});
    mixed.sources[feed].internetOnly = true;
    mixed.Add(feed, {publicIp, publicIp + 511}, L"203.0.112.0/23");
    mixed.Add(feed, {lan, lan + 1}, L"LAN");
    mixed.exceptions.push_back({L"f", {publicIp, publicIp + 1}, Outbound});
    mixed.Build();
    CHECK(mixed.addressCount == 256 && mixed.policy.size() == 2);
    CHECK(mixed.policy[0].label == Inbound && mixed.policy[1].end == publicIp + 255);
    CHECK(mixed.Explain(publicIp, Inbound).hits.at(0).range.last == publicIp + 511);
    CHECK(mixed.Explain(lan, Inbound).hits.empty());

    auto local = mixed.AddSource({L"local", L"Manual", Kind::Block, Inbound, true});
    mixed.Add(local, {lan, lan}, L"device");
    auto allow = mixed.AddSource({L"allow", L"Imported permits", Kind::Allow, Both, true});
    mixed.sources[allow].internetOnly = true;
    mixed.Add(allow, {lan, lan + 1}, L"LAN");
    auto temp = mixed.AddSource({L"temp", L"Temporary", Kind::TemporaryBlock, Outbound, true});
    mixed.Add(temp, {lan + 1, lan + 1}, L"manual");
    mixed.Build();
    CHECK(!mixed.sources[allow].coverage.internet && mixed.sources[allow].coverage.excluded);
    CHECK(mixed.Explain(lan, Inbound).hits.size() == 1 && mixed.Explain(lan, Inbound).hits[0].key == L"local");
    CHECK(mixed.Explain(lan, Outbound).hits.empty() && mixed.Explain(lan + 1, Outbound).hits.at(0).key == L"temp");
    mixed.Add(allow, {publicIp, publicIp}, L"public");
    mixed.Build();
    CHECK(mixed.Explain(publicIp, Inbound).hits.empty() && mixed.Explain(publicIp + 1, Inbound).hits.size() == 1);

    // Reload the same cached rows after changing only the list setting.
    Index reused;
    reused.AddSource(mixed.sources[feed]);
    reused.sources[0].internetOnly = false;
    reused.Reuse(mixed, {0, -1, -1, -1});
    reused.Build();
    CHECK(reused.addressCount == 514 && reused.Explain(lan, Outbound).hits.size() == 1);
    CHECK(reused.sources[0].coverage.internet && reused.sources[0].coverage.excluded);
    reused.sources[0].internetOnly = true;
    reused.Build();
    CHECK(reused.addressCount == 256 && reused.Explain(lan, Outbound).hits.empty());
    return 0;
}

static int TestNativeIPv6() {
    Index index;
    auto block=index.AddSource({L"feed",L"dual",Kind::Block,Both,true});
    auto lan=index.AddSource({L"lan",L"manual",Kind::Block,Inbound,true});
    auto permit=index.AddSource({L"allow",L"permit",Kind::Allow,Outbound,true});
    auto overrideId=index.AddSource({L"",L"global",Kind::OverrideAllow,Inbound,true});
    index.sources[block].internetOnly=true;
    index.Add(block,{IPv4(8,0,0,1),IPv4(8,0,0,5)},L"v4");
    index.Add6(block,p2p::prefix6(Literal6("::"),0),L"all");
    index.Add6(block,p2p::prefix6(Literal6("::"),0),L"all");
    index.Add6(lan,p2p::prefix6(Literal6("fd00::"),8),L"ULA");
    index.Add6(permit,p2p::prefix6(Literal6("2606:4700::"),32),L"v6");
    index.Add6(overrideId,p2p::prefix6(Literal6("fd00::7"),128),L"except");
    index.exceptions.push_back({L"feed",{},Inbound,true,p2p::prefix6(Literal6("2606:4700::4"),127)});
    index.Build();
    CHECK(index.addressCount==5 && index.totalEntries()==5);
    CHECK(index.sources[block].coverage.internet && index.sources[block].coverage.excluded);
    auto mask=[&](const char *value) {
        auto ip=Literal6(value);
        unsigned result=0;
        for (auto dir : {Inbound,Outbound}) if (!index.Contributors6(ip,dir).empty()) result|=dir;
        return result;
    };
    for (auto text : {"::","::1","::ffff:1.2.3.4","ff02::fb","fe80::10","fc00::","2001:db8::","3fff::1",
                       "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff","2001:2::1","fd00::7"}) CHECK(!mask(text));
    for (auto text : {"2001:4860::1","2001:1::3","2001:3::","2600::","64:ff9b::1","3000::"}) CHECK(mask(text)==Both);
    CHECK(mask("fd00::8")==Inbound && mask("2606:4700::6")==Inbound && !mask("2606:4700::5"));
    auto next=index;
    next.sources[block].internetOnly=false;
    next.Build();
    CHECK(!next.Contributors6(Literal6("::1"),Outbound).empty());
    CHECK(!next.Contributors6(Literal6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),Inbound).empty());
    CHECK(next.Contributors6(Literal6("::ffff:127.0.0.1"),Inbound).empty());
    Index copy;
    copy.sources=index.sources;
    copy.exceptions=index.exceptions;
    copy.Reuse(index,{0,1,2,3});
    copy.Build();
    CHECK(copy.policy6==index.policy6 && copy.entries6.size()==index.entries6.size());
    CHECK(copy.labels[copy.entries6[0].label]==L"all");
    Count6 n;
    n.include(p2p::prefix6(Literal6("::"),0));
    CHECK(n.text()==L"340282366920938463463374607431768211456");
    CHECK(n.times4().text()==L"1361129467683753853853498429727072845824");
    for (unsigned prefix=0;prefix<=128;++prefix) {
        const auto span=p2p::prefix6(Literal6("2abc:203:1a:b:0:20:ff01:ffff"),prefix);
        CHECK(Literal6(p2p::format6(span.first).c_str())==span.first);
        CHECK(Literal6(p2p::format6(span.last).c_str())==span.last);
    }
    return 0;
}

int main() {
    CHECK(TestInternetScope() == 0);
    CHECK(TestNativeIPv6()==0);
    Index index;
    auto a = index.AddSource({L"a", L"Scanners", Kind::Block, Inbound, true});
    auto b = index.AddSource({L"b", L"Servers", Kind::Block, Both, true});
    auto c = index.AddSource({L"c", L"Monitor", Kind::Allow, Outbound, true});
    auto off = index.AddSource({L"off", L"Disabled", Kind::Block, Both, false});
    index.Add(a, {0, 200}, L"long");
    index.Add(a, {100, 110}, L"subnet");
    index.Add(b, {105, 220}, L"quoted \"text\"");
    index.Add(c, {110, 112}, L"service");
    index.Add(off, {0, ~0u}, L"disabled");
    index.exceptions.push_back({L"a", {106, 107}, Inbound});
    auto ex = index.AddSource({L"", L"Global exception", Kind::OverrideAllow, Inbound, true});
    index.Add(ex, {108, 109}, L"");
    index.Build();
    CHECK(index.Containing(105).size() == 4);
    CHECK(index.Explain(105, Inbound).hits.size() == 3 && index.Explain(105, Outbound).hits.size() == 1);
    CHECK(index.Explain(106, Inbound).hits.size() == 1 && index.Explain(106, Inbound).hits[0].key == L"b");
    CHECK(index.Explain(108, Inbound).hits.empty() && index.Explain(108, Outbound).hits.size() == 1);
    CHECK(index.Explain(110, Outbound).hits.empty() && index.Explain(111, Inbound).hits.size() == 2);
    auto previous = index.Explain(105, Outbound);
    auto saved = EncodeHits(previous);
    index.sources[b].enabled = false;
    index.Build();
    CHECK(index.Explain(105, Outbound).hits.empty());
    auto old = DecodeHits(saved, 2000, 105);
    CHECK(old.ip == 105 && old.hits.size() == 1 && old.hits[0].label == L"quoted \"text\"" && old.hits[0].range.last == 220);
    CHECK(DecodeHits(saved, 105, 2000).hits.empty());
    Span entered{};
    CHECK(ParseEditorRange(L"0.0.0.0", L"0.0.0.0", entered) && !entered.last);
    CHECK(!ParseEditorRange(L"192.0.2.1", L"", entered));
    CHECK(!ParseEditorRange(L"192.0.2.1", L"192.0.2.", entered));
    CHECK(!ParseEditorRange(L"192.0.2.1", L"192.0.2.256", entered));
    CHECK(!ParseEditorRange(L"192.0.2.1", L"0.0.0.0", entered));
    CHECK(ParseEditorRange(L"192.0.2.1", L"192.0.2.1", entered) && entered.first == entered.last);
    Index split;
    split.policy = {{Both, 1, 10}, {Inbound, 11, 20}, {Outbound, 21, 30}};
    auto before = MakePlan(&split);
    CHECK(before.size() == 3 && before[0].ip.last == 20);
    split.policy[2].start++;
    unsigned removed = 0, added = 0, kept = 0;
    ComparePlans(before, MakePlan(&split), [&](size_t){++removed;}, [&](Segment){++added;}, [&](size_t){++kept;});
    CHECK(removed == 1 && added == 1 && kept == 2);
    ComparePlans(before, before, [&](size_t){++removed;}, [&](Segment){++added;}, [&](size_t){++kept;});
    CHECK(removed == 1 && added == 1 && kept == 5);
    Index overlap;
    auto source = overlap.AddSource({L"overlap",L"rows", Kind::Block,Both,true});
    for (unsigned i = 0; i < 1000; ++i) {
        overlap.Add(source, {0, 4095}, std::to_wstring(i));
        overlap.exceptions.push_back({L"overlap", {2*i+1, 2*i+1}, Both});
    }
    overlap.Build();
    CHECK(overlap.policy.size()==1001 && overlap.addressCount==3096);
    CHECK(overlap.Explain(2, Inbound).hits.size()==1000 && overlap.Explain(1, Outbound).hits.empty());
    Index reused;
    reused.AddSource(overlap.sources[0]);
    reused.exceptions = overlap.exceptions;
    reused.Reuse(overlap, {0});
    reused.Build();
    CHECK(&reused.labels[0] == &overlap.labels[0] && reused.addressCount == overlap.addressCount);
    unsigned ip;
    CHECK(ParseIP(L"255.255.255.255", ip) && ip == ~0u && FormatIP(ip) == L"255.255.255.255");
    CHECK(!ParseIP(L"192.0.2", ip) && !ParseIP(L"192.0.2.1.", ip));

    std::mt19937 rng(1023);
    Index mixed;
    for (unsigned s = 0; s < 20; ++s) {
        auto id = mixed.AddSource({std::to_wstring(s), L"feed", s%4 == 0 ? Kind::Allow : Kind::Block, 1+s%3, s != 8});
        for (int j = 0; j < 20; ++j) {
            unsigned lo = rng() % 2000, hi = lo + rng() % 40;
            mixed.Add(id, {lo, hi}, L"row");
        }
        if (s%3 == 1) mixed.exceptions.push_back({std::to_wstring(s), {700, 1000}, Inbound});
    }
    mixed.Build();
    for (unsigned value = 0; value < 2050; ++value) for (unsigned dir : {Inbound, Outbound}) {
        bool allow = false;
        size_t blocks = 0;
        for (const auto &e : mixed.entries) {
            const auto &s = mixed.sources[e.source];
            if (e.range.first > value || e.range.last < value || !s.enabled || !(s.direction & dir)) continue;
            if (s.kind == Kind::Allow) allow = true;
            else if (!(e.source%3 == 1 && value >= 700 && value <= 1000 && dir == Inbound)) ++blocks;
        }
        CHECK(mixed.Explain(value, dir).hits.size() == (allow ? 0 : blocks));
        auto r = inranges(mixed.policy.data(), static_cast<unsigned>(mixed.policy.size()), value);
        CHECK((r && (r->label & dir)) == (!allow && blocks > 0));
    }

    Index large;
    auto id = large.AddSource({L"s", L"scale", Kind::Block, Both, true});
    auto start = std::chrono::steady_clock::now();
    for (unsigned i = 0; i < 500000; ++i) large.Add(id, {i*4, i*4+2}, L"same label");
    large.Build();
    auto built = std::chrono::steady_clock::now();
    CHECK(large.labels.size() == 1 && large.addressCount == 1500000 && large.policy.size() == 500000);
    for (unsigned i = 0; i < 100000; ++i) {
        unsigned value = rng() % 2000000;
        CHECK(large.Containing(value).size() == (value%4 != 3 ? 1u : 0u));
    }
    auto end = std::chrono::steady_clock::now();
    std::cout << "500000 rows build " << std::chrono::duration_cast<std::chrono::milliseconds>(built-start).count()
              << " ms; 100000 membership searches " << std::chrono::duration_cast<std::chrono::milliseconds>(end-built).count() << " ms\n";
}
