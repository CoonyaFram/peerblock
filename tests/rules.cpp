#include "../src/peerblock/rule_index.h"
#include <chrono>
#include <iostream>
#include <random>
#include "../src/peerblock/filter_plan.h"
#include <set>

using namespace rules;
#define CHECK(x) do { if (!(x)) { std::cerr << "Failed at line " << __LINE__ << ": " #x "\n"; return 1; } } while (0)
int main() {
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
