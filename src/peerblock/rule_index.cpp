#include "rule_index.h"
#include <algorithm>
#include <iomanip>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace rules {
using std::vector;
using std::wstring;

wstring FormatIP(unsigned ip) {
    return std::to_wstring(ip >> 24) + L"." + std::to_wstring((ip >> 16) & 255) + L"." +
           std::to_wstring((ip >> 8) & 255) + L"." + std::to_wstring(ip & 255);
}

bool ParseIP(const wstring &text, unsigned &ip) {
    size_t pos = 0;
    unsigned result = 0;
    for (int i = 0; i < 4; ++i) {
        if (i && (pos == text.size() || text[pos++] != L'.')) return false;
        if (pos == text.size() || text[pos] < L'0' || text[pos] > L'9') return false;
        unsigned octet = 0;
        do {
            octet = octet * 10 + text[pos++] - L'0';
            if (octet > 255) return false;
        } while (pos < text.size() && text[pos] >= L'0' && text[pos] <= L'9');
        result = (result << 8) | octet;
    }
    if (pos != text.size()) return false;
    ip = result;
    return true;
}

wstring EncodeHits(const Trace &trace) {
    if (trace.hits.empty()) return {};
    std::wostringstream out;
    out << trace.direction;
    for (const auto &hit : trace.hits)
        out << L' ' << hit.range.first << L' ' << hit.range.last << L' ' << hit.direction << L' '
            << std::quoted(hit.key) << L' ' << std::quoted(hit.source) << L' ' << std::quoted(hit.label);
    return out.str();
}

Trace DecodeHits(const wstring &data, unsigned sourceIp, unsigned destIp) {
    Trace trace;
    std::wistringstream in(data);
    if (!(in >> trace.direction) || (trace.direction != Inbound && trace.direction != Outbound)) return {};
    trace.ip = trace.direction == Inbound ? sourceIp : destIp;
    while (in >> std::ws && !in.eof()) {
        Hit hit;
        if (!(in >> hit.range.first >> hit.range.last >> hit.direction >> std::quoted(hit.key) >>
              std::quoted(hit.source) >> std::quoted(hit.label)) ||
            trace.ip < hit.range.first || trace.ip > hit.range.last || !(hit.direction & trace.direction)) return {};
        trace.hits.push_back(std::move(hit));
    }
    return trace;
}

unsigned Index::AddSource(Source source) {
    sources.push_back(std::move(source));
    return static_cast<unsigned>(sources.size() - 1);
}
unsigned Index::Intern(const std::wstring &name) {
    auto known = names.find(&name);
    if (known != names.end()) return known->second;
    unsigned id = static_cast<unsigned>(labels.size());
    labels.values.push_back(std::make_shared<const wstring>(name));
    names.emplace(labels.values.back().get(), id);
    return id;
}

void Index::Add(unsigned source, Span range, const wstring &name) {
    if (totalEntries() >= 16000000) throw std::length_error("Too many list entries");
    entries.push_back({range, source, Intern(name), 0});
}

void Index::Add6(unsigned source,Span6 range,const wstring &name) {
    if (totalEntries()>=16000000) throw std::length_error("Too many list entries");
    if (range.first>range.last) throw std::invalid_argument("Invalid IPv6 range");
    entries6.push_back({range,source,Intern(name),{}});
}

void Index::Reuse(const Index &previous, const vector<int> &remap) {
    // The old table is already interned. Source remapping is one-to-one,
    // so no two retained rows can acquire the same new source accidentally.
    vector<unsigned> ids(previous.labels.size(), ~0u);
    labels.values.reserve(labels.size() + previous.labels.size());
    size_t count = 0;
    for (const auto &e : previous.entries) if (remap.at(e.source) >= 0) ++count;
    if (count > 16000000 - totalEntries()) throw std::length_error("Too many list entries");
    entries.reserve(entries.size() + count);
    auto remapLabel=[&](unsigned label) {
        auto &id=ids[label];
        if (id==~0u) {
            id=static_cast<unsigned>(labels.size());
            labels.values.push_back(previous.labels.values[label]);
        }
        return id;
    };
    for (const auto &e : previous.entries) {
        const int source=remap.at(e.source);
        if (source>=0) entries.push_back({e.range,static_cast<unsigned>(source),remapLabel(e.label),0});
    }
    for (const auto &e : previous.entries6) {
        const int source=remap.at(e.source);
        if (source<0) continue;
        if (totalEntries()>=16000000) throw std::length_error("Too many list entries");
        entries6.push_back({e.range,static_cast<unsigned>(source),remapLabel(e.label),{}});
    }
}

static bool Before(Span a, Span b) {
    return a.first < b.first || (a.first == b.first && a.last < b.last);
}
static void Union(vector<Span> &spans) {
    std::sort(spans.begin(), spans.end(), Before);
    size_t n = 0;
    for (Span s : spans) {
        if (n && static_cast<std::uint64_t>(spans[n-1].last) + 1 >= s.first)
            spans[n-1].last = (std::max)(spans[n-1].last, s.last);
        else spans[n++] = s;
    }
    spans.resize(n);
}
static vector<Span>::const_iterator FirstEndingAt(const vector<Span> &v, unsigned ip) {
    return std::lower_bound(v.begin(), v.end(), ip, [](Span s, unsigned value) { return s.last < value; });
}
struct Change {
    std::uint64_t at;
    Kind kind;
    std::uint8_t direction;
    std::int8_t delta;
};

void Index::SortForLookup() {
    const auto order = [](const Entry &a, const Entry &b) {
        if (Before(a.range, b.range)) return true;
        if (Before(b.range, a.range)) return false;
        return a.source < b.source || (a.source == b.source && a.label < b.label);
    };
    if (!std::is_sorted(entries.begin(), entries.end(), order)) std::sort(entries.begin(), entries.end(), order);
    entries.erase(std::unique(entries.begin(), entries.end(), [](const Entry &a, const Entry &b) {
        return a.range.first == b.range.first && a.range.last == b.range.last && a.source == b.source && a.label == b.label;
    }), entries.end());
    std::sort(entries6.begin(),entries6.end(),[](const Entry6 &a,const Entry6 &b) {
        if (Before6(a.range,b.range)) return true;
        if (Before6(b.range,a.range)) return false;
        return a.source!=b.source ? a.source<b.source : a.label<b.label;
    });
    entries6.erase(std::unique(entries6.begin(),entries6.end(),[](const Entry6 &a,const Entry6 &b) {
        return a.source==b.source && a.label==b.label && a.range.first==b.range.first && a.range.last==b.range.last;
    }),entries6.end());
    if (!entries6.empty()) BuildTree6(0,entries6.size());
    names.clear();
    names.rehash(0);
    if (!entries.empty()) BuildTree(0, entries.size());
}

void Index::Build() {
    exclusions.clear();
    exclusions.resize(sources.size());
    vector<bool> directional(sources.size(), false);
    std::unordered_multimap<wstring, unsigned> blockSources;
    for (unsigned s = 0; s < sources.size(); ++s) {
        sources[s].coverage = {};
        // Subtract from this source only, including permits. A global permit
        // would also disable explicit LAN blocks from other sources.
        if (sources[s].internetOnly)
            for (auto &spans : exclusions[s]) spans = NonInternetRanges();
        if (sources[s].kind == Kind::Block || sources[s].kind == Kind::TemporaryBlock) blockSources.emplace(sources[s].key, s);
    }
    for (const auto &ex : exceptions) {
        if (ex.ipv6 || ex.target.empty()) continue;
        const auto match = blockSources.equal_range(ex.target);
        for (auto it = match.first; it != match.second; ++it) {
            if (ex.direction != Both) directional[it->second] = true;
            for (unsigned d = 0; d < 2; ++d)
                if (ex.direction & (1u << d)) exclusions[it->second][d].push_back(ex.range);
        }
    }
    for (auto &source : exclusions) for (auto &spans : source) Union(spans);
    SortForLookup();
    Build6();
    vector<Change> changes;
    auto add = [&](std::uint64_t first, unsigned last, Kind kind, unsigned direction) {
        if (first > last) return;
        if (changes.size() >= 32000000) throw std::length_error("Too many policy boundaries");
        changes.push_back({first, kind, static_cast<std::uint8_t>(direction), 1});
        changes.push_back({static_cast<std::uint64_t>(last) + 1, kind, static_cast<std::uint8_t>(direction), -1});
    };
    auto emit = [&](const Entry &e) {
        Source &source = sources[e.source];
        // The manager can preview a scope change before closing the dialog.
        if (source.kind == Kind::Block || source.kind == Kind::Allow) source.coverage.Include(e.range);
        const auto &except = exclusions[e.source];
        if (except[0].empty() && except[1].empty()) {
            add(e.range.first, e.range.last, source.kind, source.direction);
            return;
        }
        // Identical exclusions can share a single pair of policy boundaries.
        const bool split = directional[e.source];
        for (unsigned d = 0; d < (split ? 2u : 1u); ++d) {
            unsigned dir = split ? 1u << d : source.direction;
            if (!(dir & source.direction)) continue;
            std::uint64_t start = e.range.first;
            for (auto it = FirstEndingAt(except[d], e.range.first); it != except[d].end() && it->first <= e.range.last; ++it) {
                if (start < it->first) add(start, it->first - 1, source.kind, dir);
                start = static_cast<std::uint64_t>(it->last) + 1;
            }
            add(start, e.range.last, source.kind, dir);
        }
    };
    // Entries are already sorted by address. Merge within one source before
    // subtracting holes, retaining the unmerged entries for explanations.
    vector<Entry> pending(sources.size());
    vector<bool> present(sources.size(), false);
    for (const auto &entry : entries) {
        const auto id = entry.source;
        if (!sources[id].enabled || sources[id].kind == Kind::Exception) continue;
        auto &current = pending[id];
        if (present[id]) {
            if (std::uint64_t(current.range.last)+1 >= entry.range.first) {
                current.range.last = (std::max)(current.range.last, entry.range.last);
                continue;
            }
            emit(current);
        }
        present[id] = true;
        current = entry;
    }
    for (size_t i = 0; i < sources.size(); ++i) if (present[i]) emit(pending[i]);
    std::sort(changes.begin(), changes.end(), [](const Change &a, const Change &b) { return a.at < b.at; });
    int counts[2][4] = {};
    policy.clear();
    addressCount = 0;
    for (size_t i = 0; i < changes.size();) {
        const auto at = changes[i].at;
        do {
            const Change &change = changes[i++];
            for (unsigned d = 0; d < 2; ++d)
                if (change.direction & (1u << d)) counts[d][static_cast<size_t>(change.kind)] += change.delta;
        } while (i < changes.size() && changes[i].at == at);
        if (i == changes.size()) break;
        unsigned mask = 0;
        for (unsigned d = 0; d < 2; ++d) {
            const int *c = counts[d];
            if (!c[static_cast<int>(Kind::OverrideAllow)] &&
                (c[static_cast<int>(Kind::TemporaryBlock)] || (c[static_cast<int>(Kind::Block)] && !c[static_cast<int>(Kind::Allow)])))
                mask |= 1u << d;
        }
        if (!mask) continue;
        const unsigned last = static_cast<unsigned>(changes[i].at - 1);
        addressCount += changes[i].at - at;
        if (!policy.empty() && policy.back().label == mask && policy.back().end + 1ull == at) policy.back().end = last;
        else policy.push_back({mask, static_cast<unsigned>(at), last});
    }
}

// Use inclusive endpoints for IPv6. In particular an upper endpoint of
// ffff:...:ffff cannot be incremented to form a half-open interval.
void Index::Build6() {
    policy6.clear();
    exclusions6.clear();
    if (entries6.empty()) return;
    exclusions6.resize(sources.size());
    std::unordered_multimap<wstring,unsigned> blocks;
    for (unsigned i=0;i<sources.size();++i) {
        const auto &s=sources[i];
        for (auto &v : exclusions6[i]) v=ScopeHoles6(s.internetOnly);
        if (s.kind==Kind::Block || s.kind==Kind::TemporaryBlock) blocks.emplace(s.key,i);
    }
    for (const auto &ex : exceptions) {
        if (!ex.ipv6 || ex.target.empty()) continue;
        auto matches=blocks.equal_range(ex.target);
        for (auto it=matches.first;it!=matches.second;++it)
            for (unsigned d=0;d<2;++d)
                if (ex.direction & (1u<<d)) exclusions6[it->second][d].push_back(ex.range6);
    }
    vector<Spans6> merged(sources.size());
    for (const auto &e : entries6) {
        auto &s=sources[e.source];
        if (!s.enabled || s.kind==Kind::Exception) continue;
        auto &rows=merged[e.source];
        if (!rows.empty() && Joins6(rows.back().last,e.range.first))
            rows.back().last=(std::max)(rows.back().last,e.range.last);
        else rows.push_back(e.range);
    }
    for (unsigned d=0;d<2;++d) {
        const unsigned dir=1u<<d;
        Spans6 kinds[4];
        for (unsigned id=0;id<merged.size();++id) {
            auto &s=sources[id];
            auto &holes=exclusions6[id][d];
            Union6(holes);
            if (!(s.direction & dir) || merged[id].empty()) continue;
            auto &out=kinds[static_cast<unsigned>(s.kind)];
            for (const auto &range : merged[id]) {
                if (s.kind==Kind::Allow || s.kind==Kind::Block)
                    s.coverage.Include6(range);
                Without6(range,holes,[&](Span6 part) { out.push_back(part); });
            }
        }
        for (auto &rows : kinds) Union6(rows);
        auto effective=Subtract6(kinds[static_cast<unsigned>(Kind::Block)],kinds[static_cast<unsigned>(Kind::Allow)]);
        const auto &temporary=kinds[static_cast<unsigned>(Kind::TemporaryBlock)];
        if (!temporary.empty()) {
            effective.insert(effective.end(),temporary.begin(),temporary.end());
            Union6(effective);
        }
        for (auto range : Subtract6(effective,kinds[static_cast<unsigned>(Kind::OverrideAllow)]))
            policy6.push_back({range,dir});
    }
}

IP6 Index::BuildTree6(size_t begin,size_t end) {
    const size_t mid=begin+(end-begin)/2;
    auto last=entries6[mid].range.last;
    if (begin<mid) last=(std::max)(last,BuildTree6(begin,mid));
    if (mid+1<end) last=(std::max)(last,BuildTree6(mid+1,end));
    return entries6[mid].maxEnd=last;
}
void Index::Find6(size_t begin,size_t end,const IP6 &ip,vector<unsigned> &found) const {
    if (begin==end || entries6[begin].range.first>ip) return;
    const size_t mid=begin+(end-begin)/2;
    const auto &e=entries6[mid];
    if (e.maxEnd<ip) return;
    Find6(begin,mid,ip,found);
    if (e.range.first<=ip && ip<=e.range.last) found.push_back(static_cast<unsigned>(mid));
    Find6(mid+1,end,ip,found);
}
vector<unsigned> Index::Containing6(const IP6 &ip) const {
    vector<unsigned> ids;
    Find6(0,entries6.size(),ip,ids);
    return ids;
}
vector<unsigned> Index::Contributors6(const IP6 &ip,unsigned direction) const {
    auto effective=std::lower_bound(policy6.begin(),policy6.end(),ip,[&](const Segment6 &s,const IP6 &value){
        return s.direction!=direction ? s.direction<direction : s.ip.last<value;
    });
    if (effective==policy6.end() || effective->direction!=direction || effective->ip.first>ip) return {};
    vector<unsigned> result;
    bool allowed=false;
    for (auto id : Containing6(ip)) {
        const auto source=entries6[id].source;
        const auto &s=sources[source];
        if (!s.enabled || !(s.direction & direction)) continue;
        const auto &holes=exclusions6[source][direction==Inbound ? 0 : 1];
        auto h=EndingAt6(holes,ip);
        if (h!=holes.end() && h->first<=ip) continue;
        if (s.kind==Kind::Allow) allowed=true;
        if (s.kind==Kind::Block || s.kind==Kind::TemporaryBlock) result.push_back(id);
    }
    if (allowed) result.erase(std::remove_if(result.begin(),result.end(),[&](unsigned id){
        return sources[entries6[id].source].kind==Kind::Block;
    }),result.end());
    return result;
}

unsigned Index::BuildTree(size_t begin, size_t end) {
    const size_t mid = begin + (end - begin) / 2;
    unsigned last = entries[mid].range.last;
    if (begin < mid) last = (std::max)(last, BuildTree(begin, mid));
    if (mid+1 < end) last = (std::max)(last, BuildTree(mid+1, end));
    return entries[mid].maxEnd = last;
}
void Index::Find(size_t begin, size_t end, unsigned ip, vector<unsigned> &found) const {
    if (begin == end || entries[begin].range.first > ip) return;
    const size_t mid = begin + (end - begin) / 2;
    const Entry &e = entries[mid];
    if (e.maxEnd < ip) return;
    Find(begin, mid, ip, found);
    if (e.range.first <= ip && ip <= e.range.last) found.push_back(static_cast<unsigned>(mid));
    Find(mid+1, end, ip, found);
}
vector<unsigned> Index::Containing(unsigned ip) const {
    vector<unsigned> found;
    Find(0, entries.size(), ip, found);
    return found;
}
bool Index::Excluded(unsigned source, unsigned ip, unsigned direction) const {
    const auto &v = exclusions[source][direction == Inbound ? 0 : 1];
    auto it = FirstEndingAt(v, ip);
    return it != v.end() && it->first <= ip;
}
vector<unsigned> Index::Contributors(unsigned ip, unsigned direction) const {
    const auto *effective = inranges(policy.data(), static_cast<unsigned>(policy.size()), ip);
    if (!effective || !(effective->label & direction)) return {};
    auto found = Containing(ip);
    bool listAllow = std::any_of(found.begin(), found.end(), [&](unsigned id) {
        const Source &s = sources[entries[id].source];
        return s.enabled && s.kind == Kind::Allow && (s.direction & direction) &&
               !Excluded(entries[id].source, ip, direction);
    });
    found.erase(std::remove_if(found.begin(), found.end(), [&](unsigned id) {
        const auto source = entries[id].source;
        const auto &s = sources[source];
        const bool block = s.kind == Kind::TemporaryBlock || (s.kind == Kind::Block && !listAllow);
        return !block || !s.enabled || !(s.direction & direction) || Excluded(source, ip, direction);
    }), found.end());
    return found;
}
Trace Index::Explain(unsigned ip, unsigned direction) const {
    Trace trace;
    trace.ip = ip;
    trace.direction = direction;
    for (auto id : Contributors(ip,direction)) {
        const Entry &e = entries[id];
        const Source &s = sources[e.source];
        trace.hits.push_back({s.key, s.name, labels[e.label], e.range, s.direction});
    }
    return trace;
}
}
