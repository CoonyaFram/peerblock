#pragma once
#include "../lib/libp2p/include/p2p/ipv6.hpp"
#include <vector>
#include <stdexcept>

namespace rules {
using IP6 = p2p::ip6;
using Span6 = p2p::span6;
using Spans6 = std::vector<Span6>;

inline IP6 Literal6(const char *s) {
    IP6 result;
    if (!p2p::parse6(s,result)) throw std::logic_error("Invalid IPv6 constant");
    return result;
}
inline bool Before6(const Span6 &a,const Span6 &b) {
    return a.first<b.first || (a.first==b.first && a.last<b.last);
}
inline bool Joins6(const IP6 &last,const IP6 &first) {
    if (last>=first) return true;
    auto n=last;
    return p2p::next6(n) && n==first;
}
inline void Union6(Spans6 &v) {
    std::sort(v.begin(),v.end(),Before6);
    size_t n=0;
    for (auto s : v) {
        if (n && Joins6(v[n-1].last,s.first))
            v[n-1].last=(std::max)(v[n-1].last,s.last);
        else v[n++]=s;
    }
    v.resize(n);
}
inline Spans6::const_iterator EndingAt6(const Spans6 &holes,const IP6 &ip) {
    return std::lower_bound(holes.begin(),holes.end(),ip,[](const Span6 &s,const IP6 &a){return s.last<a;});
}
template<class F> void Without6(Span6 span,const Spans6 &holes,F emit) {
    for (auto it=EndingAt6(holes,span.first);it!=holes.end() && it->first<=span.last;++it) {
        if (span.first<it->first) emit(Span6{span.first,p2p::previous6(it->first)});
        if (it->last>=span.last) return;
        span.first=it->last;
        p2p::next6(span.first);
    }
    emit(span);
}
inline Spans6 Subtract6(const Spans6 &base,const Spans6 &holes) {
    Spans6 result;
    for (const auto &s : base) Without6(s,holes,[&](Span6 part){result.push_back(part);});
    return result;
}

// IPv4-mapped flows belong to the IPv4 policy, including for an explicit ::/0.
// IANA IPv6 address space and IPv6 special-purpose registry. Use global unicast
// plus the well-known translation prefix, with specific exceptions inside 2001::/23.
inline const Spans6 &ScopeHoles6(bool internetOnly) {
    static const Spans6 mapped{p2p::prefix6(Literal6("::ffff:0:0"),96)};
    if (!internetOnly) return mapped;
    static const auto holes=[] {
        auto prefix=[](const char *s,unsigned n){return p2p::prefix6(Literal6(s),n);};
        const Spans6 reserved{prefix("2001::",23),prefix("2001:db8::",32),
                              prefix("2002::",16),prefix("3fff::",20)};
        auto publicRanges=Subtract6({prefix("2000::",3)},reserved);
        publicRanges.push_back(prefix("64:ff9b::",96));
        publicRanges.push_back({Literal6("2001:1::1"),Literal6("2001:1::3")});
        publicRanges.push_back(prefix("2001:3::",32));
        publicRanges.push_back(prefix("2001:4:112::",48));
        publicRanges.push_back(prefix("2001:20::",27));
        Union6(publicRanges);
        return Subtract6({prefix("::",0)},publicRanges);
    }();
    return holes;
}

// 17 bytes accommodate 2^128 and the 4x permit growth threshold exactly.
struct Count6 {
    std::array<unsigned char,17> bytes{};
    explicit Count6(unsigned value=0) {
        for (size_t i=bytes.size();value;value>>=8) bytes[--i]=static_cast<unsigned char>(value);
    }
    void include(const Span6 &s) {
        int carry=1;
        for (int i=15;i>=0;--i) {
            const int n=bytes[i+1]+s.last[i]-s.first[i]+carry;
            bytes[i+1]=static_cast<unsigned char>(n);
            carry=n<0 ? -1 : n/256;
        }
        bytes[0]=static_cast<unsigned char>(bytes[0]+carry);
    }
    Count6 times4() const {
        Count6 result;
        unsigned carry=0;
        for (int i=16;i>=0;--i) {
            unsigned n=bytes[i]*4u+carry;
            result.bytes[i]=static_cast<unsigned char>(n);
            carry=n>>8;
        }
        return result;
    }
    std::wstring text() const {
        auto n=bytes;
        std::wstring result;
        do {
            unsigned r=0;
            for (auto &b : n) {
                r=r*256+b;
                b=static_cast<unsigned char>(r/10);
                r%=10;
            }
            result+=static_cast<wchar_t>(L'0'+r);
        } while (n!=Count6().bytes);
        std::reverse(result.begin(),result.end());
        return result;
    }
};
}
