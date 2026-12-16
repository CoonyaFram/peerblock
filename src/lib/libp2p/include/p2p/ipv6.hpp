#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <string>

namespace p2p {
// Network byte order. No dependency on Winsock initialization or a 128-bit integer type.
using ip6 = std::array<unsigned char, 16>;
struct span6 { ip6 first, last; };
struct range6 { span6 range; std::wstring name; };

// Only a range entirely inside ::ffff:0:0/96 names IPv4 endpoints.
// A native IPv6 catch-all must never expand into an IPv4 catch-all.
inline bool mapped6(const ip6 &address) {
    static const ip6 prefix{{0,0,0,0,0,0,0,0,0,0,0xff,0xff}};
    return std::equal(prefix.begin(),prefix.begin()+12,address.begin());
}
inline unsigned mappedAddress(const ip6 &address) {
    return (unsigned(address[12])<<24) | (unsigned(address[13])<<16) |
           (unsigned(address[14])<<8) | address[15];
}
inline bool next6(ip6 &value) {
    for (size_t i = value.size(); i; --i) if (++value[i-1]) return true;
    return false;
}
inline ip6 previous6(ip6 value) {
    for (size_t i = value.size(); i; --i) if (value[i-1]--) break;
    return value;
}
inline span6 prefix6(ip6 address, unsigned bits) {
    span6 span{address,address};
    for (unsigned i=bits; i<128; ++i) {
        const auto mask = 0x80u >> (i%8);
        span.first[i/8] &= static_cast<unsigned char>(~mask);
        span.last[i/8] |= static_cast<unsigned char>(mask);
    }
    return span;
}

// Strict IPv6 literals only. Never resolve a hostname or discard a zone identifier.
inline bool parse6(const std::string &s, ip6 &result) {
    if (s.size()<2 || s.size()>45 || s.find(':')==std::string::npos) return false;
    ip6 bytes{};
    size_t pos=0, n=0, gap=std::string::npos;
    if (s[0]==':') {
        if (s[1]!=':') return false;
        gap=0;
        pos=2;
    }
    while (pos<s.size()) {
        if (n==16) return false;
        const auto begin=pos;
        unsigned value=0;
        while (pos<s.size() && s[pos]!=':' && s[pos]!='.') {
            const auto c=s[pos++];
            if (pos-begin>4) return false;
            value <<= 4;
            if (c>='0' && c<='9') value+=c-'0';
            else if (c>='a' && c<='f') value+=c-'a'+10;
            else if (c>='A' && c<='F') value+=c-'A'+10;
            else return false;
        }
        if (pos==begin) return false;
        if (pos<s.size() && s[pos]=='.') {
            if (n>12) return false;
            pos=begin;
            for (unsigned i=0;i<4;++i) {
                if (i && (pos==s.size() || s[pos++]!='.')) return false;
                const auto start=pos;
                value=0;
                while (pos<s.size() && s[pos]>='0' && s[pos]<='9') {
                    if (pos>start && s[start]=='0') return false;
                    value=value*10 + s[pos++]-'0';
                    if (value>255) return false;
                }
                if (pos==start) return false;
                bytes[n++]=static_cast<unsigned char>(value);
            }
            if (pos!=s.size()) return false;
            break;
        }
        bytes[n++]=static_cast<unsigned char>(value>>8);
        bytes[n++]=static_cast<unsigned char>(value);
        if (pos==s.size()) break;
        if (++pos==s.size()) return false;
        if (s[pos]==':') {
            if (gap!=std::string::npos) return false;
            gap=n;
            ++pos;
        }
    }
    if (gap!=std::string::npos) {
        if (n==16) return false;
        std::copy_backward(bytes.begin()+gap,bytes.begin()+n,bytes.end());
        std::fill(bytes.begin()+gap,bytes.begin()+gap+(16-n),0);
    } else if (n!=16) return false;
    result=bytes;
    return true;
}
inline bool parse6(const std::wstring &s, ip6 &result) {
    if (s.size()>45 || std::any_of(s.begin(),s.end(),[](wchar_t c){return c>127;})) return false;
    std::string ascii;
    for (auto c : s) ascii+=static_cast<char>(c);
    return parse6(ascii,result);
}
inline std::string format6(const ip6 &bytes) {
    unsigned words[8], longest=1, start=8;
    for (unsigned i=0;i<8;++i) words[i]=bytes[2*i]*256u+bytes[2*i+1];
    for (unsigned i=0;i<8;) {
        if (words[i]) { ++i; continue; }
        auto j=i;
        while (j<8 && !words[j]) ++j;
        if (j-i>longest) { longest=j-i; start=i; }
        i=j;
    }
    std::string result;
    for (unsigned i=0;i<8;) {
        if (i==start) { result+="::"; i+=longest; continue; }
        if (!result.empty() && result.back()!=':') result+=':';
        const unsigned word=words[i++];
        for (int shift=12;shift>=0;shift-=4)
            if (!shift || (word>>shift)) result+="0123456789abcdef"[(word>>shift)&15];
    }
    return result;
}
inline std::wstring format6w(const ip6 &ip) {
    const auto s=format6(ip);
    return std::wstring(s.begin(),s.end());
}
}
