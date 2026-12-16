/*
	Copyright (C) 2004-2005 Cory Nelson
	PeerBlock modifications copyright (C) 2010 PeerBlock, LLC

	This software is provided 'as-is', without any express or implied
	warranty.  In no event will the authors be held liable for any damages
	arising from the use of this software.

	Permission is granted to anyone to use this software for any purpose,
	including commercial applications, and to alter it and redistribute it
	freely, subject to the following restrictions:

	1. The origin of this software must not be misrepresented; you must not
		claim that you wrote the original software. If you use this software
		in a product, an acknowledgment in the product documentation would be
		appreciated but is not required.
	2. Altered source versions must be plainly marked as such, and must not be
		misrepresented as being the original software.
	3. This notice may not be removed or altered from any source distribution.

*/

#include "stdafx.h"
#include <map>
using namespace std;

namespace {
bool decimal(const char *&p, unsigned limit, unsigned &number) {
    number = 0;
    if (*p < '0' || *p > '9') return false;
    do {
        const unsigned digit = *p++ - '0';
        if (digit > limit || number > (limit - digit) / 10) return false;
        number = number * 10 + digit;
    } while (*p >= '0' && *p <= '9');
    return true;
}

bool address(const char *&p, unsigned &ip) {
    ip = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned octet;
        if ((i && *p++ != '.') || !decimal(p, 255, octet)) return false;
        ip = (ip << 8) | octet;
    }
    return true;
}

void spaces(const char *&p) { while (*p == ' ' || *p == '\t') ++p; }

bool span(const string &field, unsigned &first, unsigned &last) {
    const char *p = field.c_str();
    spaces(p);
    if (!address(p, first)) return false;
    last = first;
    spaces(p);
    if (*p == '/') {
        unsigned bits;
        ++p;
        if (!decimal(p, 32, bits)) return false;
        const unsigned mask = bits ? (~0u << (32 - bits)) : 0u;
        first &= mask;
        last = first | ~mask;
    } else if (*p == '-') {
        ++p;
        spaces(p);
        if (!address(p, last)) return false;
        if (first > last) swap(first, last); // Historic PeerGuardian ranges can be reversed.
    }
    spaces(p);
    return !*p;
}

bool span6(const string &input, p2p::span6 &out) {
    const auto split=input.find_first_of("/-");
    auto start=input.substr(0,split);
    boost::trim(start);
    if (!p2p::parse6(start,out.first)) return false;
    if (split==string::npos) { out.last=out.first; return true; }
    auto tail=input.substr(split+1);
    boost::trim(tail);
    if (input[split]=='-') return p2p::parse6(tail,out.last) && out.first<=out.last;
    const char *bits=tail.c_str();
    unsigned n;
    if (!decimal(bits,128,n) || *bits) return false;
    out=p2p::prefix6(out.first,n);
    return true;
}

// The DROP files contain flat JSON objects, one per line. Accept only that
// schema, including the final record count. Never scrape arbitrary JSON for IPs.
struct DropFile {
    size_t rows=0;
    bool finished=false;
    bool read(const string &line,string &cidr,string &label) {
        if (finished || line.front()!='{') return false;
        const char *p=line.c_str()+1;
        auto quoted=[&](string &out) {
            if (*p!='"') return false;
            ++p;
            while (*p && *p!='"') {
                if (static_cast<unsigned char>(*p)<32) return false;
                if (*p=='\\') {
                    ++p;
                    if (*p!='"' && *p!='\\' && *p!='/') return false;
                }
                out+=*p++;
            }
            if (!*p) return false;
            ++p;
            return true;
        };
        map<string,string> fields;
        for (;;) {
            string key,value;
            spaces(p);
            if (!quoted(key)) return false;
            spaces(p);
            if (*p!=':') return false;
            ++p;
            spaces(p);
            if (key=="timestamp" || key=="size" || key=="records") {
                if (*p<'0' || *p>'9' || (*p=='0' && p[1]>='0' && p[1]<='9')) return false;
                while (*p>='0' && *p<='9') value+=*p++;
            } else if (key=="rir" && !strncmp(p,"null",4)) p+=4;
            else if (!quoted(value)) return false;
            if (!fields.emplace(key,value).second || fields.size()>6) return false;
            spaces(p);
            if (*p=='}') { ++p; break; }
            if (*p!=',') return false;
            ++p;
        }
        if (*p) return false;
        if (fields.count("type")) {
            if (fields["type"]!="metadata" || fields.size()!=6 || !fields.count("timestamp") ||
                !fields.count("size") || !fields.count("copyright") || !fields.count("terms") ||
                fields["records"]!=to_string(rows)) return false;
            finished=true;
            return true;
        }
        if (fields.size()!=3 || !fields.count("rir") || !fields.count("sblid") || !fields.count("cidr")) return false;
        cidr=fields["cidr"];
        label=fields["sblid"];
        if (cidr.find('/')==string::npos || label.compare(0,3,"SBL") || label.size()<4 ||
            label.find_first_not_of("0123456789",3)!=string::npos) return false;
        ++rows;
        return true;
    }
};

enum class Layout { Plain, Drop, DShield, IPsum };
bool tabRow(const string &line,Layout layout,unsigned &first,unsigned &last,string &name) {
    istringstream in(line);
    string a,b,c,d;
    if (!getline(in,a,'\t') || !getline(in,b,'\t')) return false;
    auto number=[](const string &s,unsigned maxValue,unsigned &n) {
        const char *p=s.c_str();
        return decimal(p,maxValue,n) && !*p;
    };
    auto ip=[](const string &s,unsigned &n) {
        const char *p=s.c_str();
        return address(p,n) && !*p;
    };
    unsigned count;
    if (!ip(a,first)) return false;
    if (layout==Layout::IPsum) {
        if (!in.eof() || !number(b,UINT_MAX,count) || !count) return false;
        last=first;
        name="IPsum "+b;
        return true;
    }
    unsigned bits;
    if (!ip(b,last) || !getline(in,c,'\t') || !getline(in,d,'\t') ||
        !number(c,32,bits) || !number(d,UINT_MAX,count)) return false;
    const unsigned mask=bits ? (~0u << (32-bits)) : 0;
    if (first!=(first & mask) || (first | ~mask)!=last) return false;
    getline(in,name,'\t');
    return true;
}

struct Parsed {
    unsigned first=0,last=0;
    p2p::span6 v6{};
    string name;
    bool emit=true,legacy=false,ipv6=false;
    bool parseSpan(const string &s) {
        ipv6=s.find(':')!=string::npos;
        return ipv6 ? span6(s,v6) : span(s,first,last);
    }
};

bool parseRow(string &line, Parsed &row, map<string,bool> &sets) {
    auto &first=row.first, &last=row.last;
    auto &name=row.name;
    auto &emit=row.emit, &legacy=row.legacy;
    // ipset save is data, never executable instructions.
    if ((line.compare(0, 6, "create") == 0 && line.size() > 6 && (line[6] == ' ' || line[6] == '\t')) ||
        (line.compare(0, 3, "add") == 0 && line.size() > 3 && (line[3] == ' ' || line[3] == '\t'))) {
        istringstream fields(line);
        string cmd, set, value, option, arg;
        if (!(fields >> cmd >> set >> value)) return false;
        if (cmd == "create") {
            emit = false;
            bool ipv6=false;
            if (value != "hash:net" && value != "hash:ip") return false;
            while (fields >> option) {
                if (option.front() == '#') break;
                if (option == "comment" || option == "counters") continue;
                if (!(fields >> arg)) return false;
                if (option == "family") { if (arg!="inet" && arg!="inet6") return false; ipv6=arg=="inet6"; }
                else if (option != "hashsize" && option != "maxelem" && option != "timeout" &&
                         option != "bucketsize" && option != "initval") return false;
            }
            const auto added=sets.emplace(set,ipv6);
            return added.second || added.first->second==ipv6;
        }
        if (!row.parseSpan(value)) return false;
        const auto known=sets.find(set);
        if (known!=sets.end() && known->second!=row.ipv6) return false;
        name = set;
        while (fields >> option) {
            if (option.front() == '#') break;
            if (option == "comment") {
                fields >> ws;
                if (fields.get() != '"') return false;
                if (!getline(fields, name, '"') || fields.eof()) return false;
            } else {
                if (option != "timeout" && option != "packets" && option != "bytes") return false;
                if (!(fields >> arg) || arg.find_first_not_of("0123456789") != string::npos) return false;
            }
        }
        return true;
    }
    // A native range may have many colons. Do not mistake it for a P2P label.
    const auto end=line.find_first_of("#;");
    if (line.find(':')<end && span6(line.substr(0,end),row.v6)) {
        row.ipv6=true;
        if (end!=string::npos) {
            name=line.substr(end+1);
            boost::trim(name);
        }
        return true;
    }
    // A spaced comment may itself contain ":IP-IP". An embedded '#'
    // (no separating space) can be part of a legacy name.
    const size_t hash = line.find('#');
    if (hash != string::npos && hash && (line[hash-1] == ' ' || line[hash-1] == '\t') &&
        span(line.substr(0, hash), first, last)) {
        name = line.substr(hash+1);
        boost::trim(name);
        return true;
    }
    const size_t colon = line.rfind(':');
    if (colon != string::npos && line.find('-', colon) != string::npos &&
        span(line.substr(colon + 1), first, last)) {
        legacy = true;
        name = line.substr(0, colon);
        boost::trim(name);
        return true;
    }
    const size_t comment = line.find_first_of("#;");
    if (comment != string::npos) {
        name = line.substr(comment + 1);
        boost::trim(name);
        line.resize(comment);
        if (colon != string::npos && colon < comment && span(line.substr(colon+1), first, last)) {
            legacy = true;
            name = line.substr(0, colon);
            boost::trim(name);
            return true;
        }
    }
    if (span(line, first, last)) return true;
    const size_t comma = line.find(',');
    if (comma == string::npos || !span(line.substr(0, comma), first, last)) return false;
    const char *p = line.c_str() + comma + 1;
    spaces(p);
    unsigned level;
    if (!decimal(p, 255, level)) return false;
    spaces(p);
    if (*p++ != ',') return false;
    name = p;
    boost::trim(name);
    emit = level < 127; // eMule's default IP filter level.
    return true;
}
}

namespace p2p {
void list::_load_p2p(istream &stream) {
    string line;
    size_t lineNumber = 0;
    Layout layout=Layout::Plain;
    DropFile drop;
    map<string,bool> sets;
    while (getline(stream, line)) {
        ++lineNumber;
        if (lineNumber == 1 && line.compare(0, 3, "\xef\xbb\xbf") == 0) line.erase(0, 3);
        boost::trim(line);
        if (line.empty()) continue;
        if (line.size()>65536 || line.find('\0')!=string::npos)
            throw p2p_error("Invalid IP list entry at line "+to_string(lineNumber));
        if (line[0]=='#' || line[0]==';' || line.compare(0,2,"//")==0) {
            if (!size() && layout==Layout::Plain) {
                if (line.find("DShield.org Recommended Block List")!=string::npos) layout=Layout::DShield;
                else if (line.find("IPsum Threat Intelligence Feed")!=string::npos) layout=Layout::IPsum;
            }
            continue;
        }
        if (line.front()=='{' && line.back()=='}' && !size() && layout==Layout::Plain) layout=Layout::Drop;
        Parsed row;
        bool valid;
        if (layout==Layout::Drop) {
            string cidr;
            valid=drop.read(line,cidr,row.name) && (drop.finished || row.parseSpan(cidr));
            row.emit=!drop.finished;
        } else if (layout!=Layout::Plain) valid=tabRow(line,layout,row.first,row.last,row.name);
        else valid=parseRow(line,row,sets);
        if (!valid) throw p2p_error("Unsupported or invalid IP list entry at line " + to_string(lineNumber));
        if (!row.emit) continue;
        if (size()>=max_file_ranges) throw p2p_error("Too many IP list entries");
        wstring label;
        if (!row.legacy) {
            try { utf8_wchar(row.name,label); }
            catch (const utf8_error &) { row.legacy=true; label.clear(); }
        }
        if (row.legacy) for (unsigned char ch : row.name) label.push_back(ch);
        if (row.ipv6 && mapped6(row.v6.first) && mapped6(row.v6.last)) {
            row.first=mappedAddress(row.v6.first);
            row.last=mappedAddress(row.v6.last);
            row.ipv6=false;
        }
        if (row.ipv6) _v6.push_back({row.v6,std::move(label)});
        else insert(range(label,row.first,row.last));
    }
    if (layout==Layout::Drop && !drop.finished) throw p2p_error("Missing DROP metadata");
    if (stream.bad()) throw p2p_error("Error reading IP list");
}

void list::_save_p2p(ostream &stream) const {
	for(list::const_iterator iter=this->begin(); iter!=this->end(); ++iter) {
        const wstring &label = iter->name;
        if (label.find_first_of(L"\r\n\0", 0, 3) != wstring::npos)
            throw p2p_error("Invalid line break or NUL in text list label");
        const bool comment = label.find_first_of(L"#;\t") != wstring::npos || label.compare(0,2,L"//")==0 ||
            label.compare(0, 4, L"add ") == 0 || label.compare(0, 7, L"create ") == 0 ||
            any_of(label.begin(), label.end(), [](wchar_t c) {return c > 255;});
        if (!comment) {
            for (wchar_t ch : label) stream.put(static_cast<char>(ch));
            stream.put(':');
        }
        stream << (int)iter->start.ipb[3] << '.'
				<< (int)iter->start.ipb[2] << '.'
				<< (int)iter->start.ipb[1] << '.'
				<< (int)iter->start.ipb[0]
				<< '-'
				<< (int)iter->end.ipb[3] << '.'
				<< (int)iter->end.ipb[2] << '.'
				<< (int)iter->end.ipb[1] << '.'
				<< (int)iter->end.ipb[0];
        if (comment) stream << " # " << wchar_utf8(label);
        stream.put('\n');
	}
    for (const auto &r : _v6) {
        if (r.name.find_first_of(L"\r\n\0",0,3)!=wstring::npos) throw p2p_error("Invalid text list label");
        stream << format6(r.range.first);
        if (r.range.first!=r.range.last) stream << '-' << format6(r.range.last);
        if (!r.name.empty()) stream << " # " << wchar_utf8(r.name);
        stream << '\n';
    }
}
}
