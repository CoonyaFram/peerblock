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

bool parseRow(string &line, unsigned &first, unsigned &last, string &name, bool &emit, bool &legacy) {
    // ipset save is parsed as data. Only IPv4 address sets and positive entries are meaningful here.
    if ((line.compare(0, 6, "create") == 0 && line.size() > 6 && (line[6] == ' ' || line[6] == '\t')) ||
        (line.compare(0, 3, "add") == 0 && line.size() > 3 && (line[3] == ' ' || line[3] == '\t'))) {
        istringstream fields(line);
        string cmd, set, value, option, arg;
        if (!(fields >> cmd >> set >> value)) return false;
        if (cmd == "create") {
            emit = false;
            if (value != "hash:net" && value != "hash:ip") return false;
            while (fields >> option) {
                if (option.front() == '#') break;
                if (option == "comment" || option == "counters") continue;
                if (!(fields >> arg)) return false;
                if (option == "family") { if (arg != "inet") return false; }
                else if (option != "hashsize" && option != "maxelem" && option != "timeout" &&
                         option != "bucketsize" && option != "initval") return false;
            }
            return true;
        }
        if (!span(value, first, last)) return false;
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
    // Try the full named range first. A P2P label can itself contain punctuation.
    // Prefer an IPv4 row with its own trailing comment, even when the
    // comment contains a colon followed by a second range.
    const size_t hash = line.find('#');
    if (hash != string::npos && span(line.substr(0, hash), first, last)) {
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
    while (getline(stream, line)) {
        ++lineNumber;
        if (lineNumber == 1 && line.compare(0, 3, "\xef\xbb\xbf") == 0) line.erase(0, 3);
        boost::trim(line);
        if (line.empty() || line[0] == '#' || line[0] == ';' || line.compare(0, 2, "//") == 0) continue;
        unsigned first, last;
        string name;
        bool emit = true, legacy = false;
        if (line.size() > 65536 || line.find('\0') != string::npos ||
            !parseRow(line, first, last, name, emit, legacy))
            throw p2p_error("Unsupported or invalid IPv4 list entry at line " + to_string(lineNumber));
        if (emit) {
            if (size() >= max_file_ranges) throw p2p_error("Too many IPv4 list entries");
            range r;
            r.start = first;
            r.end = last;
            r.name.reserve(name.size());
            if (legacy) { // PeerGuardian text uses ISO-8859-1.
                for (unsigned char c : name) r.name.push_back(c);
            } else {
                try { utf8_wchar(name, r.name); }
                catch (const utf8_error &) {
                    r.name.clear();
                    for (unsigned char c : name) r.name.push_back(c);
                }
            }
            insert(r);
        }
    }
    if (stream.bad()) throw p2p_error("Error reading IPv4 list");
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
}
}
