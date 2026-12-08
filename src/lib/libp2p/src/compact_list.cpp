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

typedef p2p::compact_list::range_type range_type;

namespace p2p {
compact_list::compact_list(const list &l) : _ranges(new range_type[l.size()]),_rangecount((int)l.size()) {
	size_t i=0;
	for(list::const_iterator iter=l.begin(); iter!=l.end(); ++iter) {
		range_type &r=_ranges[i++];
		r.first=iter->start.ipl;
		r.second=iter->end.ipl;
	}

	sort(_ranges.get(), _ranges.get()+_rangecount);
    int used = 0;
    for (int j = 0; j < _rangecount; ++j) {
        const range_type next = _ranges[j];
        if (used && next.first <= _ranges[used-1].second)
            _ranges[used-1].second = max(_ranges[used-1].second, next.second);
        else
            _ranges[used++] = next;
    }
    _rangecount = used;
}

unsigned long long compact_list::ip_count() const {
    unsigned long long count = 0;
    for (int i = 0; i < _rangecount; ++i)
        count += static_cast<unsigned long long>(_ranges[i].second) - _ranges[i].first + 1;
    return count;
}

const compact_list::range_type *compact_list::operator()(const range &r) const {
	int high=_rangecount, low=-1;

	while(high-low > 1) {
		int probe=(high+low)/2;
		if(_ranges[probe].first>r.end.ipl)
			high=probe;
		else low=probe;
	}

	if(low==-1 || _ranges[low].first>r.end.ipl || r.start.ipl>_ranges[low].second) return NULL;
	else return &_ranges[low];
}

const compact_list::range_type *compact_list::operator()(const range_type &r) const {
	int high=_rangecount, low=-1;

	while(high-low > 1) {
		int probe=(high+low)/2;
		if(_ranges[probe].first>r.second)
			high=probe;
		else low=probe;
	}

	if(low==-1 || _ranges[low].first>r.second || r.first>_ranges[low].second) return NULL;
	else return &_ranges[low];
}

const compact_list::range_type *compact_list::operator()(unsigned int ip) const {
	int high=_rangecount, low=-1;

	while(high-low > 1) {
		int probe=(high+low)/2;
		if(_ranges[probe].first>ip)
			high=probe;
		else low=probe;
	}

	if(low==-1 || _ranges[low].first>ip || ip>_ranges[low].second) return NULL;
	else return &_ranges[low];
}
}
