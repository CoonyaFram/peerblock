/*
	Copyright (C) 2004-2005 Cory Nelson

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

#pragma once
#include <string>
#include <p2p/list.hpp>
#include "ipv6_scope.h"

namespace feeds {
#ifdef _WIN32
using Path = std::wstring;
#else
using Path = std::string;
#endif
constexpr size_t MaxBytes = 128u * 1024 * 1024;
void Read(const Path &file, p2p::list &destination);
struct Metrics {
    size_t entries = 0;
    size_t v4=0, v6=0, scoped6=0;
    rules::Count6 addresses6;
    size_t scopedEntries = 0; // Block rows with at least one applicable address.
    unsigned long long addresses = 0; // Distinct applicable addresses in an allow list.
};
struct Change {
    Metrics previous, next;
    bool review = false;
    bool unreadable = false;
    bool lostInternet = false;
    bool scopedShrink = false;
    bool familyLoss=false, growth6=false;
};
Change Inspect(const Path &staged, const Path &current, bool httpGzip, bool allow, bool internetOnly = false);
void Publish(const Path &staged, const Path &destination, bool backup);
void Restore(const Path &destination, bool backup);
bool Install(const Path &staged, const Path &destination, bool httpGzip);
}
