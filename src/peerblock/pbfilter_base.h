/*
	Original code copyright (C) 2004-2005 Cory Nelson
	PeerBlock modifications copyright (C) 2009-2010 PeerBlock, LLC
	Based on the original work by Tim Leonard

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

#include <deque>
#include <memory>
#include "rule_index.h"
#include <string>
#include <vector>
#include <boost/cstdint.hpp>
#include <boost/function.hpp>

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include <p2p/list.hpp>

#include "threadx.hpp"
#include "driver.h"

class pbfilter_base {
public:
	struct action {
		std::wstring label;
        std::shared_ptr<const rules::Trace> trace;
		union {
			sockaddr addr;
			sockaddr_in addr4;
			SOCKADDR_IN6 addr6;
		} src, dest;
		int protocol;
		enum { allowed, blocked, none } type;
	};
	typedef boost::function<void(const action&)> action_function;

	void setblock(bool block);

	void setpolicy(std::shared_ptr<const rules::Index> index);
    std::shared_ptr<const rules::Index> currentPolicy() const;
	void setUpdateAddresses(const p2p::list &ranges);

	void setdestinationports(const std::set<USHORT> &ports);
	void setsourceports(const std::set<USHORT> &ports);
    void setports(const std::set<USHORT> &local, const std::set<USHORT> &remote) {
        setdestinationports(remote);
        setsourceports(local);
    }

	HANDLE stop_event() const { return m_exitevt; }
	void setactionfunc(const action_function &func = action_function());

	boost::uint64_t blockcount() const { mutex::scoped_lock guard(m_labelslock); return m_blockcount; }
	boost::uint64_t allowcount() const { mutex::scoped_lock guard(m_labelslock); return m_allowcount; }

	driver m_filter;
protected:
	pbfilter_base();

	void start_thread();
	void stop_thread();


private:
	void thread_func();
	static DWORD WINAPI thread_thunk(void *arg);

	HANDLE m_thread, m_exitevt, m_readevt;

	std::vector<wchar_t> m_allowlabels;
	unsigned int m_blocklabelsid, m_allowlabelsid;
    std::shared_ptr<const rules::Index> m_policy;
    struct Retired { std::uint64_t until; unsigned generation; std::shared_ptr<const rules::Index> index; };
    std::deque<Retired> m_retired;
    std::uint64_t m_consumed = 0, m_cutoff = 0;

	boost::uint64_t m_blockcount, m_allowcount;

	action_function m_onaction;

	bool m_block, m_blockhttp;
	mutable mutex m_labelslock;

	mutex m_lock;
	mutex m_blocklock;
};
