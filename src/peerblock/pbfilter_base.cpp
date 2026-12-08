/*
	Original code copyright (C) 2004-2005 Cory Nelson
	PeerBlock modifications copyright (C) 2009-2011 PeerBlock, LLC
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

#include "stdafx.h"
#include "../pbfilter/filter.h"
#include "win32_error.h"

#include "tracelog.h"
extern TraceLog g_tlog;

static const wchar_t* PBFILTER_NAME = L"pbfilter";
static const wchar_t* PBFILTER_PATH = L"pbfilter.sys";

pbfilter_base::pbfilter_base()
	: m_block(false)
	, m_blockhttp(true)
	, m_blockcount(0)
	, m_allowcount(0)
	, m_thread(NULL)
	, m_exitevt(NULL)
    , m_readevt(NULL)
	, m_blocklabelsid(0)
	, m_allowlabelsid(0)
{}



void pbfilter_base::start_thread()
{
	TRACEV("[pbfilter_base] [start_thread]  > Entering routine.");

	m_exitevt = CreateEvent(0, TRUE, FALSE, 0);
	if (!m_exitevt) throw win32_error("CreateEvent");
    m_readevt = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!m_readevt) {
        DWORD error = GetLastError();
        CloseHandle(m_exitevt);
        throw win32_error("CreateEvent", error);
    }

	TRACEI("[pbfilter_base] [start_thread]    creating thread_thunk");
	m_thread = CreateThread(0, 0, thread_thunk, this, 0, 0);
	if(!m_thread) {
		DWORD err = GetLastError();

		CloseHandle(m_readevt);
		CloseHandle(m_exitevt);

		TRACEE("[pbfilter_base] [start_thread]    ERROR creating thread_thunk!!");
		throw win32_error("CreateThread", err);
	}

	TCHAR chBuf[256];
	_stprintf_s(chBuf, _countof(chBuf), _T("[pbfilter_base] [start_thread]    thread_thunk created with handle:[%p]"), m_thread);
	g_tlog.LogMessage(chBuf, TRACELOG_LEVEL_VERBOSE);

	TRACEV("[pbfilter_base] [start_thread]  < Leaving routine.");

} // End of start_thread()



void pbfilter_base::stop_thread()
{
	TRACEV("[pbfilter_base] [stop_thread]  > Entering routine.");
	SetEvent(m_exitevt);

	TRACEV("[pbfilter_base] [stop_thread]    waiting for thread to terminate");
	WaitForSingleObject(m_thread, INFINITE);

	CloseHandle(m_thread);
	CloseHandle(m_readevt);
	CloseHandle(m_exitevt);
	TRACEV("[pbfilter_base] [stop_thread]  < Leaving routine.");

} // End of stop_thread()



void pbfilter_base::setblock(bool block)
{
	TRACEV("[pbfilter_base] [setblock]  > Entering routine.");
	TRACEI("[pbfilter_base] [setblock]    acquiring lock");
	mutex::scoped_lock lock(m_blocklock);

	if(block != m_block)
	{
		if (block) {
			TRACEI("[pbfilter_base] [setblock]    resetting m_block to: [true]");
		}
		else {
			TRACEI("[pbfilter_base] [setblock]    resetting m_block to: [false]");
		}

		int data = block ? 1 : 0;

		TRACEI("[pbfilter_base] [setblock]    sending block request to driver...");
		DWORD ret = m_filter.write(IOCTL_PEERBLOCK_HOOK, &data, sizeof(data));
		TRACEI("[pbfilter_base] [setblock]    ...block request sent");
		if(ret != ERROR_SUCCESS)
		{
			TRACEERR("[pbfilter_base] [setblock]", L"sending block request to driver", ret);
			throw win32_error("DeviceIoControl", ret);
		}
		m_block = block;
	}
	else
	{
		TRACEI("[pbfilter_base] [setblock]    block already set to that requested, ignoring request");
	}

	TRACEI("[pbfilter_base] [setblock]    mutex leaving scope; releasing lock");
	TRACEV("[pbfilter_base] [setblock]  < Leaving routine");

} // End of setblock()



void pbfilter_base::setranges(const p2p::list &ranges, bool block)
{
    const size_t header = offsetof(PBRANGES, ranges);
    if (ranges.size() > (MAXDWORD - header) / sizeof(PBIPRANGE))
        throw std::length_error("IP list exceeds the driver transfer limit");
    const DWORD bytes = static_cast<DWORD>(header + ranges.size() * sizeof(PBIPRANGE));
    std::unique_ptr<PBRANGES, decltype(&free)> data(static_cast<PBRANGES*>(malloc(bytes)), &free);
    if (!data) throw std::bad_alloc();
    data->block = block;
    data->count = static_cast<ULONG>(ranges.size());
    std::unordered_map<std::wstring, size_t> offsets;
    std::vector<wchar_t> names;
    boost::uint64_t addresses = 0;
    size_t i = 0;
    for (const auto &range : ranges) {
        auto added = offsets.emplace(range.name, names.size() + 1);
        if (added.second) {
            names.insert(names.end(), range.name.begin(), range.name.end());
            names.push_back(L'\0');
        }
        PBIPRANGE &dest = data->ranges[i++];
        dest.label = added.first->second;
        dest.start = range.start.ipl;
        dest.end = range.end.ipl;
        addresses += static_cast<boost::uint64_t>(dest.end) - dest.start + 1;
    }

    // Keep a notification's generation and label buffer together, including during replacement.
    mutex::scoped_lock guard(m_labelslock);
    unsigned int &generation = block ? m_blocklabelsid : m_allowlabelsid;
    data->labelsid = generation + 1;
    DWORD error = m_filter.write(IOCTL_PEERBLOCK_SETRANGES, data.get(), bytes);
    if (error != ERROR_SUCCESS) throw win32_error("DeviceIoControl", error);
    generation = data->labelsid;
    (block ? m_blocklabels : m_allowlabels).swap(names);
    (block ? m_blockcount : m_allowcount) = addresses;
}

std::shared_ptr<const rules::Index> pbfilter_base::currentPolicy() const {
    mutex::scoped_lock lock(m_labelslock);
    return m_policy;
}

void pbfilter_base::setpolicy(std::shared_ptr<const rules::Index> index) {
    const size_t header = offsetof(PBRANGES, ranges);
    if (index->policy.size() > (MAXDWORD - header) / sizeof(PBIPRANGE))
        throw std::length_error("IPv4 policy exceeds driver transfer limit");
    const DWORD bytes = static_cast<DWORD>(header + index->policy.size() * sizeof(PBIPRANGE));
    std::unique_ptr<PBRANGES, decltype(&free)> data(static_cast<PBRANGES*>(calloc(1, bytes)), &free);
    if (!data) throw std::bad_alloc();
    data->block = 1;
    data->count = static_cast<ULONG>(index->policy.size());
    if (data->count) memcpy(data->ranges, index->policy.data(), bytes-header);
    mutex::scoped_lock lock(m_labelslock);
    data->labelsid = m_blocklabelsid + 1;
    std::uint64_t cutoff = 0;
    m_retired.push_back({0, m_blocklabelsid, m_policy});
    const DWORD error = m_filter.rawio(IOCTL_PEERBLOCK_SETDIRECTIONS, data.get(), bytes, &cutoff, sizeof(cutoff));
    if (error != ERROR_SUCCESS) {
        m_retired.pop_back();
        throw win32_error("Installing connection policy (matching pbfilter.sys required)", error);
    }
    if (cutoff <= m_consumed || cutoff == m_cutoff || !m_policy) m_retired.pop_back();
    else m_retired.back().until = cutoff;
    m_cutoff = cutoff;
    m_blocklabelsid = data->labelsid;
    m_policy = std::move(index);
    m_blockcount = m_policy->addressCount;
}

static void WritePorts(driver &device, DWORD request, const std::set<USHORT> &ports)
{
    std::vector<USHORT> values(ports.begin(), ports.end());
    DWORD error = device.write(request, values.data(), static_cast<DWORD>(values.size() * sizeof(USHORT)));
    if (error != ERROR_SUCCESS) throw win32_error("DeviceIoControl", error);
}

void pbfilter_base::setdestinationports(const std::set<USHORT> &ports)
{
    WritePorts(m_filter, IOCTL_PEERBLOCK_SETDESTINATIONPORTS, ports);
}

void pbfilter_base::setsourceports(const std::set<USHORT> &ports)
{
    WritePorts(m_filter, IOCTL_PEERBLOCK_SETSOURCEPORTS, ports);
}

void pbfilter_base::setactionfunc(const action_function &func)
{
	TRACEV("[pbfilter_base] [setactionfunc]  > Entering routine.");
	mutex::scoped_lock lock(m_lock);
	m_onaction = func;
	TRACEV("[pbfilter_base] [setactionfunc]  < Entering routine.");

} // End of setactionfunc()



void pbfilter_base::thread_func()
{
	TRACEV("[pbfilter_base] [thread_func]  > Entering routine.");
	HANDLE evts[] = {m_readevt, m_exitevt};
	while (WaitForSingleObject(m_exitevt, 0) == WAIT_TIMEOUT) {
		OVERLAPPED ovl = {0};
		ovl.hEvent = evts[0];

		PBNOTIFICATION pbn;

		TRACEV("[pbfilter_base] [thread_func]    sending IOCTL_PEERBLOCK_GETNOTIFICATION to driver");
		DWORD ret = m_filter.read(IOCTL_PEERBLOCK_GETNOTIFICATION, &pbn, sizeof(pbn), &ovl);
        if (ret != ERROR_SUCCESS) {
            TRACEERR("[pbfilter_base]", L"reading a driver notification", ret);
            break;
        }
        ret = WaitForMultipleObjects(2, evts, FALSE, INFINITE);
        if (ret != WAIT_OBJECT_0 || WaitForSingleObject(m_exitevt, 0) == WAIT_OBJECT_0) {
            m_filter.cancelio();
            m_filter.getresult(&ovl);
            break;
        }

		ret = m_filter.getresult(&ovl);
		if(ret == ERROR_SUCCESS)
		{
			TRACEV("[pbfilter_base] [thread_func]    m_filter.getresult() succeeded");
			action a;

			if(pbn.action == 0)
			{
				TRACEV("[pbfilter_base] [thread_func]    action:[blocked]");
				a.type = action::blocked;
			}
			else if(pbn.action == 1)
			{
				TRACEV("[pbfilter_base] [thread_func]    action:[allowed]");
				a.type = action::allowed;
			}
			else
			{
				TRACEV("[pbfilter_base] [thread_func]    action:[none]");
				a.type = action::none;
			}

			a.protocol = pbn.protocol;

			if(pbn.source.addr.sa_family == AF_INET) {
				a.src.addr4 = pbn.source.addr4;
				a.dest.addr4 = pbn.dest.addr4;
			}
			else {
				a.src.addr6 = pbn.source.addr6;
				a.dest.addr6 = pbn.dest.addr6;
			}

            if (a.type == action::blocked) {
                std::shared_ptr<const rules::Index> index;
                {
                    mutex::scoped_lock guard(m_labelslock);
                    if (pbn.labelsid == m_blocklabelsid) index = m_policy;
                    else for (const auto &retired : m_retired)
                        if (retired.generation == pbn.labelsid) { index = retired.index; break; }
                    ++m_consumed;
                    while (!m_retired.empty() && m_retired.front().until <= m_consumed) m_retired.pop_front();
                }
                if (index) {
                    auto trace = std::make_shared<rules::Trace>(index->Explain(static_cast<unsigned>(pbn.label >> 2),
                                                                                static_cast<unsigned>(pbn.label & 3)));
                    if (!trace->hits.empty()) {
                        for (const auto &hit : trace->hits) {
                            if (!a.label.empty()) a.label += L"; ";
                            a.label += hit.source;
                            if (!hit.label.empty()) a.label += L" / " + hit.label;
                        }
                        a.trace = std::move(trace);
                    }
                }
                if (!a.trace) a.label = L"Source information unavailable";
            } else if (pbn.label && a.type == action::allowed) {
                mutex::scoped_lock guard(m_labelslock);
                const bool blocked = a.type == action::blocked;
                const auto &names = blocked ? m_blocklabels : m_allowlabels;
                if (pbn.labelsid == (blocked ? m_blocklabelsid : m_allowlabelsid) && pbn.label <= names.size())
                    a.label = &names[pbn.label - 1];
            }
            {
                mutex::scoped_lock lock(m_lock);

				if(m_onaction)
				{
					TRACEV("[pbfilter_base] [thread_func]    performing on_action routine");
					m_onaction(a);
				}

				TRACEV("[pbfilter_base] [thread_func]    mutex going out of scope, releasing");
			}
		}
		else if(ret == ERROR_OPERATION_ABORTED)
		{
			TRACEE("[pbfilter_base] [thread_func]    ERROR OPERATION_ABORTED");
			break;
		}
		else
		{
			TRACEW("[pbfilter_base] [thread_func]    ERROR:  getresult failed");
			std::wcout << L"error: getresult failed." << std::endl;
		}

		TRACEV("[pbfilter_base] [thread_func]    end of main loop, resetting driver-wait event");
		ResetEvent(evts[0]);
	}

	TRACEV("[pbfilter_base] [thread_func]  < Leaving routine.");
}



DWORD WINAPI pbfilter_base::thread_thunk(void *arg)
{
	TRACEV("[pbfilter_base] [thread_thunk]  > Entering routine.");
	reinterpret_cast<pbfilter_base*>(arg)->thread_func();
	TRACEV("[pbfilter_base] [thread_thunk]  < Leaving routine.");
	return 0;

} // End of thread_thunk()
