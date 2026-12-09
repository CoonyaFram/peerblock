/*
	Original code copyright (C) 2004-2005 Cory Nelson
	PeerBlock modifications copyright (C) 2009-2014 PeerBlock, LLC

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
#include "resource.h"
#include "p2p/exception.hpp"
#include "rule_browser.h"
#include "viewer.h"

#include <mutex>
#include <unordered_map>
using namespace std;

#include "tracelog.h"
extern TraceLog g_tlog;

p2p::list g_tempallow, g_tempblock;

bool LoadList(path file, p2p::list &list) {
    if (!file.has_root()) file = path::base_dir()/file;
    if (!path::exists(file)) return false;
    feeds::Read(file.file_str(), list);
    return true;
}

//================================================================================================
//
//  FindUrl()
//
//    - Called by ???
//
/// <summary>
///   Checks for a list-url in the specified container.  Returns true if found, false if not.
/// </summary>
//
vector<DynamicList>::size_type FindUrl(tstring _url, vector<DynamicList> &_list)
{
	tstring strBuf = boost::str(tformat(_T("[lists] [FindUrl]    finding url:[%1%]")) % _url );
	TRACEBUFV(strBuf);

	for(vector<DynamicList>::size_type i=0; i<_list.size(); i++)
	{
		strBuf = boost::str(tformat(_T("[lists] [FindUrl]    checking listnum:[%1%] url:[%2%]")) % i % _list[i].Url);
		TRACEBUFV(strBuf);
		if (_list[i].Url.compare(_url) == 0)
		{
			strBuf = boost::str(tformat(_T("[lists] [FindUrl]    found listnum:[%1%] url:[%2%]")) % i % _list[i].Url);
			TRACEBUFV(strBuf);
			return i;
		}
	}

	return -1;

} // End of FindUrl()



namespace {
struct Input {
    rules::Source source;
    path file;
    bool remote;
};

static void ApplyCurrentLists(HWND parent) {
    const auto previous = ActiveRules();
    auto next = std::make_shared<rules::Index>();
    next->exceptions = g_config.Exceptions;
    std::vector<Input> inputs;
    auto addInput = [&](const List &list, const path &file, const tstring &fallback, bool remote) {
        const auto kind = list.Type == List::Allow ? rules::Kind::Allow : rules::Kind::Block;
        rules::Source source{list.Key, list.Description.empty() ? fallback : list.Description,
                             kind, list.Direction, list.Enabled};
        path absolute = file.has_root() ? file : path::base_dir()/file;
        source.file = absolute.file_str();
        inputs.push_back({std::move(source), absolute, remote});
    };
    for (const auto &list : g_config.StaticLists) addInput(list, list.File, list.File.file_str(), false);
    for (const auto &list : g_config.DynamicLists) {
        // Credentials and query strings have no place in persistent connection history.
        tstring name = list.Url.substr(0, list.Url.find_first_of(L"?#"));
        const size_t userinfo = name.find(L'@');
        const size_t scheme = name.find(L"://");
        if (userinfo != tstring::npos && scheme != tstring::npos && userinfo > scheme+2)
            name.erase(scheme+3, userinfo-scheme-2);
        addInput(list, list.File(), name, true);
    }
    auto addRanges = [&](const rules::Source &source, const p2p::list &list) {
        unsigned id = next->AddSource(source);
        for (const auto &r : list) next->Add(id, {r.start.ipl, r.end.ipl}, r.name);
    };
    p2p::list allowed = g_tempallow;
    if (!g_viewer && g_config.AllowLocal) {
        std::set<unsigned> ips;
        GetLocalIps(ips, LOCALIP_ADAPTER|LOCALIP_GATEWAY|LOCALIP_DHCP|LOCALIP_DNS);
        for (unsigned ip : ips) allowed.insert(p2p::range(L"", ip, ip));
    }
    addRanges({L"@allow", L"Local / temporary permits", rules::Kind::OverrideAllow, rules::Both, true}, allowed);
    addRanges({L"@block", L"Temporary blocks", rules::Kind::TemporaryBlock, rules::Both, true}, g_tempblock);
    std::unordered_map<tstring, unsigned> oldSources;
    std::vector<int> reuse;
    if (previous) {
        reuse.resize(previous->sources.size(), -1);
        for (unsigned i = 0; i < previous->sources.size(); ++i)
            oldSources.emplace(previous->sources[i].key, i);
    }
    size_t unavailable = 0;
    tstring unavailableSource, firstError;
    auto recordUnavailable = [&](const rules::Source &source, const tstring &error) {
        if (++unavailable == 1) {
            unavailableSource = source.name;
            firstError = error;
        }
    };
    bool missing = false;
    size_t step = 0;
    auto process = [&]() -> bool {
        if (step < inputs.size()) {
            Input &input = inputs[step++];
            auto &source = input.source;
            WIN32_FILE_ATTRIBUTE_DATA attr{};
            const auto old = oldSources.find(source.key);
            const bool exists = GetFileAttributesExW(input.file.c_str(), GetFileExInfoStandard, &attr) != FALSE;
            if (exists) {
                source.modified = (static_cast<uint64_t>(attr.ftLastWriteTime.dwHighDateTime) << 32) | attr.ftLastWriteTime.dwLowDateTime;
                source.bytes = (static_cast<uint64_t>(attr.nFileSizeHigh) << 32) | attr.nFileSizeLow;
            }
            const unsigned id = next->AddSource(source);
            if (old != oldSources.end()) {
                const auto &cached = previous->sources[old->second];
                if (cached.file == source.file && cached.modified &&
                    ((!exists && input.remote) || (cached.modified == source.modified && cached.bytes == source.bytes))) {
                    if (!exists && source.enabled) missing = true;
                    if (!exists && g_viewer) recordUnavailable(source, L"using earlier session copy");
                    next->sources[id].modified = cached.modified;
                    next->sources[id].bytes = cached.bytes;
                    reuse[old->second] = static_cast<int>(id);
                    return true;
                }
            }
            if (!exists && (g_viewer || input.remote || !source.enabled)) {
                if (source.enabled) missing = true;
                if (g_viewer) recordUnavailable(source, input.remote ? L"no cached download" : L"file missing");
                return true;
            }
            try {
                p2p::list rows;
                if (!LoadList(input.file, rows)) throw std::runtime_error("List file is missing");
                for (const auto &r : rows) next->Add(id, {r.start.ipl, r.end.ipl}, r.name);
            } catch (const std::bad_alloc &) {
                throw;
            } catch (const std::exception &ex) {
                if (g_viewer) recordUnavailable(source, UTF8_TSTRING(ex.what()));
                else if (source.enabled) throw std::runtime_error(TSTRING_UTF8(source.name) + ": " + ex.what());
                next->sources[id].modified = 0; // Retry the disabled file when it is enabled.
            }
            return true;
        }
        if (step++ == inputs.size()) {
            if (previous) for (const auto &e : previous->entries) {
                int id = reuse[e.source];
                if (id >= 0) next->Add(static_cast<unsigned>(id), e.range, previous->labels[e.label]);
            }
            for (const auto &ex : next->exceptions) {
                const bool global = ex.target.empty();
                tstring title = L"All lists";
                if (!global) {
                    auto found = std::find_if(inputs.begin(), inputs.end(), [&](const Input &i) { return i.source.key == ex.target; });
                    title = found == inputs.end() ? L"" : found->source.name;
                }
                unsigned id = next->AddSource({ex.target, title, global ? rules::Kind::OverrideAllow : rules::Kind::Exception,
                                                ex.direction, true});
                next->Add(id, ex.range, global ? L"Global exception" : L"Source exception");
            }
            next->Build();
            return true;
        }
        return false;
    };
    HWND progressOwner = parent ? parent : GetLastActivePopup(g_main);
    if (parent || (progressOwner && IsWindowVisible(progressOwner))) {
        LoadingData data;
        tstring title = LoadString(IDS_GENCACHE);
        data.Title = title.c_str();
        data.Run = [&](const LoadingProgress &progress) {
            while (progress(step, inputs.size()+1) && process()) {}
        };
        auto result = DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_LOADING), progressOwner,
                                     Loading_DlgProc, reinterpret_cast<LPARAM>(&data));
        if (data.Error) std::rethrow_exception(data.Error);
        if (result != 0 || !data.Completed)
            throw std::runtime_error("Unable to finish loading IP lists; previous policy retained");
    } else while (process()) {}
    if (g_viewer) {
        g_viewer->index = std::move(next);
        g_viewer->unavailable = unavailable;
        g_viewer->firstError = std::move(firstError);
        g_viewer->unavailableSource = std::move(unavailableSource);
        return;
    }
    if (!g_filter) throw std::runtime_error("The filter has stopped");
    g_filter->setpolicy(next);
    SendMessage(g_tabs[0].Tab, WM_LOG_RANGES, 0, 0);
    if (missing && parent) MessageBox(parent, IDS_NEEDUPDATETEXT, IDS_NEEDUPDATE, MB_ICONWARNING|MB_OK);
}
}

// A modal progress dialog can dispatch another list change while the cache is being built.
void LoadLists(HWND parent, bool requireSuccess) {
    static std::mutex state;
    static bool loading = false, requested = false;
    std::unique_lock<std::mutex> lock(state);
    if (loading) {
        if (requireSuccess) throw std::runtime_error("A list reload is already in progress. Retry after it finishes.");
        requested = true;
        return;
    }
    loading = true;
    do {
        requested = false;
        lock.unlock();
        try { ApplyCurrentLists(parent); }
        catch (const std::exception &ex) {
            lock.lock();
            loading = false;
            lock.unlock();
            if (requireSuccess || !g_filter || !g_filter->currentPolicy()) throw;
            ExceptionBox(parent, ex, __FILE__, __LINE__);
            return;
        } catch (...) {
            lock.lock();
            loading = false;
            throw;
        }
        lock.lock();
    } while (requested);
    loading = false;
}

std::shared_ptr<const rules::Index> ActiveRules() {
    if (g_viewer) return g_viewer->index;
    return g_filter ? g_filter->currentPolicy() : nullptr;
}

void SaveRuleException(HWND owner, const rules::Exception &ex, bool remove) {
    auto previous = g_config.Exceptions;
    auto it = std::find_if(g_config.Exceptions.begin(), g_config.Exceptions.end(), [&](const rules::Exception &item) {
        return item.target == ex.target && item.range.first == ex.range.first && item.range.last == ex.range.last &&
               item.direction == ex.direction;
    });
    if (remove && it != g_config.Exceptions.end()) g_config.Exceptions.erase(it);
    else if (!remove && it == g_config.Exceptions.end()) g_config.Exceptions.push_back(ex);
    else return;
    try { g_config.Save(); }
    catch (...) { g_config.Exceptions.swap(previous); throw; }
    try { LoadLists(owner, true); }
    catch (...) {
        g_config.Exceptions.swap(previous);
        g_config.Save();
        throw;
    }
}

path DynamicList::LegacyFile() const {
	boost::crc_32_type crc;
	crc.process_bytes(this->Url.c_str(), this->Url.length()*sizeof(TCHAR));

	TCHAR buf[32];
	return path::base_dir()/_T("lists")/(_ultot((unsigned long)crc.checksum(), buf, 10)+tstring(_T(".list")));
}

path DynamicList::DownloadFile() const {
    return path::base_dir()/L"lists"/(Key + L".list");
}
path DynamicList::File() const {
    const path own = DownloadFile();
    return CacheByKey || path::exists(own) ? own : LegacyFile();
}
path DynamicList::TempFile() const {
    return path::base_dir()/L"lists"/(Key + L".list.tmp");
}
