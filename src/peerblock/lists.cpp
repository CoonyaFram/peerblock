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
#include "safe_output.h"
extern TraceLog g_tlog;

p2p::list g_tempallow, g_tempblock;

void SaveList(const std::wstring &file, const p2p::list &rows, p2p::list::file_type format, const FileVersion *expected) {
    SafeOutput staged(file);
    if (expected && !(FileVersion::Read(file) == *expected))
        throw std::runtime_error("The file changed on disk. Reopen it before saving.");
    {
        std::ofstream out;
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.open(staged.name().c_str(), std::ios::binary);
        rows.save(out, format);
        out.close();
    }
    p2p::list check;
    feeds::Read(staged.name(), check);
    if (rows.ipv4_size() != check.ipv4_size() || rows.ipv6().size() != check.ipv6().size() ||
        !std::equal(rows.begin(), rows.end(), check.begin(), [](const p2p::range &a, const p2p::range &b) {
            return a.start == b.start && a.end == b.end && a.name == b.name;
        }) || !std::equal(rows.ipv6().begin(), rows.ipv6().end(), check.ipv6().begin(),
            [](const p2p::range6 &a, const p2p::range6 &b) {
                return a.range.first == b.range.first && a.range.last == b.range.last && a.name == b.name;
            })) throw std::runtime_error("List verification failed. The original file was preserved.");
    staged.commit();
}

void AddPermanent(const p2p::list &entries, bool allow) {
    const wchar_t *relative = allow ? L"lists\\permallow.p2b" : L"lists\\permblock.p2b";
    const auto file = path::base_dir()/relative;
    const auto dir = path::base_dir()/L"lists";
    if (!path::exists(dir)) path::create_directory(dir);
    const auto original = FileVersion::Read(file.file_str());
    p2p::list list;
    LoadList(file, list);
    std::set<std::pair<unsigned, unsigned>> seen;
    for (const auto &r : list) seen.emplace(r.start.ipl, r.end.ipl);
    for (const auto &r : entries)
        if (seen.emplace(r.start.ipl, r.end.ipl).second) list.insert(r);
    SaveList(file.file_str(), list, p2p::list::file_p2b, &original);
    auto &sources = g_config.StaticLists;
    if (std::none_of(sources.begin(), sources.end(), [&](const StaticList &s) { return s.File == relative; })) {
        StaticList source;
        source.Type = allow ? List::Allow : List::Block;
        source.Description = LoadString(allow ? IDS_PERMALLOWS : IDS_PERMBLOCKS);
        source.File = relative;
        sources.push_back(source);
    }
}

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
	for (size_t i=0; i<_list.size(); ++i)
        if (_list[i].Url == _url) return i;
    return -1;

} // End of FindUrl()



namespace {
struct Input {
    rules::Source source;
    path file;
    bool remote, pending;
};

static std::map<unsigned, unsigned> LocalAddresses(std::map<rules::IP6,unsigned> &v6) {
    if (g_viewer || !g_config.AllowLocal) return {};
    std::set<unsigned> ips;
    std::map<unsigned, unsigned> roles;
    GetLocalIps(ips, LOCALIP_ADAPTER | LOCALIP_GATEWAY | LOCALIP_DHCP | LOCALIP_DNS, &roles,&v6);
    return roles;
}
enum class Reload { Normal, ReadLocal, Runtime };
static void ApplyCurrentLists(HWND parent, const exception_file::Rows *edited, Reload mode) {
    const auto previous = ActiveRules();
    auto next = std::make_shared<rules::Index>();
    auto external = g_config.SavedExceptions;
    bool diskChanged = false;
    const bool runtime = mode == Reload::Runtime && previous;
    if (!runtime && !g_viewer && !edited) {
        external = exception_file::Read(path::base_dir().file_str());
        if (!external && g_config.SavedExceptions) throw std::runtime_error("Cannot read the allow and exclusion list.");
        diskChanged = external && (!g_config.SavedExceptions || *external != *g_config.SavedExceptions);
    }
    next->exceptions = runtime ? previous->exceptions : edited ? *edited : diskChanged ? *external : g_config.Exceptions;
    exception_file::Rows fromDisk;
    if (diskChanged) fromDisk = *external;
    std::vector<Input> inputs;
    auto addInput = [&](const List &list, const path &file, const tstring &fallback, bool remote, bool pending) {
        const auto kind = list.Type == List::Allow ? rules::Kind::Allow : rules::Kind::Block;
        rules::Source source{list.Key, list.Description.empty() ? fallback : list.Description,
                             kind, list.Direction, list.Enabled};
        source.internetOnly = list.InternetOnly;
        path absolute = file.has_root() ? file : path::base_dir()/file;
        source.file = absolute.file_str();
        inputs.push_back({std::move(source), absolute, remote, pending});
    };
    if (!runtime) {
        for (const auto &list : g_config.StaticLists) addInput(list, list.File, list.File.file_str(), false, false);
        for (const auto &list : g_config.DynamicLists) addInput(list, list.File(), list.DisplayUrl(), true, list.pending);
    }
    auto addRanges = [&](const rules::Source &source, const p2p::list &list) {
        unsigned id = next->AddSource(source);
        for (const auto &r : list) next->Add(id, {r.start.ipl, r.end.ipl}, r.name);
    };
    try { next->localAddresses = LocalAddresses(next->localAddresses6); }
    catch (const std::exception &) {
        if (!runtime) throw;
        // A transient adapter error must not extend a timed exception.
        next->localAddresses = previous->localAddresses;
        next->localAddresses6=previous->localAddresses6;
    }
    const struct { unsigned mask; const wchar_t *name; } roles[] = {
        {LOCALIP_ADAPTER, L"Network adapter"}, {LOCALIP_GATEWAY, L"Gateway"},
        {LOCALIP_DNS, L"DNS server"}, {LOCALIP_DHCP, L"DHCP server"}
    };
    for (auto role : roles) {
        unsigned source = UINT_MAX;
        for (const auto &ip : next->localAddresses6) if (ip.second & role.mask) {
            if (source == UINT_MAX) source = next->AddSource({L"@local" + std::to_wstring(role.mask), role.name,
                rules::Kind::OverrideAllow, rules::Both, true});
            next->Add6(source,{ip.first,ip.first},L"");
        }
        for (const auto &ip : next->localAddresses) if (ip.second & role.mask) {
            if (source == UINT_MAX) source = next->AddSource({L"@local" + std::to_wstring(role.mask), role.name,
                rules::Kind::OverrideAllow, rules::Both, true});
            next->Add(source, {ip.first, ip.first}, L"");
        }
    }
    addRanges({L"@allow", L"Temporary permits", rules::Kind::OverrideAllow, rules::Both, true}, g_tempallow);
    addRanges({L"@block", L"Temporary blocks", rules::Kind::TemporaryBlock, rules::Both, true}, g_tempblock);
    std::unordered_map<tstring, unsigned> oldSources;
    std::vector<int> reuse;
    if (previous) {
        reuse.resize(previous->sources.size(), -1);
        for (unsigned i = 0; i < previous->sources.size(); ++i) {
            const auto &old = previous->sources[i];
            if (runtime && old.key != L"@allow" && old.key.compare(0,6,L"@local") != 0 && old.kind != rules::Kind::TemporaryBlock)
                reuse[i] = static_cast<int>(next->AddSource(old));
            else oldSources.emplace(old.key, i);
        }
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
            if (!source.enabled && !g_viewer) {
                source.deferred = true;
                next->AddSource(source);
                return true;
            }
            WIN32_FILE_ATTRIBUTE_DATA attr{};
            const auto old = oldSources.find(source.key);
            const bool exists = GetFileAttributesExW(input.file.c_str(), GetFileExInfoStandard, &attr) != FALSE;
            if (exists) {
                source.modified = (static_cast<uint64_t>(attr.ftLastWriteTime.dwHighDateTime) << 32) | attr.ftLastWriteTime.dwLowDateTime;
                source.bytes = (static_cast<uint64_t>(attr.nFileSizeHigh) << 32) | attr.nFileSizeLow;
            }
            const unsigned id = next->AddSource(source);
            // An accepted download can have the same time and size as its predecessor.
            if (!input.pending && old != oldSources.end() && (mode != Reload::ReadLocal || input.remote)) {
                const auto &cached = previous->sources[old->second];
                if (cached.file == source.file && cached.modified &&
                    ((!exists && input.remote) || (cached.modified == source.modified && cached.bytes == source.bytes))) {
                    if (!exists && source.enabled) missing = true;
                    if (!exists && g_viewer) recordUnavailable(source, L"using earlier session copy");
                    next->sources[id].modified = cached.modified;
                    next->sources[id].bytes = cached.bytes;
                    next->sources[id].rowCount = cached.rowCount;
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
                next->sources[id].rowCount = rows.size();
                for (const auto &r : rows) next->Add(id, {r.start.ipl, r.end.ipl}, r.name);
                for (const auto &r : rows.ipv6()) next->Add6(id,r.range,r.name);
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

            std::unordered_map<tstring, tstring> sourceNames;
            for (const auto &input : inputs) sourceNames.emplace(input.source.key, input.source.name);
            sourceNames.emplace(L"@block", L"Temporary blocks");
            std::map<std::pair<tstring, unsigned>, unsigned> exceptionSources;
            if (!runtime) for (const auto &ex : next->exceptions) {
                const bool global = ex.target.empty();
                auto group = exceptionSources.emplace(std::make_pair(ex.target, ex.direction), 0);
                if (group.second) {
                    auto found = sourceNames.find(ex.target);
                    tstring name = global ? L"All lists" : found != sourceNames.end() ? found->second : L"";
                    group.first->second = next->AddSource({ex.target, name, global ? rules::Kind::OverrideAllow : rules::Kind::Exception,
                                                           ex.direction, true});
                }
                if (ex.ipv6) next->Add6(group.first->second,ex.range6,global ? L"Global exception" : L"Source exception");
                else next->Add(group.first->second, ex.range, global ? L"Global exception" : L"Source exception");
            }
            if (previous) next->Reuse(*previous, reuse);
            next->Build();
            return true;
        }
        return false;
    };
    const auto filter = g_filter;
    bool published = false;
    auto run = [&](const LoadingProgress &progress) {
        while (progress(step, inputs.size()+2) && process()) {}
        if (step < inputs.size()+2 || !progress(step, inputs.size()+2)) return;
        if (!g_viewer) {
            if (!filter) throw std::runtime_error("The filter has stopped");
            filter->setpolicy(next);
        }
        published = true;
    };
    HWND progressOwner = parent ? parent : GetLastActivePopup(g_main);
    if (!runtime && (parent || (progressOwner && IsWindowVisible(progressOwner)))) {
        LoadingData data;
        tstring title = LoadString(IDS_GENCACHE);
        data.Title = title.c_str();
        data.Run = run;
        auto result = DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_LOADING), progressOwner,
                                     Loading_DlgProc, reinterpret_cast<LPARAM>(&data));
        if (data.Error) std::rethrow_exception(data.Error);
        if (!published || result == -1)
            throw std::runtime_error("Unable to finish loading IP lists; previous policy retained");
    } else run([](size_t, size_t) { return true; });
    if (g_viewer) {
        g_viewer->index = std::move(next);
        g_viewer->unavailable = unavailable;
        g_viewer->firstError = std::move(firstError);
        g_viewer->unavailableSource = std::move(unavailableSource);
        return;
    }
    if (diskChanged) {
        g_config.Exceptions.swap(fromDisk);
        g_config.SavedExceptions = std::move(external);
    }
    SendMessage(g_tabs[0].Tab, WM_LOG_RANGES, 0, 0);
    if (missing && parent) MessageBox(parent, IDS_NEEDUPDATETEXT, IDS_NEEDUPDATE, MB_ICONWARNING|MB_OK);
}
}

// A modal progress dialog can dispatch another list change while the cache is being built.
static void ReloadLists(HWND parent, bool requireSuccess, const exception_file::Rows *edited, Reload mode = Reload::Normal) {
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
        try { ApplyCurrentLists(parent, edited, mode); }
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

void LoadLists(HWND parent, bool requireSuccess, bool readLocal) {
    auto &feedsToApply = g_config.DynamicLists;
    bool pending = std::any_of(feedsToApply.begin(), feedsToApply.end(), [](const DynamicList &l) { return l.pending; });
    try {
        ReloadLists(parent, requireSuccess || pending, nullptr, readLocal ? Reload::ReadLocal : Reload::Normal);
        for (auto &l : feedsToApply) l.pending = false;
    } catch (const std::exception &ex) {
        if (!pending) throw;
        std::exception_ptr rollback;
        for (auto &l : feedsToApply) if (l.pending) {
            l.pending = false;
            l.FailedUpdate = true;
            l.LastUpdate = l.oldUpdate;
            l.LastDownload = l.oldDownload;
            l.CacheByKey = l.oldCacheByKey;
            try { feeds::Restore(l.DownloadFile().file_str(), l.hadBackup); }
            catch (...) { rollback = std::current_exception(); }
        }
        if (rollback) std::rethrow_exception(rollback);
        if (requireSuccess) throw;
        ExceptionBox(parent, ex, __FILE__, __LINE__);
        if (!ActiveRules()) ReloadLists(parent, true, nullptr);
    }
}

bool RuntimeRefreshNeeded() {
    const auto current = ActiveRules();
    std::map<rules::IP6,unsigned> v6;
    return current && (current->localAddresses != LocalAddresses(v6) || current->localAddresses6!=v6);
}

void RefreshRuntimeRules() {
    // Only replace volatile inputs. A missing or invalid unrelated file must
    // never prevent a timed permit from expiring.
    ReloadLists(nullptr, true, nullptr, Reload::Runtime);
}

// Called only by the browser worker, on a private copy of the active index.
bool LoadDisabledRows(rules::Index &view, unsigned source) {
    const auto &meta = view.sources.at(source);
    if (meta.enabled || !meta.deferred) return true;
    p2p::list rows;
    try { feeds::Read(meta.file, rows); }
    catch (const std::bad_alloc &) { throw; }
    catch (const std::exception &) { return false; }
    for (const auto &r : rows) view.Add(source, {r.start.ipl, r.end.ipl}, r.name);
    for (const auto &r : rows.ipv6()) view.Add6(source,r.range,r.name);
    return true;
}

std::shared_ptr<const rules::Index> ActiveRules() {
    if (g_viewer) return g_viewer->index;
    return g_filter ? g_filter->currentPolicy() : nullptr;
}

void ReplaceRuleExceptions(HWND owner, exception_file::Rows rows, bool saveToDisk) {
    static std::mutex writer;
    std::unique_lock<std::mutex> guard(writer, std::try_to_lock);
    if (!guard.owns_lock()) throw std::runtime_error("Another change to the allow and exclusion list is in progress.");
    const auto previous = ActiveRules();
    const bool changed = rows != g_config.Exceptions;
    const auto apply = [&] {
        if (changed && previous) ReloadLists(owner, true, &rows);
    };
    try {
        if (saveToDisk) {
            auto snapshot = std::make_shared<const exception_file::Rows>(rows);
            exception_file::Write(path::base_dir().file_str(), g_config.SavedExceptions, rows, apply);
            g_config.SavedExceptions = std::move(snapshot);
        } else apply();
    } catch (...) {
        // A failure after publication (including a failed file replacement) must restore the previous policy.
        if (previous && ActiveRules() != previous) {
            if (g_viewer) g_viewer->index = previous;
            else {
                g_filter->setpolicy(previous);
                SendMessage(g_tabs[0].Tab, WM_LOG_RANGES, 0, 0);
            }
        }
        throw;
    }
    g_config.Exceptions.swap(rows);
}

void SaveRuleException(HWND owner, const rules::Exception &ex, bool remove) {
    auto rows = g_config.Exceptions;
    auto found = std::find(rows.begin(), rows.end(), ex);
    if (remove && found != rows.end()) rows.erase(std::remove(found, rows.end(), ex), rows.end());
    else if (!remove && found == rows.end()) rows.push_back(ex);
    else return;
    ReplaceRuleExceptions(owner, std::move(rows), !IsViewerMode());
}

tstring DynamicList::DisplayUrl() const {
    // Credentials and query strings have no place in the editor or persistent connection history.
    tstring name = Url.substr(0, Url.find_first_of(L"?#"));
    const size_t scheme = name.find(L"://");
    if (scheme != tstring::npos) {
        const size_t authority = scheme + 3;
        const size_t end = name.find(L'/', authority);
        const size_t at = name.rfind(L'@', end);
        if (at != tstring::npos && at >= authority) name.erase(authority, at - authority + 1);
    }
    return name;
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
