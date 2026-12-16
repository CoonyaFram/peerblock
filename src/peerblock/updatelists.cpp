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
#include "feed_download.h"
#include "safe_output.h"
#include <map>
#include <boost/algorithm/string/trim.hpp>
#include <boost/algorithm/string/predicate.hpp>
#include "resource.h"
#include "versioninfo.h"

#include "listupdateerrorwin.h"

using namespace std;

#include "tracelog.h"
extern TraceLog g_tlog;

#ifdef _WIN64
// x64 build
#define BUILDTYPE 4
#else
// Win32 build
#define BUILDTYPE 3
#endif

/* old BUILDTYPES, not used
#ifdef _WIN64
// 9x x64 build
#define BUILDTYPE 2
#else
// 9x build
#define BUILDTYPE 1
#endif
*/

#define BUILDSTR STRINGIFY(BUILDTYPE) STRINGIFY(BUILDDATE) STRINGIFY(PB_VER_BUILDNUM)

static const char *g_agent="PeerBlock/" STRINGIFY(PB_VER_MAJOR) "." STRINGIFY(PB_VER_MINOR) "." STRINGIFY(PB_VER_BUGFIX) "." STRINGIFY(PB_VER_BUILDNUM);
static const LPCTSTR g_updateserver = L"https://github.com/CoonyaFram/peerblock";
const unsigned long long g_build=boost::lexical_cast<unsigned long long>(BUILDSTR);
static const char *g_updateurl = "https://api.github.com/repos/CoonyaFram/peerblock/commits/windows11-x64";
static const LPCTSTR g_homepage = L"https://github.com/CoonyaFram/peerblock/actions?query=branch%3Awindows11-x64+event%3Apush";
#ifndef PB_SOURCE_REVISION
#define PB_SOURCE_REVISION ""
#endif

static const UINT TIMER_COUNTDOWN=1;
static unsigned short g_countdown;

static const UINT WM_UPDATE_DONE = WM_APP + 30;
static bool closeAfterUpdate, stoppingUpdates, automaticUpdate;
static HWND g_updater=NULL;
HWND g_hUpdateListsDlg = NULL;

class UpdateThread
{
private:
	struct HandleData {
		char errbuf[CURL_ERROR_SIZE];
		UpdateThread *ut;
		string url;
		path tempfile;
		feeds::Sink sink;
		DynamicList *list;
		int index;
		bool finished;
		double progress;
        ULONGLONG reported = 0;
        int percent = -2;
        ~HandleData() {
            if (sink.file) fclose(sink.file);
            if (list && !tempfile.empty()) DeleteFileW(tempfile.file_str().c_str());
        }

		HandleData(UpdateThread *ut)
			: ut(ut)
			, list(NULL)
			, finished(false)
			, progress(0.0)
			, index(0)
		{
			errbuf[0]='\0';
		}
	};

	struct UpdateTargets { std::set<unsigned> v4; bool v6=false; } allowed;

	vector<HandleData*> hdata;
	double progressmod, maxprogress;

	HWND hwnd, list, progress;
	bool autoupdate;
    vector<DynamicList> feedsToUpdate;
    struct Candidate {
        feeds::Change stats;
        FileVersion original;
        tstring file;
        time_t modified = 0;
        int row = 0;
        bool approved = false;
    };
    std::map<tstring, Candidate> staged;
    ULONGLONG reported = 0;
    bool updateApp = false, updateFeeds = false;
    long proxyType = 0;
    tstring proxyAddress, subscriber, pin, providerId;



	//============================================================================================
	//
	//  preconnect_func()
	//
	//    - Called by ???
	//
	/// <summary>
	///   Auto-allows the specified IP address, so that we don't accidentally block ourselves from
    ///   being allowed to check for updates.
	/// </summary>
	//
	static void preconnect_func(void *clientp, sockaddr *addr, int addrlen) {
        if (!g_filter || addrlen<static_cast<int>(sizeof(sockaddr_in))) return;
        auto &state=*static_cast<UpdateTargets*>(clientp);
        if (addr->sa_family==AF_INET6 && addrlen>=static_cast<int>(sizeof(sockaddr_in6))) {
            rules::IP6 address;
            memcpy(address.data(),&reinterpret_cast<sockaddr_in6*>(addr)->sin6_addr,16);
            g_filter->addUpdateAddress6(address);
            state.v6=true;
            return;
        }
        if (addr->sa_family!=AF_INET) return;
        const auto ip = ntohl(reinterpret_cast<sockaddr_in*>(addr)->sin_addr.s_addr);
        auto &targets = state.v4;
        auto added = targets.insert(ip);
        if (!added.second) return;
        try { g_filter->addUpdateAddress(ip); }
        catch (...) { targets.erase(added.first); throw; }
    }
    static tstring QueryValue(const tstring &value) {
        const auto encoded = TSTRING_UTF8(value);
        std::unique_ptr<char, decltype(&curl_free)> escaped(
            curl_easy_escape(nullptr, encoded.c_str(), static_cast<int>(encoded.size())), &curl_free);
        if (!escaped) throw std::bad_alloc();
        const std::string ascii(escaped.get());
        return tstring(ascii.begin(), ascii.end());
    }

    static curl_socket_t OpenUpdateSocket(void *context, curlsocktype purpose, curl_sockaddr *address) {
        if (purpose != CURLSOCKTYPE_IPCXN) return CURL_SOCKET_BAD;
        try {
            preconnect_func(context, &address->addr, address->addrlen);
        } catch (const std::exception &) {
            return CURL_SOCKET_BAD;
        }
        return socket(address->family, address->socktype, address->protocol);
    }




	static size_t append_func(void *data, size_t size, size_t count, void *arg) {
		if (size && count > 4096 / size) return 0;
        size_t ret=size*count;

		if (ret > 4096 || ((string*)arg)->size() > 4096-ret) return 0;
        try { ((string*)arg)->append((const char*)data, ret); } catch (...) { return 0; }

		return ret;
	}

	static int progress_func(void *arg, double total, double pos, double, double) {

		TRACED("[UpdateThread] [progress_func]  > Entering routine.");

		HandleData *data=(HandleData*)arg;
        if (data->ut->Aborted()) return 1;
        const auto now = GetTickCount64();
        const auto pc = total > 0 ? static_cast<int>((std::min)(100.0, 100.0*pos/total)) : -1;
        if (data->percent == pc || (data->reported && now - data->reported < 100)) return 0;
        data->reported = now;
        data->percent = pc;
        try {

		if(total>0.0) {
			data->progress=min(pos/total*100.0, 100.0);
			if(data->ut->progress) data->ut->UpdateProgress();
		}

		if(data->ut->list) {
			tstring str;

			if(total>0.0) {
				int pcnt=(int)data->progress;
				str=boost::str(tformat(LoadString(IDS_DOWNLOADINGPCNT))%pcnt);
			}
			else str=LoadString(IDS_DOWNLOADING);

			LVITEM lvi={0};
			lvi.mask=LVIF_TEXT;
			lvi.iItem=data->index;
			lvi.iSubItem=2;
			lvi.pszText=(LPTSTR)str.c_str();
			ListView_SetItem(data->ut->list, &lvi);
		}

		TRACED("[UpdateThread] [progress_func]  < Leaving routine.");

		} catch (...) { return 1; }
        return 0;
	}

	void UpdateProgress()
	{
		TRACED("[UpdateThread] [UpdateProgress]  > Entering routine.");

		const auto now = GetTickCount64();
        if (reported && now - reported < 100) return;
        reported = now;
        double total=this->progressmod;

		TRACED("[UpdateThread] [UpdateProgress]    about to spin through vector");
		for(vector<HandleData*>::size_type i=0; i<hdata.size(); i++)
			total+=hdata[i]->progress;

		TRACED("[UpdateThread] [UpdateProgress]    computing temporary Total value");
		total=min(total, maxprogress);

		TRACED("[UpdateThread] [UpdateProgress]    sending message to progress-bar");
		SendMessage(progress, PBM_SETPOS, (WPARAM)(int)total, 0);

		TRACED("[UpdateThread] [UpdateProgress]  < Leaving routine.");
	}

	static DWORD GetFileSize(LPCTSTR file) {

		TRACEV("[UpdateThread] [GetFileSize]  > Entering routine.");

		TCHAR chBuf[512];
		_stprintf_s(chBuf, _countof(chBuf), _T("[UpdateThread] [GetFileSize]    file: [%s]"), file);
		g_tlog.LogMessage(chBuf, TRACELOG_LEVEL_INFO);

		HANDLE fp=CreateFile(file, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
		if(fp==INVALID_HANDLE_VALUE) throw win32_error("CreateFile");

		DWORD ret=::GetFileSize(fp, NULL);
		if(ret==INVALID_FILE_SIZE) throw win32_error("GetFileSize");

		CloseHandle(fp);

		TRACEV("[UpdateThread] [GetFileSize]  < Leaving routine.");
		return ret;
	}

public:
	bool modeless = false;
	int changes;
    LONG abortRequested;
    bool updatepb = false;
    set<int> errors;
    std::exception_ptr failure;

    void Abort() { InterlockedExchange(&abortRequested, 1); }
    bool Aborted() { return InterlockedCompareExchange(&abortRequested, 0, 0) != 0; }

	UpdateThread()
		: hwnd(NULL)
		, list(NULL)
		, progress(NULL)
		, autoupdate(false)
		, changes(0)
		, abortRequested(0)
		, progressmod(0.0)
		, maxprogress(0.0)
	{
		TRACEI("[UpdateThread] [UpdateThread]    created thread (base constructor)");
	}

	UpdateThread(HWND hwnd, HWND list, HWND progress, bool autoupdate)
		: hwnd(hwnd)
		, list(list)
		, progress(progress)
		, autoupdate(autoupdate)
		, changes(0)
		, abortRequested(0)
		, progressmod(0.0)
		, maxprogress(0.0)
	{
		feedsToUpdate = g_config.DynamicLists;
        updateApp = g_config.UpdatePeerBlock && sizeof(PB_SOURCE_REVISION) == 41;
        updateFeeds = g_config.UpdateLists;
        proxyType = g_config.UpdateProxyType;
        proxyAddress = g_config.UpdateProxy;
        subscriber = g_config.IblUsername;
        pin = g_config.IblPin;
        if (updateFeeds && std::any_of(feedsToUpdate.begin(), feedsToUpdate.end(), [](const DynamicList &l) {
                return l.Enabled && (boost::istarts_with(l.Url, L"https://list.iblocklist.com/") ||
                                     boost::istarts_with(l.Url, L"http://list.iblocklist.com/")); }) && g_config.EnsureUniqueId())
            g_config.Save();
        providerId = g_config.UniqueId;
	}

    void ReviewDownloads() {
        for (const auto &item : feedsToUpdate) {
            auto found = staged.find(item.Key);
            if (found == staged.end() || found->second.file.empty()) continue;
            auto &c = found->second;
            const auto &stats = c.stats;
            c.approved = !stats.review;
            if (stats.review && !autoupdate) {
                tstring prompt;
                if (stats.unreadable)
                    prompt = ui::Text(L"The previous list could not be read. Replace it with the verified download?");
                else if (stats.familyLoss)
                    prompt = ui::Text(L"IPv4 or IPv6 coverage dropped sharply or disappeared. Replace the previous list?");
                else if (stats.growth6)
                    prompt = ui::Format(L"Allowed IPv6 addresses increased from %1% to %2%. Apply this list?",
                        {stats.previous.addresses6.text(), stats.next.addresses6.text()});
                else if (stats.lostInternet)
                    prompt = ui::Text(L"This update would leave no Internet IPs in scope. Replace the previous list?");
                else if (stats.scopedShrink)
                    prompt = ui::Format(L"Entries with Internet IPs decreased from %1% to %2%. Apply this list?",
                        {std::to_wstring(stats.previous.scopedEntries), std::to_wstring(stats.next.scopedEntries)});
                else if (item.Type == List::Allow)
                    prompt = ui::Format(L"Allowed IPv4 addresses increased from %1% to %2%. Apply this list?",
                        {std::to_wstring(stats.previous.addresses), std::to_wstring(stats.next.addresses)});
                else
                    prompt = ui::Format(L"List shrank from %1% to %2% entries. Apply this list?",
                        {std::to_wstring(stats.previous.entries), std::to_wstring(stats.next.entries)});
                c.approved = MessageBox(hwnd, prompt.c_str(), item.DisplayUrl().c_str(),
                    MB_ICONWARNING | MB_YESNO | MB_DEFBUTTON2) == IDYES;
            }
            if (list) {
                auto status = c.approved ? ui::Format(L"Verified %1% entries", {std::to_wstring(stats.next.entries)})
                                         : tstring(ui::Text(L"On hold. Review with manual update."));
                ListView_SetItemText(list, c.row, 2, const_cast<wchar_t*>(status.c_str()));
            }
        }
    }

    void PublishResults(bool accept) {
        changes = 0;
        for (const auto &result : feedsToUpdate) {
            auto it = std::find_if(g_config.DynamicLists.begin(), g_config.DynamicLists.end(), [&](const DynamicList &item) {
                return item.Key == result.Key && item.Url == result.Url;
            });
            if (it == g_config.DynamicLists.end()) continue;
            const auto found = staged.find(result.Key);
            if (found == staged.end()) {
                if (accept) {
                    it->LastUpdate = result.LastUpdate;
                    it->LastDownload = result.LastDownload;
                    it->FailedUpdate = result.FailedUpdate;
                }
                continue;
            }
            const auto &c = found->second;
            it->FailedUpdate = true;
            if (!accept || !c.approved || !it->Enabled || c.file.empty()) continue;
            try {
                if (it->InternetOnly != result.InternetOnly || it->Type != result.Type)
                    throw std::runtime_error("List changed during download. Please retry.");
                if (!(FileVersion::Read(it->File().file_str()) == c.original))
                    throw std::runtime_error("List changed during download. Please retry.");
                const auto target = it->DownloadFile().file_str();
                it->hadBackup = FileVersion::Read(target).exists;
                feeds::Publish(c.file, target, it->hadBackup);
                it->oldUpdate = it->LastUpdate;
                it->oldDownload = it->LastDownload;
                it->oldCacheByKey = it->CacheByKey;
                it->CacheByKey = it->pending = true;
                it->LastDownload = c.modified;
                it->LastUpdate = time(nullptr);
                it->FailedUpdate = false;
                ++changes;
            } catch (const std::exception &ex) { ExceptionBox(hwnd, ex, __FILE__, __LINE__); }
        }
        for (auto &entry : staged) if (!entry.second.file.empty()) DeleteFileW(entry.second.file.c_str());
        staged.clear();
    }

    void ClearUpdateAddresses() {
        if (!allowed.v4.empty() || allowed.v6) {
            if (g_filter) g_filter->setUpdateAddresses(p2p::list());
            allowed.v4.clear();
            allowed.v6=false;
        }
    }

	//============================================================================================
	//
	//  _Process()
	//
	//    - Called by this thread's threadproc
	//
	/// <summary>
	///   Performs all the "real" work for this list-updating thread.
	/// </summary>
	//
	int _Process()
	{
		TRACEV("[UpdateThread] [_Process]  > Entering routine.");
		unsigned short total=0;
		bool updatelists=false;


		if(updateApp) total+=1;
		if(updateFeeds)
		{
			for(vector<DynamicList>::size_type i=0; i<feedsToUpdate.size(); i++) {
				if(feedsToUpdate[i].Enabled) {
					total++;
					updatelists=true;
				}
			}
		}

		if(total>0)
		{
			const string proxy=TSTRING_UTF8(proxyAddress);

			string build;
            std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> appHeaders(
                curl_slist_append(nullptr, "Accept: application/vnd.github.sha"), &curl_slist_free_all);
            if (!appHeaders) throw std::bad_alloc();
			vector<CURL*> handles;

			LVITEM lvi={0};
			lvi.mask=LVIF_TEXT;

			if(progress)
			{
				SendMessage(progress, PBM_SETPOS, 0, 0);
				SendMessage(progress, PBM_SETRANGE, 0, MAKELPARAM(0, total*100));
				maxprogress=total*100.0;
			}

			if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) throw std::runtime_error("Cannot initialize downloads");
            struct Global { ~Global() { curl_global_cleanup(); } } global;
            std::vector<std::unique_ptr<HandleData>> owned;
            owned.reserve(total);
            handles.reserve(total);
            hdata.reserve(total);

			CURLM *multi=curl_multi_init();
            if (!multi) throw std::runtime_error("Cannot initialize download queue");
            struct Transfers {
                CURLM *multi;
                std::vector<CURL*> &handles;
                ~Transfers() {
                    for (auto *site : handles) {
                        curl_multi_remove_handle(multi, site);
                        curl_easy_cleanup(site);
                    }
                    curl_multi_cleanup(multi);
                }
            } transfers{multi, handles};

			///////////////////////////////////////////////
			/// Update PeerBlock

			if(updateApp)
			{
				TRACEI("[UpdateThread] [_Process]    updating peerblock");
				TRACEBUFI(L"[UpdateThread] [_Process]    update url:[" + UTF8_TSTRING(g_updateurl) + L"]");
				TRACEBUFI(tstring(L"[UpdateThread] [_Process]    homepage url:[") + g_homepage + L"]");
				TRACEBUFI(L"[UpdateThread] [_Process]    agent string:[" + UTF8_TSTRING(g_agent) + L"]");

				owned.emplace_back(new HandleData(this));
                        auto *data = owned.back().get();

				CURL *site=curl_easy_init();
				if(site)
				{
					TRACEV("[UpdateThread] [_Process]    curl returned site, now setting options");
					curl_easy_setopt(site, CURLOPT_OPENSOCKETFUNCTION, OpenUpdateSocket);
					curl_easy_setopt(site, CURLOPT_OPENSOCKETDATA, &allowed);
					curl_easy_setopt(site, CURLOPT_FOLLOWLOCATION, 1L);
                    curl_easy_setopt(site, CURLOPT_CONNECTTIMEOUT, 20L);
                    curl_easy_setopt(site, CURLOPT_LOW_SPEED_LIMIT, 1L);
                    curl_easy_setopt(site, CURLOPT_LOW_SPEED_TIME, 60L);
					curl_easy_setopt(site, CURLOPT_PROGRESSFUNCTION, progress_func);
					curl_easy_setopt(site, CURLOPT_PROGRESSDATA, data);
					curl_easy_setopt(site, CURLOPT_NOPROGRESS, 0);
					curl_easy_setopt(site, CURLOPT_USERAGENT, g_agent);
					curl_easy_setopt(site, CURLOPT_URL, g_updateurl);
                    curl_easy_setopt(site, CURLOPT_HTTPHEADER, appHeaders.get());
#if LIBCURL_VERSION_NUM >= 0x075500
                    curl_easy_setopt(site, CURLOPT_REDIR_PROTOCOLS_STR, "https");
#else
                    curl_easy_setopt(site, CURLOPT_REDIR_PROTOCOLS, (long)CURLPROTO_HTTPS);
#endif
					curl_easy_setopt(site, CURLOPT_WRITEFUNCTION, append_func);
					curl_easy_setopt(site, CURLOPT_WRITEDATA, &build);
					curl_easy_setopt(site, CURLOPT_FAILONERROR, 1);
					curl_easy_setopt(site, CURLOPT_PRIVATE, data);
					curl_easy_setopt(site, CURLOPT_ERRORBUFFER, data->errbuf);
					if(proxy.length()>0)
					{
						curl_easy_setopt(site, CURLOPT_PROXY, proxy.c_str());
						curl_easy_setopt(site, CURLOPT_PROXYTYPE, proxyType);
					}

					hdata.push_back(data);
					handles.push_back(site);
					if (curl_multi_add_handle(multi, site) != CURLM_OK) throw std::runtime_error("Cannot queue download");
					TRACEV("[UpdateThread] [_Process]    added site-handle to curl handle-list");
				}
				else
				{
					TRACEV("[UpdateThread] [_Process]    curl did not return site");
					owned.pop_back();
					data=NULL;
				}

				if(list)
				{
					TRACEV("[UpdateThread] [_Process]    list found");
					tstring text=LoadString(IDS_UPDATEPB);

					lvi.pszText=(LPTSTR)text.c_str();
					ListView_InsertItem(list, &lvi);

					lvi.iSubItem=1;
					lvi.pszText=(LPTSTR)g_updateserver;
					ListView_SetItem(list, &lvi);

					lvi.iSubItem=2;
					text=LoadString(data?IDS_CONNECTING:IDS_ERRCURL);
					lvi.pszText=(LPTSTR)text.c_str();
					ListView_SetItem(list, &lvi);

					if(data) data->index=lvi.iItem;

					lvi.iItem++;
				}
			}
			else
			{
				TRACEI("[UpdateThread] [_Process]    not updating peerblock, as per config");
			}

			///////////////////////////////////////////////
			/// Update dynamic lists

			if(updateFeeds && updatelists)
			{
				TRACEI("[UpdateThread] [_Process]    updating dynamic lists");
				time_t curtime=time(NULL);

				for(vector<DynamicList>::size_type i=0; i<feedsToUpdate.size(); i++)
				{
					if(!feedsToUpdate[i].Enabled)
					{
						TRACEI("[UpdateThread] skipping disabled list");
						continue;
					}

					const path file=feedsToUpdate[i].File();

					tstring strBuf = boost::str(tformat(_T("[UpdateThread] [_Process]    updating file:[%1%]"))
						% file.c_str() );
					TRACEBUFI(strBuf);

					time_t elapsedTime = curtime-feedsToUpdate[i].LastUpdate;
					bool fileExists = path::exists(file);
					DWORD fileSize = 0;

					TCHAR chBuf[256];
					_stprintf_s(chBuf, _countof(chBuf), _T("[UpdateThread] [_Process]    + %I64d (of 43200) seconds have passed since last update"), elapsedTime);
					TRACEBUFI(chBuf);

					if (fileExists)
					{
						TRACEI("[UpdateThread] [_Process]    + file exists");

						fileSize = GetFileSize(file.c_str());
						_stprintf_s(chBuf, _countof(chBuf), _T("[UpdateThread] [_Process]    + fileSize = %lu"), fileSize);
						TRACEBUFI(chBuf);
					}
					else
					{
						TRACEI("[UpdateThread] [_Process]    + file does not exist");
					}

					if(!autoupdate || elapsedTime >= 43200 || feedsToUpdate[i].FailedUpdate || !fileExists || fileSize==0)
					{
						owned.emplace_back(new HandleData(this));
                        auto *data = owned.back().get();

						data->list=&feedsToUpdate[i];
						data->tempfile=feedsToUpdate[i].TempFile();

						// check for I-Blocklist Subscription, append params to URL if so
						tstring url(feedsToUpdate[i].Url);
                        const tstring origin = _T("https://list.iblocklist.com/");
                        if (boost::istarts_with(url, _T("http://list.iblocklist.com/")))
                            url.insert(4, _T("s"));
                        const bool provider = boost::istarts_with(url, origin);
                        if (provider && !subscriber.empty() && !pin.empty() &&
                            (url.compare(origin.size(), 6, _T("?list=")) == 0 ||
                             url.compare(origin.size(), 6, _T("lists/")) == 0) &&
                            url.find(_T("username=")) == tstring::npos && url.find(_T("id=")) == tstring::npos &&
                            url.find(_T("pin=")) == tstring::npos) {
                            url += url.find(_T('?')) == tstring::npos ? _T("?") : _T("&");
                            url += _T("username=") + QueryValue(subscriber) + _T("&pin=") + QueryValue(pin);
                        }

                        if (provider)
                        {
                            if (string::npos != url.find(_T("?")))
                            {
                                url += _T("&uid=") + QueryValue(providerId);
                            } else {
                                url += _T("?uid=") + QueryValue(providerId);
                            }

                            if (!fileExists || fileSize == 0)
                            {
                                time_t t = time(0); // now
                                struct tm* now = gmtime(&t);
                                url += boost::str(tformat(_T("&empty=%04d%02d%02d")) % (now->tm_year + 1900) % (now->tm_mon + 1) % now->tm_mday);
                            }
                        }

                        // update this list's URL, in case we modified it
						data->url=TSTRING_UTF8(url);

						if(!path::exists(data->tempfile.without_leaf())) path::create_directory(data->tempfile.without_leaf());

						data->sink.file=_tfopen(data->tempfile.c_str(), _T("wbT"));

						if(data->sink.file)
						{
							CURL *site=curl_easy_init();
                                if (site && !feeds::Configure(site, data->url.c_str(), boost::istarts_with(url, L"https://"), data->sink)) {
                                    curl_easy_cleanup(site);
                                    site = nullptr;
                                }
							if(site)
							{
								curl_easy_setopt(site, CURLOPT_OPENSOCKETFUNCTION, OpenUpdateSocket);
								curl_easy_setopt(site, CURLOPT_OPENSOCKETDATA, &allowed);
								curl_easy_setopt(site, CURLOPT_PROGRESSFUNCTION, progress_func);
								curl_easy_setopt(site, CURLOPT_PROGRESSDATA, data);
								curl_easy_setopt(site, CURLOPT_NOPROGRESS, 0);
								curl_easy_setopt(site, CURLOPT_USERAGENT, g_agent);
								curl_easy_setopt(site, CURLOPT_PRIVATE, data);
								curl_easy_setopt(site, CURLOPT_ERRORBUFFER, data->errbuf);

								if(proxy.length()>0)
								{
									curl_easy_setopt(site, CURLOPT_PROXY, proxy.c_str());
									curl_easy_setopt(site, CURLOPT_PROXYTYPE, proxyType);
								}

								if(feedsToUpdate[i].LastDownload && fileExists && fileSize)
								{
									tstring strBuf = boost::str(tformat(_T("[UpdateThread] [_Process]    + checking against last-downloaded time:[%1%]")) % feedsToUpdate[i].LastDownload );
									TRACEBUFI(strBuf);
									curl_easy_setopt(site, CURLOPT_TIMECONDITION, CURL_TIMECOND_IFMODSINCE);
									curl_easy_setopt(site, CURLOPT_TIMEVALUE_LARGE, static_cast<curl_off_t>(feedsToUpdate[i].LastDownload));
								}
								else curl_easy_setopt(site, CURLOPT_TIMECONDITION, CURL_TIMECOND_NONE);

								hdata.push_back(data);
								handles.push_back(site);
								if (curl_multi_add_handle(multi, site) != CURLM_OK) throw std::runtime_error("Cannot queue download");
								TRACEV("[UpdateThread] [_Process]    added dynamic-list site to curl handle-list");
							}
							else
							{
								TRACEW("[UpdateThread] [_Process]    *  Dynamic-list site not found by curl!");
								fclose(data->sink.file);
                                data->sink.file = nullptr;
								{
									try
									{
										path::remove(data->tempfile);
									}
									catch(exception &ex)
									{
										if (!failure) failure = std::current_exception();
									}
								}

								owned.pop_back();
								data=NULL;
								feedsToUpdate[i].FailedUpdate=true;
							}
						}
						else
						{
							TRACEW("[UpdateThread] [_Process]    *  Couldn't open data->sink.file!");
							owned.pop_back();
							data=NULL;

							feedsToUpdate[i].FailedUpdate=true;
						}

						if(list)
						{
							TRACEI("[UpdateThread] [_Process]    found list, adding stuff to list-view");

							lvi.iSubItem=0;
							lvi.pszText=(LPTSTR)feedsToUpdate[i].Description.c_str();
							ListView_InsertItem(list, &lvi);

							lvi.iSubItem=1;
							auto displayed = feedsToUpdate[i].DisplayUrl();
                            lvi.pszText=(LPTSTR)displayed.c_str();
							ListView_SetItem(list, &lvi);

							const tstring str=LoadString(data?IDS_CONNECTING:IDS_ERRFILEOPEN);
							lvi.iSubItem=2;
							lvi.pszText=(LPTSTR)str.c_str();
							ListView_SetItem(list, &lvi);

							if(data) data->index=lvi.iItem;
							else this->progressmod+=100.0;

							lvi.iItem++;
						}
					}
					else
					{
						TRACEI("[UpdateThread] [_Process]    not updating list; setting progress-bar to 100");
						this->progressmod+=100.0;

						if(list)
						{
							TRACEV("[UpdateThread] [_Process]    setting list-items, \"no update needed\"");

							lvi.iSubItem=0;
							lvi.pszText=(LPTSTR)feedsToUpdate[i].Description.c_str();
							ListView_InsertItem(list, &lvi);

							lvi.iSubItem=1;
							auto displayed = feedsToUpdate[i].DisplayUrl();
                            lvi.pszText=(LPTSTR)displayed.c_str();
							ListView_SetItem(list, &lvi);

							const tstring str=LoadString(IDS_NOUPDATENEEDED);
							lvi.iSubItem=2;
							lvi.pszText=(LPTSTR)str.c_str();
							ListView_SetItem(list, &lvi);

							lvi.iItem++;
						}

						TRACEV("[UpdateThread] [_Process]    finished updating list");
						feedsToUpdate[i].FailedUpdate=false;
					}
				}
			}
			else
			{
				TRACEI("[UpdateThread] [_Process]    not updating dynamic list(s)");
			}

			if(progress) this->UpdateProgress();

			if(!handles.empty())
			{
				///////////////////////////////////////////////
				/// Perform Updates

                int running = 1;
                bool first = true;
                while (!Aborted() && running) {
                    if (!first) {
#if LIBCURL_VERSION_NUM >= 0x074200
                        if (curl_multi_poll(multi, NULL, 0, 250, NULL) != CURLM_OK) break;
#else
                        fd_set rd, wr, errors;
                        FD_ZERO(&rd); FD_ZERO(&wr); FD_ZERO(&errors);
                        int maxfd = -1;
                        curl_multi_fdset(multi, &rd, &wr, &errors, &maxfd);
                        timeval timeout = {0, 250000};
                        if (maxfd < 0) Sleep(100);
                        else select(0, &rd, &wr, &errors, &timeout);
#endif
                    }
                    first = false;
                    CURLMcode result;
                    do { result = curl_multi_perform(multi, &running); } while (result == CURLM_CALL_MULTI_PERFORM);
                    if (result != CURLM_OK) break;
                    {
						int msgs;
						while(CURLMsg *msg=curl_multi_info_read(multi, &msgs))
						{
							TRACEV("[UpdateThread] [_Process]    called curl_multi_info_read");
							if(msg->msg==CURLMSG_DONE)
							{
								TRACEV("[UpdateThread] [_Process]    CURLMSG_DONE");
								HandleData *data;
								curl_easy_getinfo(msg->easy_handle, CURLINFO_PRIVATE, &data);

								data->finished=true;
								data->progress=100.0;
								if(this->progress) this->UpdateProgress();

								if(data->sink.file)
								{
									if (fclose(data->sink.file) != 0) msg->data.result = CURLE_WRITE_ERROR;
									data->sink.file=NULL;
								}

								if(msg->data.result==CURLE_OK)
								{
									TRACEV("[UpdateThread] [_Process]    CURLE_OK");
									long code;
									TCHAR chBuf[256];
									curl_easy_getinfo(msg->easy_handle, CURLINFO_RESPONSE_CODE, &code);
									_stprintf_s(chBuf, _countof(chBuf),
										_T("[UpdateThread] [_Process]    response code: [%ld]"), code);
									g_tlog.LogMessage(chBuf, TRACELOG_LEVEL_SUCCESS);

									if(code==200)
									{
										TRACEI("[UpdateThread] [_Process]    successfully contacted URL; code:[200]");
										if(data->list)
										{
											TRACEV("[UpdateThread] [_Process]    data is a list");
											const tstring str = LoadString(IDS_VERIFYING);
											lvi.iItem = data->index;
											lvi.iSubItem = 2;
											lvi.pszText = (LPTSTR)str.c_str();
											ListView_SetItem(list, &lvi);
											try
											{
												// Verify that list is useful
												auto &item = *data->list;
                                                auto &candidate = staged[item.Key];
                                                candidate.row = data->index;
                                                const auto current = item.File().file_str();
                                                candidate.original = FileVersion::Read(current);
                                                candidate.stats = feeds::Inspect(data->tempfile.file_str(),
                                                    candidate.original.exists ? current : tstring(),
                                                    feeds::HttpGzip(msg->easy_handle), item.Type == List::Allow, item.InternetOnly);
                                                curl_off_t modified = -1;
                                                curl_easy_getinfo(msg->easy_handle, CURLINFO_FILETIME_T, &modified);
                                                candidate.modified = modified > 0 ? static_cast<time_t>(modified) : 0;
                                                const auto ready = data->tempfile.file_str() + L".ready";
                                                if (!MoveFileExW(data->tempfile.file_str().c_str(), ready.c_str(),
                                                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                                                    throw std::runtime_error("Cannot stage update");
                                                candidate.file = ready;
                                                ++changes;
                                                item.FailedUpdate = false;
                                            } catch (...) {
                                                data->list->FailedUpdate = true;
                                                if (!failure) failure = std::current_exception();
                                                if (list) {
                                                    auto msgText = LoadString(IDS_DNLISTFAILEDVERIFY);
                                                    ListView_SetItemText(list, data->index, 2, const_cast<wchar_t*>(msgText.c_str()));
                                                }
                                            }

                                            if(list && !data->list->FailedUpdate)
											{
												TRACEV("[UpdateThread] [_Process]    updating list entry to IDS_FINISHED");
												const tstring str=LoadString(IDS_FINISHED);

												lvi.iItem=data->index;
												lvi.iSubItem=2;
												lvi.pszText=(LPTSTR)str.c_str();
												ListView_SetItem(list, &lvi);
											}
										}
										else
										{
											boost::trim(build);
                                            const bool valid = build.size() == 40 &&
                                                build.find_first_not_of("0123456789abcdef") == string::npos;
                                            updatepb = valid && build != PB_SOURCE_REVISION;
                                            if (list) {
                                                const auto status = valid ? LoadString(updatepb ? IDS_UPDATEAVAILABLE : IDS_NONEAVAILABLE)
                                                                          : LoadString(IDS_DNLISTFAILEDVERIFY);
                                                ListView_SetItemText(list, data->index, 2, const_cast<wchar_t*>(status.c_str()));
                                            }
                                        }
                                    }
                                    else if(code==304 && data->list && path::exists(data->list->File()))
									{
										TRACEI("[UpdateThread] [_Process]    NO UPDATE AVAILABLE; code:[304]");
										if(data->list)
										{
											TRACEV("[UpdateThread] [_Process]    found data->list; NO UPDATE AVAILABLE");
											time(&data->list->LastUpdate);
											data->list->FailedUpdate=false;
										}

										if(list)
										{
											TRACEV("[UpdateThread] [_Process]    found list; NO UPDATE AVAILABLE");
											const tstring str=LoadString(IDS_NOUPDATEAVAIL);

											lvi.iItem=data->index;
											lvi.iSubItem=2;
											lvi.pszText=(LPTSTR)str.c_str();
											ListView_SetItem(list, &lvi);
										}
									}
									else if(code==401)
									{
										// user entered incorrect username/pin
										TRACEI("[UpdateThread] [_Process]    INCORRECT AUTH; code:[401]");
										if(data->list) data->list->FailedUpdate=true;
										errors.insert(code);

										if(list)
										{
											TRACEV("[UpdateThread] [_Process]    found list; INCORRECT AUTH");
											const tstring str=LoadString(IDS_INCORRECTAUTH);

											lvi.iItem=data->index;
											lvi.iSubItem=2;
											lvi.pszText=(LPTSTR)str.c_str();
											ListView_SetItem(list, &lvi);
										}
									}
									else if(code==402)
									{
										// this is a subscription-only list, and the user is not a subscriber
										TRACEI("[UpdateThread] [_Process]    SUBSCRIPTION REQUIRED; code:[402]");
										if(data->list) data->list->FailedUpdate=true;
										errors.insert(code);

										if(list)
										{
											TRACEV("[UpdateThread] [_Process]    found list; SUBSCRIPTION REQUIRED");
											const tstring str=LoadString(IDS_SUBSCRIPTIONREQUIRED);

											lvi.iItem=data->index;
											lvi.iSubItem=2;
											lvi.pszText=(LPTSTR)str.c_str();
											ListView_SetItem(list, &lvi);
										}
									}
									else if(code==404)
									{
										// this list-url doesn't exist
										TRACEI("[UpdateThread] [_Process]    NO SUCH URL; code:[404]");
										if(data->list) data->list->FailedUpdate=true;
										errors.insert(code);

										if(list)
										{
											TRACEV("[UpdateThread] [_Process]    found list; NO SUCH URL");
											const tstring str=LoadString(IDS_NOSUCHURL);

											lvi.iItem=data->index;
											lvi.iSubItem=2;
											lvi.pszText=(LPTSTR)str.c_str();
											ListView_SetItem(list, &lvi);
										}
									}
									else if(code==419)
									{
										// subscription expired, need to renew
										TRACEI("[UpdateThread] [_Process]    SUBSCRIPTION EXPIRED; code:[419]");
										if(data->list) data->list->FailedUpdate=true;
										errors.insert(code);

										if(list)
										{
											TRACEV("[UpdateThread] [_Process]    found list; SUBSCRIPTION EXPIRED");
											const tstring str=LoadString(IDS_SUBSCRIPTIONEXPIRED);

											lvi.iItem=data->index;
											lvi.iSubItem=2;
											lvi.pszText=(LPTSTR)str.c_str();
											ListView_SetItem(list, &lvi);
										}
									}
									else if(code==420)
									{
										// user has tried to auth too many times without success
										TRACEI("[UpdateThread] [_Process]    TOO MANY FAILS; code:[420]");
										if(data->list) data->list->FailedUpdate=true;
										errors.insert(code);

										if(list)
										{
											TRACEV("[UpdateThread] [_Process]    found list; TOO MANY FAILS");
											const tstring str=LoadString(IDS_TOOMANYFAILS);

											lvi.iItem=data->index;
											lvi.iSubItem=2;
											lvi.pszText=(LPTSTR)str.c_str();
											ListView_SetItem(list, &lvi);
										}
									}
									else if(code==426)
									{
										// this is a no-longer-supported version of PeerBlock
										TRACEI("[UpdateThread] [_Process]    UPGRADE REQUIRED; code:[426]");
										if(data->list) data->list->FailedUpdate=true;
										errors.insert(code);

										if(list)
										{
											TRACEV("[UpdateThread] [_Process]    found list; UPGRADE REQUIRED");
											const tstring str=LoadString(IDS_UPGRADEREQUIRED);

											lvi.iItem=data->index;
											lvi.iSubItem=2;
											lvi.pszText=(LPTSTR)str.c_str();
											ListView_SetItem(list, &lvi);
										}
									}
									else if(code==429)
									{
										// user is trying to update too frequently
										TRACEI("[UpdateThread] [_Process]    UPDATE LIMIT EXCEEDED; code:[429]");
										if(data->list) data->list->FailedUpdate=true;
										errors.insert(code);

										if(list)
										{
											TRACEV("[UpdateThread] [_Process]    found list; UPDATE LIMIT EXCEEDED");
											const tstring str=LoadString(IDS_UPDATELIMITEXCEEDED);

											lvi.iItem=data->index;
											lvi.iSubItem=2;
											lvi.pszText=(LPTSTR)str.c_str();
											ListView_SetItem(list, &lvi);
										}
									}
									else if(code>=300)
									{
										tstring strBuf = boost::str(tformat(
											_T("[UpdateThread] [_Process]    code >= 300; code:[%1%]")) % code );
										TRACEBUFE(strBuf);
										if(data->list) data->list->FailedUpdate=true;
										errors.insert(code);

										if(list)
										{
											tstring strBuf = boost::str(tformat(
												_T("[UpdateThread] [_Process]    found list; ERROR CONTACTING URL, code:[%1%]")) % code );
											TRACEBUFE(strBuf);
											const tstring str=boost::str(tformat(LoadString(IDS_ERRORCONTACTINGWHY)) % code);

											lvi.iItem=data->index;
											lvi.iSubItem=2;
											lvi.pszText=(LPTSTR)str.c_str();
											ListView_SetItem(list, &lvi);
										}
									}
									else if(code>200)
									{
										tstring strBuf = boost::str(tformat(
											_T("[UpdateThread] [_Process]    code > 200, code < 300; code:[%1%]")) % code );
										TRACEBUFE(strBuf);
										if(data->list) data->list->FailedUpdate=true;
										errors.insert(code);

										if(list)
										{
											tstring strBuf = boost::str(tformat(
												_T("[UpdateThread] [_Process]    found list; UNEXPECTED RESPONSE contacting url, code:[%1%]")) % code );
											TRACEBUFE(strBuf);
											const tstring str=boost::str(tformat(LoadString(IDS_UNEXPCONTACTINGWHY)) % code);

											lvi.iItem=data->index;
											lvi.iSubItem=2;
											lvi.pszText=(LPTSTR)str.c_str();
											ListView_SetItem(list, &lvi);
										}
									}
								} // end if CURLE_OK
								else
                                {
                                    if (data->list) data->list->FailedUpdate = true;
                                    if(list) {
                                        const auto str = boost::str(tformat(LoadString(IDS_ERRORCONTACTINGWHY)) % msg->data.result);
                                        lvi.iItem=data->index;
										lvi.iSubItem=2;
										lvi.pszText=(LPTSTR)str.c_str();
										ListView_SetItem(list, &lvi);
									}
								}

								if(data->list)
								{
									TRACEI("[UpdateThread] [_Process]    removing tempfile");
									try
									{
										if(path::exists(data->tempfile)) path::remove(data->tempfile);
									}
									catch(exception &ex)
									{
										if (!failure) failure = std::current_exception();
									}
								}
							}
						}
					}
				}

				///////////////////////////////////////////////
				/// Cleanup

				TRACEI("[UpdateThread] [_Process]    performing cleanup");
				for(vector<CURL*>::size_type i=0; i<handles.size(); i++) {


					HandleData *data;
					curl_easy_getinfo(handles[i], CURLINFO_PRIVATE, &data);

					if(list && Aborted() && !data->finished) {
						TRACEW("[UpdateThread] [_Process]    processing aborted before finished");
						const tstring str=LoadString(IDS_ABORTED);
						lvi.iItem=data->index;
						lvi.iSubItem=2;
						lvi.pszText=(LPTSTR)str.c_str();
						ListView_SetItem(list, &lvi);
					}

					if (data->list && !data->finished) data->list->FailedUpdate = true;
                }
            }
            if (progress) SendMessage(progress, PBM_SETPOS, static_cast<int>(total*100), 0);
        }
        return changes;
    }

    void operator()() {
        try { _Process(); }
        catch (...) { failure = std::current_exception(); }
        try { ClearUpdateAddresses(); }
        catch (...) { failure = std::current_exception(); }
        PostMessage(hwnd, WM_UPDATE_DONE, 0, 0);
    }

    void ShowResults() {
        if (failure) {
            try { std::rethrow_exception(failure); }
            catch (const std::exception &ex) { UncaughtExceptionBox(hwnd, ex, __FILE__, __LINE__); }
            catch (...) { UncaughtExceptionBox(hwnd, __FILE__, __LINE__); }
        }
        if (!Aborted() && updatepb && MessageBox(hwnd, IDS_PBUPDATETEXT, IDS_PBUPDATE, MB_ICONQUESTION|MB_YESNO) == IDYES)
            ShellExecute(NULL, NULL, g_homepage, NULL, NULL, SW_SHOWNORMAL);
        if (!Aborted() && !errors.empty()) ListUpdateErrorWin(hwnd, errors);
    }
};

static UpdateThread g_ut;
static boost::shared_ptr<thread> g_updatethread;

static void CloseUpdateDialog(HWND hwnd) {
    if (g_updater == (HWND)-1) EndDialog(hwnd, g_ut.changes);
    else DestroyWindow(hwnd);
}

static void UpdateLists_OnClose(HWND hwnd) {
    if (g_updatethread) {
        closeAfterUpdate = true;
        g_ut.Abort();
    } else CloseUpdateDialog(hwnd);
}

static void UpdateLists_OnDone(HWND hwnd) {
    if (!g_updatethread) return;
    g_updatethread->join();
    g_updatethread.reset();
    if (closeAfterUpdate) {
        CloseUpdateDialog(hwnd);
        return;
    }
    if (!g_ut.Aborted()) g_ut.ReviewDownloads();
    g_ut.ShowResults();
    if (!IsWindow(hwnd)) return;
    if (!IsWindowVisible(hwnd) || g_config.UpdateCountdown == 0) {
        CloseUpdateDialog(hwnd);
        return;
    }
    HWND close = GetDlgItem(hwnd, IDC_CLOSE);
    EnableWindow(GetDlgItem(hwnd, IDC_ABORT), FALSE);
    EnableWindow(close, TRUE);
    SendMessage(hwnd, DM_SETDEFID, IDC_CLOSE, 0);
    SetFocus(close);
    if (g_config.UpdateCountdown > 0) {
        g_countdown = static_cast<unsigned short>(g_config.UpdateCountdown);
        tstring text = boost::str(tformat(LoadString(IDS_CLOSEX)) % g_countdown);
        SetWindowText(close, text.c_str());
        SetTimer(hwnd, TIMER_COUNTDOWN, 1000, NULL);
    }
}

static void UpdateLists_OnCommand(HWND hwnd, int id, HWND hwndCtl, UINT codeNotify)
{
	if(id==IDC_ABORT)
	{
		TRACEI("[UpdateLists_OnCommand]    IDC_ABORT");
		EnableWindow(GetDlgItem(hwnd, IDC_ABORT), FALSE);
		g_ut.Abort();
	}
	else if(id==IDC_CLOSE) UpdateLists_OnClose(hwnd);

} // End of UpdateLists_OnCommand()



static void UpdateLists_OnDestroy(HWND hwnd)
{
	TRACEI("[UpdateLists_OnDestroy]  > Entering routine.");

    const bool interrupted = static_cast<bool>(g_updatethread);
    if (interrupted) {
        g_ut.Abort();
        g_updatethread->join_dispatch();
        g_updatethread.reset();
    }
    g_ut.PublishResults(!interrupted && !stoppingUpdates && !g_ut.Aborted());
    // Modal callers apply the combined edits after DialogBox returns.
    if (!interrupted && !stoppingUpdates && g_filter && g_ut.modeless) {
        if (g_ut.changes > 0) LoadLists(nullptr);
        SendMessage(g_tabs[0].Tab, WM_LOG_HOOK, 0, 0);
    }

	TRACEI("[UpdateLists_OnDestroy]    updating list columns");
	HWND list=GetDlgItem(hwnd, IDC_LIST);
	SaveListColumns(list, g_config.UpdateColumns);

	SaveWindowPosition(hwnd, g_config.UpdateWindowPos);

	g_updater=NULL;

	g_hUpdateListsDlg = NULL;

	TRACEI("[UpdateLists_OnDestroy]  < Leaving routine.");

} // End of UpdateLists_OnDestroy()



static void UpdateLists_OnGetMinMaxInfo(HWND hwnd, LPMINMAXINFO lpMinMaxInfo) {
	RECT rc={0};
	rc.right=268;
	rc.bottom=185;

	MapDialogRect(hwnd, &rc);

	lpMinMaxInfo->ptMinTrackSize.x=rc.right;
	lpMinMaxInfo->ptMinTrackSize.y=rc.bottom;
}

static void InsertColumn(HWND hList, INT iSubItem, INT iWidth, UINT idText) {
	LVCOLUMN lvc={0};

	lvc.mask=LVCF_FMT|LVCF_WIDTH|LVCF_TEXT|LVCF_SUBITEM;
	lvc.fmt=LVCFMT_LEFT;
	lvc.cx=iWidth;
	lvc.iSubItem=iSubItem;

	tstring buf=LoadString(idText);
	lvc.pszText=(LPTSTR)buf.c_str();

	ListView_InsertColumn(hList, iSubItem, &lvc);
}



static void UpdateLists_OnSize(HWND hwnd, UINT state, int cx, int cy);
static BOOL UpdateLists_OnInitDialog(HWND hwnd, HWND hwndFocus, LPARAM lParam)
{
	g_hUpdateListsDlg = hwnd;

	TRACEI("[UpdateLists_OnInitDialog]  > Entering routine.");
	HWND list=GetDlgItem(hwnd, IDC_LIST);
	ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT|LVS_EX_LABELTIP);

	InsertColumn(list, 0, g_config.UpdateColumns[0], IDS_DESCRIPTION);
	InsertColumn(list, 1, g_config.UpdateColumns[1], IDS_TASK);
	InsertColumn(list, 2, g_config.UpdateColumns[2], IDS_STATUS);

	if(
		g_config.UpdateWindowPos.left!=0 || g_config.UpdateWindowPos.top!=0 ||
		g_config.UpdateWindowPos.right!=0 || g_config.UpdateWindowPos.bottom!=0
	) {
		SetWindowPos(hwnd, NULL,
			g_config.UpdateWindowPos.left,
			g_config.UpdateWindowPos.top,
			g_config.UpdateWindowPos.right-g_config.UpdateWindowPos.left,
			g_config.UpdateWindowPos.bottom-g_config.UpdateWindowPos.top,
			SWP_NOACTIVATE|SWP_NOOWNERZORDER|SWP_NOZORDER
		);
	}

	RECT rc;
	GetClientRect(hwnd, &rc);
	UpdateLists_OnSize(hwnd, 0, rc.right, rc.bottom);

	TRACEI("[UpdateLists_OnInitDialog]    spawning updatethread");
    stoppingUpdates = false;
    closeAfterUpdate = false;
	g_ut=UpdateThread(hwnd, list, GetDlgItem(hwnd, IDC_PROGRESS), automaticUpdate);
    g_ut.modeless = g_updater != (HWND)-1;
	g_updatethread=boost::shared_ptr<thread>(new thread(boost::ref(g_ut)));

	// Load peerblock icon in the windows titlebar
	RefreshDialogIcon(hwnd);

	TRACEI("[UpdateLists_OnInitDialog]  < Leaving routine.");
	return TRUE;

} // End of UpdateLists_OnInitDialog()



static void UpdateLists_OnSize(HWND hwnd, UINT state, int cx, int cy) {
	HWND list=GetDlgItem(hwnd, IDC_LIST);
	HWND progress=GetDlgItem(hwnd, IDC_PROGRESS);
	HWND close=GetDlgItem(hwnd, IDC_CLOSE);
	HWND abort=GetDlgItem(hwnd, IDC_ABORT);

	RECT rc, prc;
	GetWindowRect(close, &rc);
	GetWindowRect(progress, &prc);

	HDWP dwp=BeginDeferWindowPos(4);

	int mid=cx/2-((rc.right-rc.left)*2+7)/2;

	DeferWindowPos(dwp, list, NULL, 7, 7, cx-14, cy-28-(rc.bottom-rc.top)-(prc.bottom-prc.top), SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER);
	DeferWindowPos(dwp, progress, NULL, 7, cy-14-(rc.bottom-rc.top)-(prc.bottom-prc.top), cx-14, prc.bottom-prc.top, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER);
	DeferWindowPos(dwp, close, NULL, mid, cy-7-(rc.bottom-rc.top), 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, abort, NULL, mid+7+(rc.right-rc.left), cy-7-(rc.bottom-rc.top), 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);

	EndDeferWindowPos(dwp);

	if(state==SIZE_RESTORED) {
		SaveWindowPosition(hwnd, g_config.UpdateWindowPos);
	}
}



static void UpdateLists_OnTimer(HWND hwnd, UINT id)
{
	TRACEI("[UpdateLists_OnTimer]  > Entering routine.");
	if(id==TIMER_COUNTDOWN) {
		if(!--g_countdown) {
			if(g_updater==(HWND)-1) EndDialog(hwnd, g_ut.changes);
			else DestroyWindow(hwnd);
			g_updater=NULL;
		}
		else {
			tstring s=boost::str(tformat(LoadString(IDS_CLOSEX))%g_countdown);
			SetDlgItemText(hwnd, IDC_CLOSE, s.c_str());
		}
	}

	TRACEI("[UpdateLists_OnTimer]  < Leaving routine.");

} // End of UpdateLists_OnTimer()



static INT_PTR CALLBACK UpdateLists_DlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_INITDIALOG) ui::BindDialog(hwnd);
	try {
		switch(msg) {
			HANDLE_MSG(hwnd, WM_CLOSE, UpdateLists_OnClose);
			HANDLE_MSG(hwnd, WM_COMMAND, UpdateLists_OnCommand);
			HANDLE_MSG(hwnd, WM_DESTROY, UpdateLists_OnDestroy);
			HANDLE_MSG(hwnd, WM_GETMINMAXINFO, UpdateLists_OnGetMinMaxInfo);
			HANDLE_MSG(hwnd, WM_INITDIALOG, UpdateLists_OnInitDialog);
			HANDLE_MSG(hwnd, WM_SIZE, UpdateLists_OnSize);
			HANDLE_MSG(hwnd, WM_TIMER, UpdateLists_OnTimer);
            case ui::LanguageChanged:
                ui::SetColumns(GetDlgItem(hwnd, IDC_LIST), {LoadString(IDS_DESCRIPTION), LoadString(IDS_TASK), LoadString(IDS_STATUS)});
                return TRUE;
			case WM_UPDATE_DONE:
                UpdateLists_OnDone(hwnd);
                return TRUE;
            case WM_DIALOG_ICON_REFRESH:
				RefreshDialogIcon(hwnd);
				return 1;
			default: return 0;
		}
	}
	catch(exception &ex) {
		UncaughtExceptionBox(hwnd, ex, __FILE__, __LINE__);
		return 0;
	}
	catch(...) {
		UncaughtExceptionBox(hwnd, __FILE__, __LINE__);
		return 0;
	}
}



//================================================================================================
//
//  UpdateLists()
//
//    - Called by UpdateStatus() while updating main window metrics
//    - Called by Log_OnCommand() after opening and then closing List Manager
//    - Called by Log_OnCommand() when user clicks Update button
//    - Called by Log_OnTimer() when automatic-update timer expires
//
//    - Called by Main_OnInitDialog() in mainproc.cpp on timer expiry, after updating lists
//    - Called by Main_OnInitDialog() in mainproc.cpp upon receipt of WM_LOG_HOOK or WM_LOG_RANGES messages
//
/// <summary>
///   Checks for updated program / lists, downloads, and applies list-updates.
/// </summary>
/// <param name="hwnd">
///   Parent's hwnd, if any.
/// </param>
/// <remarks>
///   Callers of this routine are expected to have first acquired the g_lastudpatelock, to ensure
///   that nobody else is attempting to check for updates (or check the timer) while a list-update
///   is already in progress.
/// </remarks>
//
void StopListUpdates()
{
    if (!g_hUpdateListsDlg) return;
    stoppingUpdates = true;
    closeAfterUpdate = true;
    if (g_updatethread) {
        g_ut.Abort();
        g_updatethread->join_dispatch();
        g_updatethread.reset();
    }
    CloseUpdateDialog(g_hUpdateListsDlg);
}

int UpdateLists(HWND parent, bool automatic)
{
	TRACEI("[UpdateLists]  > Entering routine.");

	int ret=0;

	if (!g_config.UpdateLists && !g_config.UpdatePeerBlock)
	{
		TRACEI("[UpdateLists]    neither UpdateLists nor UpdatePeerBlock is enabled, so nothing to update");
	}
	else if(g_updater==NULL)
	{
		automaticUpdate = !parent || automatic;
        if(parent)
		{
			// Either user-initiated, or else "update at startup"
			g_updater=(HWND)-1;
			TRACEI("[UpdateLists]    g_updater null, found parent, creating dialog-box");
			ret=(int)DialogBox(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_UPDATELISTS), parent, UpdateLists_DlgProc);
			TRACEI("[UpdateLists]    dialog box finished running");
		}
		else
		{
			// auto-updating
			TRACEI("[UpdateLists]    g_updater null, no parent, creating dialog-box");
			g_updater=CreateDialog(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_UPDATELISTS), parent, UpdateLists_DlgProc);
		}

		TRACEI("[UpdateLists]    resetting LastUpdate time");
		time(&g_config.LastUpdate);
	}
	else if(parent)
	{
		// restoring update-window?
		TRACEI("[UpdateLists]    g_updater not null, found parent, creating dialog-box");
		ShowWindow(g_updater, SW_SHOW);
		ShowWindow(g_updater, SW_RESTORE);
		SetForegroundWindow(g_updater);
	}
	else
	{
		// update-window stuck in "waiting for user to close" state, while we re-enter update routine?
		TRACEE("[UpdateLists]    g_updater not null, no parent, WTF??!?");
	}

	TRACEI("[UpdateLists]  < Leaving routine.");
	return ret;

} // End of UpdateLists()
