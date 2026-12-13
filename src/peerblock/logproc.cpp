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
#include "rule_browser.h"
#include "history_origins.h"
#include "history_store.h"
#include "safe_output.h"
#include <condition_variable>
#include <thread>
#include <mutex>
#include <list>
#include <deque>
#include <atomic>
#include "resource.h"
using namespace std;
using namespace sqlite3x;

#include "tracelog.h"
extern TraceLog g_tlog;


static const UINT TIMER_TEMPALLOW=2;
static const UINT HistoryCleaned = WM_APP+141, HistoryError = WM_APP+142;
static const UINT TIMER_COMMITLOG=3;
static const UINT ID_LIST_ALLOWFOR15MIN=201;
static const UINT ID_LIST_ALLOWFORONEHOUR=202;
static const UINT ID_LIST_ALLOWPERM=203;
static const UINT ID_LIST_BLOCKFOR15MIN=204;
static const UINT ID_LIST_BLOCKFORONEHOUR=205;
static const UINT ID_LIST_BLOCKPERM=206;
static const UINT ID_LIST_COPYIP=207;

static const int MAX_SIZE_IP = 32;

allowlist_t g_allowlist, g_blocklist;
threaded_sqlite3_connection g_con;
int g_numlogged = 0;	// used to make sure we log at least a few allowed-packets before stopping, so that the user sees some activity
DWORD g_lastblocktime;	// tracks time we last blocked something, for exit warning purposes, in msec resolution
::mutex g_lastblocklock;	// lock to protect g_lastblocktime accesses
::mutex g_lastupdatelock;	// lock to protect against checking g_config.LastUpdate while we're in the process of updating

HWND g_hLogDlg = NULL;

// Status-only rows retain the original 0/1/2 color values.
struct LiveOrigin { LPARAM color; std::shared_ptr<const rules::Trace> trace; unsigned remote; };
static LiveOrigin *Origin(LPARAM value) {
    return static_cast<UINT_PTR>(value) > 2 ? reinterpret_cast<LiveOrigin*>(value) : nullptr;
}
static LPARAM RowColor(LPARAM value) {
    const auto *origin = Origin(value);
    return origin ? origin->color : value;
}
class LogFilterAction {
private:
	struct Action {
		time_t Time;
		std::string Name;
        std::shared_ptr<const rules::Trace> trace;
		unsigned int SourceIp, DestIp, RemoteIp;
		unsigned short SourcePort, DestPort;
		int Protocol;
		bool Blocked;
	};

    struct Pending {
        pbfilter::action packet;
        time_t time;
        DWORD tick;
    };
    typedef std::unique_ptr<void, decltype(&CloseHandle)> handle;
    static const LONG capacity = 128;
    ::mutex pendingLock;
    std::queue<Pending> pending;
    handle stopping, space;
    HANDLE filterStop;
	tstring allowed, blocked;

	HWND hwnd,log;

	bool usedb;

	static tstring format_ipport(const sockaddr &addr) {
		TRACEV("[LogFilterAction] [format_ipport]  > Entering routine.");
		TCHAR buf[256] = {};
		DWORD buflen = 256;

		WSAAddressToString((sockaddr*)&addr, (addr.sa_family == AF_INET) ? sizeof(sockaddr_in) : sizeof(sockaddr_in6), 0, buf, &buflen);

		return buf;
	}

	// should really put this in a utility class instead of copy/paste
	static string format_ipport(unsigned int ip, unsigned short port) {
		const unsigned char *bytes=reinterpret_cast<const unsigned char*>(&ip);

		char buf[24];
		StringCbPrintfA(buf, sizeof(buf), port?"%u.%u.%u.%u:%u":"%u.%u.%u.%u", bytes[3], bytes[2], bytes[1], bytes[0], port);

		return buf;
	}

	static tstring current_time(time_t t) {
		TRACEV("[LogFilterAction] [current_time]  > Entering routine.");
		TCHAR buf[9];

		_tcsftime(buf, 9, _T("%H:%M:%S"), localtime(&t));

		return buf;
	}

	struct Options {
        path folder;
        long long budget = 0;
        unsigned interval = 100;
        bool archive = false;
        int days = 0;
    } options;
    std::list<Action> dbqueue;
    std::deque<Pending> recent;
    size_t recentAllowed = 0;
    std::mutex gate, writer;
    std::condition_variable ready;
    std::thread worker;
    bool closing = false, wakeWriter = false, backoff = false;
    size_t queuedBytes = 0;
    std::atomic<unsigned> lost{0};

public:
    void RefreshLanguage() {
        const auto newAllowed = LoadString(IDS_ALLOWED), newBlocked = LoadString(IDS_BLOCKED);
        HWND list = log;
        for (int row = 0, count = ListView_GetItemCount(list); row < count; ++row) {
            wchar_t previous[64]{};
            ListView_GetItemText(list, row, 5, previous, 64);
            if (previous == allowed || previous == blocked) {
                const auto &action = previous == allowed ? newAllowed : newBlocked;
                ListView_SetItemText(list, row, 5, const_cast<wchar_t*>(action.c_str()));
            }
        }
        allowed = newAllowed;
        blocked = newBlocked;
    }

	LogFilterAction(HWND hwnd, HWND l, bool db=true)
        : stopping(CreateEventW(NULL, TRUE, FALSE, NULL), &CloseHandle)
        , space(CreateSemaphoreW(NULL, capacity, capacity, NULL), &CloseHandle)
        , filterStop(g_filter->stop_event())
        , hwnd(hwnd)
		, log(l)
		, usedb(db)
	{
        if (!stopping || !space) throw win32_error("Create log delivery events");

		TCHAR chBuf[256];
		_stprintf_s(chBuf, _countof(chBuf), _T("[LogFilterAction] [LogFilterAction]    hwnd:[%p] log:[%p] usedb:[%d]"), hwnd, log, usedb);
		g_tlog.LogMessage(chBuf, TRACELOG_LEVEL_VERBOSE);

		allowed=LoadString(IDS_ALLOWED);
		blocked=LoadString(IDS_BLOCKED);
        if (usedb) worker = std::thread(&LogFilterAction::Work, this);

		TRACEV("[LogFilterAction] [LogFilterAction]  < Leaving routine.");
	}

    ~LogFilterAction() { Finish(); }

    bool Finish() {
        if (worker.joinable()) {
            {
                std::lock_guard<std::mutex> lock(gate);
                closing = true;
            }
            ready.notify_one();
            worker.join();
        }
        return dbqueue.empty();
    }

    void operator()(const pbfilter::action &action)
    {
        const time_t arrival = time(NULL);
        const DWORD tick = GetTickCount();
        HANDLE events[] = {stopping.get(), filterStop, space.get()};
        const DWORD rc = WaitForMultipleObjects(3, events, FALSE, 0);
        if (rc != WAIT_OBJECT_0 + 2) {
            if (rc == WAIT_TIMEOUT) ++lost;
            return;
        }
        ::mutex::scoped_lock guard(pendingLock);
        const bool wake = pending.empty();
        try { pending.push(Pending{action, arrival, tick}); }
        catch (const std::bad_alloc &) {
            ++lost;
            ReleaseSemaphore(space.get(), 1, NULL);
            return;
        }
        if (wake) PostMessageW(hwnd, WM_LOG_DELIVER, 0, 0);
    }

    void StopDelivery() { SetEvent(stopping.get()); }

    void Drain()
    {
        std::queue<Pending> batch;
        {
            ::mutex::scoped_lock guard(pendingLock);
            pending.swap(batch);
        }
        if (!batch.empty()) ReleaseSemaphore(space.get(), static_cast<LONG>(batch.size()), NULL);
        while (!batch.empty()) {
            const Pending &item = batch.front();
            Record(item.packet, item.time, item.tick);
            batch.pop();
        }
    }

    void Record(const pbfilter::action &action, time_t arrival, DWORD tick)
	{
		TRACEV("[LogFilterAction] [operator()]  > Entering routine.");
		unsigned int sourceip, destip;
		unsigned int destport;

		if(action.src.addr.sa_family == AF_INET) {
			TRACEV("[LogFilterAction] [operator()]    src AF_INET");
			sourceip = htonl(action.src.addr4.sin_addr.s_addr);
		}
		else {
			TRACEV("[LogFilterAction] [operator()]    src NOT AF_INET");
			sourceip = 0;
		}

		if(action.dest.addr.sa_family == AF_INET) {
			TRACEV("[LogFilterAction] [operator()]    dest AF_INET");
			destip = htonl(action.dest.addr4.sin_addr.s_addr);
			destport = htons(action.dest.addr4.sin_port);
		}
		else {
			TRACEV("[LogFilterAction] [operator()]    dest NOT AF_INET");
			destip = 0;
			destport = htons(action.dest.addr6.sin6_port);
		}

		if((action.type == pbfilter::action::blocked || g_config.LogAllowed || g_config.ShowAllowed || g_numlogged < 10) && (sourceip!=INADDR_LOOPBACK || destip!=INADDR_LOOPBACK))
		{
			TRACEV("[LogFilterAction] [operator()]    allowed, not loopbacks");
			if (action.type == pbfilter::action::blocked) {
                ::mutex::scoped_lock guard(g_lastblocklock);
                g_lastblocktime = tick;
            }

            if(action.type == pbfilter::action::blocked && g_config.BlinkOnBlock!=Never && (g_config.BlinkOnBlock==OnBlock || ((destport==80 || destport==443) && action.protocol==IPPROTO_TCP)))
			{
				TRACEV("[LogFilterAction] [operator()]    start blinking");
				g_blinkstart=tick;
			}

			if (g_config.LogSize && (g_config.ShowAllowed || action.type == pbfilter::action::blocked || g_numlogged + recentAllowed < 9)) {
                if (IsWindowVisible(log)) {
                    ShowRecent();
                    Display(action, arrival, destport);
                } else {
                    while (recent.size() >= g_config.LogSize) {
                        if (recent.front().packet.type != pbfilter::action::blocked) --recentAllowed;
                        recent.pop_front();
                    }
                    if (action.type != pbfilter::action::blocked) ++recentAllowed;
                    recent.push_back(Pending{action, arrival, tick});
                }
            }

            if(usedb && action.src.addr.sa_family == AF_INET && action.dest.addr.sa_family == AF_INET)
			{
				TRACEV("[LogFilterAction] [operator()]    using db, src and dest not af_inet");
				if((action.type != pbfilter::action::blocked && g_config.LogAllowed) || (action.type == pbfilter::action::blocked && g_config.LogBlocked))
				{
					TRACEV("[LogFilterAction] [operator()]    logging to dbqueue");
					LogFilterAction::Action a;
					a.Time = arrival;
					a.Name=TSTRING_UTF8(action.label);
                    a.trace=action.trace;
                    a.RemoteIp=action.remoteIp;
					a.SourceIp=htonl(action.src.addr4.sin_addr.s_addr);
					a.SourcePort=htons(action.src.addr4.sin_port);
					a.DestIp=htonl(action.dest.addr4.sin_addr.s_addr);
					a.DestPort=htons(action.dest.addr4.sin_port);
					a.Protocol=action.protocol;
					a.Blocked=action.type == pbfilter::action::blocked;

					std::lock_guard<std::mutex> guard(gate);
                    const auto bytes = sizeof(a) + a.Name.size();
                    if (dbqueue.size() >= 16384 || queuedBytes + bytes > 32 * 1024 * 1024) {
                        ++lost;
                    } else {
                        dbqueue.push_back(std::move(a));
                        queuedBytes += bytes;
                        if (!backoff && dbqueue.size() >= 256) {
                            wakeWriter = true;
                            ready.notify_one();
                        }
                    }
				}
			}
		}
		TRACEV("[LogFilterAction] [operator()]  < Leaving routine.");

	} // End of operator()


    void ShowRecent() {
        if (recent.empty()) return;
        recentAllowed = 0;
        SendMessage(log, WM_SETREDRAW, FALSE, 0);
        while (!recent.empty()) {
            auto &p = recent.front();
            Display(p.packet, p.time, ntohs(p.packet.dest.addr4.sin_port));
            recent.pop_front();
        }
        SendMessage(log, WM_SETREDRAW, TRUE, 0);
        InvalidateRect(log, nullptr, FALSE);
    }

    void NotifyLoss() {
        const auto count = lost.exchange(0);
        if (count) PostMessage(hwnd, HistoryError, count, 0);
    }

private:
    void Display(const pbfilter::action &action, time_t arrival, unsigned destport) {
        int count=ListView_GetItemCount(log);

        while(g_config.LogSize && count-- >= (int)g_config.LogSize) ListView_DeleteItem(log, g_config.LogSize-1);

        if(g_config.LogSize>0) {
            TRACEV("[LogFilterAction] [operator()]    logsize > 0");
            const tstring name=(action.label!=_T("n/a"))?action.label:_T("");
            const tstring source=format_ipport(action.src.addr);
            const tstring dest=format_ipport(action.dest.addr);
            const tstring time=current_time(arrival);
            const tstring &actionstr=(action.type == pbfilter::action::blocked) ? blocked : allowed;

            LVITEM lvi={0};
            lvi.mask=LVIF_TEXT|LVIF_PARAM;

            lvi.iSubItem=0;
            lvi.pszText=(LPTSTR)time.c_str();

            if(action.type == pbfilter::action::blocked)
            {
                TRACEV("[LogFilterAction] [operator()]    logging blocked packet");

                if(action.protocol==IPPROTO_TCP && (destport==80 || destport==443))
                {
                    lvi.lParam=(LPARAM)2;   // HTTP block
                }
                else
                {
                    // non-HTTP block
                    lvi.lParam=(LPARAM)1;


                }
            }
            else
            {
                TRACEV("[LogFilterAction] [operator()]    logging allowed packet");
                if (g_numlogged < 20) ++g_numlogged;
                lvi.lParam=(LPARAM)0;
            }

            std::unique_ptr<LiveOrigin> origin;
            if (action.hasRemote) {
                origin.reset(new LiveOrigin{lvi.lParam, action.trace, action.remoteIp});
                lvi.lParam = reinterpret_cast<LPARAM>(origin.get());
            }
            if (ListView_InsertItem(log, &lvi) != -1) origin.release();

            lvi.mask=LVIF_TEXT;
            lvi.iSubItem=1;
            lvi.pszText=(LPTSTR)name.c_str();
            ListView_SetItem(log, &lvi);

            lvi.iSubItem=2;
            lvi.pszText=(LPTSTR)source.c_str();
            ListView_SetItem(log, &lvi);

            lvi.iSubItem=3;
            lvi.pszText=(LPTSTR)dest.c_str();
            ListView_SetItem(log, &lvi);

            lvi.iSubItem=4;
            switch(action.protocol) {
                case IPPROTO_ICMP: lvi.pszText=_T("ICMP"); break;
                case IPPROTO_IGMP: lvi.pszText=_T("IGMP"); break;
                case IPPROTO_GGP: lvi.pszText=_T("Gateway^2"); break;
                case IPPROTO_TCP: lvi.pszText=_T("TCP"); break;
                case IPPROTO_PUP: lvi.pszText=_T("PUP"); break;
                case IPPROTO_UDP: lvi.pszText=_T("UDP"); break;
                case IPPROTO_IDP: lvi.pszText=_T("XNS IDP"); break;
                case IPPROTO_ND: lvi.pszText=_T("NetDisk"); break;
                default: lvi.pszText=const_cast<TCHAR*>(ui::Text(L"Unknown")); break;
            }
            ListView_SetItem(log, &lvi);

            lvi.iSubItem=5;
            lvi.pszText=(LPTSTR)actionstr.c_str();
            ListView_SetItem(log, &lvi);

            // We should log at least a few Allowed messages even if ShowAllowed is false, so that the user
            // sees at least some activity and doesn't think that we're broken.
            if (g_numlogged == 9 && !g_config.ShowAllowed && action.type != pbfilter::action::blocked)
            {
                TRACEI("[LogFilterAction] [operator()]    Stopping default Allowed Packet logging");
                ++g_numlogged;

                LVITEM lvi2={0};
                lvi2.lParam=(LPARAM)1;
                lvi2.mask=LVIF_TEXT|LVIF_PARAM;
                lvi2.iSubItem=0;
                lvi2.pszText=(LPTSTR)time.c_str();
                ListView_InsertItem(log, &lvi2);

                lvi2.mask=LVIF_TEXT;
                lvi2.iSubItem=1;
                lvi2.pszText=const_cast<TCHAR*>(ui::Text(L"Stopped displaying allowed packets, for performance reasons.  Re-enable by selecting 'Show allowed connections' option to override."));
                ListView_SetItem(log, &lvi2);
            }
        }
    }

    static void WriteBatch(const std::list<Action> &batch) {
        sqlite3_lock lock(g_con);
        history::Transaction tx(g_con.native_handle());
        std::shared_ptr<const rules::Trace> last;
        std::wstring details;
        sqlite3_command cmd_getnameid(g_con, "select id from t_names where name=?;");
        sqlite3_command cmd_setnameid(g_con, "insert into t_names(name) values(?);");
        sqlite3_command addOrigins(g_con, history::AddOrigin);
        sqlite3_command cmd_history(g_con, history::AddEvent);
        for (const auto &a : batch) {
            cmd_getnameid.bind(1, a.Name);
            sqlite3_reader reader=cmd_getnameid.executereader();

            long long nameid;

            if(reader.read()) {
                nameid=reader.getint64(0);
                reader.close();
            }
            else {
                reader.close();

                cmd_setnameid.bind(1, a.Name);
                cmd_setnameid.executenonquery();

                nameid=g_con.insertid();
            }

            cmd_history.bind(1, static_cast<long long>(a.Time));
            cmd_history.bind(2, nameid);
            cmd_history.bind(3, (int)a.SourceIp);
            cmd_history.bind(4, (int)a.SourcePort);
            cmd_history.bind(5, (int)a.DestIp);
            cmd_history.bind(6, (int)a.DestPort);
            cmd_history.bind(7, a.Protocol);
            cmd_history.bind(8, a.Blocked?1:0);
            if (a.trace) {
                if (last != a.trace) {
                    details = rules::EncodeHits(*a.trace);
                    last = a.trace;
                }
                addOrigins.bind(1, details);
                addOrigins.executenonquery();
                cmd_history.bind(9, details);
            } else cmd_history.bind(9);
            cmd_history.bind(10, static_cast<long long>(a.RemoteIp));
            cmd_history.executenonquery();
        }
        tx.commit();
    }

    static void CopyDiagnosticLog(path folder) {
        const auto original = path::base_dir() / L"peerblock.log";
        if (!path::exists(original)) return;
        if (!folder.has_root()) folder = path::base_dir() / folder;
        if (!path::exists(folder)) path::create_directory(folder);
        SYSTEMTIME now{};
        GetLocalTime(&now);
        wchar_t file[64];
        swprintf_s(file, L"peerblock.%04u-%02u-%02u.log", now.wYear, now.wMonth, now.wDay);
        SafeOutput out((folder/file).file_str());
        if (!CopyFileW(original.c_str(), out.name().c_str(), TRUE)) throw win32_error("CopyFileW");
        out.commit();
    }

    static const char *Protocol(long long number) {
        switch (number) {
        case IPPROTO_ICMP: return "ICMP";
        case IPPROTO_IGMP: return "IGMP";
        case IPPROTO_GGP: return "Gateway^2";
        case IPPROTO_TCP: return "TCP";
        case IPPROTO_PUP: return "PUP";
        case IPPROTO_UDP: return "UDP";
        case IPPROTO_IDP: return "XNS IDP";
        case IPPROTO_ND: return "NetDisk";
        default: return "Unknown";
        }
    }

    static long long Archive(path folder, const string &batch, history::Query &rows) {
        if (!folder.has_root()) folder = path::base_dir() / folder;
        if (!path::exists(folder)) path::create_directory(folder);
        std::unique_ptr<SafeOutput> file;
        ofstream stream;
        stream.exceptions(ios::badbit | ios::failbit);
        string date;
        long long written = 0;
        while (rows.read()) {
            const auto day = rows.text(0);
            if (day != date) {
                if (file) { stream.close(); file->commit(); }
                date = day;
                const string name = day + "-" + batch + ".log";
                file.reset(new SafeOutput((folder / UTF8_TSTRING(name)).file_str()));
                stream.open(file->name().c_str(), ios::binary);
            }
            stream << rows.text(1) << "; " << rows.text(2) << "; "
                   << format_ipport(static_cast<unsigned>(rows.number(3)), static_cast<unsigned short>(rows.number(4))) << "; "
                   << format_ipport(static_cast<unsigned>(rows.number(5)), static_cast<unsigned short>(rows.number(6))) << "; "
                   << Protocol(rows.number(7)) << "; " << (rows.number(8) ? "Blocked" : "Allowed") << "\r\n";
            ++written;
        }
        if (file) { stream.close(); file->commit(); }
        return written;
    }

    void Work() {
        unsigned inserted = 0;
        for (;;) {
            {
                std::unique_lock<std::mutex> guard(gate);
                ready.wait(guard, [&] { return wakeWriter || closing; });
            }
            std::lock_guard<std::mutex> serialize(writer);
            Options opt;
            bool finish;
            std::list<Action> batch;
            {
                std::lock_guard<std::mutex> guard(gate);
                finish = closing;
                opt = options;
                options.days = 0;
                wakeWriter = false;
                batch.splice(batch.end(), dbqueue);
                queuedBytes = 0;
            }
            try {
                if (!batch.empty()) {
                    WriteBatch(batch);
                    inserted += static_cast<unsigned>(batch.size());
                    batch.clear();
                }
                if (opt.days || (opt.budget && inserted >= opt.interval)) {
                    if (opt.days && opt.archive) CopyDiagnosticLog(opt.folder);
                    sqlite3_lock lock(g_con);
                    auto *db = g_con.native_handle();
                    bool changed = history::Cleanup(db, opt.days, opt.budget, opt.archive,
                        [&](const string &id, history::Query &rows) { return Archive(opt.folder, id, rows); });
                    inserted = 0;
                    if (opt.days) PostMessage(hwnd, HistoryCleaned, 0, 0);
                    ULARGE_INTEGER free{};
                    if (changed && GetDiskFreeSpaceExW(path::base_dir().file_str().c_str(), &free, nullptr, nullptr))
                        history::Compact(db, free.QuadPart);
                }
                std::lock_guard<std::mutex> guard(gate);
                backoff = false;
            } catch (...) {
                std::lock_guard<std::mutex> guard(gate);
                for (auto &a : batch) queuedBytes += sizeof(a) + a.Name.size();
                dbqueue.splice(dbqueue.begin(), batch);
                if (!backoff) PostMessage(hwnd, HistoryError, 0, 0);
                backoff = true;
                wakeWriter = false;
            }
            if (finish) break;
        }
    }

public:
    void Commit(bool cleanup = false) {
        if (!usedb) return;
        std::lock_guard<std::mutex> guard(gate);
        options.folder = g_config.ArchivePath;
        options.archive = g_config.CleanupType == ArchiveDelete;
        options.budget = g_config.CleanupType == None ? 0 : g_config.MaxHistorySize;
        options.interval = (std::max)(1u, g_config.HistoryCheckInterval);
        if (cleanup) options.days = g_config.CleanupInterval;
        wakeWriter = true;
        ready.notify_one();
    }

    void Clear() {
        if (!usedb) throw std::runtime_error("History database unavailable");
        Drain();
        std::lock_guard<std::mutex> serialize(writer);
        sqlite3_lock lock(g_con);
        history::Clear(g_con.native_handle());
        std::lock_guard<std::mutex> guard(gate);
        dbqueue.clear();
        queuedBytes = 0;
        options.days = 0;
    }
};

static boost::shared_ptr<LogFilterAction> g_log;
void ScheduleHistoryCleanup() {
    if (g_log && g_config.CleanupType != None && g_config.CleanupInterval &&
        time(nullptr) - g_config.LastArchived >= 86400LL * g_config.CleanupInterval) g_log->Commit(true);
}
void ClearSavedHistory() {
    if (!g_log) throw std::runtime_error("History database unavailable");
    g_log->Clear();
}


UINT CreateListViewPopUpMenu(HWND hwnd, NMHDR *nmh, NMITEMACTIVATE *nmia, LVITEM &lvi);



//================================================================================================
//
//  UpdateStatus()
//
//    - Called by Log_OnCommand() after user clicks Update button and lists get updated
//    - Called by Log_OnInitDialog() near the end of setting everything up
//    - Called by Log_OnTimer() on timer expiry, after updating lists
//    - Called by Log_DlgProc() upon receipt of WM_LOG_HOOK or WM_LOG_RANGES messages
//
/// <summary>
///   Updates the main PeerBlock window's "metrics", with number blocks, time of last update, etc.
/// </summary>
/// <param name="hwnd">
///   Parent's hwnd, if any.
/// </param>
//
static void UpdateStatus(HWND hwnd)
{
	TRACEV("[LogProc] [UpdateStatus]  > Entering routine.");
	tstring enable, http, blocking, httpstatus, update, lastupdate;

	enable=LoadString(g_config.Block?IDS_DISABLE:IDS_ENABLE);
	http=LoadString(g_config.PortSet.IsHttpBlocked()?IDS_ALLOWHTTP:IDS_BLOCKHTTP);

	if(g_config.Block)
	{
		// Use locale-specific number grouping
		std::ostringstream numblocked;
		numblocked.imbue(std::locale(""));
		numblocked << g_filter->blockcount();
		blocking=boost::str(tformat(LoadString(IDS_PBACTIVE)) % numblocked.str().c_str());
	}
	else
	{
		blocking=LoadString(IDS_PBDISABLED);
	}

	httpstatus=boost::str(tformat(LoadString(IDS_HTTPIS)) % LoadString(g_config.PortSet.IsHttpBlocked()?IDS_BLOCKED:IDS_ALLOWED));

	{
		unsigned int lists=(unsigned int)(g_config.StaticLists.size()+g_config.DynamicLists.size());
		unsigned int uptodate=0, failed=0, disabled=0;
        for (const auto &item : g_config.StaticLists) {
            if (!item.Enabled) ++disabled;
            else if (!path::exists(item.File.has_root() ? item.File : path::base_dir()/item.File)) ++failed;
            else ++uptodate;
        }
        for (const auto &item : g_config.DynamicLists) {
            if (!item.Enabled) ++disabled;
            else if (item.FailedUpdate || !path::exists(item.File())) ++failed;
            else if (item.LastUpdate && time(nullptr)-item.LastUpdate < 604800) ++uptodate;
        }
        update=boost::str(tformat(LoadString(IDS_UPDATESTATUS)) % lists % uptodate % failed % disabled);
		TRACEV("[LogProc] [UpdateStatus]    done generating list metrics");
	}

	if(g_config.LastUpdate)
	{
		TRACEV("[LogProc] [UpdateStatus]    g_config.LastUpdate: [true]");
		::mutex::scoped_lock lock(g_lastupdatelock);
		time_t dur=time(NULL)-g_config.LastUpdate;

		if(dur<604800)
		{
			TRACEV("[LogProc] [UpdateStatus]    dur < 604800");
			TCHAR buf[64];
			_tcsftime(buf, 64, _T("%#x"), localtime(&g_config.LastUpdate));

			lastupdate=boost::str(tformat(LoadString(IDS_LISTSUPTODATE))%buf);
		}
		else {
			TRACEV("[LogProc] [UpdateStatus]    didn't update lists");
			lastupdate=boost::str(tformat(LoadString(IDS_LISTSNOTUPTODATE))%(dur/86400));
		}
	}
	else {
		TRACEI("[LogProc] [UpdateStatus]    g_config.LastUpdate: [false]");
		lastupdate=LoadString(IDS_LISTSNOTUPDATED);
	}

	SetWindowText(GetDlgItem(hwnd, IDC_ENABLE), enable.c_str());
	SetWindowText(GetDlgItem(hwnd, IDC_HTTP), http.c_str());
	SetWindowText(GetDlgItem(hwnd, IDC_ENABLED_STATUS), blocking.c_str());
	SetWindowText(GetDlgItem(hwnd, IDC_HTTP_STATUS), httpstatus.c_str());
	SetWindowText(GetDlgItem(hwnd, IDC_UPDATE_STATUS), update.c_str());
	SetWindowText(GetDlgItem(hwnd, IDC_LAST_UPDATE), lastupdate.c_str());

	TRACEV("[LogProc] [UpdateStatus]  < Leaving routine.");

} // End of UpdateStatus()



// Updates the lists/PeerBlock.
// @hwnd - handle of log dialog
static void CheckForUpdates(HWND hwnd)
{
	TRACEI("[LogProc] [CheckForUpdates]    Checking for updates");
	{
		::mutex::scoped_lock lock(g_lastupdatelock);
		UpdateLists(hwnd);
	}

	if(g_filter.get()) {
		LoadLists(hwnd, false, true);
        g_config.Save();
		UpdateStatus(hwnd);
	}
} // End of CheckForUpdates()



static void Log_OnCommand(HWND hwnd, int id, HWND hwndCtl, UINT codeNotify)
{
	switch(id) {

		case IDC_LISTS:
		{
			TRACEI("[LogProc] [Log_OnCommand]    user clicked List Manager button");
			auto oldStatic = g_config.StaticLists;
            auto oldDynamic = g_config.DynamicLists;
            const auto ret = DialogBox(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_LISTS), hwnd, Lists_DlgProc);
            if (ret < 0 || !g_filter) break;
            try {
                if (ret & LISTS_NEEDUPDATE) UpdateLists(hwnd);
                if ((ret & (LISTS_NEEDUPDATE | LISTS_NEEDRELOAD)) || !ActiveRules()) LoadLists(hwnd, true, true);
            } catch (const std::exception &ex) {
                g_config.StaticLists.swap(oldStatic);
                g_config.DynamicLists.swap(oldDynamic);
                UpdateStatus(hwnd);
                ExceptionBox(hwnd, ex, __FILE__, __LINE__);
                break;
            }
            g_config.Save();
            if (ret & LISTS_BROWSE) ShowRuleBrowser(hwnd);
        } break;

		case IDC_UPDATE:
		{
			TRACEI("[LogProc] [Log_OnCommand]    user clicked Update button");
			CheckForUpdates(hwnd);
		} break;

		case IDC_HISTORY:
			TRACEI("[LogProc] [Log_OnCommand]    user clicked View History button");
			DialogBox(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_HISTORY), hwnd, History_DlgProc);
			break;

		case IDC_CLEAR:
			TRACEI("[LogProc] [Log_OnCommand]    user clicked Clear Log button");
			ListView_DeleteAllItems(GetDlgItem(hwnd, IDC_LIST));
			break;

		case IDC_ENABLE:
			TRACEI("[LogProc] [Log_OnCommand]    user clicked Enable/Disable button");
			SetBlock(!g_config.Block);
			break;

		case IDC_HTTP:
			TRACEI("[LogProc] [Log_OnCommand]    Block/Enable HTTP button");
			SetBlockHttp(!g_config.PortSet.IsHttpBlocked());
			break;
	}
}



static void Log_OnDestroy(HWND hwnd)
{
	TRACEI("[LogProc] [Log_OnDestroy]  > Entering routine.");

	HWND list=GetDlgItem(hwnd, IDC_LIST);

	SaveListColumns(list, g_config.LogColumns);

	TRACEI("[LogProc] [Log_OnDestroy]    saving config");
	TRACEI("[LogProc] [Log_OnDestroy]    setting filter action-function to nothing");
	if (g_log) g_log->StopDelivery();
	if (g_filter) g_filter->setactionfunc();
	if (g_log) g_log->Drain();
    if (g_log && !g_log->Finish())
        MessageBox(hwnd, ui::Text(L"Could not save all pending history before exit."), L"PeerBlock", MB_ICONWARNING);
    ListView_DeleteAllItems(list);
	TRACEI("[LogProc] [Log_OnInitDialog]    setting g_log to empty LogFilterAction");
	g_log=boost::shared_ptr<LogFilterAction>();
	
	g_hLogDlg = NULL;
    g_config.Save();

	TRACEI("[LogProc] [Log_OnDestroy]  < Leaving routine.");

} // End of Log_OnDestroy()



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



static BOOL Log_OnInitDialog(HWND hwnd, HWND hwndFocus, LPARAM lParam)
{
	TRACEV("[LogProc] [Log_OnInitDialog]  > Entering routine.");

	g_hLogDlg = hwnd;

	HWND list=GetDlgItem(hwnd, IDC_LIST);
	ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT|LVS_EX_LABELTIP);

	InsertColumn(list, 0, g_config.LogColumns[0], IDS_TIME);
	InsertColumn(list, 1, g_config.LogColumns[1], IDS_RANGE);
	InsertColumn(list, 2, g_config.LogColumns[2], IDS_SOURCE);
	InsertColumn(list, 3, g_config.LogColumns[3], IDS_DESTINATION);
	InsertColumn(list, 4, g_config.LogColumns[4], IDS_PROTOCOL);
	InsertColumn(list, 5, g_config.LogColumns[5], IDS_ACTION);

	{
		try {
			g_con.open((path::base_dir()/_T("history.db")).c_str());
			g_con.setbusytimeout(5000);
			g_con.setextendedresultcodes(1);
			g_con.executenonquery("pragma page_size=4096;");
			g_con.executenonquery("pragma locking_mode = EXCLUSIVE;");

			{
				TRACEV("[LogProc] [Log_OnInitDialog]    acquiring sqlite3 lock");
				sqlite3_lock lock(g_con, true);
				TRACEV("[LogProc] [Log_OnInitDialog]    acquired sqlite3 lock");

				if(g_con.executeint("select count(*) from sqlite_master where name='t_names';")==0)
					g_con.executenonquery("create table t_names(id integer primary key, name text unique);");

				if(g_con.executeint("select count(*) from sqlite_master where name='t_history';")==0)
					g_con.executenonquery("create table t_history(time real, nameid integer, source integer, sourceport integer, destination integer, destport integer, protocol integer, action integer);");

				history::EnsureOrigins(g_con);

				if(g_con.executeint("select count(*) from sqlite_master where name='i_time';")==0)
					g_con.executenonquery("create index i_time on t_history(time);");

				if(g_con.executeint("select count(*) from sqlite_master where name='i_actiontime';")==0)
					g_con.executenonquery("create index i_actiontime on t_history(action,time);");

				TRACEV("[LogProc] [Log_OnInitDialog]    committing sqlite3 lock");
				lock.commit();
				TRACEV("[LogProc] [Log_OnInitDialog]    committed sqlite3 lock");
			}
			TRACEV("[LogProc] [Log_OnInitDialog]    setting g_log to new LogFilterAction");
			g_log=boost::shared_ptr<LogFilterAction>(new LogFilterAction(hwnd, list));
			SetTimer(hwnd, TIMER_COMMITLOG, 15000, NULL);
		}
		catch(database_error&) {
			TRACEE("[LogProc] [Log_OnInitDialog]    ERROR:  Caught database_error");
			MessageBox(hwnd, IDS_HISTORYOPEN, IDS_HISTORYERR, MB_ICONERROR|MB_OK);
			EnableWindow(GetDlgItem(hwnd, IDC_HISTORY), FALSE);
			g_log=boost::shared_ptr<LogFilterAction>(new LogFilterAction(hwnd, list, false));
		}
	}

	g_filter->setactionfunc(std::ref(*g_log));

	TRACEI("[LogProc] [Log_OnInitDialog]    updating status");
	UpdateStatus(hwnd);

	SetTimer(hwnd, TIMER_UPDATE, 30000, NULL);
	SetTimer(hwnd, TIMER_TEMPALLOW, 30000, NULL);

	TRACEV("[LogProc] [Log_OnInitDialog]  < Leaving routine.");
	return TRUE;

} // End of Log_OnInitDialog()



static INT_PTR Log_OnNotify(HWND hwnd, int idCtrl, NMHDR *nmh)
{
	TRACED("[LogProc] [Log_OnNotify]  > Entering routine.");
	if (nmh->code == LVN_DELETEITEM && nmh->idFrom == IDC_LIST) {
        delete Origin(reinterpret_cast<NMLISTVIEW*>(nmh)->lParam);
        return FALSE;
    }
    if(nmh->code==NM_CUSTOMDRAW && nmh->idFrom==IDC_LIST && g_config.ColorCode)
	{
		TRACED("[LogProc] [Log_OnNotify]    custom draw list colorcode");
		NMLVCUSTOMDRAW *cd=(NMLVCUSTOMDRAW*)nmh;
		switch(cd->nmcd.dwDrawStage) {
			case CDDS_PREPAINT:
				SetWindowLongPtr(hwnd, DWLP_MSGRESULT, CDRF_NOTIFYITEMDRAW);
				break;
			case CDDS_ITEMPREPAINT: {
				Color c;

				switch(static_cast<int>(RowColor(cd->nmcd.lItemlParam))) {
					case 0:
						c=g_config.AllowedColor;
						break;
					case 1:
						c=g_config.BlockedColor;
						break;
					case 2:
						c=g_config.HttpColor;
						break;
					default: __assume(0);
				}

				cd->clrText=c.Text;
				cd->clrTextBk=c.Background;
				SetWindowLongPtr(hwnd, DWLP_MSGRESULT, CDRF_NEWFONT);
			} break;
			default:
				SetWindowLongPtr(hwnd, DWLP_MSGRESULT, CDRF_DODEFAULT);
		}
		TRACED("[LogProc] [Log_OnNotify]  < Leaving routine (TRUE).");
		return TRUE;
	}
	else if(nmh->code==NM_RCLICK && nmh->idFrom==IDC_LIST)
	{
		TRACED("[LogProc] [Log_OnNotify]    right-click on list");
		NMITEMACTIVATE *nmia=(NMITEMACTIVATE*)nmh;

		if(nmia->iItem!=-1) {
			LVITEM lvi={0};
			lvi.mask=LVIF_PARAM;
			lvi.iItem=nmia->iItem;
			ListView_GetItem(nmh->hwndFrom, &lvi);

			UINT ret = CreateListViewPopUpMenu(hwnd, nmh, nmia, lvi);
			if(ret != 0)
			{
				tstring sClipBoardData;
				int nListItemsProcessedCounter = 0;
                p2p::list permanent;

				int nListViewItemPosition = ListView_GetNextItem(nmh->hwndFrom, -1, LVNI_SELECTED);
				while(nListViewItemPosition != -1)
				{
					TCHAR name[256];
                    LVITEM selected{};
                    selected.mask = LVIF_PARAM;
                    selected.iItem = nListViewItemPosition;
                    if (!ListView_GetItem(nmh->hwndFrom, &selected) || !Origin(selected.lParam)) return TRUE;
                    const auto allowip = Origin(selected.lParam)->remote;
                    const auto text = rules::FormatIP(allowip);
                    ListView_GetItemText(nmh->hwndFrom, nListViewItemPosition, 1, name, 256);

					wstring name_wchar=TSTRING_WCHAR(name);
					p2p::range r(name_wchar, allowip, allowip);

					++nListItemsProcessedCounter;

					switch(ret) {
						case ID_LIST_ALLOWFOR15MIN:
							g_tempallow.insert(r);
							g_allowlist.push_back(make_pair(time(NULL)+900, r));
							break;
						case ID_LIST_ALLOWFORONEHOUR:
							g_tempallow.insert(r);
							g_allowlist.push_back(make_pair(time(NULL)+3600, r));
							break;
						case ID_LIST_ALLOWPERM: permanent.insert(r); break;
						case ID_LIST_BLOCKFOR15MIN:
							g_tempblock.insert(r);
							g_blocklist.push_back(make_pair(time(NULL)+900, r));
							break;
						case ID_LIST_BLOCKFORONEHOUR:
							g_tempblock.insert(r);
							g_blocklist.push_back(make_pair(time(NULL)+3600, r));
							break;
						case ID_LIST_BLOCKPERM: permanent.insert(r); break;
						case ID_LIST_COPYIP:
							if(OpenClipboard(hwnd)) {

								tstring sTempClipboardData(text);
								sTempClipboardData += _T("\r\n");

								if(nListItemsProcessedCounter < (int)ListView_GetSelectedCount(nmh->hwndFrom))
								{
									sClipBoardData += sTempClipboardData;
								}
								else
								{
									sClipBoardData += sTempClipboardData;

									size_t len = sClipBoardData.size()*sizeof(TCHAR);

									HGLOBAL buf=GlobalAlloc(GMEM_MOVEABLE, len);

									CopyMemory(GlobalLock(buf), sClipBoardData.c_str(), len);
									GlobalUnlock(buf);

									EmptyClipboard();

									SetClipboardData(CF_UNICODETEXT, buf);
								}

								CloseClipboard();
							}
							break;
					} // End Switch

					// Obtain next selected item in list
					nListViewItemPosition = ListView_GetNextItem(nmh->hwndFrom, nListViewItemPosition, LVNI_SELECTED);

				} // End While
                if (permanent.size()) AddPermanent(permanent, ret == ID_LIST_ALLOWPERM);
			} // End If which checks if a menu item was selected

			// Optimize refreshing of list (only do it once at the end)
			if(ret != 0 && ret != ID_LIST_COPYIP)
				LoadLists(hwnd);
		}
	}
	else
	{
		TRACED("[LogProc] [Log_OnNotify]    doing nothing");
	}

	TRACED("[LogProc] [Log_OnNotify]  < Leaving routine (0).");

	return 0;
}



static void Log_OnSize(HWND hwnd, UINT state, int cx, int cy)
{
	TRACEV("[LogProc] [Log_OnSize]    Entering routine.");
	HWND enable=GetDlgItem(hwnd, IDC_ENABLE);
	HWND lists=GetDlgItem(hwnd, IDC_LISTS);
	HWND update=GetDlgItem(hwnd, IDC_UPDATE);
	HWND http=GetDlgItem(hwnd, IDC_HTTP);
	HWND history=GetDlgItem(hwnd, IDC_HISTORY);
	HWND clear=GetDlgItem(hwnd, IDC_CLEAR);
	HWND enabledstatus=GetDlgItem(hwnd, IDC_ENABLED_STATUS);
	HWND httpstatus=GetDlgItem(hwnd, IDC_HTTP_STATUS);
	HWND updatestatus=GetDlgItem(hwnd, IDC_UPDATE_STATUS);
	HWND lastupdate=GetDlgItem(hwnd, IDC_LAST_UPDATE);
	HWND log=GetDlgItem(hwnd, IDC_LIST);

	RECT rc;
	GetWindowRect(enable, &rc);

	int midwidth=cx-20-(rc.right-rc.left)*2;
	int halfwidth=(midwidth-5)/2;

	HDWP dwp=BeginDeferWindowPos(11);

	DeferWindowPos(dwp, enable, NULL, 5, 5, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, lists, NULL, 5, 10+(rc.bottom-rc.top), 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, update, NULL, 5, 15+(rc.bottom-rc.top)*2, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);

	DeferWindowPos(dwp, http, NULL, cx-5-(rc.right-rc.left), 5, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, history, NULL, cx-5-(rc.right-rc.left), 10+(rc.bottom-rc.top), 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);
	DeferWindowPos(dwp, clear, NULL, cx-5-(rc.right-rc.left), 15+(rc.bottom-rc.top)*2, 0, 0, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER|SWP_NOSIZE);

	DeferWindowPos(dwp, enabledstatus, NULL, 10+(rc.right-rc.left), 5, halfwidth, (rc.bottom-rc.top), SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER);
	DeferWindowPos(dwp, httpstatus, NULL, 15+(rc.right-rc.left)+halfwidth, 5, halfwidth, (rc.bottom-rc.top), SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER);
	DeferWindowPos(dwp, updatestatus, NULL, 10+(rc.right-rc.left), 10+(rc.bottom-rc.top), midwidth, (rc.bottom-rc.top), SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER);
	DeferWindowPos(dwp, lastupdate, NULL, 10+(rc.right-rc.left), 15+(rc.bottom-rc.top)*2, midwidth, (rc.bottom-rc.top), SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER);

	DeferWindowPos(dwp, log, NULL, 5, 20+(rc.bottom-rc.top)*3, cx-10, cy-25-(rc.bottom-rc.top)*3, SWP_NOACTIVATE|SWP_NOZORDER|SWP_NOOWNERZORDER);

	EndDeferWindowPos(dwp);
}

static bool ExpireTimedRanges(allowlist_t &timers, p2p::list &active, time_t now)
{
    const auto count = timers.size();
    timers.remove_if([now](const allowlist_t::value_type &entry) { return entry.first <= now; });
    if (timers.size() == count) return false;
    active.clear();
    for (const auto &entry : timers) active.insert(entry.second);
    return true;
}

void RefreshTimedRules() {
    if (g_hLogDlg) PostMessageW(g_hLogDlg, WM_TIMER, TIMER_TEMPALLOW, 0);
}

static void Log_OnTimer(HWND hwnd, UINT id)
{
	if (g_log) {
        g_log->Drain();
        if (IsWindowVisible(hwnd)) g_log->ShowRecent();
    }
	TRACEV("[LogProc] [Log_OnTimer]  > Entering routine.");
	switch(id)
	{
		case TIMER_UPDATE:
		{
			bool hasupdate = false;
			TRACEV("[LogProc] [Log_OnTimer]    TIMER_UPDATE");

			{
				::mutex::scoped_lock lock(g_lastupdatelock);
				if(g_config.UpdateInterval>0 && (time(NULL)-g_config.LastUpdate >= ((time_t)g_config.UpdateInterval)*86400))
				{
					TRACEI("[LogProc] [Log_OnTimer]    performing automated update of program/lists");
					UpdateLists(NULL);

					// prevent deadlock if UpdateStatus is called here
					hasupdate = true;
				}
			}

			if (hasupdate)
				UpdateStatus(hwnd);
		} break;

        case TIMER_TEMPALLOW: {
            const time_t now = time(NULL);
            bool allowsChanged = ExpireTimedRanges(g_allowlist, g_tempallow, now);
            bool blocksChanged = ExpireTimedRanges(g_blocklist, g_tempblock, now);
            static bool dirty = false, warned = false;
            dirty = dirty || allowsChanged || blocksChanged;
            try {
                if (dirty || RuntimeRefreshNeeded()) {
                    RefreshRuntimeRules();
                    dirty = warned = false;
                }
            } catch (const std::exception &ex) {
                    dirty = true;
                    if (!warned) {
                        warned = true;
                        const auto msg = ui::Format(L"Temporary or local rules could not be refreshed. Previous rules remain active. Retrying in 30 seconds. %1%", {ui::Diagnostic(ex.what())});
                        MessageBoxW(hwnd, msg.c_str(), L"PeerBlock", MB_ICONWARNING);
                    }
            }
            break;
        }

		case TIMER_COMMITLOG:
			TRACEV("[LogProc] [Log_OnTimer]    TIMER_COMMITLOG");
			g_log->Commit();
            g_log->NotifyLoss();
			break;
	}

	TRACEV("[LogProc] [Log_OnTimer]  < Leaving routine.");

} // End of Log_OnTimer()



//================================================================================================
//
//  CreateListViewPopUpMenu(HWND hwnd, NMHDR *nmh, NMITEMACTIVATE *nmia))
//
//    - Creates a popup menu to display Allow/Block options
//
/// <summary>
///   Out = Obtain id of selected menu item
/// </summary>
//
UINT CreateListViewPopUpMenu(HWND hwnd, NMHDR *nmh, NMITEMACTIVATE *nmia, LVITEM &lvi)
{
	UINT ret = 0;

	// Obtain current ip
	// Native IPv6 and informational rows are not IPv4 exception targets.
    if (!Origin(lvi.lParam)) return 0;
    for (int i = ListView_GetNextItem(nmh->hwndFrom, -1, LVNI_SELECTED); i >= 0;
            i = ListView_GetNextItem(nmh->hwndFrom, i, LVNI_SELECTED)) {
        LVITEM selected{};
        selected.mask = LVIF_PARAM;
        selected.iItem = i;
        if (!ListView_GetItem(nmh->hwndFrom, &selected) || !Origin(selected.lParam)) return 0;
    }
    int nListViewItemPosition = ListView_GetNextItem(nmh->hwndFrom, -1, LVNI_SELECTED);

	if(nListViewItemPosition != -1)
	{
		// Obtain the correct selected list item ip
		TCHAR text[MAX_SIZE_IP];

		// Display custom message if multiple items are selected
		if(ListView_GetSelectedCount(nmh->hwndFrom) == 1)
		{
			lstrcpynW(text, rules::FormatIP(Origin(lvi.lParam)->remote).c_str(), MAX_SIZE_IP);
		}
		else
		{
			TCHAR *pText = text;
			_tcscpy_s(pText, MAX_SIZE_IP, ui::Text(L"multiple IPs"));
		}

		// Create Menu
		HMENU menu=CreatePopupMenu();
        std::shared_ptr<const rules::Trace> event;
        if (ListView_GetSelectedCount(nmh->hwndFrom) == 1 && Origin(lvi.lParam)->trace) {
            event = Origin(lvi.lParam)->trace;
            AppendRuleMenu(menu, *event);
            lstrcpynW(text, rules::FormatIP(event->ip).c_str(), MAX_SIZE_IP);
        }


		tstring str;
		if(RowColor(lvi.lParam)) {
			str=boost::str(tformat(LoadString(IDS_ALLOWXFOR15MIN))%text);
			AppendMenu(menu, MF_STRING, ID_LIST_ALLOWFOR15MIN, str.c_str());

			str=boost::str(tformat(LoadString(IDS_ALLOWXFORONEHOUR))%text);
			AppendMenu(menu, MF_STRING, ID_LIST_ALLOWFORONEHOUR, str.c_str());

			str=boost::str(tformat(LoadString(IDS_ALLOWXPERM))%text);
			AppendMenu(menu, MF_STRING, ID_LIST_ALLOWPERM, str.c_str());
		}
		else {
			str=boost::str(tformat(LoadString(IDS_BLOCKXFOR15MIN))%text);
			AppendMenu(menu, MF_STRING, ID_LIST_BLOCKFOR15MIN, str.c_str());

			str=boost::str(tformat(LoadString(IDS_BLOCKXFORONEHOUR))%text);
			AppendMenu(menu, MF_STRING, ID_LIST_BLOCKFORONEHOUR, str.c_str());

			str=boost::str(tformat(LoadString(IDS_BLOCKXPERM))%text);
			AppendMenu(menu, MF_STRING, ID_LIST_BLOCKPERM, str.c_str());
		}

		AppendMenu(menu, MF_SEPARATOR, 0, NULL);

		str=boost::str(tformat(LoadString(IDS_COPYXTOCLIPBOARD))%text);
		AppendMenu(menu, MF_STRING, ID_LIST_COPYIP, str.c_str());

		RECT rect;
		GetWindowRect(nmh->hwndFrom, &rect);

		SetForegroundWindow(hwnd);
		ret=TrackPopupMenuEx(menu, TPM_TOPALIGN|TPM_RETURNCMD, rect.left+nmia->ptAction.x, rect.top+nmia->ptAction.y, hwnd, NULL);

		DestroyMenu(menu);
        if (event && RunRuleMenu(hwnd, ret, *event)) return 0;
	}

	return ret;
}

INT_PTR CALLBACK Log_DlgProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == WM_INITDIALOG) ui::BindDialog(hwnd);
	try {
		TCHAR chBuf[256];
		_stprintf_s(chBuf, _countof(chBuf), _T("[LogProc] [Log_DlgProc]    processing hwnd:[%p] msg:[%u]"), hwnd, msg);
		g_tlog.LogMessage(chBuf, TRACELOG_LEVEL_DEBUG);

		switch(msg) {
			HANDLE_MSG(hwnd, WM_COMMAND, Log_OnCommand);
			HANDLE_MSG(hwnd, WM_DESTROY, Log_OnDestroy);
			HANDLE_MSG(hwnd, WM_INITDIALOG, Log_OnInitDialog);
			HANDLE_MSG(hwnd, WM_NOTIFY, Log_OnNotify);
			HANDLE_MSG(hwnd, WM_SIZE, Log_OnSize);
			HANDLE_MSG(hwnd, WM_TIMER, Log_OnTimer);
            case ui::LanguageChanged:
                ui::SetColumns(GetDlgItem(hwnd, IDC_LIST), {LoadString(IDS_TIME), LoadString(IDS_RANGE), LoadString(IDS_SOURCE),
                    LoadString(IDS_DESTINATION), LoadString(IDS_PROTOCOL), LoadString(IDS_ACTION)});
                if (g_log) g_log->RefreshLanguage();
                UpdateStatus(hwnd);
                return TRUE;
			case WM_SHOWWINDOW:
                if (wParam && g_log) g_log->ShowRecent();
                break;
            case HistoryCleaned:
                g_config.LastArchived = time(nullptr);
                break;
            case HistoryError:
                if (wParam) {
                    const auto msg = std::to_wstring(wParam) + L" " + ui::Text(L"events lost (history queue full).");
                    SetDlgItemText(hwnd, IDC_LAST_UPDATE, msg.c_str());
                } else SetDlgItemText(hwnd, IDC_LAST_UPDATE, ui::Text(L"History save or cleanup failed. Retrying."));
                break;
            case WM_LOG_DELIVER:
                if (g_log) g_log->NotifyLoss();
				if (g_log) g_log->Drain();
				return 1;
			case WM_LOG_HOOK:
			case WM_LOG_RANGES:
				TRACEV("[LogProc] [Log_DlgProc]    WM_LOG_HOOK or WM_LOG_RANGES");
				UpdateStatus(hwnd);
				return 1;
			case WM_CHECKFORUPDATES:
				CheckForUpdates(hwnd);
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
