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

#pragma once

#include <vector>
#include <algorithm>
#include <functional>
#include <ctime>
#include <windows.h>
#include "tstring.h"
#include "pathx.hpp"

#include "exception_file.h"

tstring NewListKey();

struct List {
	enum ListType { Block, Allow };

	tstring Description, Key;
    unsigned Direction = rules::Both;
    bool InternetOnly = false; // Preserve legacy lists and explicitly created rules.
	ListType Type;
	bool Enabled;

	List() : Key(NewListKey()), Type(Block), Enabled(true) {}
	virtual ~List() {}

	virtual path Path() const=0;
};

struct StaticList : List {
	path File;

	path Path() const { return File; }
};

struct DynamicList : List {
	tstring Url;
	time_t LastUpdate;
	time_t LastDownload;
	bool FailedUpdate;
    bool CacheByKey = true;
    // Tentative until the new file has also passed policy installation.
    bool pending = false, hadBackup = false, oldCacheByKey = true;
    time_t oldUpdate = 0, oldDownload = 0;

	DynamicList() : LastUpdate(0),LastDownload(0),FailedUpdate(false) {}

	path File() const;
	path TempFile() const;
    path DownloadFile() const;
    path LegacyFile() const;
    tstring DisplayUrl() const;

	path Path() const { return File(); }

	bool operator==(const DynamicList &right)
	{
		return Url.compare(right.Url) == 0;
	}
	bool operator==(const tstring &url)
	{
		return Url.compare(url) == 0;
	}

	bool operator<(const DynamicList &right)
	{
		return Url < right.Url;
	}

	void Dump(TRACELOG_LEVEL _lvl)
	{
		tstring strBuf = boost::str(tformat(_T("[DynamicList] [Dump]    desc:[%1%] url:[%2%] enabled:[%3%] type:[%4%] updated:[%5%] downloaded:[%6%]"))
			% Description % Url % Enabled % Type % LastUpdate % LastDownload );

		g_tlog.LogMessage(strBuf, _lvl);
	}
};

struct Color { COLORREF Text, Background; };

enum NotifyType { Never, OnBlock, OnHttpBlock };
enum CleanType { None, Delete, ArchiveDelete };
enum PortType { Destination, Source, Both };

struct PortRange
{
	USHORT Start;
	USHORT End;
};

struct PortProfile
{
	tstring Name;					// name of profile
	bool Enabled = false;			// true to use this profile
	PortType Type = Destination;					// source/destination port check
	std::vector<PortRange> Ports;	// ports in profile
};

struct PortSet
{
	// allow common protocols for destination
	bool AllowHttp = false;		// 80, 443
	bool AllowFtp = false;		// 21
	bool AllowSmtp = false;		// 25
	bool AllowPop3 = false;		// 110

	std::set<USHORT> DestinationPorts;
	std::set<USHORT> SourcePorts;

	std::vector<PortProfile> Profiles; // list of profiles

	bool IsHttpBlocked()
	{
		return !AllowHttp;
	}

	// merges all the enabled profiles
	void Merge()
	{
		DestinationPorts.clear();
		SourcePorts.clear();

		{
			if (AllowHttp) {
				DestinationPorts.insert(80);
				DestinationPorts.insert(443);
			}
			if (AllowFtp)
				DestinationPorts.insert(21);
			if (AllowSmtp)
				DestinationPorts.insert(25);
			if (AllowPop3)
				DestinationPorts.insert(110);
		}

		for (vector<PortProfile>::const_iterator iter = Profiles.begin(); iter != Profiles.end(); ++iter) {
			const auto &pp = *iter;

			if (pp.Enabled) {
				for (vector<PortRange>::const_iterator iter2 = pp.Ports.begin(); iter2 != pp.Ports.end(); ++iter2) {
					PortRange pr =(PortRange) *iter2;

					// The counter must be able to advance past TCP port 65535.
					for (unsigned int port = pr.Start; port <= pr.End; ++port) {
						auto value = static_cast<USHORT>(port);
						if (pp.Type == Destination || pp.Type == Both) DestinationPorts.insert(value);
						if (pp.Type == Source || pp.Type == Both) SourcePorts.insert(value);
					}
				}
			}
		}

	} // End of PortSet::Merge()

}; // End of PortSet struct

struct Configuration {
	path ArchivePath;
	int HistoryColumns[6];
	int LogColumns[6];
	int ListEditorColumns[3];
	int ListManagerColumns[4];
	int UpdateColumns[3];
	exception_file::Rows Exceptions;
    exception_file::Snapshot SavedExceptions;
	std::vector<StaticList> StaticLists;
	std::vector<DynamicList> DynamicLists;
	PortSet PortSet;
	bool ColorCode;
	Color BlockedColor, AllowedColor, HttpColor;
	time_t LastUpdate, LastArchived, LastStarted;
	unsigned int CacheCrc;
	bool Block, AllowLocal;
	bool UpdatePeerBlock, UpdateLists, UpdateAtStartup;
	bool StartMinimized, ShowSplash, HideOnClose, StayHidden;
	bool LogAllowed, LogBlocked, ShowAllowed;
	bool FirstBlock, FirstHide;
	bool EnableListSanityChecking, EnableWarningIconForHttpAllow;
	NotifyType BlinkOnBlock, NotifyOnBlock;
	unsigned short UpdateInterval, LogSize, CleanupInterval;
	short UpdateCountdown;
	DWORD RecentBlockWarntime; // time (in sec) we want to see blocked activity ending before we'll exit without warning
	CleanType CleanupType;
	tstring UpdateProxy;
	long UpdateProxyType;
	__int64 MaxHistorySize; // 0 = never cleanup, >0 = size in bytes
	unsigned int HistoryCheckInterval; // number to blocks before checking whether to archive or not
	tstring IblUsername;    // I-Blocklist Subscription username
	tstring IblPin;         // I-Blocklist Subscription PIN
    bool IgnoreListUpdateLimit;     // true to ignore 429 errors during list-update checking
    tstring UniqueId;       // anonymous ID for this machine, so that other computers behind the same public-facing IP don't screw this user out of his weekly list-updates

	bool TracelogEnabled;
	int TracelogLevel;
	int LastVersionRun;

	// ui settings
	RECT WindowPos, UpdateWindowPos, ListManagerWindowPos, ListEditorWindowPos, HistoryWindowPos;
	bool WindowHidden, AlwaysOnTop, HideTrayIcon;

	// non-saved value, stuff used internally only during one run of PeerBlock
	bool TempAllowingHttpShort, TempAllowingHttpLong;

	Configuration();

	bool Load();
	void Save(const TCHAR *filename = _T("peerblock.conf"));
    bool EnsureUniqueId();
};

template<size_t len>
static void SaveListColumns(int const (&src)[len], int (&dest)[len]) {
	if(std::count_if(src, src+len, std::bind2nd(std::greater<int>(), 0))>0)
		std::copy(src, src+len, dest);
}

template<size_t len>
static void SaveListColumns(HWND list, int (&dest)[len]) {
	int cols[len];

	for(size_t i=0; i<len; i++)
		cols[i]=ListView_GetColumnWidth(list, i);

	SaveListColumns(cols, dest);
}

// saves a window position to a RECT
// hwnd - the handle to the window
// rect - the RECT to save the values to. Usually g_config.*WindowPos.
static void SaveWindowPosition(HWND hwnd, RECT &rect)
{
	RECT rc;
	if(!IsIconic(hwnd) && GetWindowRect(hwnd, &rc) && MonitorFromRect(&rc, MONITOR_DEFAULTTONULL))
	{
		rect = rc;
	}
}

extern Configuration g_config;
