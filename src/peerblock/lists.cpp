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
#include <boost/algorithm/string/predicate.hpp>
#include <boost/algorithm/string/trim.hpp>
#include "p2p/exception.hpp"
#include "rule_browser.h"

#include <mutex>
#include <fstream>
#include <unordered_map>
using namespace std;

#include "tracelog.h"
extern TraceLog g_tlog;

p2p::list g_tempallow, g_tempblock;

enum FileType { File_Unknown, File_Zip, File_Gzip, File_7zip };

static FileType GetType(const path &file) {
	FILE *fp=_tfopen(file.file_str().c_str(), _T("rb"));
	if(!fp) throw runtime_error("file does not exist");

	unsigned char buf[6];
	size_t read=fread(buf, sizeof(unsigned char), 6, fp);
	fclose(fp);

	if(read>=2) {
		if(buf[0]==0x1F && buf[1]==0x8B) return File_Gzip;
		if(read>=4) {
			if(!memcmp(buf, "PK\x03\x04", 4)) return File_Zip;
			if(read==6 && !memcmp(buf, "7z\xBC\xAF\x27\x1C", 6)) return File_7zip;
		}
	}

	return File_Unknown;
}

static std::vector<char> UngzipFile(const path &file) {
    int fd = _topen(file.c_str(), _O_RDONLY | _O_BINARY);
    if (fd < 0) throw zip_error("unable to open gzip list");
    std::unique_ptr<std::remove_pointer<gzFile>::type, decltype(&gzclose)> fp(gzdopen(fd, "rb"), &gzclose);
    if (!fp) {
        _close(fd);
        throw zip_error("gzdopen");
    }
    std::vector<char> result;
    char buffer[32768];
    int n;
    while ((n = gzread(fp.get(), buffer, sizeof(buffer))) > 0) {
        if (static_cast<size_t>(n) > MaxListBytes - result.size()) throw zip_error("Gzip exceeds list size limit");
        result.insert(result.end(), buffer, buffer + n);
    }
    int error;
    const char *message = gzerror(fp.get(), &error);
    if (n < 0 || (error != Z_OK && error != Z_STREAM_END))
        throw zip_error("gzread", message);
    return result;
}

static void *ListArchiveAlloc(void *context, size_t size) {
    return size <= MaxListBytes ? SzAlloc(context, size) : nullptr;
}

template<class String>
static bool ArchiveMetadata(const String &name) {
    const auto slash = name.find_last_of(static_cast<typename String::value_type>('/'));
    const auto leaf = name.substr(slash == String::npos ? 0 : slash + 1);
    return leaf.empty() || boost::iequals(leaf, "README") || boost::istarts_with(leaf, "README.") ||
           boost::iequals(leaf, "LICENSE") || boost::istarts_with(leaf, "LICENSE.") ||
           boost::iequals(leaf, "COPYING");
}

bool LoadList(path file, p2p::list &list)
{
	TRACEV("[LoadList]  > Entering routine.");
	if(!file.has_root()) file=path::base_dir()/file;
	if(!path::exists(file))
	{
		TRACEE("[LoadList]    ERROR: specified path doesn't exist!!");
		TRACEV("[LoadList]  < Leaving routine.");
		return false;
	}

	WIN32_FILE_ATTRIBUTE_DATA attr;
    if (!GetFileAttributesExW(file.c_str(), GetFileExInfoStandard, &attr) ||
        attr.nFileSizeHigh || attr.nFileSizeLow > MaxListBytes) throw zip_error("Unreadable or oversized list");
    size_t remaining = MaxListBytes;
    switch(GetType(file))
	{
		case File_Zip:
		{
			TRACEV("[LoadList]    found zip file");
			ZipFile zip(file);

			unsigned members = 0;
            if(zip.GoToFirstFile()) {
				do {
					if (++members > 4096) throw zip_error("Too many archive members");
                    if (ArchiveMetadata(zip.GetCurrentFileName())) continue;
                    zip.OpenCurrentFile();

					pair<boost::shared_array<char>,size_t> buf=zip.ReadCurrentFile(remaining);
                    remaining -= buf.second;

					zip.CloseCurrentFile();

					list.load(istrstream((const char*)buf.first.get(), (streamsize)buf.second));
				} while(zip.GoToNextFile());
			}
			TRACEV("[LoadList]    done with zip file");
		} break;

		case File_Gzip:
		{
			TRACEV("[LoadList]    found gzip file");
            const auto buf = UngzipFile(file);
            if (!buf.empty()) {
                istrstream input(buf.data(), static_cast<streamsize>(buf.size()));
                list.load(input);
            }
			TRACEV("[LoadList]    done with gzip file");
		} break;

		case File_7zip:
		{
			TRACEV("[LoadList]    found 7z file");
			CFileInStream is;
			CLookToRead lookStream;

			if(InFile_OpenW(&is.file, file.c_str()))
			{
				errno_t err = 0;
			    _get_errno(&err);
	   			tstring strBuf = boost::str(tformat(_T("[LoadList]  * ERROR:  [%1%] on _tfopen 7z file [%2%]"))
					% err % file.c_str());
				TRACEBUFE(strBuf);
				throw zip_error("unable to open file");
			}

			FileInStream_CreateVTable(&is);
			LookToRead_CreateVTable(&lookStream, False);

			lookStream.realStream = &is.s;
			LookToRead_Init(&lookStream);

			ISzAlloc ai;
			ai.Alloc=ListArchiveAlloc;
			ai.Free=SzFree;

			ISzAlloc aitemp;
			aitemp.Alloc=ListArchiveAlloc;
			aitemp.Free=SzFree;

			CSzArEx db;

            static std::once_flag crcInit;
            std::call_once(crcInit, CrcGenerateTable);
            SzArEx_Init(&db);
            unsigned char *outbuf = NULL;
            size_t bufsize = 0;
            UInt32 index = 0xffffffffu;
            try {
                if (SzArEx_Open(&db, &lookStream.s, &ai, &aitemp) != SZ_OK)
                    throw zip_error("SzArEx_Open");
                if (db.db.NumFiles > 4096) throw zip_error("Too many archive members");
                for (UInt32 i = 0; i < db.db.NumFiles; ++i) {
                    if (db.db.Files[i].IsDir) continue;
                    const size_t length = SzArEx_GetFileNameUtf16(&db, i, nullptr);
                    if (!length || length > 32768) throw zip_error("Invalid archive filename");
                    vector<UInt16> name(length);
                    SzArEx_GetFileNameUtf16(&db, i, name.data());
                    if (ArchiveMetadata(wstring(name.begin(), name.end()-1))) continue;
                    if (db.db.Files[i].Size > remaining) throw zip_error("Archive exceeds the expanded list size limit");
                    remaining -= static_cast<size_t>(db.db.Files[i].Size);
                    size_t offset = 0, processed = 0;
                    if (SzArEx_Extract(&db, &lookStream.s, i, &index, &outbuf, &bufsize,
                                       &offset, &processed, &ai, &aitemp) != SZ_OK)
                        throw zip_error("SzArEx_Extract");
                    if (processed) {
                        istrstream input(reinterpret_cast<const char*>(outbuf + offset), static_cast<streamsize>(processed));
                        list.load(input);
                    }
                }
            } catch (...) {
                IAlloc_Free(&ai, outbuf);
                SzArEx_Free(&db, &ai);
                File_Close(&is.file);
                throw;
            }
            IAlloc_Free(&ai, outbuf);
            SzArEx_Free(&db, &ai);
            File_Close(&is.file);
			TRACEV("[LoadList]    done with 7z file");
		} break;

		case File_Unknown:
		{
			TRACEV("[LoadList]    found p2p/p2b file");
            std::ifstream input(file.c_str(), std::ios::binary);
            if (!input) throw std::runtime_error("Unable to open IP list");
            list.load(input);
            if (input.bad()) throw std::runtime_error("Unable to read IP list");
			TRACEV("[LoadList]    done with found p2p/p2b file");
		} break;
		default: __assume(0);
	}

	TRACEV("[LoadList]  < Leaving routine.");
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
    const auto previous = g_filter->currentPolicy();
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
    if (g_config.AllowLocal) {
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
                    next->sources[id].modified = cached.modified;
                    next->sources[id].bytes = cached.bytes;
                    reuse[old->second] = static_cast<int>(id);
                    return true;
                }
            }
            if (!exists && (input.remote || !source.enabled)) {
                if (source.enabled) missing = true;
                return true;
            }
            try {
                p2p::list rows;
                if (!LoadList(input.file, rows)) throw std::runtime_error("List file is missing");
                for (const auto &r : rows) next->Add(id, {r.start.ipl, r.end.ipl}, r.name);
            } catch (const std::exception &ex) {
                if (source.enabled) throw std::runtime_error(TSTRING_UTF8(source.name) + ": " + ex.what());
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
                    title = found == inputs.end() ? L"Removed source" : found->source.name;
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
    if (parent) {
        LoadingData data;
        tstring title = LoadString(IDS_GENCACHE);
        data.Title = title.c_str();
        data.InitFunc = [&]() { return static_cast<int>(inputs.size()+1); };
        data.ProcessFunc = process;
        if (DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_LOADING), parent,
                           Loading_DlgProc, reinterpret_cast<LPARAM>(&data)) != 0)
            throw std::runtime_error("Unable to finish loading IP lists; previous policy retained");
    } else while (process()) {}
    g_filter->setpolicy(next);
    SendMessage(g_tabs[0].Tab, WM_LOG_RANGES, 0, 0);
    if (missing && parent) MessageBox(parent, IDS_NEEDUPDATETEXT, IDS_NEEDUPDATE, MB_ICONWARNING|MB_OK);
}
}

// A modal progress dialog can dispatch another list change while the cache is being built.
void LoadLists(HWND parent) {
    static std::mutex state;
    static bool loading = false, requested = false;
    std::unique_lock<std::mutex> lock(state);
    if (loading) {
        requested = true;
        return;
    }
    loading = true;
    do {
        requested = false;
        lock.unlock();
        try { ApplyCurrentLists(parent); }
        catch (...) {
            lock.lock();
            loading = false;
            throw;
        }
        lock.lock();
    } while (requested);
    loading = false;
}

std::shared_ptr<const rules::Index> ActiveRules() { return g_filter->currentPolicy(); }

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
    try { LoadLists(owner); }
    catch (...) {
        g_config.Exceptions.swap(previous);
        g_config.Save();
        throw;
    }
}

path DynamicList::File() const {
	boost::crc_32_type crc;
	crc.process_bytes(this->Url.c_str(), this->Url.length()*sizeof(TCHAR));

	TCHAR buf[32];
	return path::base_dir()/_T("lists")/(_ultot((unsigned long)crc.checksum(), buf, 10)+tstring(_T(".list")));
}

path DynamicList::TempFile() const {
	boost::crc_32_type crc;
	crc.process_bytes(this->Url.c_str(), this->Url.length()*sizeof(TCHAR));

	TCHAR buf[32];
	return path::base_dir()/_T("lists")/(_ultot((unsigned long)crc.checksum(), buf, 10)+tstring(_T(".list.tmp")));
}
