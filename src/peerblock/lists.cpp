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

#include <mutex>
#include <fstream>
#include "list_policy.h"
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



class GenCacheFuncs {
private:
	HWND hwnd;
	vector<StaticList>::size_type i;
	bool stat, dyn, opt, save, needupdate;
	p2p::list allow;
	p2p::list &block;

	static void ListProblem(HWND hwnd, const path &p, const exception &ex) {
		const tstring text=boost::str(tformat(LoadString(IDS_LISTERRTEXT))%p.c_str()%typeid(ex).name()%ex.what());
		MessageBox(hwnd, text, IDS_LISTERR, MB_ICONERROR|MB_OK);
	}

public:
	GenCacheFuncs(HWND hwnd, p2p::list &work)
		: hwnd(hwnd),block(work),stat(false),dyn(false),opt(true),save(true),needupdate(false),i(0) {}

	int Init() {
		TRACEI("[GenCacheFuncs] [Init]  > Entering routine.");
		int len=2;

		TCHAR chBuf[128];
		_stprintf_s(chBuf, _countof(chBuf), _T("[GenCacheFuncs] [Init]    num static lists: [%Iu]"), g_config.StaticLists.size());
		g_tlog.LogMessage(chBuf, TRACELOG_LEVEL_CRITICAL);
		_stprintf_s(chBuf, _countof(chBuf), _T("[GenCacheFuncs] [Init]    num dynamic lists: [%Iu]"), g_config.DynamicLists.size());
		g_tlog.LogMessage(chBuf, TRACELOG_LEVEL_CRITICAL);

		if(g_config.StaticLists.size()>0) {
			stat=true;
			for(vector<StaticList>::size_type i=0; i<g_config.StaticLists.size(); i++)
				if(g_config.StaticLists[i].Enabled) len++;
		}

		if(g_config.DynamicLists.size()>0) {
			dyn=true;
			for(vector<DynamicList>::size_type i=0; i<g_config.DynamicLists.size(); i++)
				if(g_config.DynamicLists[i].Enabled) len++;
		}

		TRACEI("[GenCacheFuncs] [Init]  < Leaving routine.");
		return len;
	}



	//============================================================================================
	//
	//  Process()
	//
	//    - Called by ???
	//
	/// <summary>
	///   Handles the (re)generation of the cache.
	/// </summary>
	//
	bool Process() {

		TRACEI("[GenCacheFuncs] [Process]  > Entering routine.");
		if(stat) {
			TRACEI("[GenCacheFuncs] [Process]    static list");
			if(g_config.StaticLists[i].Enabled) {
				TRACEI("[GenCacheFuncs] [Process]    list is enabled");
				p2p::list &l=(g_config.StaticLists[i].Type==List::Allow)?allow:block;

				try {
					TRACEI("[GenCacheFuncs] [Process]    loading list");
					if(!LoadList(g_config.StaticLists[i].File, l)) {
						TRACEE("[GenCacheFuncs] [Process]  ERROR loading list!");
						tstring str=boost::str(tformat(LoadString(IDS_FILENOTFOUNDTEXT))%g_config.StaticLists[i].File.file_str());
						throw std::runtime_error(TSTRING_UTF8(str));
					}
					TRACEI("[GenCacheFuncs] [Process]    list loaded");
				}
				catch(exception &ex) {
					TRACEE("[GenCacheFuncs] [Process]    EXCEPTION caught while loading list!");
					ListProblem(hwnd, g_config.StaticLists[i].File, ex);

					throw;
				}
			}
			if(!(stat=(++i < g_config.StaticLists.size())))
			{
				TRACEI("[GenCacheFuncs] [Process]    stat funkiness");
				i=0;
			}
		}
		else if(dyn) {
			TRACEI("[GenCacheFuncs] [Process]    dynamic list");
			if(g_config.DynamicLists[i].Enabled) {
				TRACEI("[GenCacheFuncs] [Process]    list is enabled");
				p2p::list &l=(g_config.DynamicLists[i].Type==List::Allow)?allow:block;

				try {
					TRACEI("[GenCacheFuncs] [Process]    loading list");
					if(!LoadList(g_config.DynamicLists[i].File(), l))
					{
						TRACEI("[GenCacheFuncs] [Process]    failure to load list; needs update");
						needupdate=true;
					}
					TRACEI("[GenCacheFuncs] [Process]    list loaded");
				}
				catch(exception &ex) {
					TRACEE("[GenCacheFuncs] [Process]    EXCEPTION caught while loading list!");
					ListProblem(hwnd, g_config.DynamicLists[i].Url, ex);

					throw;
				}
			}
			if(!(dyn=(++i < g_config.DynamicLists.size()))) i=0;
		}
		else if(opt) {
			TRACEI("[GenCacheFuncs] [Process]    opt");
			if(block.size()>0) {
				if(allow.size()>0) block.erase(allow);
				if(block.size()>0) block.optimize();
			}
			opt=false;
		}
		else if(save) {
			TRACEI("[GenCacheFuncs] [Process]    save");
			const path temporary = path::base_dir()/L"cache.p2b.tmp";
            std::ofstream cache(temporary.c_str(), std::ios::binary | std::ios::trunc);
            cache.exceptions(std::ios::failbit | std::ios::badbit);
            block.save(cache, p2p::list::file_p2b);
            cache.close();
            path::move(temporary, path::base_dir()/L"cache.p2b", true);
			save=false;
		}
		else {
			TRACEI("[GenCacheFuncs] [Process]    default");
			if(needupdate && hwnd)
			{
				TRACEI("[GenCacheFuncs] [Process]    displaying needs-update window");
				MessageBox(hwnd, IDS_NEEDUPDATETEXT, IDS_NEEDUPDATE, MB_ICONWARNING|MB_OK);
			}
			TRACEI("[GenCacheFuncs] [Process]  < Leaving routine.");
			return false;
		}

		TRACEI("[GenCacheFuncs] [Process]  < Leaving routine.");
		return true;
	}
};

static unsigned int CacheSignature() {
	boost::crc_32_type crc;

	for(vector<StaticList>::size_type i=0; i<g_config.StaticLists.size(); i++) {
		if(g_config.StaticLists[i].Enabled) {
			path file=g_config.StaticLists[i].File;
			if(!file.has_root()) file=path::base_dir()/file;

			HANDLE fp=CreateFile(file.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
			if(fp!=INVALID_HANDLE_VALUE) {
				tstring str=file.c_str();
				crc.process_bytes(str.data(), str.size()*sizeof(TCHAR));
				crc.process_bytes(&g_config.StaticLists[i].Type, sizeof(List::ListType));

				FILETIME ft;
				if(GetFileTime(fp, NULL, NULL, &ft))
					crc.process_bytes(&ft, sizeof(ft));

				CloseHandle(fp);
			}
		}
	}

	for(vector<DynamicList>::size_type i=0; i<g_config.DynamicLists.size(); i++) {
		if(g_config.DynamicLists[i].Enabled) {
			HANDLE fp=CreateFile(g_config.DynamicLists[i].File().c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
			if(fp!=INVALID_HANDLE_VALUE) {
				crc.process_bytes(g_config.DynamicLists[i].Url.c_str(), g_config.DynamicLists[i].Url.size()*sizeof(TCHAR));
				crc.process_bytes(&g_config.DynamicLists[i].Type, sizeof(List::ListType));

				FILETIME ft;
				if(GetFileTime(fp, NULL, NULL, &ft))
					crc.process_bytes(&ft, sizeof(ft));

				CloseHandle(fp);
			}
		}
	}

    return crc.checksum();
}

static void GenCache(HWND hwnd, p2p::list &work) {
    GenCacheFuncs funcs(hwnd, work);
    if (!hwnd) {
        funcs.Init();
        while (funcs.Process()) {}
        return;
    }
    tstring title = LoadString(IDS_GENCACHE);
    LoadingData data;
    data.Title = title.c_str();
    data.InitFunc = boost::bind(&GenCacheFuncs::Init, &funcs);
    data.ProcessFunc = boost::bind(&GenCacheFuncs::Process, &funcs);
    if (DialogBoxParam(GetModuleHandle(NULL), MAKEINTRESOURCE(IDD_LOADING), hwnd,
                       Loading_DlgProc, reinterpret_cast<LPARAM>(&data)) != 0)
        throw std::runtime_error("Unable to finish loading IP lists");
}

static void ApplyCurrentLists(HWND parent) {

	TRACEI("[LoadLists]  > Entering routine.");

	p2p::list block;

	TRACEI("[LoadLists]    generating cache");
    {
        const unsigned int signature = CacheSignature();
        bool cached = false;
        if (signature == g_config.CacheCrc) {
            const path file = path::base_dir()/L"cache.p2b";
            std::ifstream stream(file.c_str(), std::ios::binary);
            if (stream) {
                try {
                    block.load(stream, p2p::list::file_p2b);
                    cached = true;
                } catch (const p2p::p2p_error &) {
                    TRACEW("[LoadLists] Invalid binary cache, rebuilding from configured sources");
                }
            }
        }
        if (!cached) {
            GenCache(parent, block);
            g_config.CacheCrc = signature;
        }
    }

	TRACEI("[LoadLists]    performing random setup");
    p2p::list allowed = g_tempallow;
    if (g_config.AllowLocal) {
        set<unsigned int> locals;
        GetLocalIps(locals, LOCALIP_ADAPTER|LOCALIP_GATEWAY|LOCALIP_DHCP|LOCALIP_DNS);
        for (unsigned int ip : locals) allowed.insert(p2p::range(L"", ip, ip));
    }
    ApplyListOverrides(block, g_tempblock, allowed);

	TRACEI("[LoadLists]    setting up filter-driver ranges");
	g_filter->setranges(block, true);
	TRACEI("[LoadLists]    driver ranges set");

	SendMessage(g_tabs[0].Tab, WM_LOG_RANGES, 0, 0);

	TRACEI("[LoadLists]  < Exiting routine.");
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
