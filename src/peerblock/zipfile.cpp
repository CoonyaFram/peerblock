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

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "zipfile.h"
#include "internet_scope.h"
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <streambuf>
#include <vector>
#include <unzip.h>
#include <zlib.h>
#include <7z.h>
#include <7zCrc.h>
#include <7zFile.h>

namespace feeds {
using std::runtime_error;
using std::vector;

class Buffer : public std::streambuf {
public:
    Buffer(const char *p, size_t n) {
        // std::streambuf requires mutable pointers even for a read-only get area.
        char *begin = const_cast<char*>(p);
        setg(begin, begin, begin+n);
    }
};
static void Parse(const char *p, size_t n, p2p::list &rows) {
    if (!n) return;
    Buffer buffer(p, n);
    std::istream stream(&buffer);
    rows.load(stream);
}

template<class String> static bool Metadata(const String &name) {
    const size_t pos = name.find_last_of(static_cast<typename String::value_type>('/'));
    std::string leaf;
    for (size_t i = pos == String::npos ? 0 : pos+1; i < name.size(); ++i) {
        unsigned ch = static_cast<unsigned>(name[i]);
        leaf.push_back(ch < 128 ? static_cast<char>(std::tolower(ch)) : '?');
    }
    return leaf.empty() || leaf == "readme" || leaf.compare(0,7,"readme.") == 0 ||
           leaf == "license" || leaf.compare(0,8,"license.") == 0 || leaf == "copying";
}

template<class Write> static void InflateGzip(std::istream &input, Write write) {
    z_stream stream{};
    if (inflateInit2(&stream, MAX_WBITS + 16) != Z_OK) throw runtime_error("Cannot initialize gzip decoder");
    std::unique_ptr<z_stream, decltype(&inflateEnd)> cleanup(&stream, &inflateEnd);
    size_t total = 0;
    Bytef compressed[32768], expanded[32768];
    bool complete = false;
    for (;;) {
        if (!stream.avail_in) {
            input.read(reinterpret_cast<char*>(compressed), sizeof(compressed));
            const auto n = input.gcount();
            if (!n) {
                if (!complete || input.bad()) throw runtime_error("Incomplete gzip member");
                break;
            }
            stream.next_in = compressed;
            stream.avail_in = static_cast<uInt>(n);
        }
        if (complete && inflateReset(&stream) != Z_OK) throw runtime_error("Invalid concatenated gzip");
        stream.next_out = expanded;
        stream.avail_out = sizeof(expanded);
        const int status = inflate(&stream, Z_NO_FLUSH);
        if (status != Z_OK && status != Z_STREAM_END) throw runtime_error("Damaged gzip member");
        complete = status == Z_STREAM_END;
        const size_t n = sizeof(expanded) - stream.avail_out;
        if (n > MaxBytes - total) throw runtime_error("Expanded gzip exceeds list size limit");
        total += n;
        if (n) write(reinterpret_cast<const char*>(expanded), n);
    }
}

static void Gzip(std::istream &input, p2p::list &rows) {
    vector<char> bytes;
    InflateGzip(input, [&](const char *p, size_t n) { bytes.insert(bytes.end(), p, p+n); });
    Parse(bytes.data(), bytes.size(), rows);
}

#ifdef _WIN32
static voidpf ZCALLBACK OpenZip(voidpf, const void *file, int) {
    return _wfopen(static_cast<const wchar_t*>(file), L"rb");
}
#endif
static void Zip(const Path &file, p2p::list &rows) {
    zlib_filefunc64_def funcs;
    fill_fopen64_filefunc(&funcs);
#ifdef _WIN32
    funcs.zopen64_file = OpenZip;
#endif
    std::unique_ptr<std::remove_pointer<unzFile>::type, decltype(&unzClose)> zip(unzOpen2_64(file.c_str(), &funcs), &unzClose);
    if (!zip) throw runtime_error("Invalid ZIP list");
    unz_global_info64 archive{};
    if (unzGetGlobalInfo64(zip.get(), &archive) != UNZ_OK || archive.number_entry > 4096)
        throw runtime_error("Invalid ZIP member count");
    size_t remaining = MaxBytes;
    int status = unzGoToFirstFile(zip.get());
    for (size_t i = 0; i < archive.number_entry; ++i) {
        unz_file_info64 info{};
        char name[1024]{};
        if (status != UNZ_OK || unzGetCurrentFileInfo64(zip.get(), &info, name, sizeof(name), nullptr,0,nullptr,0) != UNZ_OK ||
            info.size_filename >= sizeof(name)) throw runtime_error("Invalid ZIP member");
        if (!Metadata(std::string(name))) {
            if (info.uncompressed_size > remaining) throw runtime_error("Expanded ZIP exceeds list size limit");
            const size_t n = static_cast<size_t>(info.uncompressed_size);
            remaining -= n;
            if (unzOpenCurrentFile(zip.get()) != UNZ_OK) throw runtime_error("Cannot open ZIP member");
            vector<char> bytes(n);
            size_t offset = 0;
            while (offset < n) {
                int got = unzReadCurrentFile(zip.get(), bytes.data()+offset, static_cast<unsigned>(n-offset));
                if (got <= 0) throw runtime_error("Truncated ZIP member");
                offset += got;
            }
            char extra;
            if (unzReadCurrentFile(zip.get(), &extra, 1) != 0 || unzCloseCurrentFile(zip.get()) != UNZ_OK)
                throw runtime_error("Invalid ZIP member length or checksum");
            Parse(bytes.data(), n, rows);
        }
        status = unzGoToNextFile(zip.get());
    }
    if (status != UNZ_END_OF_LIST_OF_FILE) throw runtime_error("Invalid end of ZIP");
}

#ifndef ZIP7_INC_7Z_H
using ISzAllocPtr = void*;
#endif
struct ArchiveMemory {
    ISzAlloc api{Allocate, Free};
    size_t used = 0;
    struct alignas(std::max_align_t) Header { size_t bytes; };
    static void *Allocate(ISzAllocPtr context, size_t size) {
        auto &mem = *reinterpret_cast<ArchiveMemory*>(const_cast<void*>(static_cast<const void*>(context)));
        if (!size || size > MaxBytes-mem.used) return nullptr;
        Header *p = static_cast<Header*>(std::malloc(sizeof(Header)+size));
        if (!p) return nullptr;
        p->bytes = size;
        mem.used += size;
        return p+1;
    }
    static void Free(ISzAllocPtr context, void *address) {
        if (!address) return;
        Header *p = static_cast<Header*>(address)-1;
        reinterpret_cast<ArchiveMemory*>(const_cast<void*>(static_cast<const void*>(context)))->used -= p->bytes;
        std::free(p);
    }
};
static void SevenZip(const Path &file, p2p::list &rows) {
    static std::once_flag crc;
    std::call_once(crc, CrcGenerateTable);
    CFileInStream input{};
#ifdef _WIN32
    auto error = InFile_OpenW(&input.file, file.c_str());
#else
    auto error = InFile_Open(&input.file, file.c_str());
#endif
    if (error) throw runtime_error("Cannot open 7-Zip list");
    std::unique_ptr<CSzFile, decltype(&File_Close)> handle(&input.file, &File_Close);
    FileInStream_CreateVTable(&input);
#ifdef ZIP7_INC_7Z_H
    std::vector<Byte> window(1<<16);
    CLookToRead2 look{};
    LookToRead2_CreateVTable(&look, False);
    look.buf = window.data();
    look.bufSize = window.size();
    look.realStream = &input.vt;
    LookToRead2_INIT(&look)
    const auto stream = &look.vt;
#else
    CLookToRead look;
    LookToRead_CreateVTable(&look, False);
    look.realStream = &input.s;
    LookToRead_Init(&look);
    auto stream = &look.s;
#endif
    ArchiveMemory memory;
    CSzArEx db;
    SzArEx_Init(&db);
    Byte *bytes = nullptr;
    auto cleanup = [&](CSzArEx *p) { memory.Free(&memory.api, bytes); SzArEx_Free(p, &memory.api); };
    std::unique_ptr<CSzArEx, decltype(cleanup)> owner(&db, cleanup);
    if (SzArEx_Open(&db, stream, &memory.api, &memory.api) != SZ_OK)
        throw runtime_error("Invalid or oversized 7-Zip list");
#ifdef ZIP7_INC_7Z_H
    const auto count = db.NumFiles;
#else
    const auto count = db.db.NumFiles;
#endif
    if (count > 4096) throw runtime_error("Too many 7-Zip members");
    UInt32 block = 0xffffffffu;
    size_t buffered = 0, remaining = MaxBytes;
    for (UInt32 i = 0; i < count; ++i) {
#ifdef ZIP7_INC_7Z_H
        if (SzArEx_IsDir(&db, i)) continue;
        const auto size = SzArEx_GetFileSize(&db, i);
#else
        if (db.db.Files[i].IsDir) continue;
        const auto size = db.db.Files[i].Size;
#endif
        const size_t length = SzArEx_GetFileNameUtf16(&db, i, nullptr);
        if (!length || length > 32768) throw runtime_error("Invalid 7-Zip member name");
        vector<UInt16> name(length);
        SzArEx_GetFileNameUtf16(&db, i, name.data());
        if (Metadata(std::wstring(name.begin(), name.end()-1))) continue;
        if (size > remaining) throw runtime_error("Expanded 7-Zip exceeds list size limit");
        size_t offset = 0, n = 0;
        if (SzArEx_Extract(&db, stream, i, &block, &bytes, &buffered, &offset, &n, &memory.api, &memory.api) != SZ_OK ||
            n != size) throw runtime_error("Damaged or oversized 7-Zip member");
        remaining -= n;
        if (n) Parse(reinterpret_cast<const char*>(bytes+offset), n, rows);
    }
}

void Read(const Path &file, p2p::list &destination) {
    std::ifstream input(file.c_str(), std::ios::binary | std::ios::ate);
    auto size = input.tellg();
    if (size < 0 || size > static_cast<std::streamoff>(MaxBytes)) throw runtime_error("Unreadable or oversized list");
    input.seekg(0);
    unsigned char magic[6]{};
    input.read(reinterpret_cast<char*>(magic), sizeof(magic));
    const auto n = input.gcount();
    input.clear();
    input.seekg(0);
    p2p::list rows;
    if (n >= 2 && magic[0] == 31 && magic[1] == 139) Gzip(input, rows);
    else if (n >= 4 && std::memcmp(magic, "PK\x03\x04", 4) == 0) Zip(file, rows);
    else if (n == 6 && std::memcmp(magic,"7z\xbc\xaf\x27\x1c",6) == 0) SevenZip(file, rows);
    else rows.load(input);
    destination.append(rows);
}

static void Replace(const Path &source, const Path &destination) {
#ifdef _WIN32
    if (!MoveFileExW(source.c_str(), destination.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
#else
    if (std::rename(source.c_str(), destination.c_str()) != 0)
#endif
        throw runtime_error("Cannot replace list file");
}

static void DecodeHttpGzip(const Path &staged) {
#ifdef _WIN32
    const Path output = staged + L".decoded";
#else
    const Path output = staged + ".decoded";
#endif
    try {
        {
            std::ifstream input(staged.c_str(), std::ios::binary);
            std::ofstream file(output.c_str(), std::ios::binary);
            file.exceptions(std::ios::badbit | std::ios::failbit);
            InflateGzip(input, [&](const char *p, size_t n) { file.write(p, static_cast<std::streamsize>(n)); });
            file.close();
        }
        Replace(output, staged);
    } catch (...) {
#ifdef _WIN32
        _wremove(output.c_str());
#else
        std::remove(output.c_str());
#endif
        throw;
    }
}

static Metrics Measure(const Path &file, bool allow, bool internetOnly) {
    p2p::list rows;
    Read(file, rows);
    Metrics result;
    result.entries = rows.size();
    result.v4=rows.ipv4_size();
    result.v6=rows.ipv6().size();
    const auto &holes=rules::ScopeHoles6(internetOnly);
    rules::Spans6 ipv6;
    for (const auto &r : rows.ipv6()) {
        bool included=false;
        rules::Without6(r.range,holes,[&](rules::Span6 part){
            included=true;
            if (allow) ipv6.push_back(part);
        });
        if (included) ++result.scoped6;
    }
    if (allow) {
        rules::Union6(ipv6);
        for (const auto &s : ipv6) result.addresses6.include(s);
    }
    if (allow) {
        // Count permits once, after removing out-of-scope addresses. A large
        // private prefix must not mask growth of the actual Internet permit.
        rows.optimize(true);
        for (const auto &r : rows)
            result.addresses += internetOnly ? rules::InternetAddressCount({r.start.ipl, r.end.ipl})
                                             : 1ULL + r.end.ipl - r.start.ipl;
    } else if (internetOnly) {
        for (const auto &r : rows)
            if (rules::InternetAddressCount({r.start.ipl, r.end.ipl})) ++result.scopedEntries;
    } else result.scopedEntries = result.v4;
    return result;
}

Change Inspect(const Path &staged, const Path &current, bool httpGzip, bool allow, bool internetOnly) {
    if (httpGzip) DecodeHttpGzip(staged);
    Change change;
    change.next = Measure(staged, allow, internetOnly);
    if (!change.next.entries) throw runtime_error("No addresses in downloaded list");
    if (!current.empty()) {
        try {
            change.previous = Measure(current, allow, internetOnly);
        } catch (const std::runtime_error &) {
            // The new file already passed validation. Require explicit approval
            // to recover an unreadable cache, never overwrite it unattended.
            change.unreadable = change.review = true;
            return change;
        }
        if (!change.previous.entries) {
            change.unreadable = change.review = true;
            return change;
        }
        const auto &before = change.previous;
        const auto &after = change.next;
        // A tripwire for valid but unexpectedly short responses and broad permits.
        const auto shrank = [](size_t oldSize, size_t newSize) { return oldSize >= 10 && newSize <= oldSize / 10; };
        change.lostInternet = internetOnly && (allow ? before.addresses && !after.addresses
                                                    : before.scopedEntries && !after.scopedEntries);
        change.scopedShrink = !allow && internetOnly && shrank(before.scopedEntries, after.scopedEntries);
        const auto loss=[&](size_t oldSize,size_t newSize) {
            return (oldSize && !newSize) || (!allow && shrank(oldSize,newSize));
        };
        change.familyLoss=(before.v6 || after.v6) && (loss(before.v6,after.v6) || loss(before.scoped6,after.scoped6) ||
            loss(before.v4,after.v4) || (!allow && loss(before.scopedEntries,after.scopedEntries)));
        change.growth6=allow && after.addresses6.bytes>=rules::Count6(256).bytes &&
            after.addresses6.bytes>=before.addresses6.times4().bytes;
        change.review = change.familyLoss || change.growth6 || change.lostInternet || change.scopedShrink || (!allow && shrank(before.entries, after.entries))
            || (allow && after.addresses >= 256 && after.addresses >= 4 * before.addresses);
    } else if (allow) {
        change.growth6=change.next.addresses6.bytes>=rules::Count6(65536).bytes;
        change.review=change.growth6 || change.next.addresses>=65536;
    }
    return change;
}

static Path Backup(const Path &file) {
#ifdef _WIN32
    return file + L".previous";
#else
    return file + ".previous";
#endif
}

void Publish(const Path &staged, const Path &destination, bool backup) {
    if (backup) {
        const Path old = Backup(destination);
#ifdef _WIN32
        const auto temp = old + L".tmp";
        if (!CopyFileW(destination.c_str(), temp.c_str(), FALSE))
            throw runtime_error("Could not back up list");
#else
        const auto temp = old + ".tmp";
        std::ifstream input(destination, std::ios::binary);
        std::ofstream output(temp, std::ios::binary);
        output.exceptions(std::ios::badbit | std::ios::failbit);
        output << input.rdbuf();
        output.close();
        if (input.bad()) throw runtime_error("Could not back up list");
#endif
        Replace(temp, old);
    }
    Replace(staged, destination);
}

void Restore(const Path &destination, bool backup) {
    if (backup) return Replace(Backup(destination), destination);
#ifdef _WIN32
    if (_wremove(destination.c_str()) != 0)
#else
    if (std::remove(destination.c_str()) != 0)
#endif
        throw runtime_error("Could not undo unpublished update");
}

bool Install(const Path &staged, const Path &destination, bool httpGzip) {
    Inspect(staged, {}, httpGzip, false);
    Publish(staged, destination, false);
    return true;
}
}
