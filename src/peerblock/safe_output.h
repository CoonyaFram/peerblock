#pragma once
#include <fstream>
#include <stdexcept>
#include <string>
#include <windows.h>

// Detect an edit made since opening a local list (including replacement by rename).
struct FileVersion {
    DWORD volume = 0, high = 0, low = 0;
    ULONGLONG modified = 0, bytes = 0;
    bool exists = false;
    static FileVersion Read(const std::wstring &file) {
        HANDLE handle = CreateFileW(file.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            const auto error = GetLastError();
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return {};
            throw std::runtime_error("Cannot check file version");
        }
        BY_HANDLE_FILE_INFORMATION info{};
        const auto ok = GetFileInformationByHandle(handle, &info);
        CloseHandle(handle);
        if (!ok) throw std::runtime_error("Cannot check file version");
        FileVersion value;
        value.exists = true;
        value.volume = info.dwVolumeSerialNumber;
        value.high = info.nFileIndexHigh;
        value.low = info.nFileIndexLow;
        value.bytes = (ULONGLONG(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
        value.modified = (ULONGLONG(info.ftLastWriteTime.dwHighDateTime) << 32) | info.ftLastWriteTime.dwLowDateTime;
        return value;
    }
    bool operator==(const FileVersion &b) const {
        return exists == b.exists && volume == b.volume && high == b.high && low == b.low &&
            bytes == b.bytes && modified == b.modified;
    }
};

class SafeOutput {
    std::wstring target, temporary;
    FileVersion expected;
    bool committed = false;
public:
    explicit SafeOutput(const std::wstring &file)
        : target(file), temporary(file + L"." + NewListKey() + L".tmp"), expected(FileVersion::Read(file)) {}
    SafeOutput(const SafeOutput &) = delete;
    SafeOutput &operator=(const SafeOutput &) = delete;
    ~SafeOutput() { if (!committed) DeleteFileW(temporary.c_str()); }
    const std::wstring &name() const { return temporary; }
    void commit() {
        HANDLE h = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot flush saved file");
        const bool ok = FlushFileBuffers(h) != FALSE;
        CloseHandle(h);
        if (!ok) throw std::runtime_error("Cannot flush saved file");
        if (!(FileVersion::Read(target) == expected)) throw std::runtime_error("The file changed on disk. Reopen it before saving.");
        if (!MoveFileExW(temporary.c_str(), target.c_str(), MOVEFILE_WRITE_THROUGH |
                         (expected.exists ? MOVEFILE_REPLACE_EXISTING : 0)))
            throw std::runtime_error("Cannot replace saved file");
        committed = true;
    }
};
