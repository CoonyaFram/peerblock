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

#include "driver.h"
#include "win32_error.h"
#include <vector>

namespace {
SERVICE_STATUS_PROCESS statusOf(SC_HANDLE service)
{
    SERVICE_STATUS_PROCESS status = {};
    DWORD bytes = 0;
    if (!QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status), sizeof(status), &bytes))
        throw win32_error("QueryServiceStatusEx");
    return status;
}

SERVICE_STATUS_PROCESS waitStable(SC_HANDLE service)
{
    const DWORD started = GetTickCount();
    for (;;) {
        SERVICE_STATUS_PROCESS status = statusOf(service);
        if (status.dwCurrentState != SERVICE_START_PENDING && status.dwCurrentState != SERVICE_STOP_PENDING)
            return status;
        if (GetTickCount() - started >= 30000) throw win32_error("Wait for driver service", ERROR_TIMEOUT);
        Sleep(100);
    }
}

std::wstring servicePath(std::wstring path)
{
    if (path.size() > 1 && path.front() == L'"' && path.back() == L'"')
        path = path.substr(1, path.size() - 2);
    if (path.compare(0, 4, L"\\??\\") == 0) path.erase(0, 4);
    if (_wcsnicmp(path.c_str(), L"\\SystemRoot\\", 12) == 0) path.erase(0, 12);
    if (_wcsnicmp(path.c_str(), L"System32\\", 9) == 0) {
        wchar_t windows[MAX_PATH + 1];
        UINT length = GetWindowsDirectoryW(windows, MAX_PATH + 1);
        if (!length || length > MAX_PATH) throw win32_error("GetWindowsDirectoryW");
        path = std::wstring(windows) + L"\\" + path;
    }
    return path;
}
}

driver::driver() : removable(false), m_dev(INVALID_HANDLE_VALUE), m_stopOnClose(false), m_deleteOnClose(false) {}

driver::~driver()
{
    try { close(); }
    catch (const std::exception &) { OutputDebugStringW(L"PeerBlock: driver service cleanup failed\n"); }
}

void driver::load(const std::wstring &name)
{
    std::vector<wchar_t> file(MAX_PATH);
    for (;;) {
        DWORD length = GetModuleFileNameW(NULL, file.data(), static_cast<DWORD>(file.size()));
        if (!length) throw win32_error("GetModuleFileNameW");
        if (length < file.size()) break;
        if (file.size() >= 32768) throw win32_error("Driver path", ERROR_FILENAME_EXCED_RANGE);
        file.resize(file.size() * 2);
    }
    std::wstring path(file.data());
    path.resize(path.find_last_of(L'\\') + 1);
    load(name, L"\\??\\" + path + name + L".sys");
}

void driver::load(const std::wstring &name, const std::wstring &file)
{
    load(name, file, L"\\\\.\\" + name);
}

void driver::load(const std::wstring &name, const std::wstring &file, const std::wstring &devfile)
{
    if (m_service) throw std::logic_error("driver already loaded");
    m_devfile = devfile;
    service_handle manager(OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
    if (!manager) throw win32_error("OpenSCManagerW");
    DWORD access = SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG;
    if (removable) access |= SERVICE_CHANGE_CONFIG | SERVICE_STOP | DELETE;
    const DWORD started = GetTickCount();
    for (;;) {
        service_handle service(OpenServiceW(manager.get(), name.c_str(), access));
        DWORD error = service ? ERROR_SUCCESS : GetLastError();
        if (error == ERROR_SERVICE_DOES_NOT_EXIST) {
            service.reset(CreateServiceW(manager.get(), name.c_str(), name.c_str(), access,
                SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
                file.c_str(), NULL, NULL, NULL, NULL, NULL));
            if (service) {
                m_service = std::move(service);
                m_deleteOnClose = removable;
                return;
            }
            error = GetLastError();
        }
        if (service) {
            DWORD bytes = 0;
            if (QueryServiceConfigW(service.get(), NULL, 0, &bytes) || GetLastError() != ERROR_INSUFFICIENT_BUFFER)
                throw win32_error("QueryServiceConfigW");
            std::vector<BYTE> buffer(bytes);
            auto config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
            if (!QueryServiceConfigW(service.get(), config, bytes, &bytes)) throw win32_error("QueryServiceConfigW");
            if (config->dwServiceType != SERVICE_KERNEL_DRIVER) throw win32_error("Driver service type", ERROR_SERVICE_EXISTS);
            if (_wcsicmp(servicePath(config->lpBinaryPathName).c_str(), servicePath(file).c_str()) != 0) {
                if (!removable || waitStable(service.get()).dwCurrentState != SERVICE_STOPPED)
                    throw win32_error("Driver service path is in use", ERROR_SERVICE_EXISTS);
                if (!ChangeServiceConfigW(service.get(), SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                    file.c_str(), NULL, NULL, NULL, NULL, NULL, NULL)) throw win32_error("ChangeServiceConfigW");
            }
            m_service = std::move(service);
            return;
        }
        if ((error != ERROR_SERVICE_MARKED_FOR_DELETE && error != ERROR_SERVICE_EXISTS) ||
            GetTickCount() - started >= 30000) throw win32_error("Open or create driver service", error);
        Sleep(100);
    }
}

void driver::openInstalled(const std::wstring &name, const std::wstring &device)
{
    if (m_service) throw std::logic_error("driver service is already open");
    service_handle manager(OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT));
    if (!manager) throw win32_error("OpenSCManagerW");
    m_devfile = device;
    m_service.reset(OpenServiceW(manager.get(), name.c_str(), SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS));
    if (!m_service) throw win32_error("Open installed PeerBlock driver");
    if (statusOf(m_service.get()).dwServiceType != SERVICE_KERNEL_DRIVER)
        throw win32_error("Expected a kernel driver service", ERROR_INVALID_DATA);
}

bool driver::isrunning()
{
    return m_service && waitStable(m_service.get()).dwCurrentState == SERVICE_RUNNING;
}

void driver::start(bool gethandle)
{
    if (!m_service) throw std::logic_error("driver service is not open");
    if (m_dev != INVALID_HANDLE_VALUE) return;
    if (!isrunning()) {
        DWORD started = GetTickCount();
        bool startedHere = true;
        while (!StartServiceW(m_service.get(), 0, NULL)) {
            DWORD error = GetLastError();
            if (error == ERROR_SERVICE_ALREADY_RUNNING) { startedHere = false; break; }
            if (error != ERROR_SERVICE_DATABASE_LOCKED || GetTickCount() - started >= 30000)
                throw win32_error("StartServiceW", error);
            Sleep(100);
        }
        SERVICE_STATUS_PROCESS state = waitStable(m_service.get());
        if (state.dwCurrentState != SERVICE_RUNNING)
            throw win32_error("Start driver", state.dwWin32ExitCode ? state.dwWin32ExitCode : ERROR_SERVICE_NOT_ACTIVE);
        m_stopOnClose = gethandle && startedHere;
    }
    if (gethandle) {
        m_dev = CreateFileW(m_devfile.c_str(), GENERIC_READ | GENERIC_WRITE, 0, NULL,
            OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (m_dev == INVALID_HANDLE_VALUE) {
            DWORD error = GetLastError();
            if (error == ERROR_SHARING_VIOLATION) m_stopOnClose = false;
            throw win32_error("Open driver device", error);
        }
        m_stopOnClose = true;
        m_deleteOnClose = removable;
    }
}

void driver::stop()
{
    if (m_dev != INVALID_HANDLE_VALUE) { CloseHandle(m_dev); m_dev = INVALID_HANDLE_VALUE; }
    if (!m_stopOnClose) return;
    if (waitStable(m_service.get()).dwCurrentState != SERVICE_STOPPED) {
        SERVICE_STATUS status = {};
        if (!ControlService(m_service.get(), SERVICE_CONTROL_STOP, &status)) {
            DWORD error = GetLastError();
            if (error != ERROR_SERVICE_NOT_ACTIVE) throw win32_error("Stop driver service", error);
        }
        if (waitStable(m_service.get()).dwCurrentState != SERVICE_STOPPED)
            throw win32_error("Wait for driver stop", ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
    }
    m_stopOnClose = false;
}

void driver::close()
{
    if (!m_service) return;
    stop();
    if (m_deleteOnClose && !DeleteService(m_service.get())) {
        DWORD error = GetLastError();
        if (error != ERROR_SERVICE_MARKED_FOR_DELETE) throw win32_error("DeleteService", error);
    }
    m_service.reset();
    m_deleteOnClose = false;
}

DWORD driver::rawio(DWORD ioctl, void *inbuf, DWORD insize, void *outbuf, DWORD outsize, OVERLAPPED *ovl)
{
    DWORD bytes = 0;
    OVERLAPPED local = {};
    if (!ovl) {
        local.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!local.hEvent) return GetLastError();
        ovl = &local;
    }
    BOOL ok = DeviceIoControl(m_dev, ioctl, inbuf, insize, outbuf, outsize, &bytes, ovl);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    if (error == ERROR_IO_PENDING) {
        if (local.hEvent && !GetOverlappedResult(m_dev, ovl, &bytes, TRUE))
            error = GetLastError();
        else
            error = ERROR_SUCCESS;
    }
    if (local.hEvent) CloseHandle(local.hEvent);
    return error;

} // End of rawio()



DWORD driver::read(DWORD ioctl, void *buf, DWORD size, OVERLAPPED *ovl)
{
	return rawio(ioctl, 0, 0, buf, size, ovl);

} // End of read()



DWORD driver::write(DWORD ioctl, void *buf, DWORD size, OVERLAPPED *ovl)
{
	return rawio(ioctl, buf, size, 0, 0, ovl);

} // End of write()



DWORD driver::cancelio()
{
	BOOL ret = CancelIo(m_dev);
	return ret ? ERROR_SUCCESS : GetLastError();

} // End of cancelio()



DWORD driver::getresult(OVERLAPPED *ovl)
{
	DWORD bytes;

	BOOL ret = GetOverlappedResult(m_dev, ovl, &bytes, TRUE);
	return ret ? ERROR_SUCCESS : GetLastError();

} // End of getresult()
