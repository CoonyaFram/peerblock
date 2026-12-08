"""Exercise the staged binaries on a clean Windows host with no PeerBlock driver."""
import ctypes
from ctypes import wintypes
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET


def check_image(path, subsystem):
    data = path.read_bytes()
    pe, = struct.unpack_from("<I", data, 60)
    assert data[:2] == b"MZ" and data[pe:pe + 4] == b"PE\0\0", path
    machine, sections = struct.unpack_from("<HH", data, pe + 4)
    opt_size, = struct.unpack_from("<H", data, pe + 20)
    opt = pe + 24
    assert machine == 0x8664 and struct.unpack_from("<H", data, opt)[0] == 0x20B, path
    image_subsystem, flags = struct.unpack_from("<HH", data, opt + 68)
    assert image_subsystem == subsystem, (path, image_subsystem)
    assert flags & 0x140 == 0x140, f"{path} lacks ASLR or NX"
    if subsystem == 1:
        assert flags & 0x80, f"{path} lacks FORCE_INTEGRITY"
        alignment, = struct.unpack_from("<I", data, opt + 32)
        assert alignment >= 4096, f"{path} uses sub-page section alignment"
    for i in range(sections):
        section = opt + opt_size + i * 40
        flags, = struct.unpack_from("<I", data, section + 36)
        assert flags & 0xA0000000 != 0xA0000000, f"{path} contains a writable executable section"


user = ctypes.WinDLL("user32", use_last_error=True)
enum_callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
user.EnumWindows.argtypes = [enum_callback, wintypes.LPARAM]
user.EnumChildWindows.argtypes = [wintypes.HWND, enum_callback, wintypes.LPARAM]
user.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
user.GetDlgItem.argtypes = [wintypes.HWND, ctypes.c_int]
user.GetDlgItem.restype = wintypes.HWND
user.IsWindow.argtypes = [wintypes.HWND]
user.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
user.SendMessageTimeoutW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM,
                                      wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t)]


def process_windows(pid):
    windows = {}

    @enum_callback
    def visit(hwnd, unused):
        owner = wintypes.DWORD()
        user.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid:
            title = ctypes.create_unicode_buffer(256)
            user.GetWindowTextW(hwnd, title, len(title))
            if title.value:
                windows[title.value] = hwnd
        return True

    user.EnumWindows(visit, 0)
    return windows


def dialog_text(hwnd):
    labels = []

    @enum_callback
    def visit(child, unused):
        buf = ctypes.create_unicode_buffer(2048)
        copied = ctypes.c_size_t()
        # WM_GETTEXT uses Windows' built-in cross-process marshalling for dialog controls.
        if user.SendMessageTimeoutW(child, 0x000D, len(buf), ctypes.addressof(buf),
                                    2, 500, ctypes.byref(copied)) and copied.value:
            labels.append(buf.value)
        return True

    user.EnumChildWindows(hwnd, visit, 0)
    return " ".join(labels)


def dismiss(proc, title, expected):
    deadline = time.monotonic() + 30
    windows = {}
    while proc.poll() is None and time.monotonic() < deadline:
        windows = process_windows(proc.pid)
        hwnd = windows.get(title)
        if hwnd and expected in dialog_text(hwnd):
            button = user.GetDlgItem(hwnd, 1)
            if not button:
                raise RuntimeError(f"{title} has no OK button")
            result = ctypes.c_size_t()
            # Activate the actual OK control so the system dialog receives BN_CLICKED with its HWND.
            user.SendMessageTimeoutW(button, 0x00F5, 0, 0, 2, 2000, ctypes.byref(result))  # BM_CLICK
            for _ in range(20):
                if not user.IsWindow(hwnd):
                    return
                time.sleep(0.05)
            if not user.PostMessageW(hwnd, 0x0010, 0, 0):  # WM_CLOSE for an inactive desktop
                raise ctypes.WinError(ctypes.get_last_error())
            for _ in range(20):
                if not user.IsWindow(hwnd):
                    return
                time.sleep(0.05)
        time.sleep(0.1)
    raise RuntimeError(f"Expected {title!r}. Windows {list(windows)}, exit {proc.poll()}")


def startup(exe, recovery):
    config = b"<PeerBlock><Settings><LastVersionRun>65535</LastVersionRun></Settings><Logging><LogSize>173</LogSize></Logging></PeerBlock>"
    config = config.ljust(4096, b" ")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        app = root / "peerblock.exe"
        shutil.copy2(exe, app)
        primary = root / "peerblock.conf"
        backup = root / "peerblock.conf.bak"
        primary.write_bytes(b"<WrongRoot/>" if recovery else config)
        backup.write_bytes(config)
        proc = subprocess.Popen([str(app)], cwd=root)
        try:
            if recovery:
                dismiss(proc, "Configuration File Error", "last known good configuration")
            dismiss(proc, "Driver Error", "Filtering is inactive")
            try:
                code = proc.wait(timeout=20)
            except subprocess.TimeoutExpired as error:
                remaining = [f"{title}: {dialog_text(hwnd)[:240]}" for title, hwnd in process_windows(proc.pid).items()]
                raise RuntimeError(f"Application remained open after the driver warning: {remaining}") from error
            assert code == 1060, f"Missing driver exit code {code}"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        assert backup.read_bytes() == config, "Failed startup overwrote the last good configuration"
        if recovery:
            assert primary.with_suffix(".conf.failed").read_bytes() == b"<WrongRoot/>"
            assert ET.parse(primary).findtext("./Logging/LogSize") == "173"
        else:
            assert primary.read_bytes() == config, "Failed startup changed the configuration"


if __name__ == "__main__":
    try:
        package = Path(sys.argv[1]).resolve()
        exe = package / "peerblock.exe"
        check_image(exe, 2)
        check_image(package / "driver/pbfilter.sys", 1)
        print("PASS x64 PE headers, NX, ASLR, section permissions and driver integrity")
        startup(exe, recovery=False)
        startup(exe, recovery=True)
        print("PASS missing driver, intact configuration and backup recovery")
    except Exception as error:
        print(f"::error::{error}", flush=True)
        raise
