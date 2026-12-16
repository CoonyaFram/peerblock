"""Exercise the staged binaries on a clean Windows host with no PeerBlock driver."""
import ctypes
from ctypes import wintypes
from pathlib import Path
import hashlib
import socket
import sqlite3
from contextlib import closing, contextmanager
import traceback
import winreg
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET


def check_driver_absent():
    for service in ("pbfilter", "PeerBlockFilter11"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\" + service):
                raise AssertionError(f"{service} is installed. This test requires a host without a PeerBlock driver.")
        except FileNotFoundError:
            pass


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
user.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user.GetDlgCtrlID.argtypes = [wintypes.HWND]
user.GetDlgItem.argtypes = [wintypes.HWND, ctypes.c_int]
user.GetDlgItem.restype = wintypes.HWND
user.GetMenu.argtypes = [wintypes.HWND]
user.GetMenu.restype = wintypes.HMENU
user.GetSubMenu.argtypes = [wintypes.HMENU, ctypes.c_int]
user.GetSubMenu.restype = wintypes.HMENU
user.GetMenuStringW.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.LPWSTR, ctypes.c_int, wintypes.UINT]
user.GetMenuState.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.UINT]
user.GetDpiAwarenessContextForProcess.argtypes = [wintypes.HANDLE]
user.GetDpiAwarenessContextForProcess.restype = wintypes.HANDLE
user.AreDpiAwarenessContextsEqual.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
user.IsWindow.argtypes = [wintypes.HWND]
user.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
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


def controls(hwnd):
    items = []

    @enum_callback
    def visit(child, unused):
        buf = ctypes.create_unicode_buffer(2048)
        name = ctypes.create_unicode_buffer(80)
        user.GetClassNameW(child, name, len(name))
        copied = ctypes.c_size_t()
        user.SendMessageTimeoutW(child, 0x000D, len(buf), ctypes.addressof(buf), 2, 500, ctypes.byref(copied))
        items.append((child, name.value, buf.value, user.GetDlgCtrlID(child)))
        return True

    user.EnumChildWindows(hwnd, visit, 0)
    return items


def dialog_text(hwnd):
    return " ".join(item[2] for item in controls(hwnd))


def dismiss(proc, title, expected, on_open=None):
    deadline = time.monotonic() + 30
    windows = {}
    found = None
    while proc.poll() is None and time.monotonic() < deadline:
        windows = process_windows(proc.pid)
        hwnd = windows.get(title)
        if found and hwnd != found:
            return
        if hwnd:
            items = controls(hwnd)
            if expected in " ".join(item[2] for item in items):
                if on_open and not found:
                    on_open()
                found = hwnd
                result = ctypes.c_size_t()
                for button, name, label, control_id in items:
                    if name.lower() == "button" and (label.replace("&", "").strip() == "OK" or control_id == 1):
                        user.SendMessageTimeoutW(button, 0x00F5, 0, 0, 2, 1000, ctypes.byref(result))  # BM_CLICK
                        break
                if user.IsWindow(hwnd):
                    user.SendMessageTimeoutW(hwnd, 0x0010, 0, 0, 2, 1000, ctypes.byref(result))  # WM_CLOSE
        time.sleep(0.1)
    if found and (proc.poll() is not None or not user.IsWindow(found)):
        return
    details = [(name, label[:120], identifier) for _, name, label, identifier in controls(found)] if found else []
    raise RuntimeError(f"Expected {title!r}. Windows {list(windows)}, controls {details}, exit {proc.poll()}")


VIEWER = "PeerBlock Viewer - Filtering inactive"
BROWSER = "Browse filter lists - Viewer session"


def wait_dialog(proc, title, expected=""):
    until = time.monotonic() + 15
    while proc.poll() is None and time.monotonic() < until:
        hwnd = process_windows(proc.pid).get(title)
        if hwnd and expected in dialog_text(hwnd):
            return hwnd
        time.sleep(0.05)
    windows = {name: dialog_text(window)[:180] for name, window in process_windows(proc.pid).items()}
    raise RuntimeError(f"Waiting for {title!r}, {expected!r}. Windows {windows}, exit {proc.poll()}")


def command(hwnd, control):
    assert user.PostMessageW(hwnd, 0x0111, control, 0)


def message(hwnd, msg, w=0, l=0):
    result = ctypes.c_size_t()
    assert hwnd and user.SendMessageTimeoutW(hwnd, msg, w, l, 2, 3000, ctypes.byref(result)), (hwnd, msg)
    return result.value


def set_text(hwnd, control, value):
    text = ctypes.create_unicode_buffer(value)
    message(user.GetDlgItem(hwnd, control), 0x000C, 0, ctypes.addressof(text))


@contextmanager
def package_directory(label):
    # The Arm64 emulator can retain a mapped x64 image briefly after process exit.
    root = Path(tempfile.mkdtemp(prefix=f"peerblock-{label}-"))
    try:
        yield root
    finally:
        for attempt in range(40):
            try:
                shutil.rmtree(root)
                break
            except PermissionError as error:
                if error.winerror not in (5, 32, 33) or attempt == 39:
                    raise
                time.sleep(0.15)


def snapshot(root):
    return {p.relative_to(root): (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).digest())
            for p in root.rglob("*") if p.is_file()}


@contextmanager
def display_preference():
    path = r"Software\PeerBlock"
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE)
        created = False
    except FileNotFoundError:
        key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE)
        created = True
    with key:
        try:
            previous = winreg.QueryValueEx(key, "DisplayLanguage")
        except FileNotFoundError:
            previous = None

        def choose(value):
            if value is not None:
                winreg.SetValueEx(key, "DisplayLanguage", 0, winreg.REG_SZ, value)
            else:
                try:
                    winreg.DeleteValue(key, "DisplayLanguage")
                except FileNotFoundError:
                    pass

        try:
            yield key, choose
        finally:
            if previous is None:
                choose(None)
            else:
                winreg.SetValueEx(key, "DisplayLanguage", 0, previous[1], previous[0])
            if created and winreg.QueryInfoKey(key)[:2] == (0, 0):
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)


@contextmanager
def running(app, *arguments):
    proc = subprocess.Popen([str(app), *arguments], cwd=app.parent)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc._handle.Close()


def language_menu(window, checked):
    options = user.GetSubMenu(user.GetMenu(window), 0)
    for command_id, label in ((40101, "English"), (40102, "日本語")):
        value = ctypes.create_unicode_buffer(32)
        assert user.GetMenuStringW(options, command_id, value, len(value), 0) and value.value == label
        state = user.GetMenuState(options, command_id, 0)
        assert state != -1 and bool(state & 8) == (command_id == checked), (label, state)


def language_test(exe, key, choose):
    ja_title = "PeerBlock 閲覧モード - 通信の遮断は無効"
    ja_browser = "フィルターリストを閲覧 - 閲覧モード"
    os_is_ja = ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3ff == 0x11
    auto_title = ja_title if os_is_ja else VIEWER
    with package_directory("language") as root:
        app = root / "peerblock.exe"
        shutil.copy2(exe, app)
        shutil.copytree(exe.parent / "examples", root / "examples")
        (root / "custom.ipset").write_text("203.0.113.7\n")
        # This user-defined source happens to have the same name as a translatable UI caption.
        (root / "peerblock.conf").write_text(
            "<PeerBlock><Lists><List><File>custom.ipset</File><Description>Inbound</Description>"
            "</List></Lists></PeerBlock>", encoding="utf-8")
        before = snapshot(root)
        for preference in (None, "invalid"):
            choose(preference)
            with running(app, "--view") as proc:
                main = wait_dialog(proc, auto_title, "項目 1 件" if os_is_ja else "1 entries")
                language_menu(main, 40102 if os_is_ja else 40101)
                command(main, 2)
                assert proc.wait(timeout=15) == 0

        choose("en")
        with running(app, "--view") as proc:
            main = wait_dialog(proc, VIEWER, "1 lists, 1 entries")
            language_menu(main, 40101)
            command(main, 40102)
            assert wait_dialog(proc, ja_title, "通信の遮断は無効") == main
            language_menu(main, 40102)
            assert "リスト 1 件、項目 1 件" in dialog_text(main) and "すべての項目を表示" in dialog_text(main)
            command(main, 1082)
            wait_dialog(proc, ja_title, "このフォルダーに保存済み履歴はありません")
            command(main, 40101)
            wait_dialog(proc, VIEWER, "No saved history in this folder")
            command(main, 40102)
            wait_dialog(proc, ja_title, "このフォルダーに保存済み履歴はありません")
            command(main, 4933)
            example = wait_dialog(proc, "遮断の例 - 一致したリスト", "2 件")
            assert "192.0.2.7" in dialog_text(example) and "受信" in dialog_text(example)
            command(example, 4912)
            browser = wait_dialog(proc, ja_browser, "2 件")
            set_text(browser, 4913, "Inbound")
            wait_dialog(proc, ja_browser, "1 件")
            set_text(browser, 4913, "203.0.113.7")
            wait_dialog(proc, ja_browser, "1 件")
            command(browser, 2)
            wait_dialog(proc, ja_title, "リスト 3 件、項目 3 件")
            command(main, 4934)
            manager = wait_dialog(proc, "リスト管理 - 閲覧モード")
            select_list_row(manager, 0)
            command(manager, 1064)
            editor = wait_dialog(proc, "許可・除外リスト", "リストを保存")
            command(editor, 1026)
            entry = wait_dialog(proc, "許可・除外する IP 範囲", "開始 IP")
            assert "全リストで許可" in dialog_text(entry)
            command(entry, 2)
            wait_closed(entry)
            command(editor, 2)
            wait_closed(editor)
            command(manager, 1026)
            add = wait_dialog(proc, "リストを追加", "ファイル")
            assert "インターネットのIPだけに適用" in dialog_text(add)
            assert message(user.GetDlgItem(add, 4921), 0x00F0) == 1  # BM_GETCHECK
            combo = user.GetDlgItem(add, 4910)
            for index, label in enumerate(("受信", "送信", "双方向")):
                value = ctypes.create_unicode_buffer(64)
                message(combo, 0x0148, index, ctypes.addressof(value))  # CB_GETLBTEXT
                assert value.value == label, value.value
            command(add, 2)
            user.PostMessageW(manager, 0x0010, 0, 0)
            command(main, 40101)
            assert wait_dialog(proc, VIEWER, "3 lists, 3 entries") == main
            language_menu(main, 40101)
            command(main, 40102)
            wait_dialog(proc, ja_title, "項目 3 件")
            command(main, 2)
            assert proc.wait(timeout=15) == 0
        assert winreg.QueryValueEx(key, "DisplayLanguage") == ("ja", winreg.REG_SZ)
        with running(app, "--view") as proc:
            main = wait_dialog(proc, ja_title, "項目 1 件")
            language_menu(main, 40102)
            command(main, 2)
            assert proc.wait(timeout=15) == 0
        assert snapshot(root) == before, "Switching language modified a list or viewer configuration"

def view_package(exe, state):
    with package_directory(state) as root:
        app = root / "peerblock.exe"
        shutil.copy2(exe, app)
        shutil.copytree(exe.parent / "examples", root / "examples")
        history = root / "history.db"
        if state != "fresh":
            # Missing IDs force migrations in live mode. The viewer must read this backup in place.
            (root / "peerblock.conf").write_text("<WrongRoot/>")
            key = "f60b92cf-f566-4ff8-a5b7-1d60cfc087c5"
            (root / "peerblock.conf.bak").write_text(f"""<PeerBlock><Lists>
                <List><File>ローカル.netset</File><Description>Local range</Description><Direction>1</Direction></List>
                <List><Key>{key}</Key><Url>https://example.invalid/ipset</Url><Description>Cached hosts</Description>
                <Direction>2</Direction></List><List><File>missing.txt</File></List></Lists></PeerBlock>""", encoding="utf-8")
            (root / "ローカル.netset").write_text("198.51.100.0/24\n")
            (root / "lists").mkdir()
            (root / "lists" / (key + ".list")).write_text("198.51.100.7\n")
            with closing(sqlite3.connect(history)) as db:
                db.executescript("""create table t_names (id integer primary key, name text);
                    insert into t_names values(1,'saved entry');
                    create table t_history(time real,nameid integer,source integer,sourceport integer,
                                           destination integer,destport integer,protocol integer,action integer);
                    insert into t_history values(julianday('now'),1,123,443,456,789,6,1);""")
                if state == "current":
                    db.executescript("""alter table t_history add column originid integer;
                        create table t_origins(id integer primary key, details text unique);""")
        trial_file = root / "trial-only.ipset"
        trial_file.write_text("203.0.113.17\n")
        before = snapshot(root)
        args = ["--view"]
        proc = subprocess.Popen([str(app), *args], cwd=root)
        try:
            main = wait_dialog(proc, VIEWER, "No lists yet" if state == "fresh" else "3 lists, 2 entries")
            notice = dialog_text(main)
            assert "Filtering is inactive" in notice and "session" in notice
            if state == "fresh":
                assert "No live traffic" in notice
                command(main, 1082)  # history without a database
                wait_dialog(proc, VIEWER, "No saved history")
                command(main, 4933)  # open simulated block
                example = wait_dialog(proc, "Example block - matching lists", "2 entries")
                assert "192.0.2.7" in dialog_text(example)
                command(example, 4912)  # find address in current lists
                browser = wait_dialog(proc, BROWSER, "2 entries")
                combo = user.GetDlgItem(browser, 4910)
                message(combo, 0x014E, 2)  # CB_SETCURSEL, Outbound
                command(browser, 4910 | (1 << 16))  # CBN_SELCHANGE
                wait_dialog(proc, BROWSER, "1 entries")
                command(browser, 2)
                wait_dialog(proc, VIEWER, "2 lists, 2 entries")
            else:
                assert "missing.txt" in notice and "Unavailable: 1" in notice
                command(main, 4912)
                browser = wait_dialog(proc, BROWSER, "2 entries")
                set_text(browser, 4913, "198.51.100.7")
                wait_dialog(proc, BROWSER, "2 entries")
                set_text(browser, 4913, "Cached hosts")
                wait_dialog(proc, BROWSER, "1 entries")
                command(browser, 2)
                if state == "legacy":
                    with closing(sqlite3.connect(history)) as lock:
                        lock.execute("begin exclusive")
                        command(main, 1082)
                        dismiss(proc, "Saved history unavailable", "in use")
                command(main, 1082)
                saved = wait_dialog(proc, "Saved history - Viewer session")
                rows = next(h for h, cls, _, cid in controls(saved) if cls == "SysListView32" and cid == 100)
                assert message(rows, 0x1004) == 1, "Saved history row was not displayed"  # LVM_GETITEMCOUNT
                command(saved, 40023)  # A stale Clear Database command must also be ignored.
                assert user.PostMessageW(saved, 0x0010, 0, 0)
            command(main, 4934)
            manager = wait_dialog(proc, "List Manager - Viewer session")
            command(manager, 1026)  # Existing Add List dialog.
            add = wait_dialog(proc, "Add List")
            set_text(add, 1036, "Session range")
            # Use the existing local-file control and verify this addition reaches the actual browser.
            local = next(h for h, cls, label, _ in controls(add) if cls.lower() == "button" and label == "Add File:")
            message(local, 0x00F5)  # BM_CLICK
            set_text(add, 1029, str(trial_file))
            command(add, 1)
            command(manager, 4912)
            browser = wait_dialog(proc, BROWSER)
            set_text(browser, 4913, "Session range")
            wait_dialog(proc, BROWSER, "1 entries")
            command(browser, 2)
            command(main, 2)
            assert proc.wait(timeout=15) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc._handle.Close()
        after = snapshot(root)
        assert after == before, f"Viewer changed files: {[str(p) for p in after.keys() | before.keys() if after.get(p) != before.get(p)]}"


def exception_rows(root):
    lines = (root / "lists" / "exceptions.tsv").read_text(encoding="utf-8").splitlines()
    assert lines[0] == "First IPv4\tLast IPv4\tDirection\tTarget" and lines[-1] == "# End of PeerBlock exceptions"
    return [tuple(line.split("\t")) for line in lines[1:-1]]


def wait_closed(hwnd):
    until = time.monotonic() + 10
    while user.IsWindow(hwnd) and time.monotonic() < until:
        time.sleep(0.05)
    assert not user.IsWindow(hwnd), f"Dialog is still open: {dialog_text(hwnd)[:200]}"


def select_list_row(dialog, index):
    rows = user.GetDlgItem(dialog, 1002)
    assert index < message(rows, 0x1004)  # LVM_GETITEMCOUNT
    message(rows, 0x0100, 0x24)  # WM_KEYDOWN, VK_HOME
    for _ in range(index):
        message(rows, 0x0100, 0x28)  # VK_DOWN
    assert message(rows, 0x100C, -1, 2) == index, ("Selected row", index)  # LVM_GETNEXTITEM, LVNI_SELECTED


def exception_editor(proc, main):
    command(main, 4934)
    manager = wait_dialog(proc, "List Manager - Viewer session")
    select_list_row(manager, 0)
    command(manager, 1064)
    return manager, wait_dialog(proc, "Allow and exclusion list", "Save list writes")


def exception_list_test(exe):
    key = "f60b92cf-f566-4ff8-a5b7-1d60cfc087c5"
    with package_directory("exception-list") as root:
        app = root / "peerblock.exe"
        shutil.copy2(exe, app)
        shutil.copytree(exe.parent / "examples", root / "examples")
        (root / "feed.ipset").write_text("198.51.100.0/24\n")
        (root / "peerblock.conf").write_text(f"""<PeerBlock><Lists>
            <List><Key>{key}</Key><File>feed.ipset</File><Description>Scanner</Description><Type>block</Type></List>
            <List><Key>5b786310-5a01-477f-81bc-b898254c8deb</Key><Url>https://sample:private@example.invalid/@feed?account=17</Url></List>
            <Exception><Target/><First>3221225991</First><Last>3221225991</Last><Direction>1</Direction></Exception>
            </Lists></PeerBlock>""", encoding="utf-8")
        before = snapshot(root)
        filename = Path("lists/exceptions.tsv")
        with running(app, "--view") as proc:
            main = wait_dialog(proc, VIEWER, "3 lists, 2 entries")
            manager, editor = exception_editor(proc, main)
            select_list_row(editor, 0)
            command(editor, 1027)
            entry = wait_dialog(proc, "Allow or exclude an IP range", "192.0.2.7")
            assert message(user.GetDlgItem(entry, 4910), 0x0147) == 0  # inbound
            command(entry, 2)
            wait_closed(entry)
            command(editor, 1026)
            entry = wait_dialog(proc, "Allow or exclude an IP range")
            target = user.GetDlgItem(entry, 4942)
            public_name = ctypes.create_unicode_buffer("https://example.invalid/@feed")
            assert message(target, 0x0158, -1, ctypes.addressof(public_name)) < message(target, 0x0146)
            scanner = ctypes.create_unicode_buffer("Scanner")
            source = message(target, 0x0158, -1, ctypes.addressof(scanner))  # CB_FINDSTRINGEXACT
            assert source < message(target, 0x0146)  # CB_GETCOUNT
            message(target, 0x014E, source)
            direction = user.GetDlgItem(entry, 4910)
            message(direction, 0x014E, 1)  # outbound
            set_text(entry, 4943, "198.51.100.12")
            set_text(entry, 4944, "198.51.100.1")
            command(entry, 1)
            dismiss(proc, "Invalid list entry", "ordered addresses of the same family")
            set_text(entry, 4943, "198.51.100.1")
            set_text(entry, 4944, "198.51.100.12")
            command(entry, 1)
            prompt = wait_dialog(proc, "Confirm exception", "12 addresses")
            assert "Scanner" in dialog_text(prompt) and "Outbound" in dialog_text(prompt)
            command(prompt, 6)  # IDYES
            wait_closed(entry)
            assert snapshot(root) == before, "The viewer wrote before Save list"
            command(editor, 1)
            wait_closed(editor)
            assert user.PostMessageW(manager, 0x0010, 0, 0)
            wait_closed(manager)
            assert exception_rows(root) == [("192.0.2.7", "192.0.2.7", "inbound", "all"),
                                            ("198.51.100.1", "198.51.100.12", "outbound", "list:" + key)]
            command(main, 4933)
            wait_dialog(proc, VIEWER, "current session allows the example inbound IP 192.0.2.7")
            command(main, 2)
            assert proc.wait(timeout=15) == 0
        after = snapshot(root)
        assert set(after) == set(before) | {filename} and all(after[path] == value for path, value in before.items())

        with running(app, "--view") as proc:
            main = wait_dialog(proc, VIEWER, "3 lists, 3 entries")
            manager, editor = exception_editor(proc, main)
            select_list_row(editor, 1)
            command(editor, 1027)
            entry = wait_dialog(proc, "Allow or exclude an IP range", "198.51.100.12")
            assert "Scanner" in dialog_text(entry) and message(user.GetDlgItem(entry, 4910), 0x0147) == 1
            command(entry, 2)
            wait_closed(entry)
            for count in (2, 1):
                assert message(user.GetDlgItem(editor, 1002), 0x1004) == count
                select_list_row(editor, 0)
                command(editor, 1025)
                prompt = wait_dialog(proc, "Remove exception", "selected entry")
                command(prompt, 6)
                wait_closed(prompt)
            command(editor, 1)
            wait_closed(editor)
            assert exception_rows(root) == []
            assert user.PostMessageW(manager, 0x0010, 0, 0)
            wait_closed(manager)
            command(main, 4933)
            example = wait_dialog(proc, "Example block - matching lists", "2 entries")
            command(example, 2)
            wait_closed(example)
            command(main, 2)
            assert proc.wait(timeout=15) == 0

        with running(app, "--view") as proc:
            main = wait_dialog(proc, VIEWER, "2 lists, 1 entries")
            manager, editor = exception_editor(proc, main)
            assert message(user.GetDlgItem(editor, 1002), 0x1004) == 0, "Deleted legacy XML rule resurfaced"
            # Simulate a second writer. The open editor must refuse to overwrite the newer file.
            path = root / filename
            text = path.read_text(encoding="utf-8").replace("# End", "192.0.2.1\t192.0.2.1\tboth\tall\n# End")
            path.write_text(text, encoding="utf-8")
            command(editor, 1)
            dismiss(proc, "List editor error", "changed on disk")
            assert exception_rows(root) == [("192.0.2.1", "192.0.2.1", "both", "all")]
            command(editor, 2)
            wait_closed(editor)
            assert user.PostMessageW(manager, 0x0010, 0, 0)
            wait_closed(manager)
            command(main, 2)
            assert proc.wait(timeout=15) == 0


def wait_filter(proc):
    end = time.monotonic() + 35
    while time.monotonic() < end and proc.poll() is None:
        for name, hwnd in process_windows(proc.pid).items():
            if name.startswith("PeerBlock ") and name[10:11].isdigit():
                return hwnd
        time.sleep(0.05)
    windows = {name: dialog_text(w)[:300] for name,w in process_windows(proc.pid).items()}
    raise RuntimeError(f"Filtering did not finish starting: {windows}, exit {proc.poll()}")


def close_filter(proc, main):
    command(main, 40006)
    try:
        assert proc.wait(timeout=20) == 0
    except subprocess.TimeoutExpired:
        windows = {name: dialog_text(hwnd)[:250] for name, hwnd in process_windows(proc.pid).items()}
        raise RuntimeError(f"PeerBlock did not finish exiting: {windows}") from None


def connects(source, destination, mapped=False):
    family = socket.AF_INET6 if mapped else socket.AF_INET
    with socket.socket() as server, socket.socket(family, socket.SOCK_STREAM) as client:
        server.bind((destination, 0))
        server.listen(1)
        server.settimeout(1.5)
        target = server.getsockname()
        if mapped:
            client.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            source = "::ffff:" + source
            target = ("::ffff:" + destination, target[1])
        client.bind((source, 0))
        client.settimeout(1.5)
        try:
            client.connect(target)
            client.sendall(b"PB")
            peer, _ = server.accept()
            with peer:
                peer.settimeout(1.5)
                return peer.recv(2) == b"PB"
        except (TimeoutError, PermissionError, ConnectionRefusedError, ConnectionResetError):
            return False


def udp_delivered(src, dst):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        receiver.bind((f"127.77.0.{dst}", 0))
        receiver.settimeout(1)
        sender.bind((f"127.77.0.{src}", 0))
        try:
            sender.sendto(b"PeerBlock", receiver.getsockname())
            return receiver.recv(32) == b"PeerBlock"
        except (TimeoutError, PermissionError, ConnectionResetError):
            return False


def internet_scope(exe):
    """Exercise an old cached feed, a new import and an explicit inbound LAN block."""
    key = "e120b12c-dc21-47c0-bbcf-bbc272f6dddc"
    with package_directory("scope") as root:
        app = root / "peerblock.exe"
        shutil.copy2(exe, app)
        (root / "lists").mkdir()
        cache = root / "lists" / (key + ".list")
        original = b"127.77.0.3\n127.77.0.8\n203.0.112.0/23\n"
        cache.write_bytes(original)
        (root / "manual.ipset").write_text("127.77.0.8\n")
        (root / "import.ipset").write_text("127.77.0.3\n")
        conf = root / "peerblock.conf"
        conf.write_text(f"""<PeerBlock>
            <Settings><LastVersionRun>65535</LastVersionRun><AllowLocal>no</AllowLocal><RecentBlockWarntime>0</RecentBlockWarntime></Settings>
            <Updates><UpdateAtStartup>no</UpdateAtStartup><UpdateLists>no</UpdateLists><UpdatePeerBlock>no</UpdatePeerBlock></Updates>
            <Lists><List><File>manual.ipset</File><Direction>1</Direction></List>
            <List><Key>{key}</Key><CacheByKey>yes</CacheByKey><Url>https://example.invalid/feed</Url>
            <Description>Old feed</Description></List></Lists></PeerBlock>""")
        with running(app) as proc:
            main = wait_filter(proc)
            assert not connects("127.77.0.1", "127.77.0.3"), "Legacy feed silently changed scope"
            manager_button = next(h for h, _, _, cid in controls(main) if cid == 1016)
            assert user.PostMessageW(manager_button, 0x00F5, 0, 0)
            manager = wait_dialog(proc, "List Manager")
            assert message(user.GetDlgItem(manager, 4922), 0x00F0) == 1
            select_list_row(manager, 2)
            command(manager, 1027)
            edit = wait_dialog(proc, "Edit List", "Old feed")
            scope = user.GetDlgItem(edit, 4921)
            assert message(scope, 0x00F0) == 0
            message(scope, 0x00F5)
            set_text(edit, 1036, "Renamed feed")
            command(edit, 1)
            wait_closed(edit)
            command(manager, 1026)
            add = wait_dialog(proc, "Add List", "Apply only to Internet IPs")
            assert message(user.GetDlgItem(add, 4921), 0x00F0) == 1
            message(user.GetDlgItem(add, 1028), 0x00F5)  # Add File
            set_text(add, 1029, "import.ipset")
            assert message(user.GetDlgItem(add, 4921), 0x00F0) == 1
            command(add, 1)
            wait_closed(add)
            assert user.PostMessageW(manager, 0x0010, 0, 0)
            wait_closed(manager)
            end = time.monotonic() + 15
            while not connects("127.77.0.1", "127.77.0.3"):
                assert time.monotonic() < end, "Scope change was not applied to both lists"
                time.sleep(0.1)
            assert not connects("127.77.0.8", "127.77.0.15")
            assert connects("127.77.0.1", "127.77.0.8")
            close_filter(proc, main)
        saved = ET.parse(conf).findall("./Lists/List")
        assert {r.findtext("File"): r.findtext("InternetOnly") for r in saved if r.find("File") is not None} == {
            "manual.ipset": "no", "import.ipset": "yes"}
        feed = next(r for r in saved if r.findtext("Key") == key)
        assert feed.findtext("Description") == "Renamed feed" and feed.findtext("InternetOnly") == "yes"
        with running(app) as proc:
            main = wait_filter(proc)
            assert connects("127.77.0.1", "127.77.0.3") and not connects("127.77.0.8", "127.77.0.15")
            assert udp_delivered(1, 3) and not udp_delivered(8, 15)
            close_filter(proc, main)
        assert cache.read_bytes() == original


def native_ipv6(exe):
    """Only use loopback. Exercise packaged list browsing, WFP and exception reload."""
    def tcp4():
        return connects("127.77.0.1", "127.77.0.3")

    def loopback6(kind):
        with socket.socket(socket.AF_INET6, kind) as server, socket.socket(socket.AF_INET6, kind) as client:
            server.bind(("::1", 0))
            server.settimeout(1.5)
            client.settimeout(1.5)
            if kind == socket.SOCK_STREAM:
                server.listen(1)
            try:
                client.connect(server.getsockname())
                client.send(b"PB")
                if kind == socket.SOCK_DGRAM:
                    return server.recv(2) == b"PB"
                peer, _ = server.accept()
                with peer:
                    peer.settimeout(1.5)
                    return peer.recv(2) == b"PB"
            except (TimeoutError, PermissionError, ConnectionRefusedError, ConnectionResetError):
                return False

    tcp, udp = socket.SOCK_STREAM, socket.SOCK_DGRAM
    assert tcp4() and loopback6(tcp) and loopback6(udp), "Baseline loopback failed"
    with package_directory("ipv6") as root:
        app = root / "peerblock.exe"
        shutil.copy2(exe, app)
        (root / "lists").mkdir()
        (root / "dual.netset").write_text("127.77.0.3\n::1\n")
        conf = root / "peerblock.conf"
        settings = """<PeerBlock>
            <Settings><LastVersionRun>65535</LastVersionRun><AllowLocal>no</AllowLocal><RecentBlockWarntime>0</RecentBlockWarntime></Settings>
            <Updates><UpdateAtStartup>no</UpdateAtStartup><UpdateLists>no</UpdateLists><UpdatePeerBlock>no</UpdatePeerBlock></Updates>
            <Lists><List><File>dual.netset</File><Description>Mixed</Description><Direction>2</Direction>
            <InternetOnly>no</InternetOnly></List></Lists></PeerBlock>"""
        conf.write_text(settings)
        with running(app, "--view") as proc:
            main = wait_dialog(proc, VIEWER, "1 lists, 2 entries")
            command(main, 4912)
            browser = wait_dialog(proc, BROWSER, "2 entries")
            set_text(browser, 4913, "::ffff:127.77.0.3")
            wait_dialog(proc, BROWSER, "1 entries")
            set_text(browser, 4913, "")
            wait_dialog(proc, BROWSER, "2 entries")
            set_text(browser, 4913, "::1")
            wait_dialog(proc, BROWSER, "1 entries")
            command(browser, 2)
            wait_closed(browser)
            command(main, 2)
            assert proc.wait(timeout=15) == 0
        with running(app) as proc:
            main = wait_filter(proc)
            assert not tcp4() and not loopback6(tcp) and not loopback6(udp), "Mixed list not applied"
            message(main, 0x0111, 40003)
            assert tcp4() and loopback6(tcp) and loopback6(udp), "Pause left filters behind"
            message(main, 0x0111, 40002)
            assert not tcp4() and not loopback6(tcp), "Resume did not restore both families"
            close_filter(proc, main)
        assert tcp4() and loopback6(tcp)
        conf.write_text(settings.replace("no</InternetOnly>", "yes</InternetOnly>"))
        with running(app) as proc:
            main = wait_filter(proc)
            assert tcp4() and loopback6(tcp) and loopback6(udp), "Internet scope included loopback"
            close_filter(proc, main)
        conf.write_text(settings)
        with running(app, "--view") as proc:
            main = wait_dialog(proc, VIEWER, "1 lists, 2 entries")
            manager, editor = exception_editor(proc, main)
            command(editor, 1026)
            entry = wait_dialog(proc, "Allow or exclude an IP range", "Starting IP")
            message(user.GetDlgItem(entry, 4910), 0x014E, 1)  # outbound
            set_text(entry, 4943, "::1")
            set_text(entry, 4944, "127.77.0.3")
            command(entry, 1)
            dismiss(proc, "Invalid list entry", "ordered addresses of the same family")
            set_text(entry, 4944, "")
            command(entry, 1)
            wait_closed(entry)
            command(editor, 1)
            wait_closed(editor)
            assert user.PostMessageW(manager, 0x0010, 0, 0)
            wait_closed(manager)
            command(main, 2)
            assert proc.wait(timeout=15) == 0
        assert (root / "lists/exceptions.tsv").read_text().splitlines() == [
            "First IP\tLast IP\tDirection\tTarget", "::1\t::1\toutbound\tall", "# End of PeerBlock exceptions"]
        with running(app) as proc:
            main = wait_filter(proc)
            assert not tcp4() and loopback6(tcp) and loopback6(udp), "IPv6 allow exception crossed families"
            close_filter(proc, main)


def live_traffic(exe):
    out = "22581cb6-6aa0-41a8-b529-a1de1ef7dc2b"
    incoming = "1b980a0c-bafb-4bee-8cc4-1768bdab25ef"
    def tcp(src, dst, mapped=False):
        return connects("127.77.0." + str(src), "127.77.0." + str(dst), mapped)
    with package_directory("live-traffic") as root:
        app = root / "peerblock.exe"
        shutil.copy2(exe, app)
        (root / "lists").mkdir()
        (root / "out.netset").write_text("127.77.0.2-127.77.0.6\n")
        (root / "in.netset").write_text("127.77.0.8/30\n")
        (root / "overlap.ipset").write_text("127.77.0.10\n")
        (root / "lists/exceptions.tsv").write_text("First IPv4\tLast IPv4\tDirection\tTarget\n"
            "127.77.0.4\t127.77.0.4\toutbound\tall\n"
            f"127.77.0.9\t127.77.0.10\tinbound\tlist:{incoming}\n# End of PeerBlock exceptions\n")
        (root / "peerblock.conf").write_text(f"""<PeerBlock>
            <Settings><LastVersionRun>65535</LastVersionRun><AllowLocal>no</AllowLocal><RecentBlockWarntime>0</RecentBlockWarntime></Settings>
            <Updates><UpdateAtStartup>no</UpdateAtStartup><UpdateLists>no</UpdateLists><UpdatePeerBlock>no</UpdatePeerBlock></Updates>
            <Logging><LogAllowed>no</LogAllowed><LogBlocked>yes</LogBlocked>
            <Cleanup Interval="0">Delete</Cleanup><MaxHistorySize>9999000000</MaxHistorySize></Logging>
            <PortSet><AllowHttp>no</AllowHttp></PortSet>
            <Lists><List><Key>{out}</Key><File>out.netset</File><Description>Outgoing feed</Description><Direction>2</Direction></List>
            <List><Key>{incoming}</Key><File>in.netset</File><Description>Incoming feed</Description><Direction>1</Direction></List>
            <List><File>overlap.ipset</File><Description>Overlap feed</Description><Direction>1</Direction></List></Lists></PeerBlock>""")
        assert tcp(1,3) and tcp(8,15), "Baseline local TCP did not connect"
        assert tcp(1,3, mapped=True) and tcp(8,15, mapped=True), "Baseline dual-stack TCP did not connect"
        assert udp_delivered(1,3) and udp_delivered(8,15), "Baseline local UDP did not arrive"
        with running(app) as proc:
            main = wait_filter(proc)
            assert not tcp(1,3) and not tcp(8,15), "WFP did not enforce outbound and inbound lists"
            assert not tcp(1,3, mapped=True) and not tcp(8,15, mapped=True), "Dual-stack sockets bypassed blocking"
            assert not udp_delivered(1,3) and not udp_delivered(8,15), "WFP did not enforce UDP in both directions"
            assert tcp(3,15) and tcp(1,8), "Reverse connections or their replies were blocked"
            assert tcp(1,4) and tcp(9,15) and not tcp(10,15), "Global/source exceptions or overlapping feeds failed"
            button = next(h for h, _, _, cid in controls(main) if cid == 1105)
            def web_status():
                return next(title for _, _, title, cid in controls(main) if cid == 1101)
            blocked_web = web_status()
            message(main, 0x0111, 40029)  # Temporarily allow remote TCP 80 and 443
            allowed_web = web_status()
            assert blocked_web and blocked_web != allowed_web
            message(main, 0x0113, 3)  # A queued timer for an earlier deadline
            assert web_status() == allowed_web, "Stale timer ended a new permit"
            message(button, 0x00F5)  # BM_CLICK on the Log tab
            saved = ET.parse(root / "peerblock.conf")
            assert saved.findtext("./PortSet/AllowHttp") == "no", "A temporary permit became permanent"
            assert int(saved.find("./Logging/Cleanup").get("Interval")) >= 1
            assert saved.findtext("./Logging/MaxHistorySize") == "9999000000"
            message(main, 0x0111, 40029)
            assert web_status() == blocked_web, "Cancel failed after settings save"
            assert tcp(1,3) and tcp(8,15), "Main window Disable left filters behind"
            assert udp_delivered(1,3) and udp_delivered(8,15), "Main window Disable did not release UDP"
            message(button, 0x00F5)
            assert not tcp(1,3) and not tcp(8,15), "Main window Enable did not restore filters"
            message(main, 0x0111, 40003)  # Tray > Disable
            assert tcp(1,3) and tcp(8,15), "Tray Disable left filters behind"
            # Reload through the application's registered list-management message.
            (root / "out.netset").write_text("127.77.0.2-127.77.0.7\n")
            reload_lists = user.RegisterWindowMessageW("PeerBlockLoadLists")
            assert reload_lists
            message(main, reload_lists)
            assert tcp(1,7) and tcp(8,15), "A list reload activated a paused policy"
            message(main, 0x0111, 40002)
            assert not tcp(1,3) and not tcp(8,15) and not tcp(1,7), "Tray Enable did not apply the current lists"
            assert tcp(1,4) and tcp(9,15) and not tcp(10,15), "Resume changed the scope of exceptions"
            assert not udp_delivered(1,3) and not udp_delivered(8,15), "Tray Enable did not restore UDP"
            message(main, 0x0111, 40003)
            close_filter(proc, main)
        with closing(sqlite3.connect(root / "history.db")) as db:
            assert not db.execute("select 1 from t_history where remoteip is null limit 1").fetchone()
            names = dict(db.execute("select n.name,count(*) from t_history h join t_names n on n.id=h.nameid "
                                    "where h.action=1 and h.originid is not null group by n.name"))
            assert all(any(feed in name for name in names) for feed in ("Outgoing feed","Incoming feed","Overlap feed")), names
        with running(app, "--filter") as proc:
            main = wait_filter(proc)
            assert tcp(1,3) and tcp(8,15), "Disabled state was lost on restart"
            message(main, 0x0111, 40002)
            assert not tcp(1,3) and not tcp(8,15), "Re-enable after restart failed"
            proc.kill()
            proc.wait(timeout=8)
        end = time.monotonic()+8
        while not tcp(1,3) and time.monotonic()<end:
            time.sleep(0.1)
        assert tcp(1,3) and tcp(8,15), "Windows did not remove the terminated process's dynamic filters"
        with running(app) as proc:
            main = wait_filter(proc)
            assert not tcp(1,3) and not tcp(8,15), "The enabled state was lost after process termination"
            close_filter(proc, main)


def live_history(exe):
    with package_directory("history-recovery") as root:
        app = root/"peerblock.exe"
        shutil.copy2(exe, app)
        conf = root/"peerblock.conf"
        conf.write_text("""<PeerBlock>
        <Settings><LastVersionRun>65535</LastVersionRun><RecentBlockWarntime>0</RecentBlockWarntime><AllowLocal>no</AllowLocal></Settings>
        <Updates><UpdateAtStartup>no</UpdateAtStartup><UpdateLists>no</UpdateLists><UpdatePeerBlock>no</UpdatePeerBlock></Updates>
        <Logging><LogBlocked>yes</LogBlocked><LogAllowed>no</LogAllowed><MaxHistorySize>0</MaxHistorySize>
        <Cleanup Interval="7">ArchiveDelete</Cleanup><ArchivePath>archives</ArchivePath></Logging>
        <Lists><List><File>sample.ipset</File><Type>block</Type><Direction>2</Direction></List></Lists></PeerBlock>""")
        (root/"sample.ipset").write_bytes(b"127.77.0.3\n")
        folder = root/"archives"
        folder.write_text("occupied")
        dbfile = root/"history.db"
        with closing(sqlite3.connect(dbfile)) as db:
            db.executescript("""
                create table t_names(id integer primary key,name text unique);
                create table t_history(time real,nameid integer,source integer,sourceport integer,
                    destination integer,destport integer,protocol integer,action integer);
                insert into t_names values(1,'old'),(2,'new');
                insert into t_history values(julianday('now','-8 days'),1,1,123,2,443,6,1);
                insert into t_history values(julianday('now'),2,3,234,4,443,6,1);
            """)
        def wait_until(test, message):
            end = time.monotonic()+15
            while time.monotonic() < end:
                if test():
                    return
                time.sleep(.1)
            raise AssertionError(message)

        with running(app, "--filter") as proc:
            main = wait_filter(proc)
            message(main, 0x0113, 2)  # Normal maintenance timer
            wait_until(lambda: "History save or cleanup failed" in dialog_text(main), "No history error status")
            close_filter(proc, main)
        with closing(sqlite3.connect(dbfile)) as db:
            assert db.execute("select count(*) from t_history").fetchone()[0] == 2
        folder.rename(root/"occupied")
        with running(app, "--filter") as proc:
            main = wait_filter(proc)
            message(main, 0x0113, 2)
            wait_until(lambda: list(folder.glob("????-??-??-*.log")), "Could not recover pending archive")
            close_filter(proc, main)
        files = list(folder.glob("????-??-??-*.log"))
        assert len(files)==1 and "; old; " in files[0].read_text() and "; new; " not in files[0].read_text()
        with closing(sqlite3.connect(dbfile)) as db:
            assert list(db.execute("select name from t_names")) == [("new",)]
            assert list(db.execute("select nameid from t_history")) == [(2,)]
        with running(app, "--filter") as proc:
            main = wait_filter(proc)
            assert not connects("127.77.0.1", "127.77.0.3")
            history = next(h for h, _, _, cid in controls(main) if cid == 1082)
            assert user.PostMessageW(history, 0x00F5, 0, 0)
            dialog = wait_dialog(proc, "History")
            command(dialog, 40023)
            command(wait_dialog(proc, "Clearing Database"), 6)  # Yes
            wait_until(lambda: "Clearing Database" not in process_windows(proc.pid), "Clear confirmation did not close")
            message(dialog, 0x0010)
            close_filter(proc, main)
        with closing(sqlite3.connect(dbfile)) as db:
            for table in ("t_history", "t_names", "t_origins"):
                assert db.execute(f"select count(*) from {table}").fetchone()[0] == 0, table


def live_update(exe):
    """Use the GUI and a local HTTP origin, including a rejected valid response."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading

    first = b"127.77.0.3\n"
    second = b"".join(f"127.77.0.{n}\n".encode() for n in range(20, 40))
    third = b"127.77.0.60\n127.77.0.61\n127.77.0.62\n"
    requests = []

    class Origin(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            requests.append(self.path)
            body = (second, first, third)[len(requests) - 1]
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def wait_for(proc, condition):
        end = time.monotonic() + 20
        while proc.poll() is None and time.monotonic() < end:
            if condition():
                return
            time.sleep(.1)
        windows = {n:dialog_text(h)[:180] for n,h in process_windows(proc.pid).items()}
        raise AssertionError(f"Feed update timed out. Requests {requests}, windows {windows}")

    with package_directory("update") as root, ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
        key = "20a38fd0-7f92-47ba-a5e4-630005edf040"
        url = f"http://127.0.0.1:{server.server_port}/example"
        (root/"lists").mkdir()
        path = root/"lists"/(key+".list")
        path.write_bytes(first)
        local = root/"source.ipset"
        local.write_bytes(b"192.0.2.8\n")
        conf = root/"peerblock.conf"
        conf.write_text(f"""<PeerBlock>
        <Settings><LastVersionRun>65535</LastVersionRun><RecentBlockWarntime>0</RecentBlockWarntime><AllowLocal>no</AllowLocal></Settings>
        <Updates><UpdateAtStartup>no</UpdateAtStartup><UpdateInterval>0</UpdateInterval><UpdateCountdown>0</UpdateCountdown>
        <UpdateLists>yes</UpdateLists><UpdatePeerBlock>no</UpdatePeerBlock></Updates>
        <Lists><List><Key>{key}</Key><Type>block</Type><Direction>2</Direction><CacheByKey>yes</CacheByKey>
        <Description>Local test</Description><Url>{url}?token=sample</Url></List>
        <List><File>source.ipset</File><Description>Local source</Description></List></Lists></PeerBlock>""")
        app = root/"peerblock.exe"
        shutil.copy2(exe, app)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for cycle in range(3):
                with running(app, "--filter") as proc:
                    main = wait_filter(proc)
                    update = next(h for h, _, _, cid in controls(main) if cid == 1003)
                    if not cycle:
                        assert not connects("127.77.0.1", "127.77.0.3")
                        assert user.PostMessageW(update, 0x00F5, 0, 0)
                        wait_for(proc, lambda: path.read_bytes() == second and
                            connects("127.77.0.1", "127.77.0.3"))
                        assert path.with_suffix(".list.previous").read_bytes() == first
                    elif cycle == 1:
                        assert user.PostMessageW(update, 0x00F5, 0, 0)
                        prompt = wait_dialog(proc, url, "20")
                        assert "token=" not in dialog_text(prompt)
                        command(prompt, 7)  # No
                        wait_for(proc, lambda: ET.parse(conf).findtext("./Lists/List/FailedUpdate") == "yes")
                    else:
                        # A separate source fails during application, after the new file
                        # has passed validation. Both the cache and active policy must roll back.
                        local.write_bytes(b"invalid\n")
                        assert user.PostMessageW(update, 0x00F5, 0, 0)
                        dismiss(proc, "Exception Occurred", "Local source")
                        assert connects("127.77.0.1", "127.77.0.60")
                    assert path.read_bytes() == second
                    assert not connects("127.77.0.1", "127.77.0.20")
                    assert b"token=sample" not in conf.read_bytes()
                    close_filter(proc, main)
            assert requests == ["/example?token=sample"]*3, requests
        finally:
            server.shutdown()
            thread.join()


def scoped_update(exe):
    """Unchanged private rows must not hide a large increase in actual permits."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading

    original = b"192.168.0.0/16\n203.0.112.1\n"
    replacement = b"192.168.0.0/16\n203.0.112.0/23\n"
    requested = threading.Event()

    class Origin(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", str(len(replacement)))
            self.end_headers()
            self.wfile.write(replacement)
            requested.set()

    with package_directory("scoped-update") as root, ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
        app = root / "peerblock.exe"
        shutil.copy2(exe, app)
        key = "0a50d38b-f9fa-4b92-ab51-89b0099197da"
        url = f"http://127.0.0.1:{server.server_port}/scoped"
        (root / "lists").mkdir()
        cache = root / "lists" / (key + ".list")
        cache.write_bytes(original)
        conf = root / "peerblock.conf"
        conf.write_text(f"""<PeerBlock>
        <Settings><LastVersionRun>65535</LastVersionRun><RecentBlockWarntime>0</RecentBlockWarntime></Settings>
        <Updates><UpdateAtStartup>yes</UpdateAtStartup><UpdateLists>yes</UpdateLists>
        <UpdatePeerBlock>no</UpdatePeerBlock><UpdateInterval>0</UpdateInterval><UpdateCountdown>0</UpdateCountdown></Updates>
        <Lists><List><Type>allow</Type><Key>{key}</Key><Url>{url}</Url>
        <CacheByKey>yes</CacheByKey><InternetOnly>yes</InternetOnly></List></Lists></PeerBlock>""")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with running(app, "--filter") as proc:
                main = wait_filter(proc)
                assert requested.wait(15), "No startup request"
                until = time.monotonic() + 15
                while "Updating" in process_windows(proc.pid):
                    assert time.monotonic() < until, "Automatic update did not finish unattended"
                    time.sleep(.05)
                assert cache.read_bytes() == original, "Unexpected permits published without review"
                update = next(h for h, _, _, cid in controls(main) if cid == 1003)
                assert user.PostMessageW(update, 0x00F5, 0, 0)
                prompt = wait_dialog(proc, url, "increased from 1 to 256")
                assert cache.read_bytes() == original
                command(prompt, 6)  # Yes
                until = time.monotonic() + 15
                while cache.read_bytes() != replacement or "Updating" in process_windows(proc.pid):
                    assert time.monotonic() < until, "Approved update was not applied"
                    time.sleep(.05)
                close_filter(proc, main)
            assert cache.with_suffix(".list.previous").read_bytes() == original
            assert ET.parse(conf).findtext("./Lists/List/InternetOnly") == "yes"
        finally:
            server.shutdown()
            thread.join()


def startup_app_update(exe):
    """Reach the main window with the packaged app's update check enabled."""
    from unittest.mock import patch

    # Reserve a local port without listening so the update check fails offline.
    # The app must log the entire homepage URL before attempting the connection.
    with package_directory("app-update") as root, socket.socket() as proxy:
        proxy.bind(("127.0.0.1", 0))
        app = root / "peerblock.exe"
        shutil.copy2(exe, app)
        conf = root / "peerblock.conf"
        conf.write_text(f"""<PeerBlock>
        <Settings><LastVersionRun>65535</LastVersionRun><RecentBlockWarntime>0</RecentBlockWarntime></Settings>
        <Updates><UpdateAtStartup>yes</UpdateAtStartup><UpdatePeerBlock>yes</UpdatePeerBlock>
        <UpdateLists>no</UpdateLists><UpdateInterval>0</UpdateInterval><UpdateCountdown>0</UpdateCountdown>
        <UpdateProxy Type="http">127.0.0.1:{proxy.getsockname()[1]}</UpdateProxy></Updates>
        </PeerBlock>""", encoding="utf-8")
        with patch.dict("os.environ", {"NO_PROXY": ""}), running(app, "--filter") as proc:
            close_filter(proc, wait_filter(proc))
        log = (root / "peerblock.log").read_bytes().splitlines()
        assert any(b"homepage url:[https://" in line and line.endswith(b"]") for line in log), log
        assert int(ET.parse(conf).findtext("./Updates/LastUpdate")) > 0


def startup(exe, state):
    config = b"<PeerBlock><Settings><LastVersionRun>65535</LastVersionRun></Settings><Logging><LogSize>173</LogSize></Logging></PeerBlock>"
    key = "f60b92cf-f566-4ff8-a5b7-1d60cfc087c5"
    if state == "list-settings":
        lists = f"""<Lists><List><File>legacy.p2b</File><Type>block</Type></List>
            <List><Key>{key}</Key><Url>https://example.invalid/feed?token=private-sample</Url><Description>受信リスト</Description>
            <CacheByKey>yes</CacheByKey><Type>block</Type><Direction>1</Direction><LastDownload>2300000000</LastDownload></List>
            <Exception><Target>{key}</Target><First>3221225985</First><Last>3221225985</Last><Direction>1</Direction></Exception>
            <Exception><Target/><First>3221226000</First><Last>3221226015</Last><Direction>2</Direction></Exception></Lists>"""
        ports = b'<PortSet><Profiles><Profile><Name>Last TCP ports</Name><Enabled>yes</Enabled><Type>Both</Type>' \
                b'<Ports><Range Start="65534" End="65535"/></Ports></Profile></Profiles></PortSet>'
        config = config.replace(b"</PeerBlock>", lists.encode() + ports + b"<I-Blocklist><Username>private-user</Username><PIN>private-pin</PIN></I-Blocklist></PeerBlock>")
    config = config.replace(b"</PeerBlock>", b"<Updates><UpdateAtStartup>no</UpdateAtStartup><UpdateLists>no</UpdateLists>"
                            b"<UpdatePeerBlock>no</UpdatePeerBlock></Updates></PeerBlock>").ljust(4096, b" ")
    with package_directory(state) as root:
        app = root / "peerblock.exe"
        shutil.copy2(exe, app)
        primary = root / "peerblock.conf"
        backup = root / "peerblock.conf.bak"
        if state != "fresh":
            primary.write_bytes(b"<WrongRoot/>" if state == "recovery" else config)
            backup.write_bytes(config)
        if state == "list-settings":
            (root/"lists").mkdir()
            (root/"legacy.p2b").write_text("192.0.2.9\n")
            (root/"another.p2b").write_text("192.0.2.11\n")
            (root/"lists"/(key+".list")).write_text("192.0.2.10\n")
        with running(app, "--filter") as proc:
            if state == "fresh":
                wait_dialog(proc, "PeerBlock Startup Wizard")
                return
            if state == "recovery":
                dismiss(proc, "Configuration File Error", "last known good configuration")
            main = wait_filter(proc)
            context = user.GetDpiAwarenessContextForProcess(int(proc._handle))
            assert user.AreDpiAwarenessContextsEqual(context, -4), "Per-monitor DPI awareness missing"
            second = subprocess.run([str(app), "--filter"], cwd=root, timeout=8)
            assert second.returncode == 0
            close_filter(proc, main)
        assert backup.exists()
        if state == "list-settings":
            def verify():
                saved = ET.parse(primary)
                port_range = saved.find("./PortSet/Profiles/Profile/Ports/Range")
                assert port_range is not None and port_range.attrib == {"Start": "65534", "End": "65535"}
                lists = saved.find("Lists")
                old = next(e for e in lists.findall("List") if e.findtext("File") == "legacy.p2b")
                feed = next(e for e in lists.findall("List") if e.find("Url") is not None)
                assert old.findtext("Direction") == "3" and len(old.findtext("Key")) == 36
                assert feed.findtext("Key") == key and feed.findtext("Direction") == "1"
                assert feed.findtext("Url") == "https://example.invalid/feed" and feed.findtext("ProtectedUrl")
                assert saved.findtext("./I-Blocklist/ProtectedPIN") and saved.findtext("./I-Blocklist/ProtectedUsername")
                assert b"private-" not in primary.read_bytes() and b"private-" not in backup.read_bytes()
                assert feed.findtext("Description") == "受信リスト" and feed.findtext("LastDownload") == "2300000000"
                assert lists.find("Exception") is None, "Successful migration left a second copy in the configuration"
                assert exception_rows(root) == [
                    ("192.0.2.1", "192.0.2.1", "inbound", "list:" + key),
                    ("192.0.2.16", "192.0.2.31", "outbound", "all")]
                return old.findtext("Key")
            generated = verify()
            # Force a second real deserialize/serialize cycle using another unmigrated entry.
            doc = ET.parse(primary)
            ET.SubElement(ET.SubElement(doc.find("Lists"), "List"), "File").text = "another.p2b"
            # An interrupted migration can leave a stale XML entry alongside the committed list.
            doc.find("Lists").append(ET.fromstring("<Exception><Target/><First>0</First><Last>4294967295</Last><Direction>3</Direction></Exception>"))
            doc.write(primary, encoding="utf-8", xml_declaration=True)
            with running(app, "--filter") as again:
                close_filter(again, wait_filter(again))
            assert verify() == generated
            return
        if state == "recovery":
            assert primary.with_suffix(".conf.failed").read_bytes() == b"<WrongRoot/>"
            assert ET.parse(primary).findtext("./Logging/LogSize") == "173"
        else:
            assert ET.parse(primary).findtext("./Logging/LogSize") == "173"


if __name__ == "__main__":
    try:
        package = Path(sys.argv[1]).resolve()
        exe = package / "peerblock.exe"
        check_driver_absent()
        check_image(exe, 2)
        assert not list(package.rglob("*.sys")) and not (package/"Manage-Driver.ps1").exists()
        print("PASS x64 PE headers, NX, ASLR and driver-free package")
        with display_preference() as (key, choose):
            language_test(exe, key, choose)
            if len(sys.argv) > 2:
                # The app just selected Japanese for this test account.
                subprocess.run([sys.argv[2], str(exe), "--japanese"], check=True, timeout=60)
            print("PASS English/Japanese menus, live switching, untouched user data, and persistence")
            choose("en")
            for viewer_state in ("fresh", "legacy", "current"):
                view_package(exe, viewer_state)
            print("PASS offline viewer, overlap, local/cached lists, directions, session changes, locked and legacy history, unchanged files")
            exception_list_test(exe)
            print("PASS managed exception list editing, scoped ranges, explicit save, restarts, deleted entries and stale writers")
            live_history(exe)
            print("PASS failed archive, restart, matching deletion and clearing pending events")
            startup_app_update(exe)
            print("PASS startup with application updates enabled and complete homepage URL logging")
            live_update(exe)
            print("PASS GUI download, protection change, restart, guarded shrink and retained cache")
            scoped_update(exe)
            print("PASS automatic hold, scoped permit counts, manual approval and retained previous download")
            native_ipv6(exe)
            print("PASS mixed lists, IPv6 TCP/UDP, pause, exceptions and Internet scope")
            internet_scope(exe)
            print("PASS Internet-only imports, legacy feed edit, preserved LAN rules and cache across restart")
            live_traffic(exe)
            check_driver_absent()
            print("PASS live IPv4 TCP and UDP, both GUI toggles, exceptions, provenance, restart and crash cleanup")
            for state in ("fresh", "existing", "recovery", "list-settings"):
                startup(exe, state)
            print("PASS Per-Monitor V2, single instance, driver-free filtering, preserved configuration and backup recovery")

    except Exception as error:
        for line in traceback.format_exception(type(error), error, error.__traceback__):
            for detail in line.rstrip().splitlines():
                print(f"::error::{detail}", flush=True)
        raise
