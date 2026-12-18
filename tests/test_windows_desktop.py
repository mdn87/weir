"""Worker desktop isolation and the service browser's Chromium launch contract."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import types
import unittest
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

from weir.browser.windows_sandbox import WORKER_DESKTOP_ACCESS, open_worker_desktop
from weir.windows_browser_probe import ChromiumFieldProbe

TEST_CONTAINER = "Lugos.WeirDesktopTest"


class WorkerDesktopArgumentTests(unittest.TestCase):
    def test_rejects_non_appcontainer_sid_and_non_desktop_rights(self):
        derived = "S-1-15-2-1-2-3-4-5-6-7"
        for sid, access in (("S-1-5-80-1", WORKER_DESKTOP_ACCESS), ("S-1-15-3-1024", WORKER_DESKTOP_ACCESS),
                            # The package groups would extend the grant to every AppContainer.
                            ("S-1-15-2-1", WORKER_DESKTOP_ACCESS), ("S-1-15-2-2", WORKER_DESKTOP_ACCESS),
                            (derived + "-8", WORKER_DESKTOP_ACCESS), (derived, 0), (derived, 0x0200),
                            (derived, 0x00040000), (derived, True)):
            with self.subTest(sid=sid, access=access), self.assertRaises(ValueError):
                open_worker_desktop(sid, desktop_access=access)

    def test_private_desktop_requires_an_appcontainer_worker(self):
        from weir.browser.process_worker import ProcessBrowserWorker

        with self.assertRaisesRegex(ValueError, "private worker desktop"):
            ProcessBrowserWorker(MagicMock(), windows_private_desktop=True)


class ServiceChromiumLaunchTests(unittest.TestCase):
    def _failed_launch(self, service_sandbox, message="stop after launch arguments"):
        driver = MagicMock()
        driver.chromium.launch.side_effect = RuntimeError(message)
        manager = MagicMock()
        manager.__enter__.return_value = driver
        package = types.ModuleType("playwright")
        package.__file__ = os.path.join("sealed", "playwright", "__init__.py")
        api = types.ModuleType("playwright.sync_api")

        def start_driver():
            self.assertEqual(os.environ["PLAYWRIGHT_BROWSERS_PATH"], str(Path(sys.executable).parent / "browsers"))
            return manager

        api.sync_playwright = start_driver
        with patch.dict(sys.modules, {"playwright": package, "playwright.sync_api": api}), \
             patch.dict(os.environ, {}, clear=False), \
             patch.object(subprocess, "CREATE_NO_WINDOW", 0, create=True), \
             patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
            probe = ChromiumFieldProbe(service_sandbox=service_sandbox)
            result = probe.probe()
        self.assertFalse(result.available)
        detail = json.loads(result.detail)
        self.assertEqual(detail["stage"], "launch_chromium")
        return driver.chromium.launch.call_args.kwargs, detail

    def test_service_browser_relies_on_the_outer_appcontainer(self):
        # Chromium cannot nest its own sandbox inside an AppContainer token.
        args, detail = self._failed_launch(True)
        self.assertIs(args["chromium_sandbox"], False)
        self.assertTrue(detail["driver_connected"] and detail["child_stdio_verified"])
        self.assertEqual(detail["launch_failure"], "unknown")

    def test_desktop_control_keeps_chromium_sandbox(self):
        args, detail = self._failed_launch(False)
        self.assertIs(args["chromium_sandbox"], True)
        self.assertNotIn("launch_failure", detail)

    def test_service_only_reports_fixed_launch_categories(self):
        cases = (
            ("EPERM: operation not permitted, mkdtemp 'PRIVATE'", "temp_access_denied"),
            ("EACCES: permission denied, mkdtemp 'PRIVATE'", "temp_access_denied"),
            ("ENOENT: no such file or directory, mkdtemp 'PRIVATE'", "temp_unavailable"),
            ("Executable doesn't exist at PRIVATE", "executable_missing"),
            ("Failed to launch: Error: spawn PRIVATE EACCES", "spawn_access_denied"),
            ("Failed to launch: Error: spawn PRIVATE ENOENT", "spawn_not_found"),
            ("<launched> pid=123 PRIVATE\n<process did exit: exitCode=3221225794, signal=null>",
             "loader_init_failed"),
            ("<process did exit: exitCode=-2147483645, signal=null> PRIVATE", "breakpoint"),
            ("<process did exit: exitCode=5, signal=null> PRIVATE", "process_exited"),
            ("EACCES: PRIVATE", "unknown"),
        )
        for message, expected in cases:
            with self.subTest(expected=expected):
                _, detail = self._failed_launch(True, "BrowserType.launch: " + message)
                self.assertEqual(detail["launch_failure"], expected)
                self.assertNotIn("PRIVATE", json.dumps(detail))


@unittest.skipUnless(os.name == "nt", "live Windows window station and AppContainer")
class LiveWorkerDesktopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from weir.browser.windows_sandbox import appcontainer_sid, ensure_appcontainer_profile

        cls.sid = ensure_appcontainer_profile(TEST_CONTAINER)
        assert cls.sid == appcontainer_sid(TEST_CONTAINER)

    @classmethod
    def tearDownClass(cls):
        import ctypes

        delete = ctypes.WinDLL("userenv").DeleteAppContainerProfile
        delete.argtypes, delete.restype = [ctypes.c_wchar_p], ctypes.c_long
        delete(TEST_CONTAINER)

    @contextmanager
    def service_station(self):
        """Attach this process to its noninteractive Service-0x0-<logon>$ window station, as SCM does."""
        import ctypes
        from ctypes import wintypes as w

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetProcessWindowStation.restype = w.HANDLE
        user32.CreateWindowStationW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p]
        user32.CreateWindowStationW.restype = w.HANDLE
        user32.SetProcessWindowStation.argtypes = [w.HANDLE]
        user32.CloseWindowStation.argtypes = [w.HANDLE]
        original = user32.GetProcessWindowStation()
        station = user32.CreateWindowStationW(None, 0, 0x000F037F, None)
        if not station:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            if not user32.SetProcessWindowStation(station):
                raise ctypes.WinError(ctypes.get_last_error())
            yield station
        finally:
            user32.SetProcessWindowStation(original)
            user32.CloseWindowStation(station)

    @staticmethod
    def dacl(handle):
        import ctypes
        from ctypes import wintypes as w

        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi.GetSecurityInfo.argtypes = [w.HANDLE, ctypes.c_int, w.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                                           ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        advapi.GetSecurityInfo.restype = w.DWORD
        advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
            ctypes.c_void_p, w.DWORD, w.DWORD, ctypes.POINTER(w.LPWSTR), ctypes.c_void_p]
        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        descriptor, acl, text = ctypes.c_void_p(), ctypes.c_void_p(), w.LPWSTR()
        result = advapi.GetSecurityInfo(handle, 7, 4, None, None, ctypes.byref(acl), None, ctypes.byref(descriptor))
        if result:
            raise ctypes.WinError(result)
        try:
            if not advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, 4, ctypes.byref(text), None):
                raise ctypes.WinError(ctypes.get_last_error())
            return text.value
        finally:
            kernel.LocalFree(descriptor)
            if text:
                kernel.LocalFree(ctypes.cast(text, ctypes.c_void_p))

    def exit_code(self, desktop):
        import ctypes

        from weir.browser.windows_sandbox import create_appcontainer_process

        kernel = ctypes.WinDLL("kernel32")
        kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        kernel.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        # whoami.exe imports USER32 statically, so the loader initializes it before entry.
        handle, _ = create_appcontainer_process([os.path.join(os.environ["SystemRoot"], "System32", "whoami.exe")],
                                                self.sid, desktop=desktop)
        try:
            self.assertEqual(kernel.WaitForSingleObject(handle, 10000), 0)
            code = ctypes.c_ulong()
            self.assertTrue(kernel.GetExitCodeProcess(handle, ctypes.byref(code)))
            return code.value
        finally:
            kernel.CloseHandle(handle)

    def test_private_desktop_admits_only_the_worker_rights(self):
        import ctypes

        from weir.browser.windows_process import inspect_process
        from weir.browser.windows_sandbox import close_worker_desktop

        owner = inspect_process(os.getpid())["sid"]
        user32 = ctypes.WinDLL("user32")
        user32.OpenWindowStationW.argtypes = [ctypes.c_wchar_p, ctypes.c_int, ctypes.c_ulong]
        user32.OpenWindowStationW.restype = ctypes.c_void_p
        user32.CloseWindowStation.argtypes = [ctypes.c_void_p]
        with self.service_station():
            handle, name = open_worker_desktop(self.sid)
            try:
                station_name, desktop_name = name.split("\\")
                self.assertRegex(station_name, r"^Service-0x[0-9a-f]+-[0-9a-f]+\$$")
                self.assertRegex(desktop_name, r"^WeirWorker-[0-9a-f]{32}$")
                self.assertEqual(self.dacl(handle), f"D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)"
                                                    f"(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;{owner})(A;;CCDCLO;;;{self.sid})")
                station = user32.OpenWindowStationW(station_name, 0, 0x00020000)
                self.assertTrue(station)
                try:
                    # READ_CONTROL | WINSTA_ACCESSGLOBALATOMS, rendered in SDDL as RC and WP.
                    self.assertEqual(re.findall(rf"\(([^()]*);;;{re.escape(self.sid)}\)", self.dacl(station)), ["A;;WPRC"])
                finally:
                    user32.CloseWindowStation(station)
                self.assertEqual(self.exit_code(name), 0)
            finally:
                close_worker_desktop(handle)

    def test_missing_desktop_rights_prevent_user32_initialization(self):
        from weir.browser.windows_sandbox import close_worker_desktop

        with self.service_station():
            for access in (0x0003, 0x0082, 0x0001, 0x0080):
                with self.subTest(desktop=hex(access)):
                    handle, name = open_worker_desktop(self.sid, desktop_access=access)
                    try:
                        self.assertEqual(self.exit_code(name), 0xC0000142)
                    finally:
                        close_worker_desktop(handle)

    def test_station_rights_account_for_existing_package_access(self):
        import weir.browser.windows_sandbox as sandbox

        with self.service_station() as station:
            # Windows can reopen a station shared by this logon. Its non-inheritable
            # All Application Packages entry already supplies both rights. Never
            # strip a group grant from the shared station to force a negative test.
            shared_access = "(A;NP;0x20327;;;AC)" in self.dacl(station)
            for station_access, rights in ((0, ""), (0x00020000, "RC"), (0x0020, "WP")):
                with self.subTest(station=hex(station_access)), \
                     patch.object(sandbox, "WORKER_WINDOW_STATION_ACCESS", station_access):
                    handle, name = open_worker_desktop(self.sid)
                    try:
                        entries = re.findall(rf"\(([^()]*);;;{re.escape(self.sid)}\)", self.dacl(station))
                        self.assertEqual(entries, [f"A;;{rights}"])
                        self.assertEqual(self.exit_code(name), 0 if shared_access else 0xC0000142)
                    finally:
                        sandbox.close_worker_desktop(handle)


if __name__ == "__main__":
    unittest.main()
