"""Offline mocked tests for shortcut_win.py (never touches real Desktop/Start Menu)."""

from __future__ import annotations

from pathlib import Path
import subprocess
import tempfile
import unittest

import shortcut_win


class ShortcutWinTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.fake_desktop = self.tmp_dir / "OneDrive" / "Desktop"
        self.fake_programs = self.tmp_dir / "StartMenu" / "Programs"
        self.fake_desktop.mkdir(parents=True)
        self.fake_programs.mkdir(parents=True)
        self.fake_root = self.tmp_dir / "repo"
        self.fake_root.mkdir()
        self.fake_py = self.tmp_dir / "py" / "python.exe"
        self.fake_py.parent.mkdir(parents=True)
        self.fake_py.write_bytes(b"")
        self.fake_pyw = self.tmp_dir / "py" / "pythonw.exe"
        self.fake_pyw.write_bytes(b"")
        self.calls: list[tuple[str, dict[str, str]]] = []

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _mock_ps_runner(self, script: str, env_vars: dict[str, str]) -> subprocess.CompletedProcess[str]:
        self.calls.append((script, dict(env_vars)))
        if "SpecialFolders" in script:
            return subprocess.CompletedProcess(
                args=["powershell.exe"],
                returncode=0,
                stdout=f"DESKTOP={self.fake_desktop}\nPROGRAMS={self.fake_programs}\n",
                stderr="",
            )
        if "CreateShortcut" in script:
            lnk_path = Path(env_vars["GF_LNK_PATH"])
            lnk_path.write_text("MOCK_LNK", encoding="utf-8")
            return subprocess.CompletedProcess(
                args=["powershell.exe"],
                returncode=0,
                stdout="",
                stderr="",
            )
        return subprocess.CompletedProcess(args=["powershell.exe"], returncode=1, stdout="", stderr="unexpected")

    def test_resolve_pythonw_prefers_sibling_else_fallback(self) -> None:
        self.assertEqual(shortcut_win.resolve_pythonw(self.fake_py), self.fake_pyw)
        self.assertEqual(shortcut_win.resolve_pythonw(self.fake_pyw), self.fake_pyw)

        lone_py = self.tmp_dir / "lone" / "python.exe"
        lone_py.parent.mkdir()
        lone_py.write_bytes(b"")
        self.assertEqual(shortcut_win.resolve_pythonw(lone_py), lone_py)

    def test_build_bridge_arguments_and_validation(self) -> None:
        args = shortcut_win.build_bridge_arguments(port=8799, idle_timeout=900, log_file="bridge.log")
        self.assertEqual(args, "cli.py serve --ws-only --port 8799 --idle-timeout 900 --log-file bridge.log")
        with self.assertRaises(ValueError):
            shortcut_win.build_bridge_arguments(port=0)
        with self.assertRaises(ValueError):
            shortcut_win.build_bridge_arguments(idle_timeout=-1)

    def test_get_special_folders_handles_onedrive_path(self) -> None:
        folders = shortcut_win.get_special_folders(ps_runner=self._mock_ps_runner, platform="win32")
        self.assertEqual(folders["desktop"], self.fake_desktop)
        self.assertEqual(folders["startmenu"], self.fake_programs)

    def test_install_status_uninstall_shortcuts_with_env_vars(self) -> None:
        res = shortcut_win.install_shortcuts(
            project_root=self.fake_root,
            port=8777,
            idle_timeout=600,
            executable=self.fake_py,
            ps_runner=self._mock_ps_runner,
            platform="win32",
        )
        self.assertTrue(res["installed"])
        self.assertEqual(res["python_target"], str(self.fake_pyw))
        self.assertEqual(len(res["shortcuts"]), 2)

        create_calls = [env for script, env in self.calls if "CreateShortcut" in script]
        self.assertEqual(len(create_calls), 2)
        for env in create_calls:
            self.assertEqual(env["GF_TARGET_PATH"], str(self.fake_pyw))
            self.assertEqual(env["GF_WORKDIR"], str(self.fake_root.resolve()))
            self.assertIn("--port 8777", env["GF_ARGUMENTS"])
            self.assertIn("--idle-timeout 600", env["GF_ARGUMENTS"])
            self.assertIn("--log-file bridge.log", env["GF_ARGUMENTS"])

        status = shortcut_win.shortcut_status(
            executable=self.fake_py,
            ps_runner=self._mock_ps_runner,
            platform="win32",
        )
        self.assertTrue(status["shortcuts"]["desktop"]["exists"])
        self.assertTrue(status["shortcuts"]["startmenu"]["exists"])

        uninstalled = shortcut_win.uninstall_shortcuts(
            ps_runner=self._mock_ps_runner,
            platform="win32",
        )
        self.assertEqual(len(uninstalled["removed"]), 2)
        self.assertFalse((self.fake_desktop / shortcut_win.SHORTCUT_NAME).exists())
        self.assertFalse((self.fake_programs / shortcut_win.SHORTCUT_NAME).exists())

    def test_desktop_only_and_startmenu_only(self) -> None:
        shortcut_win.install_shortcuts(
            project_root=self.fake_root,
            desktop_only=True,
            executable=self.fake_py,
            ps_runner=self._mock_ps_runner,
            platform="win32",
        )
        self.assertTrue((self.fake_desktop / shortcut_win.SHORTCUT_NAME).exists())
        self.assertFalse((self.fake_programs / shortcut_win.SHORTCUT_NAME).exists())

        shortcut_win.install_shortcuts(
            project_root=self.fake_root,
            startmenu_only=True,
            executable=self.fake_py,
            ps_runner=self._mock_ps_runner,
            platform="win32",
        )
        self.assertTrue((self.fake_programs / shortcut_win.SHORTCUT_NAME).exists())

        with self.assertRaises(ValueError):
            shortcut_win.install_shortcuts(
                desktop_only=True,
                startmenu_only=True,
                ps_runner=self._mock_ps_runner,
                platform="win32",
            )

    def test_non_windows_raises_clear_unsupported_error(self) -> None:
        with self.assertRaises(shortcut_win.UnsupportedPlatformError):
            shortcut_win.install_shortcuts(platform="linux")
        with self.assertRaises(shortcut_win.UnsupportedPlatformError):
            shortcut_win.shortcut_status(platform="darwin")
        with self.assertRaises(shortcut_win.UnsupportedPlatformError):
            shortcut_win.uninstall_shortcuts(platform="linux")


if __name__ == "__main__":
    unittest.main()
