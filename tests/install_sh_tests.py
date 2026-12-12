#!/usr/bin/env python3
"""Tests d'intégration isolés pour install.sh (aucune commande système réelle)."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
GIT_BASH = Path(r"C:\Program Files\Git\bin\bash.exe")
BASH = str(GIT_BASH) if os.name == "nt" and GIT_BASH.exists() else "bash"


class InstallShTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="install-sh-", dir=ROOT / "tests")
        self.work = Path(self.temp.name)
        self.project = self.work / "project"
        self.fake_bin = self.work / "bin"
        self.esp = self.work / "esp"
        self.log = self.work / "commands.log"
        self.project.mkdir()
        self.fake_bin.mkdir()
        (self.esp / "EFI").mkdir(parents=True)
        script_path = self.project / "install.sh"
        shutil.copy2(ROOT / "install.sh", script_path)
        script = script_path.read_bytes().decode("utf-8")
        posix_bin = str(self.fake_bin).replace("\\", "/")
        if os.name == "nt":
            posix_bin = "/" + posix_bin[0].lower() + posix_bin[2:]
        script = script.replace("case \"$(uname -s)\" in", 'case "Linux" in', 1)
        script = script.replace(
            "set -euo pipefail",
            f'set -euo pipefail\nexport PATH="{posix_bin}:/usr/bin:/bin"',
            1,
        )
        script_path.write_bytes(script.encode("utf-8"))

        efi = self.project / "target/x86_64-unknown-uefi/release/smbios-spoofer.efi"
        efi.parent.mkdir(parents=True)
        efi.write_bytes(b"test-efi")

        self._stub("uname", "echo Linux")
        self._stub("rustc", "echo 'host: x86_64-unknown-linux-gnu'")
        self._stub(
            "cargo",
            'echo "cargo $*" >> "$COMMAND_LOG"\n'
            'if [ "$1" = test ] && [ "${FAIL_TEST:-0}" = 1 ]; then exit 1; fi\n'
            'if [ "$1" = build ]; then mkdir -p target/x86_64-unknown-uefi/release; '
            'printf test-efi > target/x86_64-unknown-uefi/release/smbios-spoofer.efi; fi',
        )
        self._stub("rustup", "echo x86_64-unknown-uefi")
        self._stub(
            "findmnt",
            'if [ "$5" = FSTYPE ] || [ "$6" = FSTYPE ]; then echo "${FSTYPE:-vfat}"; '
            'else echo /dev/nvme0n1p1; fi',
        )
        self._stub(
            "lsblk",
            'echo "lsblk $*" >> "$COMMAND_LOG"\n'
            'case "$*" in *PARTN*) echo 1 ;; *) echo nvme0n1 ;; esac',
        )
        self._stub("sudo", 'echo "sudo $*" >> "$COMMAND_LOG"\nexec "$@"')
        self._stub(
            "efibootmgr",
            'echo "efibootmgr $*" >> "$COMMAND_LOG"\n'
            'if [ "$#" -eq 0 ]; then\n'
            '  printf "Boot0001* Windows Boot Manager\\tHD(1,GPT,other)\\n"\n'
            '  printf "Boot0002* EFI SMBIOS Spoofer\\tHD(1,GPT,ours)\\n"\n'
            '  exit 0\n'
            'fi\n'
            'case " $* " in *" -c "*) [ "${EFIBOOTMGR_FAIL:-0}" != 1 ] ;; esac',
        )

        self.env = os.environ.copy()
        bash_path = str(self.fake_bin) + os.pathsep + self.env.get("PATH", "")
        if os.name == "nt":
            posix_bin = str(self.fake_bin).replace("\\", "/")
            posix_bin = "/" + posix_bin[0].lower() + posix_bin[2:]
            bash_path = posix_bin + ":/usr/bin:/bin"
        self.env.update(
            PATH=bash_path,
            COMMAND_LOG=str(self.log),
            SMBIOS_ESP_MOUNT=str(self.esp),
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _stub(self, name: str, body: str) -> None:
        path = self.fake_bin / name
        path.write_bytes(("#!/usr/bin/env bash\n" + body + "\n").encode("utf-8"))
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def _run(self, *args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = self.env.copy()
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [BASH, "--noprofile", "--norc", "install.sh", *args],
            cwd=self.project,
            env=env,
            text=True,
            encoding="utf-8",
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )

    def _commands(self) -> str:
        return self.log.read_text(encoding="utf-8") if self.log.exists() else ""

    def _prepare_windows_branch(self) -> None:
        script_path = self.project / "install.sh"
        script = (ROOT / "install.sh").read_bytes().decode("utf-8")
        script = script.replace('case "$(uname -s)" in', 'case "MINGW64_NT-10.0" in', 1)
        script_path.write_bytes(script.encode("utf-8"))
        self._stub(
            "powershell.exe",
            'printf "%s\\n" "$*" >> "$COMMAND_LOG"',
        )

    def test_windows_discover_forwards_without_install(self) -> None:
        self._prepare_windows_branch()
        result = self._run("--discover")
        self.assertEqual(result.returncode, 0, result.stdout)
        commands = self._commands()
        self.assertIn("-Mode discover", commands)
        self.assertNotIn("-Mode install", commands)

    def test_windows_unknown_option_never_falls_back_to_install(self) -> None:
        self._prepare_windows_branch()
        result = self._run("--definitely-unknown")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertEqual(self._commands(), "")

    def test_linux_discover_is_explicitly_unavailable(self) -> None:
        result = self._run("--discover")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("nécessite Windows", result.stdout)
        self.assertNotIn("cargo", self._commands())

    def test_help_mentions_discover(self) -> None:
        result = self._run("--help")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("--discover", result.stdout)

    def test_build_only_runs_host_tests_before_build(self) -> None:
        result = self._run("--build-only")
        self.assertEqual(result.returncode, 0, result.stdout)
        commands = self._commands().splitlines()
        self.assertIn("cargo test --target x86_64-unknown-linux-gnu", commands)
        self.assertTrue(any(line.startswith("cargo build ") for line in commands))
        self.assertLess(commands.index("cargo test --target x86_64-unknown-linux-gnu"), commands.index(next(line for line in commands if line.startswith("cargo build "))))

    def test_failed_host_tests_prevent_build(self) -> None:
        result = self._run("--build-only", extra_env={"FAIL_TEST": "1"})
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertNotIn("cargo build", self._commands())

    def test_non_vfat_mount_is_rejected(self) -> None:
        result = self._run("--install-only", extra_env={"FSTYPE": "ext4"})
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertNotIn(" -c ", self._commands())

    def test_efibootmgr_failure_is_fatal(self) -> None:
        result = self._run("--install-only", extra_env={"EFIBOOTMGR_FAIL": "1"})
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertNotIn("entrée UEFI enregistrée", result.stdout)

    def test_uninstall_removes_only_project_boot_entry(self) -> None:
        result = self._run("--uninstall")
        self.assertEqual(result.returncode, 0, result.stdout)
        commands = self._commands()
        self.assertIn("efibootmgr -b 0002 -B", commands)
        self.assertNotIn("efibootmgr -b 0001 -B", commands)


if __name__ == "__main__":
    unittest.main(verbosity=2)
