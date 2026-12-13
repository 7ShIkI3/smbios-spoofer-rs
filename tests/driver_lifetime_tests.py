#!/usr/bin/env python3
"""Garde-fous structurels du câblage WDM (la validation runtime reste en VM)."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
DRIVER = (ROOT / "driver/src/lib.rs").read_text(encoding="utf-8")
PATCHER = (ROOT / "src/win_disk_patch.rs").read_text(encoding="utf-8")
EXPORTS = (ROOT / "driver/ntoskrnl.def").read_text(encoding="utf-8")


class DriverLifetimeTests(unittest.TestCase):
    def test_completion_uses_device_lifetime_aware_wdm_api(self) -> None:
        self.assertIn("fn IoSetCompletionRoutineEx(", DRIVER)
        self.assertIn("IoSetCompletionRoutineEx", EXPORTS)
        dispatch = DRIVER.split("fn dispatch_device_control", 1)[1].split(
            "fn dispatch_power", 1
        )[0]
        self.assertIn("IoSetCompletionRoutineEx(", dispatch)
        self.assertLess(
            dispatch.index("IoSetCompletionRoutineEx("),
            dispatch.index("IofCallDriver(lower_device, irp)"),
        )

    def test_unload_never_times_out_and_deletes_with_active_completions(self) -> None:
        self.assertNotIn("ACTIVE_IRPS", DRIVER)
        self.assertNotIn("50_000_000", DRIVER)
        unload = DRIVER.split("fn driver_unload", 1)[1].split(
            "// ─── Device Attachment Helper", 1
        )[0]
        self.assertNotIn("spin_loop", unload)

    def test_completion_never_scans_whole_buffers_for_factory_serials(self) -> None:
        completion = DRIVER.split("fn on_ioctl_complete", 1)[1].split(
            "fn dispatch_device_control", 1
        )[0]
        self.assertNotIn("patch_buffer_occurrences_ascii_and_utf16", completion)
        self.assertNotIn("legacy_zero", completion)
        self.assertNotIn("patch_buffer_occurrences_ascii_and_utf16", PATCHER)
        self.assertNotIn("TAG_GENERIC_SUBSTRING_SCAN", PATCHER)


if __name__ == "__main__":
    unittest.main(verbosity=2)
