import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock


MODULE_PATH = Path(__file__).with_name("mount_nas.py")
SPEC = importlib.util.spec_from_file_location("mount_nas", MODULE_PATH)
assert SPEC and SPEC.loader
MOUNT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOUNT)


MOUNT_PATH = Path("/Volumes/test-share")
SMB_URL = "smb://account@test-nas._smb._tcp.local/photos"
MOUNT_ARGS = ["--mount", str(MOUNT_PATH), "--url", SMB_URL]


class MountNasTests(unittest.TestCase):
    def test_parse_defaults_to_bounded_mount_timeout(self):
        args = MOUNT.parse_args(MOUNT_ARGS)
        self.assertEqual(args.mount_timeout_seconds, 15)

    def test_legacy_timeout_flag_controls_same_call(self):
        args = MOUNT.parse_args([*MOUNT_ARGS, "--open-timeout-seconds", "3"])
        self.assertEqual(args.mount_timeout_seconds, 3)

    def test_expected_source_requires_host_and_share(self):
        for source, expected in (
            ("//test-nas._smb._tcp.local/photos", True),
            ("//test-nas._smb._tcp.local:445/photos", True),
            ("//other.example/photos", False),
            ("//test-nas._smb._tcp.local/photos-backup", False),
        ):
            with (
                self.subTest(source=source),
                mock.patch.object(MOUNT.os.path, "ismount", return_value=True),
                mock.patch.object(MOUNT, "_mount_source", return_value=source),
            ):
                result = MOUNT._is_expected_mount(MOUNT_PATH, "test-nas._smb._tcp.local", "photos")
                self.assertEqual(result, (expected, source))

    def test_password_is_rejected_before_mount(self):
        args = MOUNT.parse_args([
            "--mount", str(MOUNT_PATH), "--url", "smb://account:secret@nas.example.test/photos",
        ])
        with mock.patch.object(MOUNT, "_mount_source") as mount_source:
            with self.assertRaisesRegex(SystemExit, "password-free SMB share URL"):
                MOUNT.run(args)
        mount_source.assert_not_called()

    def test_timeout_receipt_is_bounded_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "mount-health.json"
            args = MOUNT.parse_args([
                *MOUNT_ARGS, "--output", str(output), "--mount-timeout-seconds", "1", "--wait-seconds", "0",
            ])
            with (
                mock.patch.object(MOUNT, "_is_expected_mount", return_value=(False, None)),
                mock.patch.object(MOUNT.os.path, "ismount", return_value=False),
                mock.patch.object(MOUNT.subprocess, "run", side_effect=MOUNT.subprocess.TimeoutExpired("osascript", 1)),
            ):
                rc = MOUNT.run(args)
            receipt = json.loads(output.read_text())
            self.assertEqual(rc, 1)
            self.assertEqual(receipt["status"], "mount_timed_out")
            self.assertNotIn("password", receipt)


if __name__ == "__main__":
    unittest.main()
