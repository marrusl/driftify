import contextlib
import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
import unittest.mock
from collections import namedtuple
from contextlib import redirect_stdout
from pathlib import Path

import driftify


class DriftifyTestCase(unittest.TestCase):
    """Base class that patches detect_os and suppresses log output."""

    def setUp(self):
        self.original_stamp_path = driftify.STAMP_PATH
        self.original_detect_os = driftify.detect_os
        driftify.detect_os = lambda: ("centos", 9)
        stamp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(stamp_dir.cleanup)
        stamp_patcher = unittest.mock.patch.object(
            driftify, "STAMP_PATH", Path(stamp_dir.name) / "var-lib-driftify.stamp")
        stamp_patcher.start()
        self.addCleanup(stamp_patcher.stop)
        legacy_patcher = unittest.mock.patch.object(
            driftify, "LEGACY_STAMP_PATH", Path(stamp_dir.name) / "etc-driftify.stamp",
            create=True)
        legacy_patcher.start()
        self.addCleanup(legacy_patcher.stop)
        self._devnull = io.StringIO()
        self._suppress = redirect_stdout(self._devnull)
        self._suppress.__enter__()

    def tearDown(self):
        self._suppress.__exit__(None, None, None)
        self._devnull.close()
        driftify.STAMP_PATH = self.original_stamp_path
        driftify.detect_os = self.original_detect_os


class RedirectedFixtureTestCase(DriftifyTestCase):
    """Base class for fixture tests that redirect absolute paths into a temp tree."""

    def _build_redirected_drifter(self, td, profile):
        driftify.STAMP_PATH = Path(td) / "stamp.json"
        d = driftify.Driftify(profile, dry_run=False, skip_sections=[])
        d.stamp.start(d.profile, d.os_id, d.os_major)

        root = Path(td)

        def map_path(path_str):
            path = Path(path_str)
            if str(path).startswith(str(root)):
                return path
            rel = str(path).lstrip("/")
            return root / rel

        original_write = d._write_managed_text
        original_append = d._append_managed_block
        original_ensure_dir = d._ensure_dir

        d._write_managed_text = (
            lambda path_str, content, mode=0o644:
            original_write(str(map_path(path_str)), content, mode)
        )
        d._append_managed_block = (
            lambda path_str, marker, block, mode=0o644, create_if_missing=True,
            inside_block=None:
            original_append(
                str(map_path(path_str)),
                marker,
                block,
                mode=mode,
                create_if_missing=create_if_missing,
                inside_block=inside_block,
            )
        )
        d._ensure_dir = lambda path: original_ensure_dir(map_path(path))

        return d, map_path


class TestProfileAndSkipLogic(DriftifyTestCase):
    def test_needs_profile_ranking(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        self.assertTrue(d.needs_profile("minimal"))
        self.assertFalse(d.needs_profile("standard"))

        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self.assertTrue(d.needs_profile("minimal"))
        self.assertTrue(d.needs_profile("standard"))
        self.assertFalse(d.needs_profile("kitchen-sink"))

        d = driftify.Driftify("kitchen-sink", dry_run=True, skip_sections=[])
        self.assertTrue(d.needs_profile("kitchen-sink"))

    def test_total_steps_respect_skip_flags(self):
        # all 12 implemented sections
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self.assertEqual(d._total, 12)

        d = driftify.Driftify("standard", dry_run=True, skip_sections=["network", "storage"])
        self.assertEqual(d._total, 10)

        d = driftify.Driftify(
            "standard",
            dry_run=True,
            skip_sections=["rpm", "services", "config", "network",
                           "storage", "scheduled", "containers", "nonrpm",
                           "kernel", "selinux", "users", "secrets"],
        )
        self.assertEqual(d._total, 0)


class TestVendorTokens(RedirectedFixtureTestCase):
    """The fake vendor credentials and the look-alikes beside them."""

    # Each form as its vendor publishes it, keyed by the name it is
    # planted under.
    FORMS = {
        "gitlab_pat": r"glpat-[A-Za-z0-9_-]{20}",
        "cluster_login": r"sha256~[A-Za-z0-9_-]{43}",
        "vault_auth": r"hvs\.[A-Za-z0-9_-]{24,}",
        "aws_session_id": r"ASIA[A-Z0-9]{16}",
        "chat_bot": r"xoxb-\d+-\d+-[A-Za-z0-9]{24}",
        "chat_hook":
            r"https://hooks\.slack\.com/services/T\w+/B\w+/[A-Za-z0-9]{24}",
        "artifact_repo": r"AKCp[A-Za-z0-9]{69}",
        "backup_identity": r"AGE-SECRET-KEY-1[A-Z0-9]{58}",
        "web_session": r"eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+",
        "upstream_header": r"Authorization: Bearer [A-Za-z0-9]{32}",
    }

    def _planted(self, td, profile):
        d, map_path = self._build_redirected_drifter(td, profile)
        d.drift_secrets()
        return (map_path("/etc/myapp/vendor-tokens.conf"),
                map_path("/etc/myapp/build-info.conf"))

    def test_standard_plants_every_form_and_minimal_none(self):
        with tempfile.TemporaryDirectory() as td:
            tokens, _ = self._planted(td, "standard")
            values = dict(
                line.split(" = ", 1)
                for line in tokens.read_text().splitlines()
                if " = " in line and not line.startswith("#")
            )
            self.assertEqual(set(values), set(self.FORMS))
            for name, form in self.FORMS.items():
                self.assertRegex(values[name], f"^{form}$", name)
            self.assertIn("\n# old gitlab_pat = glpat-", tokens.read_text())
        with tempfile.TemporaryDirectory() as td:
            tokens, benign = self._planted(td, "minimal")
            self.assertFalse(tokens.exists())
            self.assertFalse(benign.exists())

    def test_every_planted_token_says_it_is_fake(self):
        for name, value in driftify.fake_vendor_tokens().items():
            self.assertIn("DRIFTIFYFAKE", value.upper(), name)

    def test_the_look_alikes_are_a_hex_digest_and_a_uuid(self):
        with tempfile.TemporaryDirectory() as td:
            _, benign = self._planted(td, "standard")
            text = benign.read_text()
        self.assertRegex(text, r"(?m)^artifact_sha256 = [0-9a-f]{64}$")
        self.assertRegex(
            text,
            r"(?m)^build_id = [0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")

    def test_no_whole_token_is_in_the_source(self):
        """A format-valid token in the source can block a push to GitHub."""
        source = Path(driftify.__file__).read_text()
        for name, value in driftify.fake_vendor_tokens().items():
            self.assertNotIn(value, source, name)


class TestStampFile(DriftifyTestCase):
    def test_stamp_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            stamp_path = Path(td) / "driftify.stamp"
            sf = driftify.StampFile(stamp_path)
            sf.start("standard", "centos", 9)
            sf.finish()
            with open(stamp_path) as fh:
                loaded = json.load(fh)
            self.assertEqual(loaded["profile"], "standard")
            self.assertEqual(loaded["os_major"], 9)
            self.assertIsNotNone(loaded["finished"])
            self.assertNotIn("services_enabled", loaded)



class TestHelpersAndDryRun(DriftifyTestCase):
    def _build_non_dry_with_temp_stamp(self, td):
        driftify.STAMP_PATH = Path(td) / "stamp.json"
        d = driftify.Driftify("standard", dry_run=False, skip_sections=[])
        d.stamp.start(d.profile, d.os_id, d.os_major)
        return d

    def test_write_managed_text_creates_and_updates(self):
        with tempfile.TemporaryDirectory() as td:
            d = self._build_non_dry_with_temp_stamp(td)
            file_path = Path(td) / "cfg.txt"

            d._write_managed_text(str(file_path), "one\n")
            self.assertTrue(file_path.exists())
            self.assertEqual(file_path.read_text(), "one\n")

            d._write_managed_text(str(file_path), "two\n")
            self.assertEqual(file_path.read_text(), "two\n")

    def test_write_managed_text_creates_a_new_file_at_its_final_mode(self):
        # With chmod disabled, only the mode given at creation is left, so a
        # file created under the umask and tightened afterwards shows here.
        with tempfile.TemporaryDirectory() as td:
            d = self._build_non_dry_with_temp_stamp(td)
            file_path = Path(td) / "secret.conf"
            old_umask = os.umask(0o022)
            try:
                with unittest.mock.patch("os.chmod"):
                    d._write_managed_text(str(file_path), "key\n", mode=0o600)
            finally:
                os.umask(old_umask)
            self.assertEqual(file_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(file_path.read_text(), "key\n")

    def test_write_managed_text_update_ends_at_the_requested_mode(self):
        with tempfile.TemporaryDirectory() as td:
            d = self._build_non_dry_with_temp_stamp(td)
            file_path = Path(td) / "secret.conf"
            file_path.write_text("old\n")
            file_path.chmod(0o644)
            d._write_managed_text(str(file_path), "new\n", mode=0o600)
            self.assertEqual(file_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(file_path.read_text(), "new\n")

    def test_write_managed_text_skips_a_dangling_symlink(self):
        for dry_run in (False, True):
            with self.subTest(dry_run=dry_run), tempfile.TemporaryDirectory() as td:
                d = self._build_non_dry_with_temp_stamp(td)
                d.dry_run = dry_run
                target = Path(td) / "elsewhere" / "secret.conf"
                link = Path(td) / "secret.conf"
                link.symlink_to(target)
                self._suppress.__exit__(None, None, None)
                buf = io.StringIO()
                try:
                    with redirect_stdout(buf):
                        d._write_managed_text(str(link), "key\n", mode=0o600)
                finally:
                    self._suppress.__enter__()
                output = buf.getvalue()
                self.assertTrue(link.is_symlink())
                self.assertFalse(link.exists())
                self.assertFalse(target.parent.exists())
                self.assertIn(f"{link} is a dangling symlink, not writing through it",
                              output)
                self.assertNotIn("[DRY RUN]", output)

    def test_append_managed_block_is_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            d = self._build_non_dry_with_temp_stamp(td)
            p = Path(td) / "app.conf"
            p.write_text("base=true\n")

            d._append_managed_block(str(p), "marker", "x=1")
            first = p.read_text()
            d._append_managed_block(str(p), "marker", "x=1")
            second = p.read_text()

            self.assertEqual(first, second)
            self.assertIn("BEGIN DRIFTIFY marker", second)

    def test_run_cmd_dry_run_does_not_execute(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        out = d.run_cmd(["echo", "hello"])
        self.assertIsNone(out)

    def test_run_cmd_warns_on_nonzero_exit(self):
        d = driftify.Driftify("standard", dry_run=False, skip_sections=[])
        mock_result = unittest.mock.MagicMock()
        mock_result.returncode = 127
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            with unittest.mock.patch("subprocess.run", return_value=mock_result):
                d.run_cmd(["no-such-cmd"], check=False)
        self._suppress.__enter__()
        self.assertIn("exited 127", buf.getvalue())

    def test_run_cmd_no_warning_on_success(self):
        d = driftify.Driftify("standard", dry_run=False, skip_sections=[])
        mock_result = unittest.mock.MagicMock()
        mock_result.returncode = 0
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            with unittest.mock.patch("subprocess.run", return_value=mock_result):
                d.run_cmd(["true"], check=False)
        self._suppress.__enter__()
        self.assertNotIn("exited", buf.getvalue())

    def test_dry_run_output_mentions_new_sections(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=["rpm", "services"])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.run()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("Config Files", output)
        self.assertIn("Network", output)
        self.assertIn("Storage", output)
        self.assertIn("Secrets", output)
        self.assertIn("/etc/myapp/app.conf", output)
        self.assertIn("/etc/hosts", output)

    def test_ghost_package_dry_run_shows_orphaned_config(self):
        d = driftify.Driftify("standard", dry_run=True,
                              skip_sections=["services", "config", "network",
                                             "storage", "secrets"])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.run()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("/etc/words.conf", output)
        self.assertIn(driftify.GHOST_PACKAGE, output)

    def test_kdump_dry_run_skips_when_unit_absent(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=["rpm"])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            with unittest.mock.patch.object(driftify.Path, "exists",
                                            return_value=False):
                d.drift_services()
        self._suppress.__enter__()
        self.assertNotIn("systemctl disable kdump", buf.getvalue())
        self.assertIn("kdump unit not found", buf.getvalue())

    def test_kdump_dry_run_disables_when_present(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=["rpm"])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            with unittest.mock.patch.object(driftify.Path, "exists",
                                            return_value=True):
                d.drift_services()
        self._suppress.__enter__()
        self.assertIn("systemctl disable kdump", buf.getvalue())

    def test_bluetooth_dry_run_respects_unit_absence(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=["rpm"])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            with unittest.mock.patch.object(driftify.Path, "exists",
                                            return_value=False):
                d.drift_services()
        self._suppress.__enter__()
        # When unit absent, mask command should NOT be in dry-run output
        self.assertNotIn("systemctl mask bluetooth", buf.getvalue())

    def test_bluetooth_dry_run_shows_mask_when_unit_present(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=["rpm"])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        # Return True only for bluetooth unit paths so _write_managed_text
        # (called by the new drop-in code) doesn't attempt to open missing files.
        def _bt_exists(self_path):
            return "bluetooth.service" in str(self_path)
        with redirect_stdout(buf):
            with unittest.mock.patch.object(driftify.Path, "exists", _bt_exists):
                d.drift_services()
        self._suppress.__enter__()
        self.assertIn("systemctl mask bluetooth", buf.getvalue())

    def test_set_or_append_directive(self):
        with tempfile.TemporaryDirectory() as td:
            d = self._build_non_dry_with_temp_stamp(td)
            p = Path(td) / "test.conf"
            p.write_text("Listen 80\nServerName localhost\n")

            d._set_or_append_directive(str(p), "Listen", "Listen 8080")
            self.assertIn("Listen 8080", p.read_text())
            self.assertNotIn("Listen 80\n", p.read_text())

            d._set_or_append_directive(str(p), "NewKey", "NewKey value")
            self.assertIn("NewKey value", p.read_text())

    def test_apply_directives_batches_into_single_write(self):
        with tempfile.TemporaryDirectory() as td:
            d = self._build_non_dry_with_temp_stamp(td)
            p = Path(td) / "httpd.conf"
            p.write_text("Listen 80\n#ServerName example.com\nMaxRequestWorkers 150\n")

            self._suppress.__exit__(None, None, None)
            buf = io.StringIO()
            with redirect_stdout(buf):
                d._apply_directives(str(p), {
                    "Listen":            "Listen 8080",
                    "ServerName":        "ServerName driftify.local",
                    "MaxRequestWorkers": "MaxRequestWorkers 256",
                })
            self._suppress.__enter__()

            content = p.read_text()
            self.assertIn("Listen 8080", content)
            self.assertIn("ServerName driftify.local", content)
            self.assertIn("MaxRequestWorkers 256", content)
            self.assertNotIn("Listen 80\n", content)
            # Only one "Wrote" line — single write for all three directives
            self.assertEqual(buf.getvalue().count("Wrote"), 1)

    def test_ensure_dir_logs_creation(self):
        with tempfile.TemporaryDirectory() as td:
            d = self._build_non_dry_with_temp_stamp(td)
            new_dir = Path(td) / "myapp"

            self._suppress.__exit__(None, None, None)
            buf = io.StringIO()
            with redirect_stdout(buf):
                d._ensure_dir(new_dir)
            self._suppress.__enter__()

            self.assertTrue(new_dir.exists())
            self.assertIn(str(new_dir), buf.getvalue())

    def test_ensure_dir_silent_when_already_exists(self):
        with tempfile.TemporaryDirectory() as td:
            d = self._build_non_dry_with_temp_stamp(td)
            self._suppress.__exit__(None, None, None)
            buf = io.StringIO()
            with redirect_stdout(buf):
                d._ensure_dir(Path(td))  # already exists
            self._suppress.__enter__()
            self.assertEqual(buf.getvalue(), "")


class TestRunCmdDnfQuietMode(DriftifyTestCase):
    """Tests for the Popen-based dnf repo-metadata surfacing in quiet mode."""

    _METADATA_LINES = [
        "CentOS Stream 9 - BaseOS    3.2 MB/s |  8.1 MB  00:02",
        "CentOS Stream 9 - AppStream 2.1 MB/s | 12.4 MB  00:05",
        "Extra Packages for Enterprise Linux 9    1.4 MB/s |  6.3 MB  00:04",
    ]
    _NOISE_LINES = [
        "Last metadata expiration check: 0:01:23 ago.",
        "Dependencies resolved.",
        "================================================================================",
        " Package           Arch      Version          Repository       Size",
        "Installing:",
        " httpd             x86_64    2.4.51-7.el9     appstream        1.5 M",
        "Transaction Summary",
        "Total download size: 1.5 M",
        "Downloading Packages:",
        "Running transaction check",
        "Complete!",
    ]

    def _mock_popen(self, stdout_lines, returncode=0):
        proc = unittest.mock.MagicMock()
        proc.stdout = [line + "\n" for line in stdout_lines]
        proc.returncode = returncode
        proc.wait = unittest.mock.Mock()
        return proc

    def _capture_quiet_dnf(self, stdout_lines, returncode=0, check=True):
        d = driftify.Driftify("standard", dry_run=False, skip_sections=[], quiet=True)
        proc = self._mock_popen(stdout_lines, returncode)
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                with unittest.mock.patch("subprocess.Popen", return_value=proc):
                    d.run_cmd(["dnf", "install", "-y", "httpd"], check=check)
        finally:
            self._suppress.__enter__()
        return buf.getvalue()

    def test_metadata_lines_produce_sub_output(self):
        output = self._capture_quiet_dnf(self._METADATA_LINES)
        self.assertIn("fetching CentOS Stream 9 - BaseOS", output)
        self.assertIn("fetching CentOS Stream 9 - AppStream", output)
        self.assertIn("fetching Extra Packages for Enterprise Linux 9", output)

    def test_non_metadata_output_suppressed(self):
        output = self._capture_quiet_dnf(self._NOISE_LINES)
        self.assertNotIn("Last metadata", output)
        self.assertNotIn("Dependencies resolved", output)
        self.assertNotIn("Complete!", output)
        # Ensure no content from the noise lines leaked through
        self.assertNotIn("Transaction Summary", output)

    def test_mixed_lines_only_metadata_surfaces(self):
        all_lines = self._METADATA_LINES + self._NOISE_LINES
        output = self._capture_quiet_dnf(all_lines)
        self.assertIn("fetching CentOS Stream 9 - BaseOS", output)
        self.assertNotIn("Complete!", output)

    def test_lowercase_repo_and_iec_units_surface(self):
        output = self._capture_quiet_dnf(
            ["copr:someone/project    1.4 MiB/s |  6.3 MiB  00:04"]
        )
        self.assertIn("fetching copr:someone/project", output)

    def test_non_dnf_quiet_uses_subprocess_run_not_popen(self):
        """Non-dnf commands in quiet mode must not go through the Popen path."""
        d = driftify.Driftify("standard", dry_run=False, skip_sections=[], quiet=True)
        mock_result = unittest.mock.MagicMock()
        mock_result.returncode = 0
        with unittest.mock.patch("subprocess.run", return_value=mock_result) as mock_run, \
             unittest.mock.patch("subprocess.Popen") as mock_popen:
            d.run_cmd(["systemctl", "enable", "httpd"])
        mock_run.assert_called_once()
        mock_popen.assert_not_called()

    def test_check_false_nonzero_exit_warns(self):
        output = self._capture_quiet_dnf([], returncode=1, check=False)
        self.assertIn("exited 1", output)

    def test_nonmatching_output_surfaces_on_failure(self):
        output = self._capture_quiet_dnf(
            ["Curl error (28): Timeout was reached for repo 'appstream'"],
            returncode=1,
            check=False,
        )
        self.assertIn("Timeout was reached", output)

    def test_check_true_nonzero_exit_raises(self):
        d = driftify.Driftify("standard", dry_run=False, skip_sections=[], quiet=True)
        proc = self._mock_popen([], returncode=1)
        with unittest.mock.patch("subprocess.Popen", return_value=proc):
            with self.assertRaises(subprocess.CalledProcessError):
                d.run_cmd(["dnf", "install", "-y", "no-such-pkg"], check=True)


class TestConfirmation(DriftifyTestCase):
    def _make_drifter(self, yes=False, dry_run=False):
        return driftify.Driftify("standard", dry_run=dry_run,
                                 skip_sections=[], yes=yes)

    def test_confirm_skipped_when_yes(self):
        d = self._make_drifter(yes=True)
        with unittest.mock.patch("builtins.input",
                                 side_effect=AssertionError("input called")):
            d._confirm()

    def test_confirm_skipped_when_dry_run(self):
        d = self._make_drifter(dry_run=True)
        with unittest.mock.patch("builtins.input",
                                 side_effect=AssertionError("input called")):
            d._confirm()

    def test_confirm_y_proceeds(self):
        d = self._make_drifter()
        with unittest.mock.patch("builtins.input", return_value="y"), \
             unittest.mock.patch("builtins.print"):
            d._confirm()

    def test_confirm_n_exits(self):
        d = self._make_drifter()
        with unittest.mock.patch("builtins.input", return_value="n"), \
             unittest.mock.patch("builtins.print"):
            with self.assertRaises(SystemExit) as cm:
                d._confirm()
        self.assertEqual(cm.exception.code, 0)

    def test_confirm_empty_exits(self):
        d = self._make_drifter()
        with unittest.mock.patch("builtins.input", return_value=""), \
             unittest.mock.patch("builtins.print"):
            with self.assertRaises(SystemExit):
                d._confirm()

    def test_confirm_eof_exits(self):
        d = self._make_drifter()
        with unittest.mock.patch("builtins.input", side_effect=EOFError), \
             unittest.mock.patch("builtins.print"):
            with self.assertRaises(SystemExit) as cm:
                d._confirm()
        self.assertEqual(cm.exception.code, 0)

    def test_run_description_minimal(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        lines = d._run_description()
        self.assertTrue(any("Install" in l for l in lines))
        self.assertTrue(any("httpd" in l for l in lines))
        self.assertFalse(any("sshd" in l for l in lines))
        self.assertFalse(any("NM profile" in l for l in lines))

    def test_run_description_standard(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        lines = d._run_description()
        self.assertTrue(any("sshd" in l for l in lines))
        self.assertTrue(any("NM profile" in l for l in lines))
        self.assertTrue(any("GitHub token" in l for l in lines))

    def test_run_description_respects_skips(self):
        d = driftify.Driftify("standard", dry_run=True,
                              skip_sections=["rpm", "network"])
        lines = d._run_description()
        self.assertFalse(any("Install" in l for l in lines))
        # "Add firewall rules" is the network-section-specific phrase.
        self.assertFalse(any("Add firewall rules" in l for l in lines))
        self.assertTrue(any("httpd" in l for l in lines))

    def test_yes_flag_parsed(self):
        p = driftify.build_parser()
        args = p.parse_args(["-y"])
        self.assertTrue(args.yes)
        args = p.parse_args(["--yes"])
        self.assertTrue(args.yes)
        args = p.parse_args([])
        self.assertFalse(args.yes)

    def test_run_inspectah_flag_parsed(self):
        p = driftify.build_parser()
        args = p.parse_args(["--run-inspectah"])
        self.assertTrue(args.run_inspectah)
        self.assertEqual(args.inspectah_output, "./inspectah-output")
        args = p.parse_args(["--run-inspectah", "--inspectah-output", "/tmp/out"])
        self.assertEqual(args.inspectah_output, "/tmp/out")
        args = p.parse_args([])
        self.assertFalse(args.run_inspectah)

    def test_launch_inspectah_dry_run(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[],
                              run_inspectah=True, inspectah_output="/tmp/test-out")
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d._launch_inspectah()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("inspectah", output)
        self.assertIn("/tmp/test-out", output)

    def test_quiet_flag_parsed(self):
        p = driftify.build_parser()
        args = p.parse_args(["-q"])
        self.assertTrue(args.quiet)
        args = p.parse_args(["--quiet"])
        self.assertTrue(args.quiet)
        args = p.parse_args([])
        self.assertFalse(args.quiet)

    def test_quiet_suppresses_running_lines(self):
        d = driftify.Driftify("standard", dry_run=False, skip_sections=[],
                              quiet=True)
        import unittest.mock as _mock
        mock_result = _mock.MagicMock()
        mock_result.returncode = 0
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            with _mock.patch("subprocess.run", return_value=mock_result):
                d.run_cmd(["echo", "hello"])
        self._suppress.__enter__()
        self.assertNotIn("Running:", buf.getvalue())

    def test_quiet_suppresses_wrote_lines(self):
        with tempfile.TemporaryDirectory() as td:
            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("standard", dry_run=False,
                                  skip_sections=[], quiet=True)
            d.stamp.start(d.profile, d.os_id, d.os_major)
            f = Path(td) / "test.txt"
            self._suppress.__exit__(None, None, None)
            buf = io.StringIO()
            with redirect_stdout(buf):
                d._write_managed_text(str(f), "content\n")
            self._suppress.__enter__()
            self.assertTrue(f.exists())
            self.assertNotIn("Wrote", buf.getvalue())

    def test_non_quiet_shows_running_and_wrote(self):
        with tempfile.TemporaryDirectory() as td:
            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("standard", dry_run=False,
                                  skip_sections=[], quiet=False)
            d.stamp.start(d.profile, d.os_id, d.os_major)
            import unittest.mock as _mock
            mock_result = _mock.MagicMock()
            mock_result.returncode = 0
            self._suppress.__exit__(None, None, None)
            buf = io.StringIO()
            with redirect_stdout(buf):
                with _mock.patch("subprocess.run", return_value=mock_result):
                    d.run_cmd(["echo", "hello"])
                f = Path(td) / "test.txt"
                d._write_managed_text(str(f), "hello\n")
            self._suppress.__enter__()
            output = buf.getvalue()
            self.assertIn("Running:", output)
            self.assertIn("Wrote", output)


class TestRhelEpelPath(DriftifyTestCase):
    """Verify the RHEL/CentOS path still works correctly after the Fedora refactor."""

    def test_drift_rpm_uses_epel_not_rpmfusion(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_rpm()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("Enabling EPEL", output)
        self.assertIn("Installing EPEL packages", output)
        self.assertNotIn("RPM Fusion", output)
        self.assertNotIn("rpmfusion", output)


class TestSummary(DriftifyTestCase):


    def test_summary_rpm_mentions_orphaned_config(self):
        """RPM summary line mentions orphaned config for standard+."""
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        d._t0 = __import__("time").monotonic()

        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d._print_summary()
        self._suppress.__enter__()
        self.assertIn("orphaned config", buf.getvalue())


class TestServices(DriftifyTestCase):
    def test_services_standard_dry_run_creates_httpd_dropin(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            with unittest.mock.patch.object(driftify.Path, "exists", return_value=False):
                d.drift_services()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("httpd.service.d/override.conf", output)
        self.assertNotIn("nginx.service.d/override.conf", output)

    def test_services_kitchen_sink_dry_run_creates_both_dropins(self):
        d = driftify.Driftify("kitchen-sink", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            with unittest.mock.patch.object(driftify.Path, "exists", return_value=False):
                d.drift_services()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("httpd.service.d/override.conf", output)
        self.assertIn("nginx.service.d/override.conf", output)

    def test_services_minimal_dry_run_no_dropins(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            with unittest.mock.patch.object(driftify.Path, "exists", return_value=False):
                d.drift_services()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertNotIn("override.conf", output)

    def test_services_dropin_content(self):
        """Verify the drop-in files contain the expected INI directives."""
        with tempfile.TemporaryDirectory() as td:
            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("kitchen-sink", dry_run=False, skip_sections=[])
            d.stamp.start(d.profile, d.os_id, d.os_major)
            files_written = {}
            mask_path = Path(td) / "etc" / "systemd" / "system" / "kdump.service"
            mask_path.parent.mkdir(parents=True)

            def patched_write(path_str, content, mode=0o644):
                files_written[path_str] = content

            def fake_path(path_str):
                if path_str == "/etc/systemd/system/kdump.service":
                    return mask_path
                return Path(path_str)

            d._write_managed_text = patched_write
            d._ensure_dir = lambda p: None
            d.run_cmd = lambda *a, **k: None
            # drift_services uses subprocess.run directly for systemctl unit checks
            mock_subp = unittest.mock.MagicMock()
            mock_subp.returncode = 1  # unit not found → skip disable/mask
            with unittest.mock.patch.object(driftify, "Path", side_effect=fake_path), \
                 unittest.mock.patch("subprocess.run", return_value=mock_subp):
                d.drift_services()

        httpd_dropin = next(
            (v for k, v in files_written.items() if "httpd.service.d" in k), ""
        )
        self.assertIn("TimeoutStartSec=600", httpd_dropin)
        self.assertIn("LimitNOFILE=65535", httpd_dropin)

        nginx_dropin = next(
            (v for k, v in files_written.items() if "nginx.service.d" in k), ""
        )
        self.assertIn("LimitNOFILE=131072", nginx_dropin)
        self.assertIn("ExecStartPost=/usr/local/bin/notify-deploy.sh", nginx_dropin)

    def test_summary_services_counts_dropins(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        d._t0 = __import__("time").monotonic()
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d._print_summary()
        self._suppress.__enter__()
        self.assertIn("1 drop-in override(s)", buf.getvalue())

    def test_summary_services_kitchen_sink_counts_two_dropins(self):
        d = driftify.Driftify("kitchen-sink", dry_run=True, skip_sections=[])
        d._t0 = __import__("time").monotonic()
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d._print_summary()
        self._suppress.__enter__()
        self.assertIn("2 drop-in override(s)", buf.getvalue())

class TestMissingCoverageFixtures(RedirectedFixtureTestCase):
    def test_services_standard_creates_backup_timer_files(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path = self._build_redirected_drifter(td, "standard")
            mask_path = map_path("/etc/systemd/system/kdump.service")

            def fake_systemctl_cat(cmd, **kwargs):
                name = cmd[-1]
                return unittest.mock.MagicMock(
                    returncode=0 if name == "kdump" else 1
                )

            def fake_path(path_str):
                if path_str == "/etc/systemd/system/kdump.service":
                    return mask_path
                return Path(path_str)

            with unittest.mock.patch.object(driftify, "Path", side_effect=fake_path), \
                 unittest.mock.patch("subprocess.run", side_effect=fake_systemctl_cat):
                d.run_cmd = lambda *a, **k: None
                d.drift_services()

            timer_path = map_path("/etc/systemd/system/driftify-backup.timer")
            service_path = map_path("/etc/systemd/system/driftify-backup.service")
            self.assertTrue(timer_path.exists())
            self.assertTrue(service_path.exists())
            self.assertEqual(
                timer_path.read_text(),
                "[Unit]\n"
                "Description=Daily backup job\n\n"
                "[Timer]\n"
                "OnCalendar=*-*-* 03:00:00\n"
                "Persistent=true\n\n"
                "[Install]\n"
                "WantedBy=timers.target\n",
            )
            self.assertEqual(
                service_path.read_text(),
                "[Unit]\n"
                "Description=Run backup script\n\n"
                "[Service]\n"
                "Type=oneshot\n"
                "ExecStart=/usr/local/bin/backup.sh\n",
            )

    def test_services_minimal_masks_kdump_with_dev_null_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path = self._build_redirected_drifter(td, "minimal")
            mask_path = map_path("/etc/systemd/system/kdump.service")

            def fake_path(path_str):
                if path_str == "/etc/systemd/system/kdump.service":
                    return mask_path
                return Path(path_str)

            with unittest.mock.patch.object(driftify, "Path", side_effect=fake_path), \
                 unittest.mock.patch(
                     "subprocess.run",
                     return_value=unittest.mock.MagicMock(returncode=0),
                 ):
                d.run_cmd = lambda *a, **k: None
                d.drift_services()

            self.assertTrue(mask_path.is_symlink())
            self.assertEqual(os.readlink(mask_path), "/dev/null")

    def test_services_minimal_does_not_create_backup_timer_files(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path = self._build_redirected_drifter(td, "minimal")
            mask_path = map_path("/etc/systemd/system/kdump.service")

            def fake_path(path_str):
                if path_str == "/etc/systemd/system/kdump.service":
                    return mask_path
                return Path(path_str)

            with unittest.mock.patch.object(driftify, "Path", side_effect=fake_path), \
                 unittest.mock.patch(
                     "subprocess.run",
                     return_value=unittest.mock.MagicMock(returncode=0),
                 ):
                d.run_cmd = lambda *a, **k: None
                d.drift_services()

            self.assertFalse(map_path("/etc/systemd/system/driftify-backup.timer").exists())
            self.assertFalse(map_path("/etc/systemd/system/driftify-backup.service").exists())

    def test_storage_kitchen_sink_creates_lvm_and_multipath(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path = self._build_redirected_drifter(td, "kitchen-sink")
            d.run_cmd = lambda *a, **k: None

            d.drift_storage()

            multipath_path = map_path("/etc/multipath.conf")
            profile_path = map_path("/etc/lvm/profile/driftify-thin.profile")
            self.assertTrue(multipath_path.exists())
            self.assertIn("BEGIN DRIFTIFY multipath-config", multipath_path.read_text())
            self.assertIn("user_friendly_names yes", multipath_path.read_text())
            self.assertEqual(
                profile_path.read_text(),
                "allocation {\n"
                "    thin_pool_autoextend_threshold = 70\n"
                "    thin_pool_autoextend_percent = 20\n"
                "}\n",
            )

    def test_storage_standard_does_not_create_lvm_or_multipath_fixtures(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path = self._build_redirected_drifter(td, "standard")
            d.run_cmd = lambda *a, **k: None

            d.drift_storage()

            self.assertFalse(map_path("/etc/multipath.conf").exists())
            self.assertFalse(map_path("/etc/lvm/profile/driftify-thin.profile").exists())

    def test_selinux_standard_creates_file_watch_rules(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path = self._build_redirected_drifter(td, "standard")
            d.run_cmd = lambda *a, **k: None
            d._add_selinux_fcontext = lambda: None

            d.drift_selinux()

            rules_path = map_path("/etc/audit/rules.d/driftify-file-watch.rules")
            self.assertTrue(rules_path.exists())
            self.assertEqual(
                rules_path.read_text(),
                "-w /etc/shadow -p wa -k shadow-changes\n"
                "-w /etc/passwd -p wa -k passwd-changes\n"
                "-a always,exit -F arch=b64 -S execve -F euid=0 -k root-commands\n",
            )

    def test_selinux_minimal_does_not_create_file_watch_rules(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path = self._build_redirected_drifter(td, "minimal")
            d.run_cmd = lambda *a, **k: None
            d._add_selinux_fcontext = lambda: None

            d.drift_selinux()

            self.assertFalse(map_path("/etc/audit/rules.d/driftify-file-watch.rules").exists())


class TestScheduled(DriftifyTestCase):
    def test_scheduled_dry_run_creates_cron_files(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_scheduled()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("/etc/cron.d/backup-daily", output)
        self.assertIn("/etc/cron.daily/cleanup.sh", output)

    def test_scheduled_standard_dry_run_creates_timer_and_at(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_scheduled()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("myapp-report.timer", output)
        self.assertIn("myapp-report.service", output)
        self.assertIn("/var/spool/cron/appuser", output)
        self.assertIn("at now + 1 hour", output)

    def test_scheduled_kitchen_sink_has_complex_cron(self):
        d = driftify.Driftify("kitchen-sink", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_scheduled()
        self._suppress.__enter__()
        self.assertIn("/etc/cron.d/complex-job", buf.getvalue())




class TestUsers(DriftifyTestCase):
    def test_users_dry_run_creates_user_and_group(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_users()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("appuser", output)
        self.assertIn("appgroup", output)

    def test_users_standard_dry_run_creates_dbuser_and_sudoers(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_users()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("dbuser", output)
        self.assertIn("developers", output)
        self.assertIn("/etc/sudoers.d/appusers", output)
        self.assertIn("/home/appuser/.ssh/authorized_keys", output)

    def test_users_sssd_configs_are_written_at_mode_0600(self):
        # The mode goes to the write itself, not to a chmod after it.
        with tempfile.TemporaryDirectory() as td:
            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("kitchen-sink", dry_run=False, skip_sections=[])
            d.stamp.start(d.profile, d.os_id, d.os_major)
            modes = {}
            d._write_managed_text = (
                lambda path_str, content, mode=0o644:
                modes.__setitem__(path_str, mode)
            )
            d._ensure_dir = lambda p: None
            d.run_cmd = lambda *a, **k: None
            d._user_exists = lambda name: True
            d._group_exists = lambda name: True
            d.drift_users()
        self.assertEqual(modes["/etc/sssd/sssd.conf"], 0o600)
        self.assertEqual(modes["/etc/sssd/conf.d/ad-domain.conf"], 0o600)



class TestNonRpm(DriftifyTestCase):
    def _mock_nonrpm(self, d):
        """Patch out subprocesses and downloads for nonrpm dry-run tests."""
        d.run_cmd = lambda *a, **k: None
        d._ensure_dir = lambda p: None
        d._download_go_probe = lambda: None
        d._create_npm_project = lambda: None

    def test_nonrpm_minimal_dry_run_creates_venv(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_nonrpm()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("/opt/myapp/venv", output)
        self.assertIn("driftify-probe", output)

    def test_nonrpm_standard_dry_run_creates_npm_git_deploy(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_nonrpm()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("/opt/tools/some-tool", output)
        self.assertIn("/usr/local/bin/deploy.sh", output)

    def test_nonrpm_kitchen_sink_dry_run_creates_mystery_binary(self):
        d = driftify.Driftify("kitchen-sink", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_nonrpm()
        self._suppress.__enter__()
        self.assertIn("mystery-tool", buf.getvalue())

    def test_nonrpm_skip_flag_works(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=["nonrpm"])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_nonrpm()
        self._suppress.__enter__()
        self.assertNotIn("/opt/myapp/venv", buf.getvalue())

    def test_deploy_sh_content(self):
        with tempfile.TemporaryDirectory() as td:
            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("standard", dry_run=False, skip_sections=[])
            d.stamp.start(d.profile, d.os_id, d.os_major)
            files_written = {}

            def patched_write(path_str, content, mode=0o644):
                files_written[Path(path_str).name] = content

            d._write_managed_text = patched_write
            d._ensure_dir = lambda p: None
            d.run_cmd = lambda *a, **k: None
            d._download_go_probe = lambda: None
            d._create_npm_project = lambda: None

            with unittest.mock.patch("shutil.copy2"), \
                 unittest.mock.patch("os.chmod"):
                d.drift_nonrpm()

            deploy = files_written.get("deploy.sh", "")
            self.assertIn("#!/bin/sh", deploy)
            self.assertIn("APP_DIR=/opt/myapp", deploy)
            self.assertIn("systemctl start myapp", deploy)

    def test_npm_package_json_content(self):
        with tempfile.TemporaryDirectory() as td:
            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("standard", dry_run=False, skip_sections=[])
            d.stamp.start(d.profile, d.os_id, d.os_major)
            files_written = {}

            def patched_write(path_str, content, mode=0o644):
                files_written[Path(path_str).name] = content

            d._write_managed_text = patched_write
            d._ensure_dir = lambda p: None
            d.run_cmd = lambda *a, **k: None

            d._create_npm_project()

            pkg = files_written.get("package.json", "")
            self.assertIn("express", pkg)
            self.assertIn("lodash", pkg)


class TestPythonEnvironments(DriftifyTestCase):
    """Venv fixtures that back inspectah's pip/venv detection.

    inspectah rates a venv "high confidence" only when a requirements.txt
    sits in the venv's parent directory or the venv root, so the manifest
    files are as load-bearing as the venvs themselves.
    """

    def _instrument(self, profile, freeze_stdout="", freeze_rc=0):
        """Build a drifter that records run_cmd calls and file writes."""
        d = driftify.Driftify(profile, dry_run=False, skip_sections=[])
        commands = []
        files_written = {}

        def patched_run(cmd, check=True, capture=False):
            commands.append([str(c) for c in cmd])
            if capture:
                return subprocess.CompletedProcess(
                    cmd, freeze_rc, stdout=freeze_stdout, stderr="",
                )
            return subprocess.CompletedProcess(cmd, 0)

        d.run_cmd = patched_run
        d._write_managed_text = (
            lambda path_str, content, mode=0o644:
            files_written.__setitem__(path_str, content)
        )
        d._ensure_dir = lambda p: None
        return d, commands, files_written

    def test_myapp_requirements_written_from_pip_freeze(self):
        frozen = "flask==3.0.3\ngunicorn==22.0.0\nrequests==2.32.3\n"
        d, commands, files_written = self._instrument("minimal", frozen)
        d._write_venv_requirements(
            driftify.MYAPP_DIR, driftify.MYAPP_VENV,
            driftify.MYAPP_REQUIREMENTS_FALLBACK,
        )
        self.assertEqual(files_written["/opt/myapp/requirements.txt"], frozen)
        self.assertIn(
            [f"{driftify.MYAPP_VENV}/bin/pip", "freeze", "--local"], commands,
        )

    def test_requirements_falls_back_when_pip_freeze_is_empty(self):
        d, _, files_written = self._instrument("minimal", freeze_stdout="")
        d._write_venv_requirements(
            driftify.MYAPP_DIR, driftify.MYAPP_VENV,
            driftify.MYAPP_REQUIREMENTS_FALLBACK,
        )
        self.assertEqual(
            files_written["/opt/myapp/requirements.txt"],
            driftify.MYAPP_REQUIREMENTS_FALLBACK,
        )

    def test_requirements_falls_back_when_pip_freeze_fails(self):
        d, _, files_written = self._instrument(
            "minimal", freeze_stdout="ignored", freeze_rc=1,
        )
        d._write_venv_requirements(
            driftify.LEGACY_APP_DIR, driftify.LEGACY_APP_VENV,
            driftify.LEGACY_APP_REQUIREMENTS_FALLBACK,
        )
        self.assertEqual(
            files_written["/opt/legacy-app/requirements.txt"],
            driftify.LEGACY_APP_REQUIREMENTS_FALLBACK,
        )

    def test_scan_path_venv_lives_outside_default_scan_roots(self):
        default_roots = ("/opt/", "/srv/", "/usr/local/", "/var/www/")
        self.assertFalse(
            driftify.REPORTING_VENV.startswith(default_roots),
            f"{driftify.REPORTING_VENV} is inside a default scan root, so it "
            "would be found without --scan-path",
        )
        d, commands, _ = self._instrument("minimal")
        d._create_scan_path_venv()
        self.assertIn(
            ["python3", "-m", "venv", driftify.REPORTING_VENV], commands,
        )

    def test_legacy_app_venv_uses_system_site_packages(self):
        d, commands, files_written = self._instrument("standard", "six==1.16.0\n")
        d._create_legacy_app_venv()
        self.assertIn(
            ["python3", "-m", "venv", "--system-site-packages",
             driftify.LEGACY_APP_VENV],
            commands,
        )
        # requirements.txt beside the venv is what makes this the
        # high-confidence + system-site-packages combination.
        self.assertIn("/opt/legacy-app/requirements.txt", files_written)

    def test_legacy_app_install_ignores_system_packages(self):
        d, commands, _ = self._instrument("standard", "six==1.16.0\n")
        d._create_legacy_app_venv()
        install = next(c for c in commands if "install" in c)
        self.assertIn("--ignore-installed", install)
        for pkg in driftify.LEGACY_APP_PACKAGES:
            self.assertIn(pkg, install)

    def test_nonrpm_minimal_creates_both_minimal_venvs(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        d._download_go_probe = lambda: None
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_nonrpm()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn(driftify.MYAPP_VENV, output)
        self.assertIn("/opt/myapp/requirements.txt", output)
        self.assertIn(driftify.REPORTING_VENV, output)

    def test_nonrpm_minimal_does_not_create_legacy_app_venv(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        d._download_go_probe = lambda: None
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_nonrpm()
        self._suppress.__enter__()
        self.assertNotIn(driftify.LEGACY_APP_VENV, buf.getvalue())

    def test_myapp_service_declares_state_directory(self):
        """/var/lib/myapp needs a StateDirectory= backing to be classified."""
        with tempfile.TemporaryDirectory() as td:
            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("standard", dry_run=False, skip_sections=[])
            d.stamp.start(d.profile, d.os_id, d.os_major)
            files_written = {}

            d._write_managed_text = (
                lambda path_str, content, mode=0o644:
                files_written.__setitem__(path_str, content)
            )
            d._ensure_dir = lambda p: None
            d.run_cmd = lambda *a, **k: None
            d._download_go_probe = lambda: None
            d._create_npm_project = lambda: None
            d._create_npm_globals = lambda: None
            d._create_pip_c_extensions = lambda: None

            with unittest.mock.patch("os.chmod"):
                d.drift_nonrpm()

            unit = files_written["/usr/lib/systemd/system/myapp.service"]
            self.assertIn("StateDirectory=myapp\n", unit)
            self.assertIn("[Service]", unit)


class TestContainers(DriftifyTestCase):
    def test_containers_minimal_drops_webapp_quadlet(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_containers()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("/etc/containers/systemd/webapp.container", output)
        # Standard-only files must NOT appear
        self.assertNotIn("redis.container", output)
        self.assertNotIn("docker-compose.yml", output)

    def test_containers_standard_adds_redis_network_compose(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_containers()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("redis.container", output)
        self.assertIn("myapp.network", output)
        self.assertIn("/opt/myapp/docker-compose.yml", output)

    def test_containers_standard_file_content(self):
        """Standard container files contain the expected image refs and secrets."""
        with tempfile.TemporaryDirectory() as td:
            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("standard", dry_run=False, skip_sections=[])
            d.stamp.start(d.profile, d.os_id, d.os_major)
            # Redirect all writes to temp dir
            files_written = {}

            def patched_write(path_str, content, mode=0o644):
                dest = Path(td) / Path(path_str).name
                dest.write_text(content)
                files_written[Path(path_str).name] = content

            d._write_managed_text = patched_write
            d._ensure_dir = lambda p: None
            d.run_cmd = lambda *a, **k: None
            d.drift_containers()

            self.assertIn("registry.example.com/myorg/webapp:v2.1.3",
                          files_written.get("webapp.container", ""))
            self.assertIn("docker.io/library/redis:7-alpine",
                          files_written.get("redis.container", ""))
            self.assertIn("DRIFTIFY_FAKE_r3d1s_p4ss",
                          files_written.get("redis.container", ""))
            self.assertIn("DRIFTIFY_FAKE_pgpass123",
                          files_written.get("docker-compose.yml", ""))

    def test_containers_webapp_has_required_quadlet_fields(self):
        """webapp.container must include all fields inspectah parses."""
        with tempfile.TemporaryDirectory() as td:
            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("minimal", dry_run=False, skip_sections=[])
            d.stamp.start(d.profile, d.os_id, d.os_major)

            container_dir = Path(td) / "etc" / "containers" / "systemd"
            container_dir.mkdir(parents=True)
            webapp_path = container_dir / "webapp.container"

            # Patch the write to use our temp path
            original_write = d._write_managed_text

            def patched_write(path_str, content, mode=0o644):
                if "webapp.container" in path_str:
                    original_write(str(webapp_path), content, mode)
                else:
                    original_write(path_str, content, mode)

            d._write_managed_text = patched_write
            d._ensure_dir = lambda p: None  # don't try to create real dirs
            d.run_cmd = lambda *a, **k: None  # suppress subprocess

            d.drift_containers()

            self.assertTrue(webapp_path.exists())
            content = webapp_path.read_text()
            for field in ("PublishPort=", "Environment=", "Volume=",
                          "Network=myapp.network", "AutoUpdate=registry"):
                self.assertIn(field, content)

    def test_containers_kitchen_sink_drops_user_quadlet(self):
        d = driftify.Driftify("kitchen-sink", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_containers()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("dev-tools.container", output)

    def test_containers_kitchen_sink_user_quadlet_content(self):
        with tempfile.TemporaryDirectory() as td:
            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("kitchen-sink", dry_run=False, skip_sections=[])
            d.stamp.start(d.profile, d.os_id, d.os_major)
            files_written = {}

            def patched_write(path_str, content, mode=0o644):
                files_written[Path(path_str).name] = content

            d._write_managed_text = patched_write
            d._ensure_dir = lambda p: None
            d.run_cmd = lambda *a, **k: None
            d.drift_containers()

            dev = files_written.get("dev-tools.container", "")
            self.assertIn("quay.io/toolbox/toolbox:latest", dev)
            self.assertIn("%h/projects", dev)

    def test_containers_skip_flag_works(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=["containers"])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_containers()
        self._suppress.__enter__()
        self.assertNotIn("webapp.container", buf.getvalue())


class TestKernel(DriftifyTestCase):
    def test_kernel_minimal_dry_run_creates_sysctl(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_kernel()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("/etc/sysctl.d/99-driftify.conf", output)
        self.assertIn("sysctl -p", output)

    def test_kernel_standard_dry_run_creates_module_and_dracut(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_kernel()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("/etc/modules-load.d/driftify.conf", output)
        self.assertIn("/etc/dracut.conf.d/driftify.conf", output)
        self.assertIn("br_netfilter", output)

    def test_kernel_kitchen_sink_modifies_grub(self):
        with tempfile.TemporaryDirectory() as td:
            grub = Path(td) / "grub"
            grub.write_text('GRUB_CMDLINE_LINUX="crashkernel=auto"\n')

            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("kitchen-sink", dry_run=False, skip_sections=[])
            d.stamp.start(d.profile, d.os_id, d.os_major)

            with unittest.mock.patch.object(driftify, "GRUB_DEFAULT_PATH", str(grub)):
                # First call: args should be appended
                d._append_kernel_cmdline_arg("panic=60 audit=1")
                content = grub.read_text()
                self.assertIn("panic=60", content)
                self.assertIn("audit=1", content)

                # Second call: args must NOT be duplicated
                d._append_kernel_cmdline_arg("panic=60 audit=1")
                content2 = grub.read_text()
                self.assertEqual(content2.count("panic=60"), 1)
                self.assertEqual(content2.count("audit=1"), 1)


class TestRunOrdering(DriftifyTestCase):
    """Verify that run() applies drift sections in the required order."""

    def _section_order(self, profile: str) -> list:
        """Return the list of section names passed to _next_step during run()."""
        d = driftify.Driftify(profile, dry_run=True, skip_sections=[])
        order: list = []
        d._next_step = lambda section: order.append(section)
        d._confirm = lambda: None
        d.run()
        return order

    def test_users_before_scheduled_containers_secrets(self):
        for profile in ("standard", "kitchen-sink"):
            with self.subTest(profile=profile):
                order = self._section_order(profile)
                users_idx = order.index("users")
                for dependent in ("scheduled", "containers", "secrets"):
                    if dependent in order:
                        self.assertLess(
                            users_idx, order.index(dependent),
                            msg=f"'{dependent}' must come after 'users' (profile={profile})",
                        )


class TestSELinux(DriftifyTestCase):
    def test_selinux_minimal_dry_run_sets_boolean(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_selinux()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("httpd_can_network_connect", output)
        self.assertNotIn("httpd_can_network_relay", output)

    def test_selinux_standard_dry_run_sets_two_booleans_and_rules(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_selinux()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("httpd_can_network_connect", output)
        self.assertIn("httpd_can_network_relay", output)
        self.assertIn("/etc/audit/rules.d/driftify.rules", output)


class TestSshdConfigNoPortMove(DriftifyTestCase):
    """driftify drifts sshd_config but never moves the sshd port.

    A moved port proves nothing the other sshd directives do not, and it
    locks operators and test automation out of a host that was not reverted.
    """

    SSHD_CONFIG = "/etc/ssh/sshd_config"
    MOVED_PORTS = ("2222", "2200")

    def _run(self, profile, method):
        d = driftify.Driftify(profile, dry_run=True, skip_sections=[])
        d._t0 = driftify.time.monotonic()
        directives = []
        commands = []
        d._apply_directives = (
            lambda path_str, mapping: directives.append((path_str, dict(mapping)))
        )
        d.run_cmd = (
            lambda cmd, check=True, capture=False:
            commands.append([str(c) for c in cmd])
        )
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            getattr(d, method)()
        self._suppress.__enter__()
        return d, directives, commands, buf.getvalue()

    def _assert_no_port_commands(self, commands):
        for cmd in commands:
            joined = " ".join(cmd)
            self.assertNotIn("ssh_port_t", joined)
            for port in self.MOVED_PORTS:
                self.assertNotIn(f"{port}/tcp", joined)

    def test_drift_config_writes_no_port_directive(self):
        for profile in ("standard", "kitchen-sink"):
            with self.subTest(profile=profile):
                _, directives, commands, _ = self._run(profile, "drift_config")
                sshd = [m for path, m in directives if path == self.SSHD_CONFIG]
                self.assertTrue(sshd, "sshd_config should still be drifted")
                for mapping in sshd:
                    self.assertNotIn("Port", mapping)
                merged = {k: v for m in sshd for k, v in m.items()}
                self.assertEqual(merged["PermitRootLogin"], "PermitRootLogin no")
                for key in ("Ciphers", "MACs", "KexAlgorithms"):
                    self.assertNotIn(key, merged)
                self._assert_no_port_commands(commands)

    def test_plan_and_summary_do_not_mention_a_port(self):
        for profile in ("standard", "kitchen-sink"):
            with self.subTest(profile=profile):
                d = driftify.Driftify(profile, dry_run=True, skip_sections=[])
                d._t0 = driftify.time.monotonic()
                plan = "\n".join(d._run_description())
                self._suppress.__exit__(None, None, None)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    d._print_summary()
                self._suppress.__enter__()
                for text in (plan, buf.getvalue()):
                    self.assertIn("sshd_config", text)
                    self.assertNotIn("Port", text)
                    for port in self.MOVED_PORTS:
                        self.assertNotIn(port, text)


class TestSshdPermitRootLoginDropin(DriftifyTestCase):
    """standard also writes PermitRootLogin no as an early sshd drop-in.

    The stock RHEL 9 sshd_config includes sshd_config.d/*.conf before its own
    directives and sshd keeps the first value it reads, so an installer-written
    01-permitrootlogin.conf would otherwise win over driftify's sshd_config line.
    """

    STOCK_DROPINS = ("01-permitrootlogin.conf", "50-redhat.conf")

    def _writes(self, profile):
        d = driftify.Driftify(profile, dry_run=True, skip_sections=[])
        d._t0 = driftify.time.monotonic()
        writes = []
        d._write_managed_text = (
            lambda path_str, content, mode=0o644:
            writes.append((path_str, content, mode))
        )
        d._apply_directives = lambda path_str, mapping: None
        d._append_managed_block = lambda *a, **kw: None
        d.run_cmd = lambda cmd, check=True, capture=False: None
        self._suppress.__exit__(None, None, None)
        with redirect_stdout(io.StringIO()):
            d.drift_config()
        self._suppress.__enter__()
        return {path: (content, mode) for path, content, mode in writes}

    def test_dropin_path_sorts_before_stock_dropins(self):
        path = driftify.SSHD_DRIFTIFY_DROPIN
        self.assertTrue(path.startswith("/etc/ssh/sshd_config.d/"))
        self.assertTrue(path.endswith(".conf"))
        name = path.rsplit("/", 1)[1]
        for stock in self.STOCK_DROPINS:
            self.assertLess(name, stock)

    def test_standard_writes_dropin_with_directive_and_mode(self):
        for profile in ("standard", "kitchen-sink"):
            with self.subTest(profile=profile):
                writes = self._writes(profile)
                self.assertIn(driftify.SSHD_DRIFTIFY_DROPIN, writes)
                content, mode = writes[driftify.SSHD_DRIFTIFY_DROPIN]
                live = [l for l in content.splitlines()
                        if l.strip() and not l.lstrip().startswith("#")]
                self.assertEqual(live, ["PermitRootLogin no"])
                comments = [l for l in content.splitlines() if l.startswith("#")]
                self.assertEqual(len(comments), 1)
                self.assertIn("driftify", comments[0])
                self.assertEqual(mode, 0o600)

    def test_minimal_writes_no_dropin(self):
        self.assertNotIn(driftify.SSHD_DRIFTIFY_DROPIN, self._writes("minimal"))

    def test_plan_and_summary_name_both_files(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        d._t0 = driftify.time.monotonic()
        plan = "\n".join(d._run_description())
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d._print_summary()
        self._suppress.__enter__()
        for text in (plan, buf.getvalue()):
            with self.subTest(text=text[:40]):
                self.assertIn("sshd_config", text)
                self.assertIn(driftify.SSHD_DRIFTIFY_DROPIN, text)
                self.assertIn("PermitRootLogin", text)
                self.assertIn("restart", text)


class TestNginxPortLabel(DriftifyTestCase):
    """standard moves nginx to a custom port with an http_port_t label.

    This is driftify's SELinux port label drift: inspectah has to detect the
    custom label and render a `semanage port` line in the Containerfile.
    """

    NGINX_CONF = "/etc/nginx/nginx.conf"
    BLOCK = "nginx-server-block"
    LABEL_ADD = ["semanage", "port", "-a", "-t", "http_port_t", "-p", "tcp", "8081"]

    def _run(self, profile, method, semanage="/usr/sbin/semanage"):
        d = driftify.Driftify(profile, dry_run=True, skip_sections=[])
        d._t0 = driftify.time.monotonic()
        blocks = []
        commands = []
        d._append_managed_block = (
            lambda path_str, marker, block, **kw:
            blocks.append((path_str, marker, block))
        )
        d.run_cmd = (
            lambda cmd, check=True, capture=False:
            commands.append([str(c) for c in cmd])
        )
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf), \
             unittest.mock.patch("shutil.which", return_value=semanage):
            getattr(d, method)()
        self._suppress.__enter__()
        return blocks, commands, buf.getvalue()

    def _nginx_block(self, blocks):
        found = [b for p, m, b in blocks if p == self.NGINX_CONF and m == self.BLOCK]
        self.assertEqual(len(found), 1)
        return found[0]

    def test_drift_port_constant(self):
        self.assertEqual(driftify.NGINX_DRIFT_PORT, 8081)

    def test_standard_nginx_listens_on_8081_with_label(self):
        for profile in ("standard", "kitchen-sink"):
            with self.subTest(profile=profile):
                blocks, commands, _ = self._run(profile, "drift_config")
                block = self._nginx_block(blocks)
                self.assertIn("listen 8081 default_server;", block)
                self.assertNotIn("listen 8080", block)
                self.assertIn(self.LABEL_ADD, commands)

    def test_minimal_nginx_uses_stock_http_port_t_port(self):
        # 81 is in the stock http_port_t set, so minimal needs no label, and
        # httpd's drifted Listen 8080 keeps 8080 to itself.
        self.assertEqual(driftify.NGINX_MINIMAL_PORT, 81)
        blocks, commands, _ = self._run("minimal", "drift_config")
        block = self._nginx_block(blocks)
        self.assertIn("listen 81 default_server;", block)
        self.assertNotIn("listen 8080", block)
        self.assertFalse(any("http_port_t" in c for c in commands))

    def test_label_skipped_with_warning_without_semanage(self):
        _, commands, out = self._run("standard", "drift_config", semanage=None)
        self.assertFalse(any("http_port_t" in c for c in commands))
        self.assertIn("semanage not found", out)

    def test_standard_opens_8081_in_firewalld(self):
        for profile in ("standard", "kitchen-sink"):
            with self.subTest(profile=profile):
                _, commands, _ = self._run(profile, "drift_network")
                self.assertIn(
                    ["firewall-cmd", "--permanent", "--add-port=8081/tcp"], commands)
        _, commands, _ = self._run("minimal", "drift_network")
        self.assertNotIn(
            ["firewall-cmd", "--permanent", "--add-port=8081/tcp"], commands)

    def test_plan_and_summary_mention_nginx_port(self):
        for profile in ("standard", "kitchen-sink"):
            with self.subTest(profile=profile):
                d = driftify.Driftify(profile, dry_run=True, skip_sections=[])
                d._t0 = driftify.time.monotonic()
                plan = "\n".join(d._run_description())
                self.assertIn("nginx listen→8081", plan)
                self.assertIn("http_port_t", plan)
                self.assertIn("8081/tcp", plan)
                self._suppress.__exit__(None, None, None)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    d._print_summary()
                self._suppress.__enter__()
                self.assertIn("nginx on 8081 (http_port_t label)", buf.getvalue())
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        self.assertNotIn("8081", "\n".join(d._run_description()))


# Excerpt of the stock RHEL 9 nginx.conf layout: the http block is last, its
# default server listens on 80, and a commented TLS server carries braces of
# its own after that server.
STOCK_NGINX_CONF = """\
user nginx;
worker_processes auto;
error_log /var/log/nginx/error.log;
pid /run/nginx.pid;

include /usr/share/nginx/modules/*.conf;

events {
    worker_connections 1024;
}

http {
    log_format  main  '$remote_addr - $remote_user [$time_local] "$request" ';
    access_log  /var/log/nginx/access.log  main;
    include             /etc/nginx/mime.types;
    include /etc/nginx/conf.d/*.conf;

    server {
        listen       80;
        listen       [::]:80;
        server_name  _;
        root         /usr/share/nginx/html;

        error_page 404 /404.html;
        location = /404.html {
        }
    }

# Settings for a TLS enabled server.
#
#    server {
#        listen       443 ssl http2;
#        location = /50x.html {
#        }
#    }

}

"""

# Excerpt of the stock RHEL 9 httpd.conf: the commented Listen example comes
# before the live Listen 80, and ServerName exists only as a comment.
STOCK_HTTPD_CONF = """\
ServerRoot "/etc/httpd"

#
#Listen 12.34.56.78:80
Listen 80

#ServerName www.example.com:80

<IfModule mime_magic_module>
    MIMEMagicFile conf/magic
</IfModule>
"""


def _nginx_context_of(text, needle):
    """Return the names of the nginx blocks open at the line containing needle."""
    stack, words = [], []
    for line in text.splitlines():
        if needle in line:
            return list(stack)
        for token in re.findall(r"[^\s{};]+|[{};]", line.split("#", 1)[0]):
            if token == "{":
                stack.append(words[0] if words else "")
                words = []
            elif token == "}":
                stack.pop()
                words = []
            elif token == ";":
                words = []
            else:
                words.append(token)
    raise AssertionError(f"{needle!r} not found")


class TestNginxBlockInsideHttp(RedirectedFixtureTestCase):
    """The nginx server block must land inside http {}, where nginx accepts it."""

    BLOCK = "server {\n    listen 8081 default_server;\n}"

    def _conf(self, td, text):
        p = Path(td) / "nginx.conf"
        p.write_text(text)
        return p

    def test_block_is_inserted_inside_http(self):
        with tempfile.TemporaryDirectory() as td:
            d, _ = self._build_redirected_drifter(td, "standard")
            p = self._conf(td, STOCK_NGINX_CONF)
            d._append_managed_block(str(p), "nginx-server-block", self.BLOCK,
                                    create_if_missing=False, inside_block="http")
            text = p.read_text()
            self.assertEqual(_nginx_context_of(text, "listen 8081"), ["http", "server"])
            # Still the last } at column zero closes http, after the block.
            self.assertLess(text.index("# END DRIFTIFY nginx-server-block"),
                            text.rindex("\n}\n"))

    def test_insert_is_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            d, _ = self._build_redirected_drifter(td, "standard")
            p = self._conf(td, STOCK_NGINX_CONF)
            for _ in range(2):
                d._append_managed_block(str(p), "nginx-server-block", self.BLOCK,
                                        inside_block="http")
            self.assertEqual(p.read_text().count("# BEGIN DRIFTIFY nginx-server-block"), 1)

    def test_http_block_not_last_in_file(self):
        conf = "http {\n    server {\n        listen 80;\n    }\n}\n\nevents {\n}\n"
        with tempfile.TemporaryDirectory() as td:
            d, _ = self._build_redirected_drifter(td, "standard")
            p = self._conf(td, conf)
            d._append_managed_block(str(p), "nginx-server-block", self.BLOCK,
                                    inside_block="http")
            self.assertEqual(_nginx_context_of(p.read_text(), "listen 8081"),
                             ["http", "server"])

    def test_missing_http_block_warns_and_leaves_file_alone(self):
        for conf in ("events {\n}\n",
                     "http {\n    server {\n        listen 80;\n    }\n",
                     "#http {\n#}\n"):
            with self.subTest(conf=conf), tempfile.TemporaryDirectory() as td:
                d, _ = self._build_redirected_drifter(td, "standard")
                p = self._conf(td, conf)
                self._suppress.__exit__(None, None, None)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    d._append_managed_block(str(p), "nginx-server-block",
                                            self.BLOCK, inside_block="http")
                self._suppress.__enter__()
                self.assertEqual(p.read_text(), conf)
                self.assertIn("http", buf.getvalue())
                self.assertIn("skipping block 'nginx-server-block'", buf.getvalue())

    def test_drift_config_asks_for_the_http_block(self):
        for profile in ("minimal", "standard", "kitchen-sink"):
            with self.subTest(profile=profile):
                d = driftify.Driftify(profile, dry_run=True, skip_sections=[])
                calls = []
                d._append_managed_block = (
                    lambda path_str, marker, block, **kw:
                    calls.append((path_str, marker, kw))
                )
                d.run_cmd = lambda *a, **k: None
                d.drift_config()
                nginx = [kw for p, m, kw in calls if m == "nginx-server-block"]
                self.assertEqual(len(nginx), 1)
                self.assertEqual(nginx[0].get("inside_block"), "http")


class TestApplyDirectivesLiveLines(RedirectedFixtureTestCase):
    """_apply_directives replaces live directives and leaves comments alone."""

    def _apply(self, td, name, text, directives):
        d, _ = self._build_redirected_drifter(td, "standard")
        p = Path(td) / name
        p.write_text(text)
        d._apply_directives(str(p), directives)
        return p.read_text()

    def test_live_listen_replaced_not_the_commented_example(self):
        with tempfile.TemporaryDirectory() as td:
            out = self._apply(td, "httpd.conf", STOCK_HTTPD_CONF,
                              {"Listen": "Listen 8080"})
        listens = [l for l in out.splitlines() if re.match(r"\s*Listen\b", l)]
        self.assertEqual(listens, ["Listen 8080"])
        self.assertIn("#Listen 12.34.56.78:80", out)

    def test_commented_only_directive_is_appended(self):
        with tempfile.TemporaryDirectory() as td:
            out = self._apply(td, "httpd.conf", STOCK_HTTPD_CONF,
                              {"ServerName": "ServerName driftify.local"})
        self.assertIn("#ServerName www.example.com:80", out)
        self.assertTrue(out.endswith("ServerName driftify.local\n"))

    def test_sshd_commented_default_is_kept_and_directive_appended(self):
        sshd = ("#Port 22\n#PermitRootLogin prohibit-password\n"
                "#StrictModes yes\nPasswordAuthentication yes\n")
        with tempfile.TemporaryDirectory() as td:
            out = self._apply(td, "sshd_config", sshd,
                              {"PermitRootLogin": "PermitRootLogin no"})
        self.assertIn("#PermitRootLogin prohibit-password\n", out)
        live = [l for l in out.splitlines() if l.startswith("PermitRootLogin")]
        self.assertEqual(live, ["PermitRootLogin no"])

    def test_indented_live_directive_is_replaced(self):
        with tempfile.TemporaryDirectory() as td:
            out = self._apply(td, "auditd.conf", "  max_log_file = 8\n# max_log_file = 1\n",
                              {"max_log_file": "max_log_file = 64"})
        self.assertEqual(out, "max_log_file = 64\n# max_log_file = 1\n")


class TestHttpdNginxPortsDisjoint(RedirectedFixtureTestCase):
    """httpd and nginx never claim the same port, in any profile."""

    @staticmethod
    def _ports(text, keyword):
        ports = set()
        for line in text.splitlines():
            m = re.match(rf"\s*{keyword}\s+([^\s;]+)", line)
            if m:
                ports.add(m.group(1).rsplit(":", 1)[-1])
        return ports

    def test_no_shared_port_per_profile(self):
        for profile in ("minimal", "standard", "kitchen-sink"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                # Capture what drift_config asks for, then apply it with the
                # real writers to stock-layout files.
                d = driftify.Driftify(profile, dry_run=True, skip_sections=[])
                directives, blocks = [], []
                d._apply_directives = (
                    lambda path_str, mapping: directives.append((path_str, mapping)))
                d._append_managed_block = (
                    lambda path_str, marker, block, **kw:
                    blocks.append((path_str, marker, block, kw)))
                d.run_cmd = lambda *a, **k: None
                d.drift_config()

                real, map_path = self._build_redirected_drifter(td, profile)
                httpd = map_path("/etc/httpd/conf/httpd.conf")
                nginx = map_path("/etc/nginx/nginx.conf")
                httpd.parent.mkdir(parents=True)
                nginx.parent.mkdir(parents=True)
                httpd.write_text(STOCK_HTTPD_CONF)
                nginx.write_text(STOCK_NGINX_CONF)
                for path_str, mapping in directives:
                    if path_str in ("/etc/httpd/conf/httpd.conf", "/etc/nginx/nginx.conf"):
                        real._apply_directives(str(map_path(path_str)), mapping)
                for path_str, marker, block, kw in blocks:
                    if path_str in ("/etc/httpd/conf/httpd.conf", "/etc/nginx/nginx.conf"):
                        real._append_managed_block(path_str, marker, block, **kw)

                httpd_ports = self._ports(httpd.read_text(), "Listen")
                nginx_ports = self._ports(nginx.read_text(), "listen")
                self.assertEqual(httpd_ports, {"8080"})
                self.assertIn("80", nginx_ports)
                self.assertEqual(httpd_ports & nginx_ports, set())


class TestFedoraSupport(DriftifyTestCase):
    """Verify Fedora-specific behavior: RPM Fusion, no EPEL, package filtering."""

    def setUp(self):
        super().setUp()
        driftify.detect_os = lambda: ("fedora", 41)

    def test_driftify_accepts_fedora(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self.assertEqual(d.os_id, "fedora")
        self.assertEqual(d.os_major, 41)

    def test_drift_rpm_uses_rpmfusion_not_epel(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_rpm()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("RPM Fusion", output)
        self.assertIn("rpmfusion", output)
        self.assertNotIn("Enabling EPEL", output)
        self.assertNotIn("Installing EPEL packages", output)

    def test_drift_rpm_rpmfusion_url_contains_major_version(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_rpm()
        self._suppress.__enter__()
        expected_url = driftify.RPMFUSION_URL.format(major=41)
        self.assertIn(expected_url, buf.getvalue())

    def test_drift_rpm_epel_packages_folded_into_base(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_rpm()
        self._suppress.__enter__()
        output = buf.getvalue()
        for pkg in driftify.EPEL_PACKAGES["minimal"]:
            self.assertIn(pkg, output)

    def test_drift_rpm_installs_rpmfusion_packages(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_rpm()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("Installing RPM Fusion packages", output)
        for pkg in driftify.RPMFUSION_PACKAGES["minimal"]:
            self.assertIn(pkg, output)
        for pkg in driftify.RPMFUSION_PACKAGES["standard"]:
            self.assertIn(pkg, output)

    def test_rhel_only_packages_filtered_on_fedora(self):
        """Inject a RHEL-only package into BASE_PACKAGES and verify it's filtered."""
        original = driftify.BASE_PACKAGES["minimal"]
        try:
            driftify.BASE_PACKAGES["minimal"] = original + ["insights-client"]
            d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
            self._suppress.__exit__(None, None, None)
            buf = io.StringIO()
            with redirect_stdout(buf):
                d.drift_rpm()
            self._suppress.__enter__()
            output = buf.getvalue()
            self.assertNotIn("insights-client", output)
            self.assertIn("httpd", output)
        finally:
            driftify.BASE_PACKAGES["minimal"] = original

    def test_run_description_mentions_rpmfusion(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        lines = d._run_description()
        rpm_lines = [l for l in lines if "Install" in l]
        self.assertTrue(any("RPM Fusion" in l for l in rpm_lines))
        self.assertFalse(any("EPEL" in l for l in rpm_lines))

    def test_summary_mentions_rpmfusion(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        d._t0 = __import__("time").monotonic()
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d._print_summary()
        self._suppress.__enter__()
        output = buf.getvalue()
        self.assertIn("RPM Fusion", output)
        self.assertNotIn("EPEL", output)

    def test_summary_package_count_includes_rpmfusion(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        d._t0 = __import__("time").monotonic()
        _base, _extra, expected_total = d._rpm_package_counts()

        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d._print_summary()
        self._suppress.__enter__()
        self.assertIn(f"{expected_total} packages requested", buf.getvalue())

    def test_drift_rpm_kitchen_sink_installs_all_rpmfusion(self):
        d = driftify.Driftify("kitchen-sink", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_rpm()
        self._suppress.__enter__()
        output = buf.getvalue()
        for level in driftify.PROFILES:
            for pkg in driftify.RPMFUSION_PACKAGES.get(level, []):
                self.assertIn(pkg, output)

    def test_drift_rpm_standard_folds_all_epel_into_base(self):
        d = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            d.drift_rpm()
        self._suppress.__enter__()
        output = buf.getvalue()
        for level in ("minimal", "standard"):
            for pkg in driftify.EPEL_PACKAGES.get(level, []):
                self.assertIn(pkg, output)


class TestPrintSummary(DriftifyTestCase):
    """Verify _print_summary shows correct counts regardless of stamp contents."""

    def test_summary_nonzero_counts_on_real_run(self):
        with tempfile.TemporaryDirectory() as td:
            driftify.STAMP_PATH = Path(td) / "stamp.json"
            d = driftify.Driftify("standard", dry_run=False, skip_sections=[])
            d.stamp.start(d.profile, d.os_id, d.os_major)
            d.stamp.finish()
            d._t0 = driftify.time.monotonic()

            self._suppress.__exit__(None, None, None)
            buf = io.StringIO()
            with redirect_stdout(buf):
                d._print_summary()
            self._suppress.__enter__()
            output = buf.getvalue()

        # Services should show "2 enabled", not "0 enabled"
        self.assertIn("2 enabled", output)
        self.assertNotIn("0 enabled", output)
        # Standard profile masks kdump.service and bluetooth.
        self.assertIn("2 masked", output)
        # Users section should show users and groups
        self.assertIn("2 user(s)", output)
        self.assertIn("2 group(s)", output)
        # Scheduled section should list cron files
        self.assertIn("2 cron files", output)



class FakeSystemd:
    """A small stand-in for systemctl: enable/disable follow Also=, mask
    replaces the state, and is-enabled reads hand-made links from the temp
    tree. Enough to check what the unit-state cases run and what they claim."""

    def __init__(self, root, units=None, also=None, version=257):
        self.root = Path(root)
        # unit -> [state, preset]
        self.units = {k: list(v) for k, v in (units or {}).items()}
        self.also = also or {}
        self.version = version
        self.instances = {}
        self.default = "multi-user.target"
        self.commands = []
        self.genkey_calls = 0

    def _closure(self, unit):
        seen, todo = [], [unit]
        while todo:
            u = todo.pop(0)
            if u in seen:
                continue
            seen.append(u)
            todo += self.also.get(u, [])
        return seen

    def _set(self, unit, state):
        if "@" in unit and not unit.endswith("@.service"):
            self.instances[unit] = state
            return
        entry = self.units.setdefault(unit, ["disabled", "disabled"])
        if entry[0] == "static" and state != "masked":
            return
        entry[0] = state

    def run(self, cmd, check=True, capture=False):
        cmd = [str(c) for c in cmd]
        self.commands.append(cmd)
        stdout = ""
        if cmd[:2] == ["wg", "genkey"]:
            self.genkey_calls += 1
            stdout = "DRIFTIFYFAKEKEYAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        elif cmd[0] == "systemctl" and len(cmd) > 2:
            verb, unit = cmd[1], cmd[2]
            if verb == "enable":
                for u in self._closure(unit):
                    self._set(u, "enabled")
            elif verb == "disable":
                for u in self._closure(unit):
                    self._set(u, "disabled")
            elif verb == "mask":
                self._set(unit, "masked")
            elif verb == "set-default":
                self.default = unit
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout)

    def _hand_linked(self, unit):
        base = self.root / "etc" / "systemd" / "system"
        return any(p.is_symlink() for p in base.glob(f"*.wants/{unit}"))

    def query(self, args):
        if args[0] == "--version":
            return f"systemd {self.version} (fake)\n+PAM\n"
        if args[0] == "get-default":
            return self.default + "\n"
        unit = args[-1]
        if args[0] == "list-unit-files":
            if unit in self.units:
                state, preset = self.units[unit]
                return f"{unit} {state} {preset}\n"
            return ""
        if args[0] == "is-enabled":
            if unit in self.instances:
                return self.instances[unit] + "\n"
            if unit in self.units and self.units[unit][0] != "static":
                return self.units[unit][0] + "\n"
            if self._hand_linked(unit):
                return "enabled\n"
            if unit in self.units:
                return "static\n"
            return ""
        raise AssertionError(f"unexpected systemctl query {args}")

    def ran(self, *cmd):
        return list(cmd) in self.commands

    def index(self, *cmd):
        return self.commands.index(list(cmd))


# Unit states as the packages leave them, from real RHEL 9 and RHEL 10 hosts
# after dnf install (state, preset).
EL9_UNITS = {
    "tmp.mount": ("disabled", "disabled"),
    "getty@.service": ("enabled", "enabled"),
    "graphical.target": ("static", "-"),
    "cockpit.socket": ("disabled", "disabled"),
    "cups.service": ("enabled", "enabled"),
    "cups.socket": ("enabled", "enabled"),
    "cups.path": ("enabled", "enabled"),
    "iscsid.service": ("disabled", "disabled"),
    "iscsid.socket": ("enabled", "enabled"),
    "virtnetworkd.service": ("disabled", "disabled"),
    "virtnetworkd.socket": ("enabled", "enabled"),
    "virtnetworkd-ro.socket": ("enabled", "enabled"),
    "virtnetworkd-admin.socket": ("enabled", "enabled"),
    "wg-quick@.service": ("disabled", "disabled"),
    "multipathd.service": ("enabled", "enabled"),
    "multipathd.socket": ("enabled", "disabled"),
}
EL10_UNITS = dict(EL9_UNITS)
EL10_UNITS.update({
    "cockpit.socket": ("enabled", "enabled"),
    "multipathd.socket": ("static", "-"),
})
VIRTNETWORKD_SOCKETS = [
    "virtnetworkd.socket", "virtnetworkd-ro.socket", "virtnetworkd-admin.socket",
]
REAL_ALSO = {
    "cups.service": ["cups.socket", "cups.path"],
    "iscsid.service": ["iscsid.socket"],
    "virtnetworkd.service": list(VIRTNETWORKD_SOCKETS),
    "virtnetworkd.socket": ["virtnetworkd-ro.socket", "virtnetworkd-admin.socket"],
    "virtnetworkd-ro.socket": ["virtnetworkd.socket", "virtnetworkd-admin.socket"],
    "virtnetworkd-admin.socket": ["virtnetworkd.socket", "virtnetworkd-ro.socket"],
    "driftify-also-main.service": ["driftify-also-member.service"],
}
EL9_ALSO = dict(REAL_ALSO, **{"multipathd.service": ["multipathd.socket"]})


class TestUnitStates(RedirectedFixtureTestCase):
    """The unit-state cases: masks, instances, hand-made links, Also=,
    sockets against their preset, .upholds and the default target."""

    def _drifter(self, td, profile, units=EL9_UNITS, also=EL9_ALSO, version=252):
        d, map_path = self._build_redirected_drifter(td, profile)
        fake = FakeSystemd(td, units, also, version)
        d.run_cmd = fake.run
        d._systemctl_query = fake.query
        original_symlink = d._ensure_symlink
        d._ensure_symlink = (
            lambda link, target: original_symlink(str(map_path(link)), target)
        )
        original_if_absent = d._write_if_absent
        d._write_if_absent = (
            lambda path_str, make_content, mode=0o644:
            original_if_absent(str(map_path(path_str)), make_content, mode)
        )
        return d, map_path, fake

    def _planted(self, d):
        return [text for status, text in d._unit_cases if status == "planted"]

    def _skipped(self, d):
        return [text for status, text in d._unit_cases if status != "planted"]

    # ── minimal ──────────────────────────────────────────────────────────

    def test_minimal_masks_tmp_mount_and_enables_getty_instance(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "minimal")
            d._drift_unit_states()
        self.assertTrue(fake.ran("systemctl", "mask", "tmp.mount"))
        self.assertTrue(fake.ran("systemctl", "enable", "getty@tty2.service"))
        planted = "\n".join(self._planted(d))
        self.assertIn("tmp.mount masked", planted)
        self.assertIn("/etc/systemd/system/tmp.mount -> /dev/null", planted)
        self.assertIn("getty@tty2.service enabled", planted)
        self.assertIn("/etc/systemd/system/getty.target.wants/getty@tty2.service", planted)

    def test_minimal_plants_nothing_from_higher_profiles(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "minimal")
            d._drift_unit_states()
            self.assertFalse(map_path("/etc/systemd/system/driftify-static.service").exists())
            self.assertFalse(map_path("/etc/systemd/system/driftify-also-main.service").exists())
        flat = [" ".join(c) for c in fake.commands]
        for word in ("cockpit", "cups", "iscsid", "virtnetworkd", "wg-quick",
                     "multipathd", "set-default", "driftify-"):
            self.assertFalse(any(word in c for c in flat), word)
        self.assertEqual(len(self._planted(d)), 2)

    def test_minimal_skips_absent_tmp_mount_without_claiming_it(self):
        units = {k: v for k, v in EL9_UNITS.items() if k != "tmp.mount"}
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "minimal", units=units)
            d._drift_unit_states()
        self.assertFalse(fake.ran("systemctl", "mask", "tmp.mount"))
        self.assertFalse(any("tmp.mount" in t for t in self._planted(d)))
        self.assertTrue(any("tmp.mount" in t for t in self._skipped(d)))

    # ── standard ─────────────────────────────────────────────────────────

    def test_standard_static_unit_gets_a_hand_made_link(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "standard")
            d._drift_unit_states()
            unit = map_path("/etc/systemd/system/driftify-static.service")
            link = map_path(
                "/etc/systemd/system/multi-user.target.wants/driftify-static.service")
            content = unit.read_text()
            self.assertTrue(link.is_symlink())
            self.assertEqual(os.readlink(link), "/etc/systemd/system/driftify-static.service")
        self.assertNotIn("[Install]", content)
        self.assertIn("Type=oneshot", content)
        self.assertIn("ExecStart=/bin/true", content)
        # A static unit cannot be enabled with systemctl; the link is made by hand.
        self.assertFalse(fake.ran("systemctl", "enable", "driftify-static.service"))
        self.assertTrue(any(
            "driftify-static.service enabled" in t
            and "multi-user.target.wants/driftify-static.service" in t
            for t in self._planted(d)))

    def test_standard_also_pair_enabled_through_main_unit(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "standard")
            d._drift_unit_states()
            main = map_path("/etc/systemd/system/driftify-also-main.service").read_text()
            member = map_path("/etc/systemd/system/driftify-also-member.service").read_text()
        self.assertIn("WantedBy=multi-user.target", main)
        self.assertIn("Also=driftify-also-member.service", main)
        self.assertIn("[Install]", member)
        self.assertIn("WantedBy=multi-user.target", member)
        for content in (main, member):
            self.assertIn("ExecStart=/bin/true", content)
        self.assertTrue(fake.ran("systemctl", "enable", "driftify-also-main.service"))
        self.assertFalse(fake.ran("systemctl", "enable", "driftify-also-member.service"))
        planted = "\n".join(self._planted(d))
        self.assertIn("driftify-also-member.service enabled", planted)

    def test_standard_cockpit_socket_enabled_where_preset_is_disable(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "standard", units=EL9_UNITS)
            d._drift_unit_states()
        self.assertTrue(fake.ran("systemctl", "enable", "cockpit.socket"))
        self.assertFalse(fake.ran("systemctl", "disable", "cockpit.socket"))
        self.assertTrue(any("cockpit.socket enabled" in t for t in self._planted(d)))

    def test_standard_cockpit_socket_disabled_where_preset_is_enable(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "standard", units=EL10_UNITS, version=257)
            d._drift_unit_states()
        self.assertTrue(fake.ran("systemctl", "disable", "cockpit.socket"))
        self.assertFalse(fake.ran("systemctl", "enable", "cockpit.socket"))
        self.assertTrue(any("cockpit.socket disabled" in t for t in self._planted(d)))

    def test_standard_cockpit_follows_preset_not_current_state(self):
        # Already enabled by an earlier run on an EL9 host: still enable.
        units = dict(EL9_UNITS, **{"cockpit.socket": ("enabled", "disabled")})
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "standard", units=units)
            d._drift_unit_states()
        self.assertFalse(fake.ran("systemctl", "disable", "cockpit.socket"))
        self.assertTrue(any("cockpit.socket enabled" in t for t in self._planted(d)))

    def test_standard_cockpit_absent_is_skipped(self):
        units = {k: v for k, v in EL9_UNITS.items() if k != "cockpit.socket"}
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "standard", units=units)
            d._drift_unit_states()
        self.assertFalse(any("cockpit" in " ".join(c) for c in fake.commands))
        self.assertTrue(any("cockpit.socket" in t for t in self._skipped(d)))

    def test_standard_cockpit_without_preset_column_is_skipped(self):
        # EL8's systemd 239 prints no preset column.
        units = dict(EL9_UNITS)
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "standard", units=units)
            original = fake.query
            fake.query = lambda args: (
                "cockpit.socket disabled\n"
                if args[0] == "list-unit-files" and args[-1] == "cockpit.socket"
                else original(args))
            d._systemctl_query = fake.query
            d._drift_unit_states()
        self.assertFalse(any("cockpit" in " ".join(c) for c in fake.commands))
        self.assertTrue(any("cockpit.socket" in t for t in self._skipped(d)))

    def test_standard_plants_no_kitchen_sink_case(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "standard")
            d._drift_unit_states()
            self.assertFalse(map_path("/etc/systemd/system/driftify-upheld.service").exists())
        flat = [" ".join(c) for c in fake.commands]
        for word in ("cups", "iscsid", "virtnetworkd", "wg-quick", "multipathd",
                     "set-default", "genkey"):
            self.assertFalse(any(word in c for c in flat), word)

    # ── kitchen-sink ─────────────────────────────────────────────────────

    def _assert_pair(self, fake, on, off):
        self.assertLess(fake.index("systemctl", "enable", on),
                        fake.index("systemctl", "disable", off))

    def test_kitchen_sink_service_on_socket_off_pairs(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "kitchen-sink")
            d._drift_unit_states()
        self._assert_pair(fake, "cups.service", "cups.socket")
        self._assert_pair(fake, "iscsid.service", "iscsid.socket")
        self._assert_pair(fake, "virtnetworkd.service", "virtnetworkd-ro.socket")
        self.assertEqual(fake.units["cups.service"][0], "enabled")
        self.assertEqual(fake.units["cups.path"][0], "enabled")
        self.assertEqual(fake.units["cups.socket"][0], "disabled")
        self.assertEqual(fake.units["iscsid.service"][0], "enabled")
        self.assertEqual(fake.units["iscsid.socket"][0], "disabled")
        self.assertEqual(fake.units["virtnetworkd.service"][0], "enabled")
        for sock in VIRTNETWORKD_SOCKETS:
            self.assertEqual(fake.units[sock][0], "disabled", sock)
        planted = "\n".join(self._planted(d))
        self.assertIn("cups.socket disabled", planted)
        self.assertIn("cups.path enabled", planted)
        self.assertIn("iscsid.socket disabled", planted)
        self.assertIn("virtnetworkd-admin.socket", planted)
        self.assertFalse(any("--now" in c for c in fake.commands))

    def test_kitchen_sink_cups_path_absent_is_skipped(self):
        units = {k: v for k, v in EL9_UNITS.items() if k != "cups.path"}
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "kitchen-sink", units=units)
            d._drift_unit_states()
        self.assertFalse(fake.ran("systemctl", "enable", "cups.service"))
        self.assertFalse(any("cups" in t for t in self._planted(d)))
        self.assertTrue(any("cups.path" in t for t in self._skipped(d)))

    def test_kitchen_sink_cups_path_not_enabled_is_not_claimed(self):
        # A cups.service without Also=cups.path leaves cups.path as it was.
        units = dict(EL9_UNITS, **{"cups.path": ("disabled", "disabled")})
        also = dict(EL9_ALSO, **{"cups.service": ["cups.socket"]})
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "kitchen-sink", units=units, also=also)
            d._drift_unit_states()
        self.assertFalse(any("cups" in t for t in self._planted(d)))
        self.assertTrue(any("cups.path is disabled" in t for t in self._skipped(d)))

    def test_kitchen_sink_virtnetworkd_ro_socket_is_disabled_directly(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, _ = self._drifter(td, "kitchen-sink")
            d._drift_unit_states()
        planted = "\n".join(self._planted(d))
        self.assertIn("virtnetworkd-ro.socket disabled (no ", planted)
        self.assertNotIn("virtnetworkd-ro.socket disabled through", planted)
        for sock in ("virtnetworkd.socket", "virtnetworkd-admin.socket"):
            self.assertIn(f"{sock} disabled through Also= on virtnetworkd-ro.socket",
                          planted)

    def test_kitchen_sink_wireguard_instance_with_generated_key(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "kitchen-sink")
            d._drift_unit_states()
            conf = map_path(driftify.WG_CONF_PATH)
            mode = conf.stat().st_mode & 0o777
            content = conf.read_text()
        self.assertEqual(mode, 0o600)
        self.assertIn("PrivateKey = DRIFTIFYFAKEKEY", content)
        self.assertEqual(fake.genkey_calls, 1)
        self.assertTrue(fake.ran("systemctl", "enable", "wg-quick@wg0.service"))
        self.assertFalse(any(c[:2] == ["systemctl", "start"] for c in fake.commands))
        self.assertTrue(any("wg-quick@wg0.service enabled" in t for t in self._planted(d)))

    def test_kitchen_sink_wireguard_keeps_an_existing_config(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "kitchen-sink")
            conf = map_path(driftify.WG_CONF_PATH)
            conf.parent.mkdir(parents=True)
            conf.write_text("[Interface]\nPrivateKey = KEEPME=\n")
            d._drift_unit_states()
            self.assertEqual(conf.read_text(), "[Interface]\nPrivateKey = KEEPME=\n")
        self.assertEqual(fake.genkey_calls, 0)

    def test_kitchen_sink_wireguard_absent_is_skipped(self):
        units = {k: v for k, v in EL9_UNITS.items() if k != "wg-quick@.service"}
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "kitchen-sink", units=units)
            d._drift_unit_states()
            self.assertFalse(map_path(driftify.WG_CONF_PATH).exists())
        self.assertEqual(fake.genkey_calls, 0)
        self.assertTrue(any("wg-quick@wg0" in t for t in self._skipped(d)))

    def test_kitchen_sink_wireguard_genkey_failure_is_skipped(self):
        for label, result in (("non-zero exit", (1, "")),
                              ("empty output", (0, "\n"))):
            with self.subTest(label), tempfile.TemporaryDirectory() as td:
                d, map_path, fake = self._drifter(td, "kitchen-sink")
                original = fake.run

                def run(cmd, check=True, capture=False, result=result):
                    if [str(c) for c in cmd[:2]] == ["wg", "genkey"]:
                        fake.commands.append([str(c) for c in cmd])
                        rc, out = result
                        return subprocess.CompletedProcess(cmd, rc, stdout=out)
                    return original(cmd, check, capture)

                d.run_cmd = run
                d._drift_unit_states()
                self.assertFalse(map_path(driftify.WG_CONF_PATH).exists())
                self.assertTrue(fake.ran("wg", "genkey"))
                self.assertFalse(fake.ran("systemctl", "enable", "wg-quick@wg0.service"))
                self.assertFalse(any("wg-quick@wg0" in t for t in self._planted(d)))
                self.assertTrue(any("wg-quick@wg0" in t and "wg genkey failed" in t
                                    for t in self._skipped(d)))

    def test_dangling_symlink_at_a_local_unit_is_skipped_not_claimed(self):
        local = ["driftify-static.service", "driftify-also-main.service",
                 "driftify-also-member.service", "driftify-upheld.service"]
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "kitchen-sink", units=EL10_UNITS,
                                              also=REAL_ALSO, version=257)
            fake.units["driftify-upheld.service"] = ["disabled", "disabled"]
            links = [map_path(f"/etc/systemd/system/{u}") for u in local]
            links[0].parent.mkdir(parents=True)
            for link in links:
                link.symlink_to(Path(td) / "gone" / link.name)
            # systemd cannot load a unit whose file is a dangling link, so
            # is-enabled reports no state for it.
            original = fake.query
            fake.query = lambda args: (
                "" if args[0] == "is-enabled" and args[-1] in local
                and not map_path(f"/etc/systemd/system/{args[-1]}").exists()
                else original(args))
            d._systemctl_query = fake.query
            d._drift_unit_states()
            for link in links:
                self.assertTrue(link.is_symlink(), link)
                self.assertFalse(link.exists(), link)
            self.assertFalse((Path(td) / "gone").exists())
        for unit in local:
            self.assertFalse(any(unit in t for t in self._planted(d)), unit)
        skipped = "\n".join(self._skipped(d))
        for unit in ("driftify-static.service", "driftify-also-main.service",
                     "driftify-upheld.service"):
            self.assertIn(f"{unit} is unknown", skipped)

    def test_kitchen_sink_wireguard_dangling_config_link_is_skipped(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "kitchen-sink")
            conf = map_path(driftify.WG_CONF_PATH)
            conf.parent.mkdir(parents=True)
            conf.symlink_to(Path(td) / "gone" / "wg0.conf")
            d._drift_unit_states()
            self.assertTrue(conf.is_symlink())
            self.assertFalse(conf.exists())
            self.assertFalse((Path(td) / "gone").exists())
        self.assertFalse(fake.ran("systemctl", "enable", "wg-quick@wg0.service"))
        self.assertFalse(any("wg-quick@wg0" in t for t in self._planted(d)))
        self.assertIn(f"wg-quick@wg0: {driftify.WG_CONF_PATH} could not be written, "
                      "see the warning above", self._skipped(d))

    def test_keeping_an_existing_file_is_silent_when_quiet(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path, _ = self._drifter(td, "kitchen-sink")
            d.quiet = True
            conf = map_path(driftify.WG_CONF_PATH)
            conf.parent.mkdir(parents=True)
            conf.write_text("[Interface]\nPrivateKey = KEEPME=\n")
            output = self._capture(
                lambda: d._write_if_absent(driftify.WG_CONF_PATH, lambda: "x\n"))
        self.assertNotIn("Keeping existing", output)

    def test_kitchen_sink_multipathd_socket_on_el9(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "kitchen-sink", units=EL9_UNITS, also=EL9_ALSO)
            d._drift_unit_states()
        self.assertTrue(fake.ran("systemctl", "enable", "multipathd.service"))
        self.assertTrue(any("multipathd.socket enabled" in t for t in self._planted(d)))

    def test_kitchen_sink_multipathd_service_not_enabled_is_not_claimed(self):
        # The text says the socket came on through multipathd.service's Also=,
        # so the service has to end enabled too.
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "kitchen-sink")
            original = fake.query
            fake.query = lambda args: (
                "disabled\n" if args == ["is-enabled", "multipathd.service"]
                else original(args))
            d._systemctl_query = fake.query
            d._drift_unit_states()
        self.assertFalse(any("multipathd" in t for t in self._planted(d)))
        self.assertTrue(any("multipathd.service is disabled" in t
                            for t in self._skipped(d)))

    def test_kitchen_sink_multipathd_socket_skipped_on_el10(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "kitchen-sink", units=EL10_UNITS,
                                       also=REAL_ALSO, version=257)
            d._drift_unit_states()
        self.assertFalse(any("multipathd" in " ".join(c) for c in fake.commands))
        skipped = "\n".join(self._skipped(d))
        self.assertIn("multipathd.socket", skipped)
        self.assertIn("[Install]", skipped)

    def test_kitchen_sink_upheld_unit_on_systemd_257(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "kitchen-sink", units=EL10_UNITS,
                                              also=REAL_ALSO, version=257)
            fake.units["driftify-upheld.service"] = ["disabled", "disabled"]
            d._drift_unit_states()
            content = map_path("/etc/systemd/system/driftify-upheld.service").read_text()
        self.assertIn("UpheldBy=multi-user.target", content)
        self.assertIn("ExecStart=/bin/true", content)
        self.assertTrue(fake.ran("systemctl", "enable", "driftify-upheld.service"))
        self.assertTrue(any(
            "multi-user.target.upholds/driftify-upheld.service" in t
            for t in self._planted(d)))

    def test_upheld_oneshot_stays_active_after_it_exits(self):
        # multi-user.target restarts an upheld unit whenever it is inactive.
        # A oneshot that exits goes inactive at once, so without
        # RemainAfterExit= it is restarted until the start limit fails it.
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "kitchen-sink", units=EL10_UNITS,
                                              also=REAL_ALSO, version=257)
            fake.units["driftify-upheld.service"] = ["disabled", "disabled"]
            d._drift_unit_states()
            content = map_path("/etc/systemd/system/driftify-upheld.service").read_text()
        self.assertIn("Type=oneshot", content)
        self.assertIn("RemainAfterExit=yes", content)

    def test_kitchen_sink_upheld_unit_skipped_on_systemd_252(self):
        with tempfile.TemporaryDirectory() as td:
            d, map_path, fake = self._drifter(td, "kitchen-sink", version=252)
            d._drift_unit_states()
            self.assertFalse(map_path("/etc/systemd/system/driftify-upheld.service").exists())
        self.assertFalse(any("driftify-upheld" in " ".join(c) for c in fake.commands))
        skipped = "\n".join(self._skipped(d))
        self.assertIn("UpheldBy=", skipped)
        self.assertIn("252", skipped)

    def test_kitchen_sink_sets_default_target(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "kitchen-sink")
            d._drift_unit_states()
        self.assertTrue(fake.ran("systemctl", "set-default", "graphical.target"))
        self.assertEqual(fake.default, "graphical.target")
        self.assertTrue(any(
            "default.target -> graphical.target" in t for t in self._planted(d)))

    def test_kitchen_sink_rerun_ends_in_the_same_state(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "kitchen-sink", units=EL10_UNITS,
                                       also=REAL_ALSO, version=257)
            d._drift_unit_states()
            first_units = {k: list(v) for k, v in fake.units.items()}
            first_inst = dict(fake.instances)
            first_default = fake.default
            first_planted = self._planted(d)
            first_skipped = self._skipped(d)
            d._unit_cases = []
            d._drift_unit_states()
        self.assertEqual(fake.units, first_units)
        self.assertEqual(fake.instances, first_inst)
        self.assertEqual(fake.default, first_default)
        self.assertEqual(self._planted(d), first_planted)
        self.assertEqual(self._skipped(d), first_skipped)
        self.assertEqual(fake.genkey_calls, 1)

    def test_kitchen_sink_after_standard_keeps_cockpit_state(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "standard")
            d._drift_unit_states()
            after_standard = fake.units["cockpit.socket"][0]
            d.profile = "kitchen-sink"
            d._drift_unit_states()
        self.assertEqual(after_standard, "enabled")
        self.assertEqual(fake.units["cockpit.socket"][0], "enabled")

    def test_state_that_does_not_take_is_not_claimed(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "minimal")
            original = fake.query
            fake.query = lambda args: (
                "disabled\n" if args == ["is-enabled", "tmp.mount"] else original(args))
            d._systemctl_query = fake.query
            d._drift_unit_states()
        self.assertFalse(any("tmp.mount" in t for t in self._planted(d)))
        self.assertTrue(any("tmp.mount" in t for t in self._skipped(d)))

    # ── daemon-reload after the local unit files ─────────────────────────

    def test_daemon_reload_follows_every_local_unit_write(self):
        reload = ("systemctl", "daemon-reload")
        for profile, units, version, last_local in (
                ("standard", EL9_UNITS, 252, "driftify-also-main.service"),
                ("kitchen-sink", EL10_UNITS, 257, "driftify-upheld.service")):
            with self.subTest(profile), tempfile.TemporaryDirectory() as td:
                d, _, fake = self._drifter(td, profile, units=units, version=version)
                d._drift_unit_states()
                self.assertEqual(fake.commands.count(list(reload)), 1)
                self.assertGreater(fake.index(*reload),
                                   fake.index("systemctl", "enable", last_local))

    def test_daemon_reload_not_run_at_minimal(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, fake = self._drifter(td, "minimal")
            d._drift_unit_states()
        self.assertFalse(fake.ran("systemctl", "daemon-reload"))

    def test_daemon_reload_not_run_in_dry_run(self):
        d = driftify.Driftify("kitchen-sink", dry_run=True, skip_sections=[])
        d.run_cmd = unittest.mock.MagicMock()
        with unittest.mock.patch.object(driftify.Path, "exists", return_value=False):
            self._capture(d._drift_unit_states)
        self.assertNotIn(["systemctl", "daemon-reload"],
                         [c.args[0] for c in d.run_cmd.call_args_list])

    # ── dry run, section gating, summary, packages ───────────────────────

    def _capture(self, fn):
        self._suppress.__exit__(None, None, None)
        buf = io.StringIO()
        with redirect_stdout(buf):
            fn()
        self._suppress.__enter__()
        return buf.getvalue()

    def test_dry_run_prints_the_plan_without_probing(self):
        d = driftify.Driftify("kitchen-sink", dry_run=True, skip_sections=[])
        with unittest.mock.patch("subprocess.run",
                                 side_effect=AssertionError("probed in dry run")), \
             unittest.mock.patch.object(driftify.Path, "exists", return_value=False):
            output = self._capture(d._drift_unit_states)
        for text in ("systemctl mask tmp.mount", "getty@tty2.service",
                     "driftify-static.service", "driftify-also-main.service",
                     "cockpit.socket", "systemctl disable cups.socket",
                     "systemctl disable iscsid.socket",
                     "systemctl disable virtnetworkd-ro.socket",
                     "wg-quick@wg0.service", "multipathd.service",
                     "driftify-upheld.service", "set-default graphical.target"):
            self.assertIn(text, output)

    def test_dry_run_minimal_prints_only_minimal_cases(self):
        d = driftify.Driftify("minimal", dry_run=True, skip_sections=[])
        with unittest.mock.patch.object(driftify.Path, "exists", return_value=False):
            output = self._capture(d._drift_unit_states)
        self.assertIn("tmp.mount", output)
        self.assertNotIn("cockpit", output)
        self.assertNotIn("cups", output)

    def test_skip_services_skips_unit_states(self):
        d = driftify.Driftify("kitchen-sink", dry_run=True, skip_sections=["services"])
        d._drift_unit_states = unittest.mock.MagicMock()
        d.drift_services()
        d._drift_unit_states.assert_not_called()

    def test_summary_lists_planted_and_skipped_cases(self):
        with tempfile.TemporaryDirectory() as td:
            d, _, _ = self._drifter(td, "kitchen-sink", version=252)
            d._drift_unit_states()
            d._t0 = driftify.time.monotonic()
            output = self._capture(d._print_summary)
        self.assertIn("tmp.mount masked", output)
        self.assertIn("cups.socket disabled", output)
        self.assertIn("skipped: driftify-upheld.service", output)

    def test_summary_without_services_lists_no_unit_cases(self):
        d = driftify.Driftify("kitchen-sink", dry_run=True, skip_sections=["services"])
        d._t0 = driftify.time.monotonic()
        output = self._capture(d._print_summary)
        self.assertNotIn("tmp.mount", output)

    def test_run_description_names_the_unit_cases_by_profile(self):
        minimal = " ".join(driftify.Driftify(
            "minimal", dry_run=True, skip_sections=[])._run_description())
        standard = " ".join(driftify.Driftify(
            "standard", dry_run=True, skip_sections=[])._run_description())
        sink = " ".join(driftify.Driftify(
            "kitchen-sink", dry_run=True, skip_sections=[])._run_description())
        self.assertIn("mask tmp.mount", minimal)
        self.assertNotIn("cockpit.socket", minimal)
        self.assertIn("cockpit.socket", standard)
        self.assertNotIn("cups.socket", standard)
        for text in ("cups.socket", "iscsid.socket", "virtnetworkd", "wg-quick@wg0",
                     "multipathd.socket", "UpheldBy=", "graphical.target"):
            self.assertIn(text, sink)

    def test_rpm_installs_unit_case_packages_by_profile(self):
        def dnf_lines(profile):
            d = driftify.Driftify(profile, dry_run=True, skip_sections=[])
            d._install_mixed_arch = lambda: None
            d._install_duplicate_package = lambda: None
            return self._capture(d.drift_rpm)

        minimal, standard, sink = (dnf_lines(p) for p in driftify.PROFILES)
        self.assertNotIn("cockpit", minimal)
        self.assertIn("dnf install -y cockpit", standard)
        self.assertNotIn("cups", standard)
        for pkg in ("cups", "iscsi-initiator-utils", "libvirt-daemon-driver-network",
                    "libvirt-daemon-log", "libvirt-daemon-lock", "wireguard-tools",
                    "device-mapper-multipath"):
            self.assertIn(pkg, sink)
        self.assertNotIn("libvirt-daemon-driver-qemu", sink)
        self.assertNotIn("podman-docker", sink)


class TestDnfFlags(DriftifyTestCase):
    FEDORA_DNF_VERSION = "dnf5 version 5.4.8.0\n"
    RHEL10_DNF_VERSION = "4.20.0\n"

    def _drifter_recording_cmds(self, dry_run=False):
        d = driftify.Driftify("minimal", dry_run=dry_run, skip_sections=[])
        rec = []

        def run_cmd(cmd, check=True, capture=False):
            rec.append(cmd)
            return subprocess.CompletedProcess(cmd, 0)

        d.run_cmd = run_cmd
        return d, rec

    def test_try_install_dnf4_flags(self):
        d, rec = self._drifter_recording_cmds()
        d._dnf_is_v5 = lambda: False
        d._try_install(["nginx", "htop"])
        self.assertEqual(rec[0], ["dnf", "install", "-y", "--skip-broken", "nginx", "htop"])

    def test_try_install_dnf5_flags(self):
        d, rec = self._drifter_recording_cmds()
        d._dnf_is_v5 = lambda: True
        d._try_install(["nginx", "htop"])
        self.assertEqual(rec[0], ["dnf", "install", "-y", "--skip-broken",
                                  "--skip-unavailable", "nginx", "htop"])

    def test_dnf_is_v5_false_when_dnf_missing(self):
        d, _ = self._drifter_recording_cmds()
        with unittest.mock.patch.object(driftify.subprocess, "run",
                                        side_effect=FileNotFoundError("dnf")):
            self.assertFalse(d._dnf_is_v5())

    def test_dnf_is_v5_not_called_in_dry_run(self):
        d, rec = self._drifter_recording_cmds(dry_run=True)
        mock = unittest.mock.Mock(return_value=True)
        d._dnf_is_v5 = mock
        d._try_install(["nginx", "htop"])
        mock.assert_not_called()
        self.assertEqual(rec, [])

    def test_dnf_is_v5_reads_version_output(self):
        for stdout, expected in ((self.FEDORA_DNF_VERSION, True),
                                 (self.RHEL10_DNF_VERSION, False)):
            with self.subTest(stdout=stdout):
                d, _ = self._drifter_recording_cmds()
                result = subprocess.CompletedProcess(["dnf", "--version"], 0,
                                                     stdout=stdout, stderr="")
                with unittest.mock.patch.object(driftify.subprocess, "run",
                                                return_value=result) as run:
                    self.assertIs(d._dnf_is_v5(), expected)
                    self.assertIs(d._dnf_is_v5(), expected)
                run.assert_called_once_with(["dnf", "--version"], capture_output=True,
                                            text=True, check=False)


class TestStampRunStart(DriftifyTestCase):
    """Run start reads the stamp, refuses a crossed kind and never loses the only stamp."""

    LADDER_STAMP = {"started": "2026-01-01T00:00:00+00:00",
                    "finished": "2026-01-01T00:10:00+00:00",
                    "profile": "standard", "os_id": "centos", "os_major": 9,
                    "kind": "ladder"}

    def _drifter(self, profile, dry_run=False, yes=True):
        d = driftify.Driftify(profile, dry_run=dry_run, skip_sections=[], yes=yes)
        for name in dir(driftify.Driftify):
            if name.startswith("drift_"):
                setattr(d, name, lambda: None)
        return d

    def _write(self, path, data):
        text = data if isinstance(data, str) else json.dumps(data)
        path.write_text(text)
        return text

    def _run(self, d):
        """Run d.run() and return (exit code or None, stdout, stderr)."""
        self._suppress.__exit__(None, None, None)
        out, err = io.StringIO(), io.StringIO()
        code = None
        try:
            with redirect_stdout(out), unittest.mock.patch.object(driftify.sys, "stderr", err):
                try:
                    d.run()
                except SystemExit as exc:
                    code = exc.code
        finally:
            self._suppress.__enter__()
        return code, out.getvalue(), err.getvalue()

    def test_stamp_kind(self):
        for profile, kind in (("webapp", "role"), ("standard", "ladder")):
            with self.subTest(profile=profile):
                sf = driftify.StampFile()
                sf.start(profile, "centos", 9)
                loaded = json.loads(driftify.STAMP_PATH.read_text())
                self.assertEqual(loaded["kind"], kind)
        self.assertEqual(set(loaded), {"started", "finished", "profile", "os_id",
                                       "os_major", "kind"})

    def test_stamp_role_refused_on_legacy_ladder_stamp(self):
        stamp = dict(self.LADDER_STAMP)
        del stamp["kind"]
        text = self._write(driftify.LEGACY_STAMP_PATH, stamp)
        code, _out, err = self._run(self._drifter("webapp"))
        self.assertEqual(code, 1)
        self.assertIn("this host already ran driftify --profile standard; "
                      "revert the VM snapshot before running webapp", err)
        self.assertEqual(driftify.LEGACY_STAMP_PATH.read_text(), text)
        self.assertFalse(driftify.STAMP_PATH.exists())

    def test_stamp_role_refused_on_unreadable_stamp(self):
        text = self._write(driftify.STAMP_PATH, "{not json")
        code, _out, err = self._run(self._drifter("webapp"))
        self.assertEqual(code, 1)
        self.assertIn(f"cannot read the driftify stamp at {driftify.STAMP_PATH}; "
                      "revert the VM snapshot before running webapp", err)
        self.assertEqual(driftify.STAMP_PATH.read_text(), text)

    def test_stamp_ladder_refused_on_role_stamp(self):
        for finished in ("2026-01-01T00:10:00+00:00", None):
            with self.subTest(finished=finished):
                stamp = dict(self.LADDER_STAMP, profile="webapp", kind="role",
                             finished=finished)
                text = self._write(driftify.STAMP_PATH, stamp)
                code, _out, err = self._run(self._drifter("standard"))
                self.assertEqual(code, 1)
                self.assertIn("this host already ran driftify --profile webapp; "
                              "revert the VM snapshot before running standard", err)
                self.assertEqual(driftify.STAMP_PATH.read_text(), text)

    def test_stamp_ladder_proceeds_on_unreadable_stamp(self):
        self._write(driftify.STAMP_PATH, "{not json")
        code, out, _err = self._run(self._drifter("standard"))
        self.assertIsNone(code)
        self.assertIn(f"Existing stamp file at {driftify.STAMP_PATH} will be overwritten",
                      out)
        self.assertEqual(json.loads(driftify.STAMP_PATH.read_text())["profile"],
                         "standard")

    def test_stamp_ladder_sequence_accepted(self):
        warning = f"Existing stamp file at {driftify.STAMP_PATH} will be overwritten"
        for i, profile in enumerate(("minimal", "standard", "kitchen-sink")):
            with self.subTest(profile=profile):
                code, out, _err = self._run(self._drifter(profile))
                self.assertIsNone(code)
                if i == 0:
                    self.assertNotIn(warning, out)
                else:
                    self.assertIn(warning, out)
                loaded = json.loads(driftify.STAMP_PATH.read_text())
                self.assertEqual((loaded["profile"], loaded["kind"]), (profile, "ladder"))
                self.assertIsNotNone(loaded["finished"])

    def test_stamp_declined_prompt_keeps_legacy(self):
        text = self._write(driftify.LEGACY_STAMP_PATH, self.LADDER_STAMP)
        with unittest.mock.patch("builtins.input", return_value="n"):
            code, _out, _err = self._run(self._drifter("standard", yes=False))
        self.assertEqual(code, 0)
        self.assertEqual(driftify.LEGACY_STAMP_PATH.read_text(), text)
        self.assertFalse(driftify.STAMP_PATH.exists())

    def test_stamp_interrupt_keeps_legacy(self):
        text = self._write(driftify.LEGACY_STAMP_PATH, self.LADDER_STAMP)
        with self.subTest(at="prompt"):
            with unittest.mock.patch("builtins.input", side_effect=KeyboardInterrupt):
                code, _out, _err = self._run(self._drifter("standard", yes=False))
            self.assertEqual(code, 0)
            self.assertEqual(driftify.LEGACY_STAMP_PATH.read_text(), text)
            self.assertFalse(driftify.STAMP_PATH.exists())
        with self.subTest(at="save"):
            with unittest.mock.patch.object(driftify.StampFile, "save",
                                            side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    self._run(self._drifter("standard"))
            self.assertEqual(driftify.LEGACY_STAMP_PATH.read_text(), text)

    def test_stamp_dry_run_keeps_both(self):
        new_text = self._write(driftify.STAMP_PATH, self.LADDER_STAMP)
        legacy_text = self._write(driftify.LEGACY_STAMP_PATH, self.LADDER_STAMP)
        code, out, _err = self._run(self._drifter("standard", dry_run=True))
        self.assertIsNone(code)
        self.assertEqual(driftify.STAMP_PATH.read_text(), new_text)
        self.assertEqual(driftify.LEGACY_STAMP_PATH.read_text(), legacy_text)
        self.assertIn(f"[DRY RUN]{driftify._C.RESET} remove legacy stamp "
                      f"{driftify.LEGACY_STAMP_PATH}", out)

        self._write(driftify.STAMP_PATH,
                    dict(self.LADDER_STAMP, profile="webapp", kind="role"))
        code, _out, err = self._run(self._drifter("standard", dry_run=True))
        self.assertEqual(code, 1)
        self.assertIn("this host already ran driftify --profile webapp; "
                      "revert the VM snapshot before running standard", err)

    def test_stamp_completed_run_replaces_legacy(self):
        self._write(driftify.LEGACY_STAMP_PATH, self.LADDER_STAMP)
        code, out, _err = self._run(self._drifter("standard"))
        self.assertIsNone(code)
        self.assertEqual(json.loads(driftify.STAMP_PATH.read_text())["kind"], "ladder")
        self.assertFalse(driftify.LEGACY_STAMP_PATH.exists())
        self.assertIn(f"Removed legacy stamp {driftify.LEGACY_STAMP_PATH}", out)

    def test_stamp_legacy_without_kind(self):
        stamp = dict(self.LADDER_STAMP)
        del stamp["kind"]
        for path in (driftify.LEGACY_STAMP_PATH, driftify.STAMP_PATH):
            with self.subTest(path=path.name):
                self._write(path, stamp)
                self.assertEqual(driftify.read_existing_stamp(),
                                 (path, "ladder", "standard"))


# One recorded role run: code is 0 or the SystemExit code; argv, probes and
# calls are the run_cmd, _probe and interleaved ("cmd"|"probe", argv) transcripts;
# stdout holds stdout and stderr interleaved; drifter is the Driftify instance;
# tmpdirs lists the tempfile.mkdtemp directories made during this run.
RoleRun = namedtuple("RoleRun", "code argv probes calls root stdout drifter tmpdirs")

ROLE_RUN_HOSTNAME = "webapp-test"
# pip freeze answers with the role's own flask pin.
ROLE_RUN_FLASK_PIN = next(spec.split("==")[1] for spec in driftify.WEBAPP_PIP_PACKAGES
                          if spec.startswith("flask=="))
ROLE_RUN_KEY_PEM = "-----BEGIN PRIVATE KEY-----\nWEBAPPTESTKEY\n-----END PRIVATE KEY-----\n"
ROLE_RUN_CERT_PEM = "-----BEGIN CERTIFICATE-----\nWEBAPPTESTCERT\n-----END CERTIFICATE-----\n"
ROLE_RUN_SEED_FILES = {
    "etc/chrony.conf": "pool 2.rhel.pool.ntp.org iburst\n",
    "etc/hosts": (
        "127.0.0.1   localhost localhost.localdomain localhost4 localhost4.localdomain4\n"
        "::1         localhost localhost.localdomain localhost6 localhost6.localdomain6\n"),
}
# Passing answers for the role's read-only proofs, keyed by joined argv.
ROLE_RUN_PROBES = {
    "/opt/myapp/venv/bin/gunicorn --version": (0, "gunicorn (version 23.0.0)"),
    "getsebool httpd_can_network_connect": (0, "httpd_can_network_connect --> on"),
    "stat -c %C /srv/www/myapp/static": (0, "system_u:object_r:httpd_sys_content_t:s0"),
    "firewall-cmd --query-service=http": (0, "yes"),
    "firewall-cmd --query-service=https": (0, "yes"),
    "tuned-adm active": (0, "Current active profile: throughput-performance"),
    "systemctl list-unit-files certbot-renew.timer":
        (0, "certbot-renew.timer enabled enabled"),
}


def role_run_health_argv(url, *flags):
    """The services step's bounded health request for *url*."""
    return ["curl", "-sf", *flags,
            "--connect-timeout", str(driftify.WEBAPP_HEALTH_CONNECT_TIMEOUT),
            "--max-time", str(driftify.WEBAPP_HEALTH_MAX_TIME), url]


# pip freeze prints a project's own spelling of its name (Flask), and the
# psycopg[binary] pin as psycopg plus psycopg-binary.
ROLE_RUN_PROBES[f"{driftify.MYAPP_VENV}/bin/pip freeze --local"] = (
    0, driftify.WEBAPP_REQUIREMENTS_FALLBACK.replace("flask==", "Flask=="))
# The TLS pair matches: its key and its certificate carry one public key.
ROLE_RUN_PUBKEY_PEM = "-----BEGIN PUBLIC KEY-----\nWEBAPPTESTPUBKEY\n-----END PUBLIC KEY-----\n"
ROLE_RUN_PUBKEY_PROBES = (f"openssl pkey -in {driftify.WEBAPP_TLS_KEY} -pubout",
                          f"openssl x509 -in {driftify.WEBAPP_TLS_CERT} -pubkey -noout")
for _key in ROLE_RUN_PUBKEY_PROBES:
    ROLE_RUN_PROBES[_key] = (0, ROLE_RUN_PUBKEY_PEM)

ROLE_RUN_HEALTH = role_run_health_argv(driftify.WEBAPP_HEALTH_URL)
ROLE_RUN_HEALTH_TLS = role_run_health_argv(driftify.WEBAPP_HEALTH_TLS_URL, "-k")
for _argv in (ROLE_RUN_HEALTH, ROLE_RUN_HEALTH_TLS):
    ROLE_RUN_PROBES[" ".join(_argv)] = (0, driftify.WEBAPP_HEALTH_BODY)
for _unit in ("nginx", "myapp", "certbot-renew.timer"):
    ROLE_RUN_PROBES[f"systemctl is-enabled {_unit}"] = (0, "enabled")
    ROLE_RUN_PROBES[f"systemctl is-active {_unit}"] = (0, "active")
# id and getent answers once an account exists; before that they fail.
ROLE_RUN_ACCOUNTS = {
    "myapp": ("uid=990(myapp) gid=990(myapp) groups=990(myapp)", "myapp:x:990:"),
    "deploy": ("uid=1100(deploy) gid=1100(deploy) groups=1100(deploy)", "deploy:x:1100:"),
}

# Spec unit test 5: one entry per item of the content rule's no-list, as
# (item, pattern, scope).  Scope "argv" is each run_cmd argv joined with
# spaces, "argv0" its first element, "path" each file path in the tree,
# "content" each file's text (a link's target), "all" every one of those.
ROLE_FORBIDDEN_PATTERNS = [
    ("masks", r"\bsystemctl\s+mask\b", "all"),
    ("masks", r"\btmp\.mount\b", "all"),
    ("Also= pairs", r"(?m)^\s*Also=", "all"),
    (".upholds", r"\bUpholds=", "all"),
    (".upholds", r"\.upholds\b", "all"),
    ("hand links to static units", r"\.(wants|requires)/", "all"),
    ("socket and service splits", r"\.socket\b", "all"),
    ("at jobs", r"^at\s", "argv"),
    ("at jobs", r"\batd\b", "all"),
    ("SysVinit, xinetd", r"/etc/(rc\.d/)?init\.d/", "all"),
    ("SysVinit, xinetd", r"\bchkconfig\b", "all"),
    ("SysVinit, xinetd", r"\bxinetd\b", "all"),
    ("module streams", r"\bdnf\s+module\b", "all"),
    ("version locks", r"\bversionlock\b", "all"),
    ("ghost packages", r"--justdb\b", "all"),
    ("mixed arch", r"\.i686\b", "all"),
    ("writes under /usr outside /usr/local", r"^/?usr/(?!local/)", "path"),
    ("compiled binaries", r"^(?:.*/)?(gcc|cc|make|cmake)$", "argv0"),
    ("GRUB, kernel arguments", r"\bgrubby\b", "all"),
    ("GRUB, kernel arguments", r"\bgrub2-(editenv|mkconfig)\b", "all"),
    ("GRUB, kernel arguments", r"/etc/default/grub\b", "all"),
    ("GRUB, kernel arguments", r"\bkargs\.d\b", "all"),
    ("GRUB, kernel arguments", r"/etc/kernel/cmdline\b", "all"),
    ("modules-load, modprobe", r"\bmodules-load\.d\b", "all"),
    ("modules-load, modprobe", r"\bmodprobe\.d\b", "all"),
    ("custom SELinux modules", r"\bsemodule\b", "all"),
    ("custom SELinux modules", r"\bcheckmodule\b", "all"),
    ("NFS, CIFS", r"\bnfs\b", "all"),
    ("NFS, CIFS", r"\bcifs\b", "all"),
    ("static NetworkManager connections", r"\.nmconnection\b", "all"),
    ("static NetworkManager connections", r"\bnmcli\b", "all"),
    ("identity stacks", r"\bsssd\b", "all"),
    ("identity stacks", r"\bipa\b", "all"),
    ("identity stacks", r"(?i)\bkrb5\b", "all"),
    ("identity stacks", r"(?i)\bkerberos\b", "all"),
    ("identity stacks", r"\bwinbind\b", "all"),
    ("identity stacks", r"\brealm\b", "all"),
    ("units configured to fail", r"ExecStart=/(usr/)?bin/(true|false)\b", "all"),
]


class RoleRunTestCase(RedirectedFixtureTestCase):
    """Runs a whole real (non-dry) role run into a temp tree and records it.

    Spec § Harness item 2.  Every host path the role writes or tests goes
    through map_path into the run's root; run_cmd and _probe are recorders
    that answer from ROLE_RUN_PROBES, the stateful accounts, *probe* and
    *cmd_rc*.  A probe with no answer, or a write outside the run's root, the
    stamp directory and the TLS helper's temp directory, fails the test, and so
    does a delete there or a direct subprocess.run or subprocess.Popen.
    """

    def setUp(self):
        super().setUp()
        self._role_accounts = {}  # root -> account names created by its runs

    def map_path(self, path_str):
        """Map an absolute host path into the latest role_run's root."""
        root = self._role_root
        path = Path(path_str)
        if path.is_relative_to(root):
            return path
        return root / str(path).lstrip("/")

    def role_run(self, os_pair=("rhel", 10), skip=(), probe=None, cmd_rc=None,
                 missing_tools=(), root=None, run_openssl=False):
        """Run `--profile webapp -y` for *os_pair* and return a RoleRun.

        probe: {joined argv: (rc, stdout)}, ahead of every other answer; a list
            of answers serves successive calls in order, its last entry repeating.
        cmd_rc: {joined-argv prefix: rc} for run_cmd; the longest prefix wins.
        root: a previous run's root, to run again on the same tree and accounts.
        run_openssl: run the real openssl, its /etc/ arguments mapped into root.
        """
        os_id, _major = os_pair
        if root is None:
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            root = Path(td.name)
            seeds = dict(ROLE_RUN_SEED_FILES, **{"etc/nginx/nginx.conf": STOCK_NGINX_CONF})
            for rel, text in seeds.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text)
                (root / rel).chmod(0o644)
        self._role_root = root
        accounts = self._role_accounts.setdefault(str(root), set())
        probe = probe or {}
        cmd_rc = cmd_rc or {}
        tmpdirs = []
        # Role code's own subprocess.run and Popen fail the test; real openssl uses these.
        real_subprocess_run, real_popen = subprocess.run, subprocess.Popen
        argv_log, probe_log, calls = [], [], []

        for target, value in (
                ("shutil.which",
                 lambda name, *_a, **_k: None if name in missing_tools else f"/usr/bin/{name}"),
                ("socket.gethostname", lambda: ROLE_RUN_HOSTNAME),
                ("time.sleep", lambda _seconds: None)):
            patcher = unittest.mock.patch(target, value)
            patcher.start()
            self.addCleanup(patcher.stop)

        with unittest.mock.patch.object(driftify, "detect_os", lambda: os_pair):
            d = driftify.Driftify("webapp", dry_run=False, skip_sections=list(skip), yes=True)
        d._dnf_is_v5 = lambda: os_id == "fedora"

        def mapped(path_str):
            return str(self.map_path(path_str))

        write, append = d._write_managed_text, d._append_managed_block
        ensure_dir, apply_directives = d._ensure_dir, d._apply_directives
        write_if_absent, ensure_symlink = d._write_if_absent, d._ensure_symlink
        path_exists = d._path_exists
        d._write_managed_text = lambda p, content, mode=0o644: write(mapped(p), content, mode)
        d._append_managed_block = lambda p, *a, **k: append(mapped(p), *a, **k)
        d._ensure_dir = lambda p: ensure_dir(self.map_path(p))
        d._apply_directives = lambda p, directives: apply_directives(mapped(p), directives)
        d._write_if_absent = lambda p, *a, **k: write_if_absent(mapped(p), *a, **k)
        d._ensure_symlink = lambda link, target: ensure_symlink(mapped(link), target)
        d._path_exists = lambda p: path_exists(mapped(p))

        def in_tmpdir(path_str):
            return any(Path(path_str).is_relative_to(t) for t in tmpdirs)

        def fake_openssl(cmd):
            for flag, text, mode in (("-keyout", ROLE_RUN_KEY_PEM, 0o600),
                                     ("-out", ROLE_RUN_CERT_PEM, 0o644)):
                if flag in cmd:
                    dest = cmd[cmd.index(flag) + 1]
                    out = Path(dest) if in_tmpdir(dest) else self.map_path(dest)
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_text(text)
                    out.chmod(mode)

        def run_cmd(cmd, check=True, capture=False):
            cmd = [str(c) for c in cmd]
            argv_log.append(cmd)
            calls.append(("cmd", cmd))
            joined = " ".join(cmd)
            prefixes = [k for k in cmd_rc if joined.startswith(k)]
            rc = cmd_rc[max(prefixes, key=len)] if prefixes else 0
            stdout = ""
            if rc == 0 and cmd[0] == "openssl" and run_openssl:
                # Raises FileNotFoundError without openssl, and shutil.which is
                # patched to report it present: a caller checks
                # shutil.which("openssl") before calling role_run(run_openssl=True).
                real = [mapped(c) if c.startswith("/etc/") else c for c in cmd]
                with unittest.mock.patch.object(subprocess, "Popen", real_popen):
                    rc = real_subprocess_run(real, capture_output=True, check=False).returncode
            elif rc == 0 and cmd[0] == "openssl":
                fake_openssl(cmd)
            elif rc == 0 and cmd[0] == "systemd-sysusers":
                accounts.add("myapp")
            elif rc == 0 and cmd[0] == "useradd":
                accounts.add(cmd[-1])
            elif rc == 0 and cmd[0].endswith("/pip") and cmd[1:2] == ["freeze"]:
                stdout = f"flask=={ROLE_RUN_FLASK_PIN}\n"
            if check and rc != 0:
                raise subprocess.CalledProcessError(rc, cmd)
            return subprocess.CompletedProcess(cmd, rc, stdout=stdout, stderr="")

        def probe_cmd(argv):
            argv = [str(a) for a in argv]
            probe_log.append(argv)
            calls.append(("probe", argv))
            key = " ".join(argv)
            if key in probe:
                answer = probe[key]
                if isinstance(answer, list):
                    return answer.pop(0) if len(answer) > 1 else answer[0]
                return answer
            name = argv[-1]
            if name in ROLE_RUN_ACCOUNTS and argv[:-1] in (["id"], ["getent", "group"]):
                if name not in accounts:
                    return (1, "") if argv[0] == "id" else (2, "")
                id_line, group_line = ROLE_RUN_ACCOUNTS[name]
                return 0, id_line if argv[0] == "id" else group_line
            if argv[:2] == ["rpm", "-q"] and len(argv) == 3:
                return 0, f"{name}-1.0-1.x86_64"
            if key in ROLE_RUN_PROBES:
                return ROLE_RUN_PROBES[key]
            self.fail(f"role_run has no answer for probe {key!r}; "
                      f"add it to ROLE_RUN_PROBES or pass probe=")

        d.run_cmd = run_cmd
        d._probe = probe_cmd

        code = self._role_run_guarded(d, root, tmpdirs)
        return RoleRun(code, argv_log, probe_log, calls, root,
                       self._role_output, d, tmpdirs)

    def _role_run_guarded(self, d, root, tmpdirs):
        """Call d.run() with output captured and writes held to the allowed trees.

        Records each tempfile.mkdtemp directory into *tmpdirs*.  Sets
        self._role_output; returns 0 or the SystemExit code.
        """
        allowed = [root, driftify.STAMP_PATH.parent, driftify.LEGACY_STAMP_PATH.parent]
        escapes = []
        in_mkdtemp = []
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC

        def fd_path(fd):
            """The directory an open dir_fd names, or None when it cannot be told."""
            if hasattr(fcntl, "F_GETPATH"):  # macOS
                return os.fsdecode(fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024)).split(b"\0")[0])
            try:
                return os.readlink(f"/proc/self/fd/{fd}")
            except OSError:
                return None

        def check(path, writes=True, dir_fd=None):
            if in_mkdtemp or not writes or not isinstance(path, (str, bytes, os.PathLike)):
                return
            path = os.fsdecode(path)
            if dir_fd is not None and not os.path.isabs(path):
                base = fd_path(dir_fd)
                if base is None:
                    escapes.append(path)
                    raise AssertionError(f"role run wrote outside its root: {path} "
                                         f"under a dir_fd that cannot be resolved")
                path = os.path.join(base, path)
            real = Path(os.path.realpath(path))
            if str(real) == os.path.realpath(os.devnull):
                return
            if not any(real.is_relative_to(os.path.realpath(a))
                       for a in allowed + tmpdirs):
                escapes.append(str(path))
                raise AssertionError(f"role run wrote outside its root: {path}")

        def guarded(func, writes):
            def wrapper(path, *args, **kwargs):
                check(path, writes(args, kwargs), kwargs.get("dir_fd"))
                return func(path, *args, **kwargs)
            return wrapper

        def guarded_pair(func, first_written):
            """Guard the second path, and the first when *first_written* (not a link target)."""
            def wrapper(first, second, *args, **kwargs):
                if first_written:
                    check(first, dir_fd=kwargs.get("src_dir_fd"))
                check(second, dir_fd=kwargs.get("dst_dir_fd", kwargs.get("dir_fd")))
                return func(first, second, *args, **kwargs)
            return wrapper

        def open_writes(args, kwargs):
            mode = args[0] if args else kwargs.get("mode", "r")
            return any(c in mode for c in "wax+")

        def os_open_writes(args, kwargs):
            flags = args[0] if args else kwargs.get("flags", 0)
            return bool(flags & write_flags)

        def always(_args, _kwargs):
            return True

        real_mkdtemp = tempfile.mkdtemp

        def mkdtemp(*args, **kwargs):
            in_mkdtemp.append(True)
            try:
                path = real_mkdtemp(*args, **kwargs)
            finally:
                in_mkdtemp.pop()
            tmpdirs.append(path)
            return path

        def no_subprocess(argv, *_args, **_kwargs):
            # _user_exists, _group_exists and any other direct call would
            # query the real host; role commands go through run_cmd or _probe.
            raise AssertionError(f"role run called subprocess.run directly: {argv!r}")

        def no_popen(argv, *_args, **_kwargs):
            raise AssertionError(f"role run called subprocess.Popen directly: {argv!r}")

        patches = [unittest.mock.patch("tempfile.mkdtemp", mkdtemp),
                   unittest.mock.patch.object(driftify.subprocess, "run", no_subprocess),
                   unittest.mock.patch.object(driftify.subprocess, "Popen", no_popen)]
        for target, func, writes in (
                ("builtins.open", open, open_writes),
                ("io.open", io.open, open_writes),
                ("os.open", os.open, os_open_writes),
                ("os.chmod", os.chmod, always),
                ("os.chown", os.chown, always),
                ("os.mkdir", os.mkdir, always),
                ("os.unlink", os.unlink, always),
                ("os.remove", os.remove, always),
                ("os.rmdir", os.rmdir, always)):
            patches.append(unittest.mock.patch(target, guarded(func, writes)))
        for target, func, first_written in (("os.symlink", os.symlink, False),
                                            ("os.rename", os.rename, True),
                                            ("os.replace", os.replace, True)):
            patches.append(unittest.mock.patch(target, guarded_pair(func, first_written)))

        # Exit-then-enter, as in test_write_managed_text_skips_a_dangling_symlink.
        self._suppress.__exit__(None, None, None)
        out = io.StringIO()
        code = 0
        try:
            with contextlib.ExitStack() as stack:
                stack.enter_context(redirect_stdout(out))
                stack.enter_context(unittest.mock.patch.object(driftify.sys, "stderr", out))
                for patcher in patches:
                    stack.enter_context(patcher)
                try:
                    d.run()
                except SystemExit as exc:
                    code = exc.code
        finally:
            self._suppress.__enter__()
        self._role_output = out.getvalue()
        # check() raises at the write; this catches a role that swallowed it.
        self.assertEqual(escapes, [], self._role_output)
        return code

    def manifest(self, run):
        """Return {"files": [[rel, mode, sha256] | [rel, "link", target]], "argv": [...]}.

        Files are every file and link under run.root except the stamps, sorted;
        each temp directory *run* made (the TLS helper's) reads <tmp> in its argv.
        """
        stamps = {driftify.STAMP_PATH.resolve(), driftify.LEGACY_STAMP_PATH.resolve()}
        files = []
        for path in sorted(run.root.rglob("*")):
            rel = path.relative_to(run.root).as_posix()
            if path.is_symlink():
                files.append([rel, "link", os.readlink(path)])
            elif path.is_file() and path.resolve() not in stamps:
                files.append([rel, oct(stat.S_IMODE(path.stat().st_mode)),
                              hashlib.sha256(path.read_bytes()).hexdigest()])
        argv = []
        for cmd in run.argv:
            masked = []
            for arg in cmd:
                for tmp in run.tmpdirs:
                    arg = arg.replace(tmp, "<tmp>")
                masked.append(arg)
            argv.append(masked)
        return {"files": files, "argv": argv}


class TestWebappRole(RoleRunTestCase):
    """The webapp role: selection, ladder guard, runner, plan and summary."""

    PLAN_LINES = [
        "Enable EPEL (RHEL), install nginx, PostgreSQL client, certbot and admin tools",
        "Create the myapp service account from a sysusers.d file and a deploy login "
        "user with sudo rights for app restarts",
        "Configure nginx with TLS in front of the app, app settings, sshd hardening, "
        "chrony, journald, logrotate and limits",
        "Open http and https in firewalld and add backend hosts to /etc/hosts",
        "Create the static file tree under /srv/www/myapp",
        "Deploy the app under /opt/myapp with a gunicorn venv",
        "Tune network sysctls for a busy web server and select the "
        "throughput-performance tuned profile",
        "Let nginx reach the app (httpd_can_network_connect) and label the "
        "static tree httpd_sys_content_t",
        "Add nightly session cleanup and a weekly database maintenance job in /etc/cron.d",
        "Enable and start nginx, the myapp gunicorn service and the certbot renewal timer",
    ]
    TARGETS = (("rhel", 9), ("rhel", 10), ("fedora", 43))

    def _run(self, fn):
        """Call fn() and return (exit code or None, stdout, stderr)."""
        self._suppress.__exit__(None, None, None)
        out, err = io.StringIO(), io.StringIO()
        code = None
        try:
            with redirect_stdout(out), unittest.mock.patch.object(driftify.sys, "stderr", err):
                try:
                    fn()
                except SystemExit as exc:
                    code = exc.code
        finally:
            self._suppress.__enter__()
        return code, out.getvalue(), err.getvalue()

    def _forbid_ladder(self):
        """Patch every drift_* method on Driftify to fail the test if called."""
        for name in dir(driftify.Driftify):
            if name.startswith("drift_"):
                patcher = unittest.mock.patch.object(
                    driftify.Driftify, name,
                    lambda _self, _name=name: self.fail(f"{_name} called under a role"))
                patcher.start()
                self.addCleanup(patcher.stop)

    def _rpm_line(self, suffix):
        return f"{self.PLAN_LINES[0]} ({suffix})"

    def test_selection(self):
        parser = driftify.build_parser()
        self.assertEqual(parser.parse_args(["--profile", "webapp"]).profile, "webapp")
        self.assertEqual(parser.parse_args([]).profile, "standard")
        self.assertTrue(set(driftify.ROLES).isdisjoint(driftify.PROFILES))

    def test_needs_profile_raises_under_role(self):
        d = driftify.Driftify("webapp", dry_run=True, skip_sections=[])
        for level in driftify.PROFILES:
            with self.subTest(level=level):
                with self.assertRaises(RuntimeError):
                    d.needs_profile(level)

    def test_dry_run_completes(self):
        self._forbid_ladder()
        for target in self.TARGETS:
            with self.subTest(os=target):
                driftify.detect_os = lambda target=target: target
                with unittest.mock.patch.object(driftify.Driftify, "_probe",
                                                create=True) as probe:
                    d = driftify.Driftify("webapp", dry_run=True, skip_sections=[], yes=True)
                    code, _out, err = self._run(d.run)
                self.assertIsNone(code, err)
                probe.assert_not_called()

    def test_skipped_section_prints_the_ladder_skip_line(self):
        self._forbid_ladder()
        driftify.detect_os = lambda: ("rhel", 9)
        d = driftify.Driftify("webapp", dry_run=True, skip_sections=["selinux"], yes=True)
        code, out, err = self._run(d.run)
        self.assertIsNone(code, err)
        self.assertIn("Skipping SELinux section (--skip-selinux)", out)
        self.assertEqual(d._step, 9)

    def test_plan_lines(self):
        driftify.detect_os = lambda: ("rhel", 9)
        d = driftify.Driftify("webapp", dry_run=True,
                              skip_sections=["containers", "secrets"])
        self.assertEqual(d._total, 10)
        self.assertEqual(d._role_plan_lines(),
                         [self._rpm_line("EPEL + 16 packages")] + self.PLAN_LINES[1:])
        self.assertEqual(d._role_plan_lines()[0],
                         "Enable EPEL (RHEL), install nginx, PostgreSQL client, certbot "
                         "and admin tools (EPEL + 16 packages)")
        self.assertEqual(d._run_description(), d._role_plan_lines())

        d = driftify.Driftify("webapp", dry_run=True, skip_sections=["selinux"])
        self.assertEqual(d._total, 9)
        lines = d._role_plan_lines()
        self.assertEqual(len(lines), 9)
        self.assertNotIn(self.PLAN_LINES[7], lines)

        driftify.detect_os = lambda: ("fedora", 43)
        d = driftify.Driftify("webapp", dry_run=True, skip_sections=[])
        self.assertEqual(d._role_plan_lines()[0], self._rpm_line("16 packages"))

    def test_package_counts(self):
        for target, counts in ((("rhel", 9), (13, 3, 16)), (("rhel", 10), (13, 3, 16)),
                               (("fedora", 43), (16, 0, 16))):
            with self.subTest(os=target):
                driftify.detect_os = lambda target=target: target
                d = driftify.Driftify("webapp", dry_run=True, skip_sections=[])
                self.assertEqual(d._role_package_counts(), counts)

    def test_dry_run_summary(self):
        self._forbid_ladder()
        driftify.detect_os = lambda: ("rhel", 9)
        d = driftify.Driftify("webapp", dry_run=True, skip_sections=[], yes=True)
        code, out, err = self._run(d.run)
        self.assertIsNone(code, err)
        self.assertIn("driftify complete (webapp profile, ", out)
        self.assertIn("Dry run: nothing was planted", out)
        for line in [self._rpm_line("EPEL + 16 packages")] + self.PLAN_LINES[1:]:
            self.assertIn(line, out)
        self.assertNotIn("packages requested", out)
        self.assertNotIn("ghost package", out)
        self.assertNotIn("PermitRootLogin", out)
        self.assertIn(f"Stamp file: {driftify.STAMP_PATH}", out)

    def test_real_summary_prints_recorded_outcomes(self):
        hardening = driftify.WEBAPP_SSHD_HARDENING
        d = driftify.Driftify("webapp", dry_run=False, skip_sections=[])
        d._role_record("rpm", "planted", "package nginx")
        d._role_record("rpm", "skipped", "package htop")
        code, out, _err = self._run(d._print_role_summary)
        self.assertIsNone(code)
        self.assertIn("driftify complete (webapp profile, ", out)
        self.assertIn("planted: package nginx", out)
        self.assertIn("skipped: package htop", out)
        self.assertNotIn("PermitRootLogin", out)
        self.assertNotIn("packages requested", out)
        self.assertNotIn("Dry run", out)

        d._role_record("config", "skipped", hardening)
        code, out, _err = self._run(d._print_role_summary)
        self.assertIn(f"skipped: {hardening}", out)
        self.assertNotIn("PermitRootLogin", out)

        d._role_record("config", "planted", hardening)
        code, out, _err = self._run(lambda: d._print_role_summary(stopped=True))
        self.assertIn("driftify stopped (webapp profile, ", out)
        self.assertIn(f"WARNING: PermitRootLogin no was written to {hardening}.", out)
        self.assertIn("sshd enforces it from its next restart or reboot.", out)

    def test_role_summary_hint_respects_stamp_refusal(self):
        # `--run-inspectah` alone selects the standard rung, which a role stamp refuses.
        role = driftify.Driftify("webapp", dry_run=False, skip_sections=[])
        _code, out, _err = self._run(role._print_role_summary)
        self.assertIn("Run inspectah: sudo inspectah scan", out)
        self.assertNotIn("--run-inspectah", out)
        ladder = driftify.Driftify("standard", dry_run=True, skip_sections=[])
        _code, out, _err = self._run(ladder._print_stamp_and_hint)
        self.assertIn("Run inspectah: sudo ./driftify.py --run-inspectah", out)
        self.assertIn("or: sudo inspectah scan", out)

    def test_role_helpers(self):
        d = driftify.Driftify("webapp", dry_run=False, skip_sections=[])
        self.assertTrue(d._role_prove("kernel", "tuned", lambda: True))
        self.assertFalse(d._role_prove("kernel", "sysctl", lambda: False, on_fail="skip"))
        self.assertFalse(d._role_prereq("config", "app.env group", lambda: False,
                                        "myapp account absent (users skipped)"))
        self.assertTrue(d._role_prereq("config", "nginx", lambda: True, "unused"))
        self.assertEqual(d._role_log, [
            ("kernel", "planted", "tuned"),
            ("kernel", "skipped", "sysctl"),
            ("config", "skipped", "app.env group: myapp account absent (users skipped)"),
        ])
        code, out, err = self._run(
            lambda: d._role_prove("users", "myapp account", lambda: False))
        self.assertEqual(code, 1)
        self.assertIn("myapp account: proof failed", err)
        self.assertIn("driftify stopped (webapp profile, ", out)
        self.assertIn("planted: tuned", out)
        self.assertIn("skipped: sysctl", out)

        dry = driftify.Driftify("webapp", dry_run=True, skip_sections=[])
        self.assertTrue(dry._role_prove("users", "x", lambda: self.fail("check called")))
        self.assertTrue(dry._role_prereq("users", "x", lambda: self.fail("check called"), "r"))
        self.assertEqual(dry._role_log, [])

        self.assertEqual(d._probe(["driftify-no-such-command"]), (127, ""))
        self.assertFalse(d._path_exists("/driftify/no/such/path"))

    def test_role_cmd_aborts_on_a_failed_command(self):
        d = driftify.Driftify("webapp", dry_run=False, skip_sections=[])
        argv = ["chgrp", "myapp", "/etc/myapp/app.env"]
        d.run_cmd = unittest.mock.Mock(return_value=subprocess.CompletedProcess(argv, 0))
        self.assertTrue(d._role_cmd("config", "app.env group", argv))
        d.run_cmd.assert_called_once_with(argv, check=False)
        self.assertEqual(d._role_log, [("config", "planted", "app.env group")])

        d.run_cmd = unittest.mock.Mock(return_value=subprocess.CompletedProcess(argv, 1))
        code, out, err = self._run(lambda: d._role_cmd("config", "app.env mode", argv))
        self.assertEqual(code, 1)
        self.assertIn("app.env mode: proof failed", err)
        self.assertIn("driftify stopped (webapp profile, ", out)
        self.assertIn("planted: app.env group", out)

    def test_role_write_forwards_mode_and_proves_the_file(self):
        d = driftify.Driftify("webapp", dry_run=False, skip_sections=[])
        d._write_managed_text = unittest.mock.Mock()
        checked = []
        d._path_exists = lambda path: checked.append(path) or True
        d._role_write("config", "app.env", "/etc/myapp/app.env", "KEY=1\n", mode=0o640)
        d._write_managed_text.assert_called_once_with(
            "/etc/myapp/app.env", "KEY=1\n", mode=0o640)
        self.assertEqual(checked, ["/etc/myapp/app.env"])
        self.assertEqual(d._role_log, [("config", "planted", "app.env")])

    def test_stamp_role_rerun_accepted(self):
        driftify.STAMP_PATH.write_text(json.dumps({
            "started": "2026-01-01T00:00:00+00:00", "finished": None,
            "profile": "webapp", "os_id": "centos", "os_major": 9, "kind": "role"}))
        self._forbid_ladder()
        d = driftify.Driftify("webapp", dry_run=False, skip_sections=[], yes=True)
        # A real run outside role_run would install and create accounts on this host.
        with unittest.mock.patch.object(driftify.Driftify, "_run_role"):
            code, out, err = self._run(d.run)
        self.assertIsNone(code, err)
        self.assertIn(f"Existing stamp file at {driftify.STAMP_PATH} will be overwritten", out)
        loaded = json.loads(driftify.STAMP_PATH.read_text())
        self.assertEqual((loaded["profile"], loaded["kind"]), ("webapp", "role"))
        self.assertIsNotNone(loaded["finished"])

    def _forbidden_hits(self, run):
        """Return (item, pattern, where, text) for each ROLE_FORBIDDEN_PATTERNS match.

        *where* is "argv N", "argv0 N", "path" or "<path>:<line number>";
        *text* is the joined argv, the path or the matching line.
        """
        texts = {"argv": [], "argv0": [], "path": [], "content": []}
        for n, cmd in enumerate(run.argv):
            texts["argv"].append((f"argv {n}", " ".join(cmd)))
            if cmd:
                texts["argv0"].append((f"argv0 {n}", cmd[0]))
        for path in sorted(run.root.rglob("*")):
            if path.is_dir() and not path.is_symlink():
                continue
            rel = "/" + path.relative_to(run.root).as_posix()
            texts["path"].append(("path", rel))
            body = os.readlink(path) if path.is_symlink() else path.read_text(errors="replace")
            for lineno, line in enumerate(body.splitlines(), 1):
                texts["content"].append((f"{rel}:{lineno}", line))
        texts["all"] = texts["argv"] + texts["path"] + texts["content"]
        return [(item, pattern, where, text)
                for item, pattern, scope in ROLE_FORBIDDEN_PATTERNS
                for where, text in texts[scope] if re.search(pattern, text)]

    def test_recorded_run_smoke(self):
        self._forbid_ladder()
        for target in self.TARGETS:
            with self.subTest(os=target):
                run = self.role_run(os_pair=target)
                self.assertEqual(run.code, 0, run.stdout)
                self.assertEqual((run.drifter.os_id, run.drifter.os_major), target)
                stamp = json.loads(driftify.STAMP_PATH.read_text())
                self.assertEqual((stamp["profile"], stamp["kind"]), ("webapp", "role"))
                self.assertIsNotNone(stamp["finished"])
                self.assertFalse(driftify.STAMP_PATH.resolve().is_relative_to(
                    run.root.resolve()))
                # role_run itself fails the test on any write outside run.root.
                self.assertEqual([a for kind, a in run.calls if kind == "cmd"], run.argv)
                self.assertEqual([a for kind, a in run.calls if kind == "probe"], run.probes)
                for rel in ("etc/nginx/nginx.conf", "etc/chrony.conf", "etc/hosts"):
                    self.assertTrue((run.root / rel).is_file(), rel)

    def test_manifest_masks_each_runs_own_temp_dir(self):
        def make_tmpdir(drifter):
            tmp = tempfile.mkdtemp()
            drifter.run_cmd(["openssl", "genpkey", "-out", f"{tmp}/key.pem"], check=False)
            shutil.rmtree(tmp)

        # Only the patched step runs, so the argv holds nothing else.
        others = [section for section, _step in driftify.Driftify(
            "webapp", dry_run=True, skip_sections=[])._role_steps() if section != "config"]
        with unittest.mock.patch.object(driftify.Driftify, "_webapp_config", make_tmpdir):
            first = self.role_run(skip=others)
            second = self.role_run(root=first.root, skip=others)
        self.assertEqual(len(first.tmpdirs), 1)
        self.assertEqual(len(second.tmpdirs), 1)
        self.assertNotEqual(first.tmpdirs, second.tmpdirs)
        expected = [["openssl", "genpkey", "-out", "<tmp>/key.pem"]]
        self.assertEqual(self.manifest(first)["argv"], expected)
        self.assertEqual(self.manifest(second)["argv"], expected)

    def test_role_run_refuses_direct_subprocess(self):
        def probe_host(drifter):
            drifter._user_exists("myapp")

        with unittest.mock.patch.object(driftify.Driftify, "_webapp_users", probe_host):
            with self.assertRaisesRegex(AssertionError,
                                        r"subprocess\.run directly: \['id', 'myapp'\]"):
                self.role_run()

    def test_role_run_refuses_direct_popen(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        marker = Path(outside.name) / "ran"

        def spawn(_drifter):
            subprocess.Popen(["touch", str(marker)]).wait()

        with unittest.mock.patch.object(driftify.Driftify, "_webapp_users", spawn):
            with self.assertRaisesRegex(AssertionError,
                                        r"subprocess\.Popen directly: \['touch'"):
                self.role_run()
        self.assertFalse(marker.exists())

    def test_role_run_refuses_deletes_outside_root(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        sentinel = Path(outside.name) / "sentinel"
        subdir = Path(outside.name) / "subdir"

        def unlink_by_dir_fd():
            fd = os.open(outside.name, os.O_RDONLY)
            try:
                os.unlink(sentinel.name, dir_fd=fd)
            finally:
                os.close(fd)

        for name, delete in (("os.unlink", lambda: os.unlink(sentinel)),
                             ("os.remove", lambda: os.remove(sentinel)),
                             ("os.rmdir", lambda: os.rmdir(subdir)),
                             ("os.unlink with dir_fd", unlink_by_dir_fd)):
            with self.subTest(delete=name):
                sentinel.write_text("keep\n")
                subdir.mkdir(exist_ok=True)
                with unittest.mock.patch.object(driftify.Driftify, "_webapp_users",
                                                lambda _drifter: delete()):
                    with self.assertRaisesRegex(AssertionError, "outside its root"):
                        self.role_run()
                self.assertTrue(sentinel.is_file())
                self.assertTrue(subdir.is_dir())

    def test_role_avoids_forbidden_patterns(self):
        for target in self.TARGETS:
            with self.subTest(os=target):
                run = self.role_run(os_pair=target)
                self.assertEqual(run.code, 0, run.stdout)
                self.assertEqual(self._forbidden_hits(run), [])
        # The check itself finds a planted corner case in each collector.
        unit = run.root / "usr/lib/systemd/system/planted.service"
        unit.parent.mkdir(parents=True)
        unit.write_text("[Unit]\nDescription=planted\n[Service]\nExecStart=/bin/true\n")
        planted = run._replace(argv=run.argv + [["systemctl", "mask", "tmp.mount"],
                                                ["gcc", "-o", "/usr/local/bin/x", "x.c"]])
        hits = {(item, where) for item, _p, where, _t in self._forbidden_hits(planted)}
        argv_n = len(run.argv)
        for expected in (("masks", f"argv {argv_n}"),
                         ("compiled binaries", f"argv0 {argv_n + 1}"),
                         ("writes under /usr outside /usr/local", "path"),
                         ("units configured to fail",
                          "/usr/lib/systemd/system/planted.service:4")):
            self.assertIn(expected, hits)

    def test_el8_refusal(self):
        argv = ["driftify.py", "--profile", "webapp", "--dry-run"]
        driftify.detect_os = lambda: ("rhel", 8)
        with unittest.mock.patch.object(driftify.sys, "argv", argv):
            code, _out, err = self._run(driftify.main)
        self.assertEqual(code, 1)
        self.assertIn("webapp supports RHEL 9, RHEL 10, CentOS Stream 9 and 10, and Fedora",
                      err)

        driftify.detect_os = lambda: ("rhel", 9)
        with unittest.mock.patch.object(driftify.sys, "argv", argv), \
                unittest.mock.patch.object(driftify.Driftify, "_run_role", create=True):
            code, _out, err = self._run(driftify.main)
        self.assertIsNone(code, err)

    def _install_groups(self):
        """The webapp rpm step's _try_install groups, in order."""
        base = driftify.WEBAPP_PACKAGES["base"]
        return [["nginx"], ["postgresql"],
                [name for name in base if name not in ("nginx", "postgresql")],
                ["certbot", "python3-certbot-nginx"], ["htop"]]

    def test_rpm_installs_groups_in_order(self):
        groups = self._install_groups()
        self.assertEqual(len(groups[2]), 11)
        for target in self.TARGETS:
            with self.subTest(os=target):
                os_id, major = target
                run = self.role_run(os_pair=target)
                self.assertEqual(run.code, 0, run.stdout)
                installs = [cmd for cmd in run.argv if cmd[:3] == ["dnf", "install", "-y"]]
                if os_id == "fedora":
                    self.assertFalse(any(url in cmd for cmd in run.argv
                                         for url in driftify.EPEL_URLS.values()))
                else:
                    self.assertEqual(installs[0],
                                     ["dnf", "install", "-y", driftify.EPEL_URLS[major]])
                    installs = installs[1:]
                names = [[a for a in cmd[3:] if not a.startswith("-")] for cmd in installs]
                self.assertEqual(names, groups)
                for cmd, group in zip(installs, groups):
                    at = run.calls.index(("cmd", cmd))
                    self.assertEqual(run.calls[at + 1:at + 1 + len(group)],
                                     [("probe", ["rpm", "-q", name]) for name in group])
                    self.assertNotEqual(run.calls[at + 1 + len(group)][1][:2], ["rpm", "-q"])

    def test_missing_htop_recorded_skipped(self):
        run = self.role_run(probe={"rpm -q htop": (1, "")})
        self.assertEqual(run.code, 0, run.stdout)
        self.assertIn("skipped: package htop", run.stdout)
        self.assertIn(("rpm", "skipped", "package htop"), run.drifter._role_log)
        self.assertIn(("rpm", "planted", "package nginx"), run.drifter._role_log)

    def test_missing_nginx_aborts(self):
        run = self.role_run(probe={"rpm -q nginx": (1, "")})
        self.assertEqual(run.code, 1, run.stdout)
        self.assertIsNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])
        self.assertIn("package nginx: proof failed", run.stdout)
        self.assertIn("driftify stopped (webapp profile, ", run.stdout)
        self.assertNotIn("PermitRootLogin", run.stdout)
        self.assertEqual(run.drifter._role_log, [])
        self.assertNotIn(["rpm", "-q", "postgresql"], run.probes)

        # A later critical package: the summary lists what was recorded before it.
        run = self.role_run(probe={"rpm -q openssl": (1, "")})
        self.assertEqual(run.code, 1, run.stdout)
        self.assertIn("package openssl: proof failed", run.stdout)
        for line in ("planted: package nginx", "planted: package postgresql",
                     "planted: package policycoreutils-python-utils"):
            self.assertIn(line, run.stdout)
        self.assertNotIn("PermitRootLogin", run.stdout)

    def test_no_epel_records_extras_skipped(self):
        extras = driftify.WEBAPP_PACKAGES["extra"]
        run = self.role_run(
            cmd_rc={"dnf install -y https://dl.fedoraproject.org": 1},
            probe={f"rpm -q {name}": (1, "") for name in extras})
        self.assertEqual(run.code, 0, run.stdout)
        for name in extras:
            self.assertIn(("rpm", "skipped", f"package {name}"), run.drifter._role_log)
            self.assertIn(f"skipped: package {name}", run.stdout)

    def test_users_content(self):
        run = self.role_run()
        self.assertEqual(run.code, 0, run.stdout)

        def file_and_mode(rel):
            path = run.root / rel
            return path.read_text(), oct(stat.S_IMODE(path.stat().st_mode))

        self.assertEqual(file_and_mode("etc/sysusers.d/myapp.conf"),
                         ('u myapp - "myapp web application" /var/lib/myapp\n', "0o644"))
        self.assertEqual(file_and_mode("etc/sudoers.d/deploy"),
                         ("deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart myapp, "
                          "/usr/sbin/nginx -s reload\n", "0o440"))
        self.assertEqual(file_and_mode("home/deploy/.ssh/authorized_keys"),
                         ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5DRIFTIFYFAKEKEY0000EXAMPLEONLY "
                          "deploy@webapp\n", "0o600"))
        for argv in (["systemd-sysusers", "/etc/sysusers.d/myapp.conf"],
                     ["useradd", "-m", "-u", "1100", "-s", "/bin/bash", "deploy"],
                     ["chmod", "0700", "/home/deploy/.ssh"],
                     ["chown", "deploy:deploy", "/home/deploy/.ssh",
                      "/home/deploy/.ssh/authorized_keys"]):
            self.assertIn(argv, run.argv)
        # The harness's canned id answer describes the account the role creates.
        useradd = next(cmd for cmd in run.argv if cmd[0] == "useradd")
        _rc, id_line = run.drifter._probe(["id", "deploy"])
        self.assertIn(f"uid={useradd[useradd.index('-u') + 1]}(deploy)", id_line)
        self.assertNotIn("wheel", id_line)

    def _file_and_mode(self, run, rel):
        path = run.root / rel
        return path.read_text(), oct(stat.S_IMODE(path.stat().st_mode))

    def test_config_content(self):
        run = self.role_run()
        self.assertEqual(run.code, 0, run.stdout)

        site, _mode = self._file_and_mode(run, "etc/nginx/conf.d/myapp.conf")
        for text in ("proxy_pass http://127.0.0.1:8000",
                     "ssl_certificate /etc/pki/tls/certs/myapp.crt",
                     "ssl_certificate_key /etc/pki/tls/private/myapp.key",
                     "client_max_body_size 20m", "return 301 https://",
                     "location /static/", "/srv/www/myapp/static"):
            self.assertIn(text, site)
        nginx_conf, _mode = self._file_and_mode(run, "etc/nginx/nginx.conf")
        self.assertIn("worker_connections 4096;", nginx_conf)
        self.assertNotIn("1024", nginx_conf)

        self.assertEqual(self._file_and_mode(run, "etc/myapp/app.env"),
                         ("DATABASE_HOST=db.internal\n"
                          "DATABASE_USER=myapp\n"
                          "DATABASE_PASSWORD=driftify-fake-db-password\n"
                          "CACHE_URL=redis://cache.internal:6379/0\n", "0o640"))
        self.assertIn(["chgrp", "myapp", "/etc/myapp/app.env"], run.argv)
        settings, _mode = self._file_and_mode(run, "etc/myapp/settings.toml")
        for key in ("bind", "workers", "static_path", "log_level"):
            self.assertIn(f"{key} = ", settings)

        hardening, mode = self._file_and_mode(
            run, driftify.WEBAPP_SSHD_HARDENING.lstrip("/"))
        self.assertEqual(mode, "0o600")
        for line in ("PermitRootLogin no", "MaxAuthTries 3", "ClientAliveInterval 300",
                     "X11Forwarding no"):
            self.assertIn(line + "\n", hardening)
        self.assertNotIn("PasswordAuthentication", hardening)
        self.assertIn("PermitRootLogin no was written to "
                      "/etc/ssh/sshd_config.d/00-hardening.conf.", run.stdout)

        chrony, _mode = self._file_and_mode(run, "etc/chrony.conf")
        block = re.search(r"# BEGIN DRIFTIFY webapp\n(.*)# END DRIFTIFY webapp\n",
                          chrony, re.S)
        self.assertIsNotNone(block, chrony)
        self.assertEqual(len(re.findall(r"(?m)^server \S+ iburst$", block.group(1))), 2)

        for rel, lines in (
                ("etc/systemd/journald.conf.d/50-myapp.conf", ["[Journal]", "SystemMaxUse=500M"]),
                ("etc/logrotate.d/myapp", ["/var/log/myapp/*.log {", "daily", "rotate 14"]),
                ("etc/security/limits.d/90-myapp.conf",
                 ["myapp soft nofile 65535", "myapp hard nofile 65535"]),
                ("etc/systemd/system/nginx.service.d/override.conf",
                 ["[Service]", "LimitNOFILE=65535"])):
            text, _mode = self._file_and_mode(run, rel)
            stripped = [line.strip() for line in text.splitlines()]
            for line in lines:
                self.assertIn(line, stripped, rel)

        self.assertEqual(self._file_and_mode(run, "etc/pki/tls/private/myapp.key"),
                         (ROLE_RUN_KEY_PEM, "0o600"))
        self.assertEqual(self._file_and_mode(run, "etc/pki/tls/certs/myapp.crt"),
                         (ROLE_RUN_CERT_PEM, "0o644"))
        openssl = [cmd for cmd in self.manifest(run)["argv"] if cmd[0] == "openssl"]
        self.assertEqual(openssl, [[
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
            "-subj", f"/CN={ROLE_RUN_HOSTNAME}",
            "-keyout", "<tmp>/myapp.key", "-out", "<tmp>/myapp.crt"]])
        self.assertEqual(len(run.tmpdirs), 1)
        self.assertFalse(Path(run.tmpdirs[0]).exists())

    def _drop_cert(self, run):
        """Remove the run's certificate; return the key's sha256."""
        (run.root / "etc/pki/tls/certs/myapp.crt").unlink()
        return hashlib.sha256((run.root / "etc/pki/tls/private/myapp.key").read_bytes()).hexdigest()

    def test_tls_cert_from_existing_key(self):
        first = self.role_run()
        self.assertEqual(first.code, 0, first.stdout)
        key_hash = self._drop_cert(first)
        run = self.role_run(root=first.root)
        self.assertEqual(run.code, 0, run.stdout)
        openssl = [cmd for cmd in self.manifest(run)["argv"] if cmd[0] == "openssl"]
        self.assertEqual(openssl, [[
            "openssl", "req", "-new", "-x509", "-key", "/etc/pki/tls/private/myapp.key",
            "-days", "365", "-subj", f"/CN={ROLE_RUN_HOSTNAME}", "-out", "<tmp>/myapp.crt"]])
        self.assertEqual(
            hashlib.sha256((run.root / "etc/pki/tls/private/myapp.key").read_bytes()).hexdigest(),
            key_hash)
        self.assertEqual(self._file_and_mode(run, "etc/pki/tls/certs/myapp.crt"),
                         (ROLE_RUN_CERT_PEM, "0o644"))

    def test_tls_pair_kept(self):
        first = self.role_run()
        self.assertEqual(first.code, 0, first.stdout)
        before = self.manifest(first)["files"]
        run = self.role_run(root=first.root)
        self.assertEqual(run.code, 0, run.stdout)
        self.assertFalse([cmd for cmd in run.argv if cmd[0] == "openssl"])
        for key in ROLE_RUN_PUBKEY_PROBES:
            self.assertIn(key.split(), run.probes)
        self.assertEqual(run.tmpdirs, [])
        self.assertEqual(self.manifest(run)["files"], before)
        for path in ("/etc/pki/tls/private/myapp.key", "/etc/pki/tls/certs/myapp.crt"):
            self.assertIn(("config", "planted", path), run.drifter._role_log)

    def test_tls_rerun_after_cert_only_interruption(self):
        first = self.role_run()
        self.assertEqual(first.code, 0, first.stdout)
        key = first.root / driftify.WEBAPP_TLS_KEY.lstrip("/")
        cert = first.root / driftify.WEBAPP_TLS_CERT.lstrip("/")
        key.unlink()
        cert.write_text("-----BEGIN CERTIFICATE-----\nOLDCERT\n-----END CERTIFICATE-----\n")

        # Interrupted after the new key is written and before the new certificate.
        real_write = driftify.Driftify._role_write

        def interrupt_at_cert(drifter, section, text, path, *args, **kwargs):
            if path == driftify.WEBAPP_TLS_CERT:
                raise KeyboardInterrupt
            return real_write(drifter, section, text, path, *args, **kwargs)

        with unittest.mock.patch.object(driftify.Driftify, "_role_write", interrupt_at_cert):
            with self.assertRaises(KeyboardInterrupt):
                self.role_run(root=first.root)
        self.assertEqual(key.read_text(), ROLE_RUN_KEY_PEM)
        self.assertIn("OLDCERT", cert.read_text())
        key_hash = hashlib.sha256(key.read_bytes()).hexdigest()

        # Both files exist but their public keys differ: sign a new certificate from the key.
        pkey, x509 = ROLE_RUN_PUBKEY_PROBES
        run = self.role_run(root=first.root, probe={
            pkey: (0, ROLE_RUN_PUBKEY_PEM),
            x509: (0, ROLE_RUN_PUBKEY_PEM.replace("WEBAPPTESTPUBKEY", "OLDPUBKEY"))})
        self.assertEqual(run.code, 0, run.stdout)
        openssl = [cmd for cmd in self.manifest(run)["argv"] if cmd[0] == "openssl"]
        self.assertEqual(openssl, [[
            "openssl", "req", "-new", "-x509", "-key", driftify.WEBAPP_TLS_KEY,
            "-days", "365", "-subj", f"/CN={ROLE_RUN_HOSTNAME}", "-out", "<tmp>/myapp.crt"]])
        self.assertEqual(hashlib.sha256(key.read_bytes()).hexdigest(), key_hash)
        self.assertEqual(self._file_and_mode(run, driftify.WEBAPP_TLS_CERT.lstrip("/")),
                         (ROLE_RUN_CERT_PEM, "0o644"))
        self.assertIn(["openssl", "pkey", "-in", driftify.WEBAPP_TLS_KEY, "-pubout"], run.probes)

    # Checked before role_run: inside a run shutil.which reports every tool present.
    @unittest.skipUnless(shutil.which("openssl"), "openssl is not on PATH")
    def test_tls_real_openssl_pair_matches(self):
        first = self.role_run(run_openssl=True)
        self.assertEqual(first.code, 0, first.stdout)
        key_hash = self._drop_cert(first)
        run = self.role_run(root=first.root, run_openssl=True)
        self.assertEqual(run.code, 0, run.stdout)
        self.assertIn(["openssl", "req", "-new", "-x509", "-key",
                       "/etc/pki/tls/private/myapp.key"],
                      [cmd[:6] for cmd in run.argv])
        key = run.root / "etc/pki/tls/private/myapp.key"
        cert = run.root / "etc/pki/tls/certs/myapp.crt"
        self.assertEqual(hashlib.sha256(key.read_bytes()).hexdigest(), key_hash)

        def openssl(*args):
            return subprocess.run(["openssl", *args], capture_output=True, text=True,
                                  check=True).stdout

        self.assertEqual(openssl("x509", "-in", str(cert), "-pubkey", "-noout"),
                         openssl("pkey", "-in", str(key), "-pubout"))

    def test_app_env_group_skipped_without_myapp(self):
        run = self.role_run(skip=("users",), probe={"id myapp": (1, "")})
        self.assertEqual(run.code, 0, run.stdout)
        self.assertFalse([cmd for cmd in run.argv if cmd[0] == "chgrp"])
        self.assertIn("skipped: app.env group not set: myapp account absent (users skipped)",
                      run.stdout)

    def test_app_env_group_skipped_without_myapp_group(self):
        run = self.role_run(skip=("users",), probe={
            "id myapp": (0, "uid=990(myapp) gid=990(myapp) groups=990(myapp)"),
            "getent group myapp": (2, "")})
        self.assertEqual(run.code, 0, run.stdout)
        self.assertFalse([cmd for cmd in run.argv if cmd[0] == "chgrp"])
        self.assertIn("skipped: app.env group not set: myapp group absent (users skipped)",
                      run.stdout)

    # The webapp cron file: written only when its user, venv and psql exist.
    CRON = "/etc/cron.d/myapp-maintenance"

    def test_steps_content(self):
        run = self.role_run()
        self.assertEqual(run.code, 0, run.stdout)

        hosts, _mode = self._file_and_mode(run, "etc/hosts")
        block = re.search(r"# BEGIN DRIFTIFY webapp\n(.*)# END DRIFTIFY webapp\n", hosts, re.S)
        self.assertIsNotNone(block, hosts)
        self.assertEqual(block.group(1),
                         "10.0.20.15 db.internal\n10.0.20.16 cache.internal\n")
        fw_add = ["firewall-cmd", "--permanent", "--add-service=http", "--add-service=https"]
        fw_reload = ["firewall-cmd", "--reload"]
        self.assertLess(run.argv.index(fw_add), run.argv.index(fw_reload))

        static = "srv/www/myapp/static"
        for name in ("style.css", "app.js", "robots.txt"):
            self.assertEqual(self._file_and_mode(run, f"{static}/{name}")[1], "0o644", name)
        robots, _mode = self._file_and_mode(run, f"{static}/robots.txt")
        self.assertTrue(robots.startswith("User-agent: *\n"), robots)

        app = "opt/myapp/app"
        for rel in ("wsgi.py", "myapp/__init__.py", "cleanup.py"):
            source, mode = self._file_and_mode(run, f"{app}/{rel}")
            self.assertEqual(mode, "0o644", rel)
            compile(source, rel, "exec")
        wsgi, _mode = self._file_and_mode(run, f"{app}/wsgi.py")
        self.assertRegex(wsgi, r"(?m)^app = ")
        package, _mode = self._file_and_mode(run, f"{app}/myapp/__init__.py")
        self.assertIn('"/health"', package)
        # The services step's health proof matches this body, not any HTTP 200.
        self.assertIn(f'return "{driftify.WEBAPP_HEALTH_BODY}"', package)
        template, _mode = self._file_and_mode(run, f"{app}/myapp/templates/index.html")
        self.assertIn("myapp", template)

        venv = driftify.MYAPP_VENV
        create = ["python3", "-m", "venv", venv]
        install = [f"{venv}/bin/pip", "install", "--quiet", *driftify.WEBAPP_PIP_PACKAGES]
        self.assertLess(run.argv.index(create), run.argv.index(install))
        self.assertEqual(self._file_and_mode(run, "opt/myapp/requirements.txt")[0],
                         f"flask=={ROLE_RUN_FLASK_PIN}\n")

        sysctl, _mode = self._file_and_mode(run, "etc/sysctl.d/90-webapp.conf")
        for line in ("net.core.somaxconn = 4096", "net.ipv4.tcp_tw_reuse = 1",
                     "net.ipv4.ip_local_port_range = 10240 65000", "fs.file-max = 2097152"):
            self.assertIn(line + "\n", sysctl)

        for argv in (["tuned-adm", "profile", "throughput-performance"],
                     ["setsebool", "-P", "httpd_can_network_connect", "on"],
                     ["semanage", "fcontext", "-a", "-t", "httpd_sys_content_t",
                      "/srv/www(/.*)?"],
                     ["restorecon", "-Rv", "/srv/www"]):
            self.assertIn(argv, run.argv)

        self.assertEqual(self._file_and_mode(run, self.CRON.lstrip("/")), (
            "15 3 * * * myapp /opt/myapp/venv/bin/python /opt/myapp/app/cleanup.py\n"
            "30 4 * * 0 myapp /usr/bin/psql -h db.internal -U myapp -c 'VACUUM ANALYZE'\n",
            "0o644"))

        for cmd in run.argv:
            if cmd[0] == "chown":
                self.assertFalse([a for a in cmd[1:]
                                  if a.startswith(("/opt/myapp", "/srv/www"))], cmd)

        log = run.drifter._role_log
        for record in (("network", "planted", "firewalld http and https services"),
                       ("nonrpm", "planted", f"{venv} created (python3 -m venv)"),
                       ("nonrpm", "planted", f"{venv} packages installed (pip install)"),
                       ("nonrpm", "planted", f"{venv} (gunicorn --version)"),
                       ("nonrpm", "planted", f"{venv} pins (pip freeze)"),
                       ("kernel", "planted", "tuned profile throughput-performance"),
                       ("selinux", "planted", "httpd_can_network_connect on"),
                       ("selinux", "planted", "/srv/www/myapp/static httpd_sys_content_t"),
                       ("scheduled", "planted", self.CRON)):
            self.assertIn(record, log)

    def test_cleanup_script_removes_only_expired_sessions(self):
        run = self.role_run()
        self.assertEqual(run.code, 0, run.stdout)
        script = run.root / "opt/myapp/app/cleanup.py"
        # Load the generated script without its entry point, so its session
        # directory can point into a temp dir instead of the host's.
        cleanup = {"__name__": "cleanup_under_test"}
        exec(compile(script.read_text(), str(script), "exec"), cleanup)
        sessions = Path(tempfile.mkdtemp(dir=run.root))
        expired = time.time() - cleanup["MAX_AGE_SECONDS"] - 60
        for name in ("expired.session", "fresh.session", "expired.txt"):
            (sessions / name).write_text("data\n")
        for name in ("expired.session", "expired.txt"):
            os.utime(sessions / name, (expired, expired))

        cleanup["SESSION_DIR"] = sessions
        self.assertEqual(cleanup["main"](), 0)
        self.assertEqual(sorted(p.name for p in sessions.iterdir()),
                         ["expired.txt", "fresh.session"])

        cleanup["SESSION_DIR"] = sessions / "absent"
        self.assertEqual(cleanup["main"](), 0)

    def test_firewalld_not_running_is_recorded_skipped(self):
        run = self.role_run(cmd_rc={"firewall-cmd": 252}, probe={
            "firewall-cmd --query-service=http": (252, "no"),
            "firewall-cmd --query-service=https": (252, "no")})
        self.assertEqual(run.code, 0, run.stdout)
        self.assertIn(("network", "skipped", "firewalld http and https services"),
                      run.drifter._role_log)
        self.assertIn("skipped: firewalld http and https services", run.stdout)
        self.assertTrue((run.root / self.CRON.lstrip("/")).is_file())

    def test_firewalld_absent_is_recorded_skipped(self):
        run = self.role_run(missing_tools=("firewall-cmd",))
        self.assertEqual(run.code, 0, run.stdout)
        self.assertFalse([cmd for cmd in run.argv + run.probes if cmd[0] == "firewall-cmd"])
        self.assertIn("skipped: firewalld http and https services: firewall-cmd not installed",
                      run.stdout)

    def test_tuned_not_active_is_recorded_skipped(self):
        run = self.role_run(
            cmd_rc={"tuned-adm profile": 1},
            probe={"tuned-adm active": (0, "Current active profile: virtual-guest")})
        self.assertEqual(run.code, 0, run.stdout)
        self.assertIn(("kernel", "skipped", "tuned profile throughput-performance"),
                      run.drifter._role_log)
        self.assertIn("skipped: tuned profile throughput-performance", run.stdout)

    def test_rerun_after_abort_completes(self):
        gunicorn = f"{driftify.MYAPP_VENV}/bin/gunicorn --version"
        first = self.role_run(probe={gunicorn: (1, "")})
        self.assertEqual(first.code, 1, first.stdout)
        self.assertIsNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])

        run = self.role_run(root=first.root)
        self.assertEqual(run.code, 0, run.stdout)
        self.assertFalse([cmd for cmd in run.argv
                          if cmd[0] in ("useradd", "systemd-sysusers", "openssl")])
        self.assertIsNotNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])
        self.assertTrue((run.root / self.CRON.lstrip("/")).is_file())

    def test_venv_failure_aborts(self):
        run = self.role_run(cmd_rc={"python3 -m venv": 1})
        self.assertEqual(run.code, 1, run.stdout)
        self.assertIn(f"{driftify.MYAPP_VENV} created (python3 -m venv): proof failed",
                      run.stdout)
        self.assertFalse([cmd for cmd in run.argv if cmd[0].endswith("/pip")])
        self.assertIn("driftify stopped (webapp profile, ", run.stdout)
        self.assertIsNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])
        self.assertFalse((run.root / "opt/myapp/requirements.txt").exists())
        self.assertFalse([cmd for cmd in run.argv if cmd[0] == "setsebool"])

    def test_failed_pip_with_existing_gunicorn_aborts(self):
        # gunicorn --version still answers: an older install is left in the venv.
        run = self.role_run(cmd_rc={f"{driftify.MYAPP_VENV}/bin/pip install": 1})
        self.assertEqual(run.code, 1, run.stdout)
        self.assertIn(f"{driftify.MYAPP_VENV} packages installed (pip install): proof failed",
                      run.stdout)
        self.assertIsNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])
        self.assertFalse((run.root / "opt/myapp/requirements.txt").exists())
        self.assertFalse([cmd for cmd in run.argv if cmd[0] == "setsebool"])

    def test_pinned_version_mismatch_aborts(self):
        freeze = f"{driftify.MYAPP_VENV}/bin/pip freeze --local"
        for case, frozen in (
                ("older gunicorn", ROLE_RUN_PROBES[freeze][1].replace(
                    "gunicorn==23.0.0", "gunicorn==22.0.0")),
                ("psycopg missing", "Flask==3.1.3\ngunicorn==23.0.0\n")):
            with self.subTest(case=case):
                run = self.role_run(probe={freeze: (0, frozen)})
                self.assertEqual(run.code, 1, run.stdout)
                self.assertIn(f"{driftify.MYAPP_VENV} pins (pip freeze): proof failed",
                              run.stdout)
                self.assertIsNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])
                self.assertFalse([cmd for cmd in run.argv if cmd[0] == "setsebool"])

    def test_role_directories_readable_whatever_the_umask(self):
        run = self.role_run()
        self.assertEqual(run.code, 0, run.stdout)
        app_dirs = ["chmod", "0755", "/opt/myapp", "/opt/myapp/app", "/opt/myapp/app/myapp",
                    "/opt/myapp/app/myapp/templates"]
        static_dirs = ["chmod", "0755", "/srv/www", "/srv/www/myapp", "/srv/www/myapp/static"]
        venv = ["chmod", "-R", "go+rX", driftify.MYAPP_VENV]
        for argv in (app_dirs, static_dirs, venv):
            self.assertIn(argv, run.argv)
        pip_install = next(i for i, cmd in enumerate(run.argv)
                           if cmd[:2] == [f"{driftify.MYAPP_VENV}/bin/pip", "install"])
        self.assertLess(pip_install, run.argv.index(venv))
        self.assertLess(run.argv.index(static_dirs), run.argv.index(app_dirs))

    def test_scheduled_prereqs_record_cron_skipped(self):
        gunicorn = f"{driftify.MYAPP_VENV}/bin/gunicorn --version"
        for skip, probe, reason in (
                (("users",), {}, "myapp account absent (users skipped)"),
                (("nonrpm",), {gunicorn: (1, "")}, "venv absent (nonrpm skipped)"),
                ((), {"rpm -q postgresql": (1, "")}, "postgresql not installed")):
            with self.subTest(reason=reason):
                run = self.role_run(skip=skip, probe=probe)
                self.assertEqual(run.code, 0, run.stdout)
                self.assertFalse((run.root / self.CRON.lstrip("/")).exists())
                self.assertIn(f"skipped: {self.CRON}: {reason}", run.stdout)

    # The services step: myapp's unit file, then nginx, myapp and the timer.
    MYAPP_UNIT = "etc/systemd/system/myapp.service"
    HEALTH = ROLE_RUN_HEALTH

    def test_services_content(self):
        run = self.role_run()
        self.assertEqual(run.code, 0, run.stdout)
        unit = (run.root / self.MYAPP_UNIT).read_text()
        for line in ("User=myapp", "EnvironmentFile=/etc/myapp/app.env",
                     "ExecStart=/opt/myapp/venv/bin/gunicorn -w 4 -b 127.0.0.1:8000 wsgi:app",
                     "WorkingDirectory=/opt/myapp/app", "StateDirectory=myapp",
                     "LogsDirectory=myapp", "[Install]", "WantedBy=multi-user.target"):
            self.assertIn(line, unit.splitlines())
        self.assertNotIn("Type=", unit)
        order = [run.argv.index(argv) for argv in (
            ["systemctl", "daemon-reload"],
            ["nginx", "-t"],
            ["systemctl", "enable", "--now", "nginx"],
            ["systemctl", "reload-or-restart", "nginx"],
            ["systemctl", "enable", "--now", "myapp"],
            ["systemctl", "enable", "--now", "certbot-renew.timer"])]
        self.assertEqual(order, sorted(order))
        records = [(sec, status, text) for sec, status, text in run.drifter._role_log
                   if sec == "services"]
        self.assertEqual(records, [
            ("services", "planted", "/etc/systemd/system/myapp.service"),
            ("services", "planted", "nginx configuration valid (nginx -t)"),
            ("services", "planted", "nginx reloaded with the role configuration"),
            ("services", "planted", "nginx enabled and active"),
            ("services", "planted", "myapp.service started, enabled and active"),
            ("services", "planted", "myapp.service answers http://127.0.0.1:8000/health"),
            ("services", "planted", "nginx serves myapp at https://127.0.0.1/health"),
            ("services", "planted", "certbot-renew.timer enabled and active")])

    def test_myapp_health_failure_aborts(self):
        run = self.role_run(probe={" ".join(self.HEALTH): (7, ""),
                                   "systemctl is-active myapp": (0, "active")})
        self.assertEqual(run.code, 1, run.stdout)
        self.assertEqual([p for p in run.probes if p == self.HEALTH], [self.HEALTH] * 5)
        self.assertIn("myapp.service answers http://127.0.0.1:8000/health: proof failed",
                      run.stdout)
        self.assertIsNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])

    def test_already_active_nginx_loads_role_configuration(self):
        # The harness reports nginx active from the start, as on a host where it already ran.
        run = self.role_run()
        self.assertEqual(run.code, 0, run.stdout)
        config_done = run.argv.index(["chgrp", "myapp", "/etc/myapp/app.env"])
        check = run.argv.index(["nginx", "-t"])
        reload = run.argv.index(["systemctl", "reload-or-restart", "nginx"])
        self.assertLess(config_done, check)
        self.assertLess(run.argv.index(["systemctl", "daemon-reload"]), check)
        self.assertLess(check, run.argv.index(["systemctl", "enable", "--now", "nginx"]))
        self.assertLess(check, reload)
        # The proof through nginx comes after the reload and after myapp answers.
        tls_probe = run.calls.index(("probe", ROLE_RUN_HEALTH_TLS))
        self.assertLess(run.calls.index(("cmd", ["systemctl", "reload-or-restart", "nginx"])),
                        tls_probe)
        self.assertLess(run.calls.index(("probe", self.HEALTH)), tls_probe)
        self.assertIn(("services", "planted",
                       f"nginx serves myapp at {driftify.WEBAPP_HEALTH_TLS_URL}"),
                      run.drifter._role_log)

    def test_invalid_nginx_configuration_aborts(self):
        run = self.role_run(cmd_rc={"nginx -t": 1})
        self.assertEqual(run.code, 1, run.stdout)
        self.assertIn("nginx configuration valid (nginx -t): proof failed", run.stdout)
        self.assertIsNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])
        self.assertFalse([cmd for cmd in run.argv
                          if cmd[:1] == ["systemctl"] and cmd[-1] in ("nginx", "myapp")])

    def test_nginx_failing_to_serve_myapp_aborts(self):
        run = self.role_run(probe={" ".join(ROLE_RUN_HEALTH_TLS): (22, "")})
        self.assertEqual(run.code, 1, run.stdout)
        self.assertIn(f"nginx serves myapp at {driftify.WEBAPP_HEALTH_TLS_URL}: proof failed",
                      run.stdout)
        self.assertIsNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])

    def test_failed_myapp_with_unrelated_health_listener_aborts(self):
        health = " ".join(self.HEALTH)
        for case, cmd_rc, probe in (
                ("unit failed, foreign listener",
                 {}, {"systemctl is-active myapp": (3, "failed"),
                      health: (0, "<html>another app</html>")}),
                ("start failed, foreign listener",
                 {"systemctl enable --now myapp": 1}, {health: (0, "ok")}),
                ("unit active, foreign listener",
                 {}, {health: (0, "<html>another app</html>")})):
            with self.subTest(case=case):
                run = self.role_run(cmd_rc=cmd_rc, probe=probe)
                self.assertEqual(run.code, 1, run.stdout)
                self.assertIsNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])
                reason = [line for line in run.stdout.splitlines()
                          if line.endswith(": proof failed")]
                self.assertEqual(len(reason), 1, run.stdout)
                self.assertIn("myapp", reason[0])
                self.assertNotIn(("services", "planted",
                                  f"myapp.service answers {driftify.WEBAPP_HEALTH_URL}"),
                                 run.drifter._role_log)

    def test_health_requests_are_bounded_and_retried(self):
        for argv in (self.HEALTH, ROLE_RUN_HEALTH_TLS):
            self.assertIn("--connect-timeout", argv)
            self.assertIn("--max-time", argv)
        run = self.role_run(probe={" ".join(self.HEALTH): [
            (7, ""), (28, ""), (0, driftify.WEBAPP_HEALTH_BODY)]})
        self.assertEqual(run.code, 0, run.stdout)
        self.assertEqual([p for p in run.probes if p == self.HEALTH], [self.HEALTH] * 3)
        self.assertIn(("services", "planted",
                       f"myapp.service answers {driftify.WEBAPP_HEALTH_URL}"),
                      run.drifter._role_log)

    def test_required_proof_failure_stops_the_run(self):
        later_services = [["systemctl", "daemon-reload"],
                          ["systemctl", "enable", "--now", "nginx"],
                          ["systemctl", "enable", "--now", "myapp"],
                          ["systemctl", "enable", "--now", "certbot-renew.timer"]]
        static = driftify.WEBAPP_STATIC_DIR
        for case, probe, reason, absent in (
                ("nginx disabled", {"systemctl is-enabled nginx": (1, "disabled")},
                 "nginx enabled and active", later_services[2:]),
                ("nginx inactive", {"systemctl is-active nginx": (3, "inactive")},
                 "nginx enabled and active", later_services[2:]),
                ("myapp disabled", {"systemctl is-enabled myapp": (1, "disabled")},
                 "myapp.service started, enabled and active", later_services[3:]),
                ("boolean off",
                 {"getsebool httpd_can_network_connect": (0, "httpd_can_network_connect --> off")},
                 "httpd_can_network_connect on",
                 [["semanage", "fcontext", "-a", "-t", "httpd_sys_content_t", "/srv/www(/.*)?"]]
                 + later_services),
                ("wrong static label",
                 {f"stat -c %C {static}": (0, "system_u:object_r:var_t:s0")},
                 f"{static} httpd_sys_content_t", later_services)):
            with self.subTest(case=case):
                run = self.role_run(probe=probe)
                self.assertEqual(run.code, 1, run.stdout)
                self.assertIsNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])
                self.assertIn(f"{reason}: proof failed", run.stdout)
                self.assertIn("driftify stopped (webapp profile, ", run.stdout)
                for argv in absent:
                    self.assertNotIn(argv, run.argv)
                if case in ("boolean off", "wrong static label"):
                    self.assertFalse((run.root / self.CRON.lstrip("/")).exists())

    def test_certbot_timer_absent_recorded_skipped(self):
        run = self.role_run(probe={"systemctl list-unit-files certbot-renew.timer":
                                   (1, "0 unit files listed.")})
        self.assertEqual(run.code, 0, run.stdout)
        self.assertIn("skipped: certbot-renew.timer: certbot not installed", run.stdout)
        self.assertFalse([cmd for cmd in run.argv if "certbot-renew.timer" in cmd])
        self.assertIsNotNone(json.loads(driftify.STAMP_PATH.read_text())["finished"])

    def test_certbot_timer_not_active_recorded_skipped(self):
        run = self.role_run(probe={"systemctl is-active certbot-renew.timer": (3, "inactive")})
        self.assertEqual(run.code, 0, run.stdout)
        self.assertIn("skipped: certbot-renew.timer enabled and active", run.stdout)

    def test_skip_users_records_dependents_skipped(self):
        run = self.role_run(skip=("users",), probe={"id myapp": (1, "")})
        self.assertEqual(run.code, 0, run.stdout)
        self.assertFalse([cmd for cmd in run.argv if cmd[0] == "chgrp"])
        self.assertIn("skipped: app.env group not set: myapp account absent (users skipped)",
                      run.stdout)
        self.assertIn("skipped: starting myapp.service: myapp account absent (users skipped)",
                      run.stdout)
        self.assertIn(["systemctl", "enable", "myapp"], run.argv)
        self.assertNotIn(["systemctl", "enable", "--now", "myapp"], run.argv)
        self.assertTrue((run.root / self.MYAPP_UNIT).is_file())
        self.assertNotIn(self.HEALTH, run.probes)

    def test_skip_rpm_without_semanage_records_label_skipped(self):
        run = self.role_run(skip=("rpm",), missing_tools=("semanage",))
        self.assertEqual(run.code, 0, run.stdout)
        self.assertIn("skipped: /srv/www/myapp/static httpd_sys_content_t: "
                      "semanage not installed (rpm skipped)", run.stdout)
        self.assertFalse([cmd for cmd in run.argv if cmd[0] in ("semanage", "restorecon")])

    def test_skip_config_records_myapp_start_skipped(self):
        run = self.role_run(skip=("config",))
        self.assertEqual(run.code, 0, run.stdout)
        self.assertIn(["systemctl", "enable", "myapp"], run.argv)
        self.assertNotIn(["systemctl", "enable", "--now", "myapp"], run.argv)
        self.assertIn("skipped: starting myapp.service: /etc/myapp/app.env absent "
                      "(config skipped)", run.stdout)
        # No myapp.conf was written, so nginx starts on its stock config.
        self.assertIn(["systemctl", "enable", "--now", "nginx"], run.argv)

    def test_missing_tls_pair_records_nginx_start_skipped(self):
        run = self.role_run(skip=("rpm",), probe={"rpm -q openssl": (1, "")})
        self.assertEqual(run.code, 0, run.stdout)
        self.assertIn(["systemctl", "enable", "nginx"], run.argv)
        self.assertNotIn(["systemctl", "enable", "--now", "nginx"], run.argv)
        self.assertIn("skipped: starting nginx: TLS pair absent (openssl not installed)",
                      run.stdout)
        self.assertIn(("services", "planted", "nginx enabled"), run.drifter._role_log)

    def test_nginx_absent_records_nginx_skipped(self):
        run = self.role_run(skip=("rpm",), probe={"rpm -q nginx": (1, "")})
        self.assertEqual(run.code, 0, run.stdout)
        self.assertFalse([cmd for cmd in run.argv if cmd[:2] == ["systemctl", "enable"]
                          and cmd[-1] == "nginx"])
        self.assertIn("skipped: nginx: nginx package absent (rpm skipped)", run.stdout)

    # Spec test 4: one expected manifest per target OS.
    MANIFEST_DIR = Path(__file__).parent / "fixtures"
    REGEN_MANIFESTS_ENV = "DRIFTIFY_REGEN_MANIFESTS"

    @staticmethod
    def _manifest_json(manifest):
        """Serialize a manifest with one file or argv entry per line, for diffs."""
        def rows(entries):
            return ",\n".join(f"    {json.dumps(entry)}" for entry in entries)
        return (f'{{\n  "files": [\n{rows(manifest["files"])}\n  ],\n'
                f'  "argv": [\n{rows(manifest["argv"])}\n  ]\n}}\n')

    def test_recorded_run_manifest(self):
        """A whole recorded run matches tests/fixtures/webapp-manifest-<os>.json.

        Any change to a planted file's content or mode, a new or removed file,
        or a changed command fails this, including a change inside a ladder
        helper the role calls.  To regenerate after a deliberate change:

            DRIFTIFY_REGEN_MANIFESTS=1 python3 -m unittest \\
                tests.test_driftify.TestWebappRole.test_recorded_run_manifest

        then read the diff, and update the webapp table in
        docs/coverage-detail.md in the same commit.
        """
        regen = os.environ.get(self.REGEN_MANIFESTS_ENV) == "1"
        for os_id, major in self.TARGETS:
            with self.subTest(os=(os_id, major)):
                run = self.role_run(os_pair=(os_id, major))
                self.assertEqual(run.code, 0, run.stdout)
                text = self._manifest_json(self.manifest(run))
                fixture = self.MANIFEST_DIR / f"webapp-manifest-{os_id}{major}.json"
                if regen:
                    fixture.parent.mkdir(exist_ok=True)
                    fixture.write_text(text)
                    self.fail(f"regenerated {fixture}")
                self.assertTrue(fixture.is_file(), f"{fixture} missing; see the docstring")
                self.assertEqual(json.loads(text), json.loads(fixture.read_text()))

    def test_content_and_idempotence(self):
        run = self.role_run(os_pair=("rhel", 10))
        self.assertEqual(run.code, 0, run.stdout)
        site = (run.root / "etc/nginx/conf.d/myapp.conf").read_text()
        for text in ("127.0.0.1:8000", driftify.WEBAPP_TLS_CERT, driftify.WEBAPP_TLS_KEY):
            self.assertIn(text, site)
        unit = (run.root / self.MYAPP_UNIT).read_text().splitlines()
        self.assertIn("User=myapp", unit)
        self.assertIn("StateDirectory=myapp", unit)
        self.assertIn('u myapp - "myapp web application" /var/lib/myapp',
                      (run.root / "etc/sysusers.d/myapp.conf").read_text().splitlines())
        self.assertIn(["systemd-sysusers", "/etc/sysusers.d/myapp.conf"], run.argv)
        mode = lambda rel: oct(stat.S_IMODE((run.root / rel).stat().st_mode))
        self.assertEqual(mode("etc/myapp/app.env"), "0o640")
        self.assertIn(["chgrp", "myapp", "/etc/myapp/app.env"], run.argv)
        self.assertEqual(mode(driftify.WEBAPP_TLS_KEY.lstrip("/")), "0o600")
        self.assertFalse([cmd for cmd in run.argv if cmd[0] == "chown" and any(
            arg.startswith(("/opt/myapp", "/srv/www")) for arg in cmd[1:])])

        first = self.manifest(run)["files"]
        again = self.role_run(os_pair=("rhel", 10), root=run.root)
        self.assertEqual(again.code, 0, again.stdout)
        self.assertEqual(self.manifest(again)["files"], first)
        self.assertFalse([cmd for cmd in again.argv
                          if cmd[0] in ("openssl", "useradd", "systemd-sysusers")])
