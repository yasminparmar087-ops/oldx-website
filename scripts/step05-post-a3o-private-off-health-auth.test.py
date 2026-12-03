"""Focused native SDK authentication tests. All SDK calls are mocked."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import importlib.util
import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).with_name("step05-post-a3o-private-off-health-once.py")
SPEC = importlib.util.spec_from_file_location("post_a3o_runner", SOURCE)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)
TOKEN = b"synthetic-token-never-printed-123456"


class AuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.stack = self.enterContext(ExitStack())
        self.sdk_file = self.stack.enter_context(patch.object(runner.Path, "is_file", return_value=True))
        self.config_dir = self.stack.enter_context(patch.object(runner.Path, "is_dir", return_value=True))
        self.stack.enter_context(patch.object(runner.os, "access", return_value=True))
        self.run_sdk = self.stack.enter_context(patch.object(runner.subprocess, "run"))
        self.run_sdk.return_value = subprocess.CompletedProcess([], 0, TOKEN + b"\n")

    def test_exact_native_sdk_subprocess_captures_token_privately(self):
        with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
            token = runner.access_token()
        self.assertEqual(token, TOKEN.decode())
        self.assertEqual((stdout.getvalue(), stderr.getvalue()), ("", ""))
        self.run_sdk.assert_called_once()
        argv, = self.run_sdk.call_args.args
        options = self.run_sdk.call_args.kwargs
        self.assertEqual(argv, [
            runner.SDK, "--quiet", "--project=oldx-staging", f"--account={runner.OWNER}",
            "auth", "print-access-token",
        ])
        self.assertNotIn(token, str(self.run_sdk.call_args))
        self.assertIs(options["shell"], False)
        self.assertEqual(options["stdin"], subprocess.DEVNULL)
        self.assertEqual(options["stdout"], subprocess.PIPE)
        self.assertEqual(options["stderr"], subprocess.DEVNULL)
        self.assertEqual(options["timeout"], 45)

    def test_sdk_token_subcommand_has_no_scope_or_other_options(self):
        runner.access_token()
        argv = self.run_sdk.call_args.args[0]
        self.assertEqual(argv[argv.index("auth"):], ["auth", "print-access-token"])
        self.assertFalse(any(arg == "--scopes" or arg.startswith("--scopes=") for arg in argv))

    def test_inherited_credential_and_logging_overrides_are_excluded(self):
        with patch.dict(runner.os.environ, {
            "CLOUDSDK_CONFIG": "/unapproved-config",
            "CLOUDSDK_AUTH_ACCESS_TOKEN": "synthetic-inherited-token",
            "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT": "unapproved-identity",
            "CLOUDSDK_CORE_LOG_HTTP": "true",
            "GOOGLE_APPLICATION_CREDENTIALS": "/unapproved-credentials",
            "SSLKEYLOGFILE": "/unapproved-key-log",
        }):
            runner.access_token()
        env = self.run_sdk.call_args.kwargs["env"]
        self.assertEqual(env["CLOUDSDK_CONFIG"], runner.SDK_CONFIG)
        self.assertEqual(env["CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT"], "")
        self.assertEqual(env["CLOUDSDK_CORE_LOG_HTTP"], "false")
        self.assertEqual(env["CLOUDSDK_CORE_DISABLE_FILE_LOGGING"], "true")
        self.assertNotIn("CLOUDSDK_AUTH_ACCESS_TOKEN", env)
        self.assertNotIn("GOOGLE_APPLICATION_CREDENTIALS", env)
        self.assertNotIn("SSLKEYLOGFILE", env)

    def test_missing_sdk_stops_before_subprocess(self):
        self.sdk_file.return_value = False
        with self.assertRaisesRegex(runner.Stop, "^NATIVE_SDK_OWNER_AUTH_UNAVAILABLE$"):
            runner.access_token()
        self.run_sdk.assert_not_called()

    def test_missing_pinned_config_stops_before_subprocess(self):
        self.config_dir.return_value = False
        with self.assertRaisesRegex(runner.Stop, "^NATIVE_SDK_OWNER_AUTH_UNAVAILABLE$"):
            runner.access_token()
        self.run_sdk.assert_not_called()

    def test_nonzero_exit_rejects_even_token_shaped_stdout(self):
        self.run_sdk.return_value = subprocess.CompletedProcess([], 1, TOKEN)
        with self.assertRaisesRegex(runner.Stop, "^NATIVE_SDK_OWNER_AUTH_UNAVAILABLE$"):
            runner.access_token()

    def test_malformed_stdout_is_rejected(self):
        for output in (b"", b" " + TOKEN, TOKEN + b"\n\n", TOKEN + b"\r\n",
                       TOKEN + b"\nsecret-extra-line", b"\xff" * 30, b"a" * 8193):
            with self.subTest(output_length=len(output)):
                self.run_sdk.return_value = subprocess.CompletedProcess([], 0, output)
                with self.assertRaisesRegex(runner.Stop, "^NATIVE_SDK_OWNER_AUTH_UNAVAILABLE$"):
                    runner.access_token()

    def test_timeout_and_os_error_fail_without_replay_or_exception_output(self):
        for error in (OSError(TOKEN.decode()), subprocess.TimeoutExpired([], 45, output=TOKEN)):
            with self.subTest(error=type(error).__name__):
                self.run_sdk.reset_mock()
                self.run_sdk.side_effect = error
                with self.assertRaisesRegex(runner.Stop, "^NATIVE_SDK_OWNER_AUTH_UNAVAILABLE$"):
                    runner.access_token()
                self.run_sdk.assert_called_once()

    def test_cli_auth_failure_prints_only_fixed_label_and_preserves_marker(self):
        self.run_sdk.side_effect = subprocess.TimeoutExpired([], 45, output=TOKEN)
        with (patch.object(runner.os, "geteuid", return_value=0),
              patch.object(runner.os, "umask"),
              patch.object(runner.sys, "argv", ["runner", runner.APPROVAL, runner.EXCLUSIVE]),
              patch.object(runner.os.path, "lexists", return_value=False),
              patch.object(runner, "read_inventory"),
              patch.object(runner, "claim_marker") as claim,
              patch.object(runner, "Journal") as journal,
              patch.object(runner, "Transport") as transport,
              redirect_stdout(io.StringIO()) as stdout,
              redirect_stderr(io.StringIO()) as stderr):
            self.assertEqual(runner.main(), 1)
        self.assertEqual(stdout.getvalue(), "POST_A3O_STOP=NATIVE_SDK_OWNER_AUTH_UNAVAILABLE\n")
        self.assertEqual(stderr.getvalue(), "")
        claim.assert_not_called()
        journal.assert_not_called()
        transport.assert_not_called()

    def test_consumed_marker_stops_before_sdk_auth(self):
        with (patch.object(runner.os, "geteuid", return_value=0),
              patch.object(runner.os, "umask"),
              patch.object(runner.sys, "argv", ["runner", runner.APPROVAL, runner.EXCLUSIVE]),
              patch.object(runner.os.path, "lexists", return_value=True),
              patch.object(runner, "read_inventory") as inventory,
              redirect_stdout(io.StringIO()) as stdout):
            self.assertEqual(runner.main(), 1)
        self.assertEqual(stdout.getvalue(), "POST_A3O_STOP=ONE_SHOT_ALREADY_CONSUMED_OR_JOURNAL_EXISTS\n")
        inventory.assert_not_called()
        self.run_sdk.assert_not_called()


if __name__ == "__main__":
    unittest.main()
