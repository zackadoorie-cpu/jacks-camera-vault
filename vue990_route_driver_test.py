import contextlib
import io
import unittest

import vue990_route_driver as driver


class SanitizedMessageTests(unittest.TestCase):
    def setUp(self):
        driver._event_counts.clear()

    def collect(self, msg):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            driver.message_received(msg, None)
        return out.getvalue()

    def test_known_native_route_event(self):
        text = self.collect({
            "type": "send",
            "payload": {"kind": "primary", "value": "V2/XQP2P candidate"},
        })
        self.assertEqual(text, 'X5ROUTE:{"kind":"primary","value":"V2/XQP2P candidate"}\n')

    def test_never_print_private_payload_or_traceback(self):
        secrets = "secret-camera-uid-12345678"
        for msg in (
            {"type": "send", "payload": {"kind": "primary", "value": secrets}},
            {"type": "send", "payload": {"kind": "primary", "value": "V1/PPCS candidate", "password": secrets}},
            {"type": "error", "description": secrets, "stack": secrets},
            {"type": "log", "payload": secrets},
            {"type": "send", "payload": secrets},
        ):
            result = self.collect(msg)
            self.assertNotIn(secrets, result)
        self.assertEqual(
            self.collect({"type": "error", "description": secrets}),
            "X5STATE:agent-script-error\n",
        )

    def test_event_repetition_is_bounded(self):
        msg = {"type": "send", "payload": {"kind": "ready", "value": "hooks-installed"}}
        outputs = [self.collect(msg) for _ in range(10)]
        self.assertEqual(sum(bool(s) for s in outputs), 3)

    def test_unlisted_kind_or_status_is_rejected(self):
        self.assertEqual(self.collect({"type": "send", "payload": {"kind": "credentials", "value": "yes"}}), "")
        self.assertEqual(self.collect({"type": "send", "payload": {"kind": "status", "value": "arbitrary error from device"}}), "")



class AttachClassificationTests(unittest.TestCase):
    def make_exception(self, kind, details):
        cls = type(kind, (Exception,), {})
        return cls(details)

    def test_permission_and_pid_restarts_are_distinct(self):
        cases = (
            ("PermissionDeniedError", "unable to access process with pid 1234", "attach-permission-denied"),
            ("PermissionDeniedError", "PTRACE_ATTACH failed", "attach-permission-denied"),
            ("RuntimeError", "PTRACE_ATTACH operation not permitted", "attach-permission-denied"),
            ("ProcessNotFoundError", "No such process 1234", "attach-process-gone"),
            ("RuntimeError", "No such process 1234", "attach-process-gone"),
            ("TimedOutError", "injector timed out", "attach-timed-out"),
            ("TransportError", "the connection was lost", "attach-transport-lost"),
            ("NotSupportedError", "incompatible native process", "attach-not-supported"),
            ("RuntimeError", "process is not using emulation", "attach-emulator-incompatible"),
            ("RuntimeError", "unable to inject library into target", "attach-emulator-incompatible"),
            ("UnexpectedError", "private-uid=EXAMPLE12345, session-token=ABC", "attach-unknown"),
        )
        for kind, details, expected in cases:
            with self.subTest(kind=kind, details=details):
                actual = driver.classify_attach_error(self.make_exception(kind, details))
                self.assertEqual(actual, expected)
                self.assertNotIn("1234", actual)
                self.assertNotIn("private-uid", actual)
                self.assertNotIn("session-token", actual)
                self.assertNotIn("ABC", actual)

    def test_exception_details_are_not_printed(self):
        secret = "my-private-camera-id-98765"
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = driver.classify_attach_error(
                self.make_exception("UnknownFridaError", "system fault " + secret)
            )
            driver.state(result)
        self.assertEqual(result, "attach-unknown")
        self.assertEqual(out.getvalue(), "X5STATE:attach-unknown\\n".replace("\\n", "\n"))
        self.assertNotIn(secret, out.getvalue())


if __name__ == "__main__":
    unittest.main()
