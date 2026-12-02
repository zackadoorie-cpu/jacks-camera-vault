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


if __name__ == "__main__":
    unittest.main()
