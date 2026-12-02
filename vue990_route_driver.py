#!/usr/bin/env python3
"""Bounded Vue990 Frida bridge; deliberately emits no secrets or raw diagnostics.

The only stdout formats are:
  X5STATE:<known status code>
  X5ROUTE:<JSON object whose kind/value are in the fixed allowlist>
Neither messages from the app nor Frida's exception text are ever forwarded.
"""
import json
import sys
import time

ALLOWED = {
    "ready": {"hooks-installed"},
    "primary": {
        "V1/PPCS candidate",
        "V2/XQP2P candidate",
        "V3/HLP2P candidate",
        "V4/VEEPAI candidate",
        "unreadable",
    },
    "secondary": {"present-17-byte-ID"},
    "call": {
        "client-set-vuid",
        "jni-create",
        "jni-login",
        "jni-connect-126",
        "jni-connect-121",
        "jni-connect-other",
    },
    "transport": {
        "PPCS_ConnectByServer called",
        "HLP2P_ConnectByServer called",
        "XQP2P_ConnectByServer called",
    },
    "status": {"no-usable-export"},
}

_event_counts = {}


def state(code):
    print("X5STATE:" + code, flush=True)


def message_received(message, _data):
    # Never forward arbitrary script message/error content or application data.
    if message.get("type") == "error":
        state("agent-script-error")
        return
    if message.get("type") != "send":
        return
    payload = message.get("payload")
    if not isinstance(payload, dict) or set(payload.keys()) != {"kind", "value"}:
        return
    kind, value = payload["kind"], payload["value"]
    if not isinstance(kind, str) or not isinstance(value, str):
        return
    if value not in ALLOWED.get(kind, ()):
        return
    key = (kind, value)
    if _event_counts.get(key, 0) >= 3:
        return
    _event_counts[key] = _event_counts.get(key, 0) + 1
    print("X5ROUTE:" + json.dumps({"kind": kind, "value": value}, separators=(",", ":")), flush=True)


def main():
    if len(sys.argv) != 4:
        state("bad-arguments")
        return 2
    device_id, pid_text, source_file = sys.argv[1:]
    if device_id != "emulator-5554" or not pid_text.isascii() or not pid_text.isdigit():
        state("bad-arguments")
        return 2
    try:
        import frida
    except Exception:
        state("python-frida-missing")
        return 3

    try:
        device = frida.get_device(device_id, timeout=8)
        state("device-reachable")
    except Exception:
        state("device-unreachable")
        return 4

    try:
        session = device.attach(int(pid_text))
        state("process-attached")
    except Exception:
        state("process-attach-failed")
        return 5

    script = None
    try:
        try:
            with open(source_file, "r", encoding="utf-8") as f:
                source = f.read()
            script = session.create_script(source)
            script.on("message", message_received)
            script.load()
            state("script-loaded")
        except Exception:
            state("script-load-failed")
            return 6
        deadline = time.monotonic() + 24.0
        while time.monotonic() < deadline:
            time.sleep(0.25)
        return 0
    finally:
        try:
            if script is not None:
                script.unload()
        except Exception:
            pass
        try:
            session.detach()
        except Exception:
            pass


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        state("unexpected-driver-error")
        sys.exit(7)
