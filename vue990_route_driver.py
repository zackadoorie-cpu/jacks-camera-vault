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


def classify_attach_error(exc):
    """Classify Frida exceptions into fixed, non-sensitive diagnostics.

    Exception text may contain PIDs, paths and addresses, so only compare
    against known fragments. Never print or forward the original exception.
    """
    kind = type(exc).__name__
    detail = str(exc).lower()

    if kind == "ProcessNotFoundError" or any(t in detail for t in (
        "no such process", "process not found", "unable to find process",
    )):
        return "attach-process-gone"
    if kind == "PermissionDeniedError" or any(t in detail for t in (
        "permission denied", "operation not permitted", "ptrace_attach",
        "system restrictions", "not permitted to attach",
    )):
        return "attach-permission-denied"
    if kind == "TimedOutError" or any(t in detail for t in (
        "timed out", "timeout was reached", "timed out while",
    )):
        return "attach-timed-out"
    if any(t in detail for t in (
        "process is not using emulation", "nativebridge",
        "unable to inject library", "unable to load agent",
    )):
        return "attach-emulator-incompatible"
    if kind in ("TransportError", "ServerNotRunningError") or any(t in detail for t in (
        "connection terminated", "connection refused", "connection closed",
    )):
        return "attach-transport-lost"
    if kind in ("NotSupportedError", "ProtocolError"):
        return "attach-not-supported"
    return "attach-unknown"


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

    # ADB already resolved the exact app package; only validate that its
    # process has not exited/restarted before injection. No other process is
    # selected as a fallback.
    try:
        processes = device.enumerate_processes()
        if not any(process.pid == int(pid_text) for process in processes):
            state("attach-process-gone")
            return 5
    except Exception:
        state("attach-enumeration-failed")
        return 5

    # The caller explicitly authorized tracing the Vue990 process only.
    # Some LDPlayer Android 14 apps host ARM code in a translated realm.
    # Retry once with Frida's documented emulated realm ONLY when the native
    # attach was explicitly classified as unsupported. No spawn, root changes,
    # package modification, firmware access, or other process is involved.
    try:
        session = device.attach(int(pid_text), realm="native")
        state("attach-realm-native")
    except Exception as exc:
        primary = classify_attach_error(exc)
        if primary not in ("attach-not-supported", "attach-emulator-incompatible"):
            state(primary)
            return 5
        state("attach-native-unsupported")
        try:
            session = device.attach(int(pid_text), realm="emulated")
            state("attach-realm-emulated")
        except Exception as emulated_exc:
            secondary = classify_attach_error(emulated_exc)
            if secondary in ("attach-not-supported", "attach-emulator-incompatible"):
                state("attach-both-realms-unsupported")
            elif secondary == "attach-process-gone":
                state("attach-process-gone")
            elif secondary == "attach-permission-denied":
                state("attach-emulated-permission-denied")
            elif secondary == "attach-timed-out":
                state("attach-emulated-timed-out")
            else:
                state("attach-emulated-failed")
            return 5

    state("process-attached")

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
