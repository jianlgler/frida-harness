#!/usr/bin/env python3
"""End-to-end smoke test for the Frida 17 stealth payload on a live emulator.

NOT part of the default CI (that one is device-free). This is driven by
.github/workflows/e2e-emulator.yml against a headless, rooted x86_64 Android
emulator with a frida-server already running and port-forwarded to the host.

What it proves:
  * the harness's combined payload (native template + the frida-compile'd
    frida-java-bridge agent + the RPC fallback) injects into a freshly spawned
    app without error,
  * the `evaljs` RPC export responds, and
  * the compiled frida-java-bridge agent LOADS AND RUNS on a real ART VM —
    Frida 17's big unknown — confirmed by its own "hooks installed" send().

What it does NOT prove: that the stealth defeats a real detector (that needs a
purpose-built detector APK), nor the harness's server-rename / spawn-gating
orchestration (this drives injection directly, reusing the real payload builder).

Scope subtlety: `Java` inside the compiled agent is a bundle-local binding, NOT
a global, so evaljs("Java...") would ReferenceError. We therefore confirm the
Java layer via the agent's own send() message, never via eval.

Env:
  FRIDA_HOST    host:port of the forwarded frida-server (default 127.0.0.1:27042)
  SMOKE_TARGET  package to spawn; must be an ART app (default com.android.settings)
"""
import importlib.util
import os
import sys
import time
import threading

HOST = os.environ.get("FRIDA_HOST", "127.0.0.1:27042")
PORT = int(HOST.rsplit(":", 1)[1])
TARGET = os.environ.get("SMOKE_TARGET", "com.android.settings")
HARNESS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frida17-harness.py")

AGENT_OK_MARK = "frida-java-bridge hooks installed"
AGENT_NO_ART_MARK = "Java.available is false"
USER_JS_MARK = "[smoke] user-js slot executed"


def load_harness():
    """Import the real harness module to reuse build_stealth_prelude_js and the
    JAVA_AGENT_COMPILED path. Importing runs no device code (main() is guarded),
    so this is safe; it only registers atexit/signal handlers and reads
    SCRIPT_PATH (which may print a harmless 'not found' warning)."""
    spec = importlib.util.spec_from_file_location("frida17_harness", HARNESS)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    import frida

    mod = load_harness()
    if not os.path.exists(mod.JAVA_AGENT_COMPILED):
        print(f"[FAIL] compiled agent missing: {mod.JAVA_AGENT_COMPILED}")
        print("       build it first: cd frida17 && npm install && npm run build")
        return 1

    # The exact payload the harness would inject in full mode, plus a marker so
    # we can confirm the user-JS slot runs too.
    payload = mod.build_stealth_prelude_js("full", PORT)
    payload += f'\nsend("{USER_JS_MARK}");\n'

    print(f"[*] connecting to frida-server at {HOST}")
    device = frida.get_device_manager().add_remote_device(HOST)

    print(f"[*] spawning {TARGET}")
    pid = device.spawn(TARGET)

    messages = []
    lock = threading.Lock()

    def on_message(message, data):
        print("    [target msg]", message)
        if message.get("type") == "send":
            with lock:
                messages.append(str(message.get("payload")))

    session = device.attach(pid)
    # Plain prelude: native stealth + RPC fallback + the user-JS marker.
    script = session.create_script(payload)
    script.on("message", on_message)
    script.load()
    # Frida 17: the Java agent is a frida-compile bundle and must be loaded as
    # its OWN script (it cannot be concatenated into the plain script above).
    agent_src = open(mod.JAVA_AGENT_COMPILED, encoding="utf-8").read()
    java_script = session.create_script(agent_src)
    java_script.on("message", on_message)
    java_script.load()     # its top-level installs the Java hooks on ART
    device.resume(pid)
    print(f"[*] injected prelude + Java agent into PID {pid}, resumed")

    # The 'hooks installed' send fires at load for a zygote-forked app (ART is
    # already present), but give it a window in case it's deferred past resume.
    deadline = time.time() + 20
    while time.time() < deadline:
        with lock:
            if any(AGENT_OK_MARK in m for m in messages):
                break
        time.sleep(0.5)

    ok = True

    # Assertion 1: the RPC export is alive.
    try:
        r = script.exports_sync.evaljs("1 + 1")
        print(f"[*] evaljs('1 + 1') -> {r!r}")
        assert r == "2", f"expected '2', got {r!r}"
        print("[PASS] evaljs RPC responds")
    except Exception as e:
        ok = False
        print(f"[FAIL] evaljs RPC: {e}")

    # Assertion 2: the compiled frida-java-bridge agent loaded on real ART.
    with lock:
        snap = list(messages)
    if any(AGENT_OK_MARK in m for m in snap):
        print("[PASS] frida-java-bridge agent loaded + installed hooks on real ART")
    else:
        ok = False
        if any(AGENT_NO_ART_MARK in m for m in snap):
            print(f"[FAIL] Java.available was false in {TARGET} — not an ART process?")
            print("       set SMOKE_TARGET to a normal app and retry")
        else:
            print("[FAIL] never saw the agent 'hooks installed' message")

    # Assertion 3: the user-JS slot executed.
    if any(USER_JS_MARK in m for m in snap):
        print("[PASS] user-JS slot executed")
    else:
        ok = False
        print("[FAIL] user-JS slot did not run")

    try:
        session.detach()
    except Exception:
        pass

    print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
