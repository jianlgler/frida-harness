#!/usr/bin/env python3
"""Pure-logic tests for frida-harness.py.

These cover only what runs without a device: the JS stealth-prelude templating
(a documented past corruption source) and the TARGET_ACT normalization. The
device lifecycle, spawn gating, injection and CLI attach need a rooted Android
device plus the `frida` package and are NOT exercised here.

The harness does `import frida` at the top, so we inject a stub module into
sys.modules before loading it. `frida` is only *used* inside main(), which this
test never calls, so the stub just has to exist.

Run:  python3 test_harness.py      (no device or frida install required)
"""
import importlib.util
import os
import re
import sys
import types

HARNESS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frida-harness.py")


def load(**overrides):
    """Load frida-harness.py fresh with a stubbed `frida`, applying CONFIG
    overrides by rewriting the module source before exec (lets us test the
    TARGET_ACT branches without editing the real file)."""
    stub = types.ModuleType("frida")
    stub.__version__ = "0.0.0-stub"
    stub.get_device_manager = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("stub: no device"))
    sys.modules["frida"] = stub

    src = open(HARNESS, encoding="utf-8").read()
    for key, val in overrides.items():
        src = re.sub(rf"^{key} = .*$", f"{key} = {val!r}", src, count=1, flags=re.M)

    mod = types.ModuleType("harness_under_test")
    mod.__file__ = HARNESS
    # Executed as a module, not __main__, so main() is never invoked.
    exec(compile(src, HARNESS, "exec"), mod.__dict__)
    return mod


_fails = []


def check(name, cond, detail=""):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  -- {detail}" if detail and not cond else ""))
    if not cond:
        _fails.append(name)


def test_templating():
    print("== build_stealth_prelude_js ==")
    m = load()
    port = 0x4F2A  # 20266

    full = m.build_stealth_prelude_js("full", port)
    proc = m.build_stealth_prelude_js("proc_only", port)
    passive = m.build_stealth_prelude_js("passive", port)

    for name, js in (("full", full), ("proc_only", proc), ("passive", passive)):
        leftovers = re.findall(r"__[A-Z0-9_]+__", js)
        check(f"{name}: no leftover __PLACEHOLDER__ tokens", not leftovers, f"found {set(leftovers)}")

    check("full: FULL_MODE substituted to true", "var FULL_MODE  = true;" in full)
    check("proc_only: FULL_MODE substituted to false", "var FULL_MODE  = false;" in proc)
    check("full: port hex = 4F2A", 'var PORT_HEX   = "4F2A";' in full)
    check("full: has native openat hook", "Interceptor.attach(openatPtr" in full)
    check("full: has Java layer", 'Java.use("android.os.Build")' in full)
    check("all modes carry the RPC fallback export",
          "rpc.exports" in full and "rpc.exports" in proc and "rpc.exports" in passive)
    check("passive: stealth template NOT injected",
          "Interceptor.attach" not in passive and "[Stealth Mode: PASSIVE]" in passive)
    check("proc_only: native layer present", "Interceptor.attach(openatPtr" in proc)

    # /proc/net/tcp scrub matches the port as 4-digit hex, so padding matters.
    small = m.build_stealth_prelude_js("full", 0x0A)
    check("small port zero-padded to 4 hex (000A)", 'var PORT_HEX   = "000A";' in small)


def test_target_act_normalization():
    print("== TARGET_ACT normalization ==")
    m0 = load()
    check("TARGET_ACT=None -> FULL_ACT None", m0.FULL_ACT is None)
    check("TARGET_ACT=None -> ADB_COMPONENT None", m0.ADB_COMPONENT is None)

    check('TARGET_ACT="none" treated as unset', load(TARGET_ACT="none").FULL_ACT is None)
    check('TARGET_ACT="  " treated as unset', load(TARGET_ACT="  ").FULL_ACT is None)

    md = load(TARGET_PKG="com.app.example", TARGET_ACT=".MainActivity")
    check(".MainActivity -> com.app.example.MainActivity",
          md.FULL_ACT == "com.app.example.MainActivity", md.FULL_ACT)
    check("ADB_COMPONENT built correctly",
          md.ADB_COMPONENT == "com.app.example/com.app.example.MainActivity", md.ADB_COMPONENT)

    mb = load(TARGET_PKG="com.app.example", TARGET_ACT="MainActivity")
    check("bare MainActivity -> com.app.example.MainActivity",
          mb.FULL_ACT == "com.app.example.MainActivity", mb.FULL_ACT)

    mf = load(TARGET_PKG="com.app.example", TARGET_ACT="com.other.Act")
    check("fully-qualified name used as-is", mf.FULL_ACT == "com.other.Act", mf.FULL_ACT)


if __name__ == "__main__":
    test_templating()
    test_target_act_normalization()
    print()
    print("RESULT:", "ALL PASS" if not _fails else f"{len(_fails)} FAILURE(S): {_fails}")
    sys.exit(1 if _fails else 0)
