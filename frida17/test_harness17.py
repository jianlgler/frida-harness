#!/usr/bin/env python3
"""Pure-logic tests for frida17-harness.py (the Frida 17 port).

Covers only what runs without a device: the native stealth-prelude templating,
the Frida 17 split (native inline + Java layer concatenated from the compiled
agent), mode gating, and TARGET_ACT normalization. The device lifecycle, spawn
gating, injection and CLI attach need a rooted Android device plus `frida` and
are NOT exercised here.

`frida` is stubbed into sys.modules (it is only used inside main(), never called
here). The compiled-agent path is redirected to a temp file so the test never
reads or clobbers a real agent/stealth-java.compiled.js build.

Run:  python3 test_harness17.py       (no device, frida, or Node required)
"""
import os
import re
import sys
import tempfile
import types

HARNESS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "frida17-harness.py")


def load(**overrides):
    stub = types.ModuleType("frida")
    stub.__version__ = "17.0.0-stub"
    stub.get_device_manager = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("stub: no device"))
    sys.modules["frida"] = stub

    src = open(HARNESS, encoding="utf-8").read()
    for key, val in overrides.items():
        src = re.sub(rf"^{key} = .*$", f"{key} = {val!r}", src, count=1, flags=re.M)

    mod = types.ModuleType("harness17_under_test")
    mod.__file__ = HARNESS
    exec(compile(src, HARNESS, "exec"), mod.__dict__)
    return mod


_fails = []


def check(name, cond, detail=""):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  -- {detail}" if detail and not cond else ""))
    if not cond:
        _fails.append(name)


def test_native_split():
    print("== native/Java split ==")
    m = load()
    tpl = m._NATIVE_STEALTH_JS_TEMPLATE
    check("native template has NO inline Java.use", "Java.use(" not in tpl)
    check("native template keeps the openat hook", "Interceptor.attach(openatPtr" in tpl)
    check("native template keeps the getModule() 16/17 fallback", "Process.getModuleByName" in tpl)


def test_prelude_and_agent_loading():
    print("== build_stealth_prelude_js (plain JS only) ==")
    m = load()
    port = 0x4F2A

    full = m.build_stealth_prelude_js("full", port)
    proc = m.build_stealth_prelude_js("proc_only", port)
    passive = m.build_stealth_prelude_js("passive", port)

    check("full: port hex substituted (4F2A)", 'var PORT_HEX   = "4F2A";' in full)
    check("full: FULL_MODE true", "var FULL_MODE  = true;" in full)
    check("full: no leftover __PLACEHOLDER__ tokens", not re.findall(r"__[A-Z0-9_]+__", full))
    check("full: rpc fallback present", "rpc.exports" in full)
    # The prelude is plain JS; the Java bundle is loaded as a SEPARATE script,
    # never concatenated here (a frida-compile bundle can't be concatenated into
    # a plain script). `Java.use(` only ever appears in the compiled agent.
    check("full: Java bundle NOT concatenated into prelude", "Java.use(" not in full)
    check("proc_only: FULL_MODE false", "var FULL_MODE  = false;" in proc)
    check("passive: only the rpc fallback",
          "Interceptor.attach" not in passive and "[Stealth Mode: PASSIVE]" in passive)

    print("== load_java_agent_bundle ==")
    missing = os.path.join(tempfile.gettempdir(), "definitely-not-built-xyz.js")
    if os.path.exists(missing):
        os.remove(missing)
    m.JAVA_AGENT_COMPILED = missing
    check("missing bundle -> None", m.load_java_agent_bundle() is None)

    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
        fh.write("FAKE_BUNDLE_CONTENT\n")
        agent_path = fh.name
    try:
        m.JAVA_AGENT_COMPILED = agent_path
        loaded = m.load_java_agent_bundle()
        check("present bundle -> contents returned", bool(loaded) and "FAKE_BUNDLE_CONTENT" in loaded)
        # The prelude must still ignore the bundle file even when it exists.
        check("full: prelude still ignores the bundle file",
              "FAKE_BUNDLE_CONTENT" not in m.build_stealth_prelude_js("full", port))
    finally:
        os.remove(agent_path)


def test_target_act_normalization():
    print("== TARGET_ACT normalization ==")
    m0 = load()
    check("TARGET_ACT=None -> FULL_ACT None", m0.FULL_ACT is None)
    check('TARGET_ACT="none" treated as unset', load(TARGET_ACT="none").FULL_ACT is None)

    md = load(TARGET_PKG="com.app.example", TARGET_ACT=".MainActivity")
    check(".MainActivity -> com.app.example.MainActivity",
          md.FULL_ACT == "com.app.example.MainActivity", md.FULL_ACT)
    check("ADB_COMPONENT built correctly",
          md.ADB_COMPONENT == "com.app.example/com.app.example.MainActivity", md.ADB_COMPONENT)

    mf = load(TARGET_PKG="com.app.example", TARGET_ACT="com.other.Act")
    check("fully-qualified activity used as-is", mf.FULL_ACT == "com.other.Act", mf.FULL_ACT)


if __name__ == "__main__":
    test_native_split()
    test_prelude_and_agent_loading()
    test_target_act_normalization()
    print()
    print("RESULT:", "ALL PASS" if not _fails else f"{len(_fails)} FAILURE(S): {_fails}")
    sys.exit(1 if _fails else 0)
