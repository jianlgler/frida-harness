import atexit
import os
import queue
import random
import shutil
import signal
import string
import subprocess
import sys
import threading
import time
import frida

# ---------------------------------CONFIG--------------------------------------
# Set TARGET_ACT to the activity name for hidden apps, or None for normal apps
TARGET_PKG = "com.app.example"
TARGET_ACT = None
SCRIPT_PATH = "sample_script.js"

ORIGINAL_SERVER_PATH = "/data/local/tmp/frida-server-x.x.x-android-arm64"
STEALTH_PREFIX = "fsl_"
RESTART_ORIGINAL_ON_EXIT = True

# "full" | "proc_only" | "passive"
STEALTH_MODE = "full"
LAUNCH_INTERACTIVE_CLI = True

# Number of worker threads that drain the gated-spawn queue.
SPAWN_WORKERS = 4

# Normalize TARGET_ACT: treat None, empty, or the literal strings "None"/"none"
# as "unset" so a quoted sentinel can't be mistaken for a real activity name.
if isinstance(TARGET_ACT, str) and TARGET_ACT.strip().lower() in ("", "none"):
    TARGET_ACT = None

if TARGET_ACT:
    if TARGET_ACT.startswith("."):
        FULL_ACT = f"{TARGET_PKG}{TARGET_ACT}"
    elif "." not in TARGET_ACT:
        FULL_ACT = f"{TARGET_PKG}.{TARGET_ACT}"
    else:
        FULL_ACT = TARGET_ACT
    ADB_COMPONENT = f"{TARGET_PKG}/{FULL_ACT}"
else:
    FULL_ACT = None
    ADB_COMPONENT = None
# -----------------------------------------------------------------------------

# ----------------------In-Process stealth prelude-----------------------------

# The JS is a plain template with __PLACEHOLDER__ tokens filled in from Python.
# This avoids f-string brace-doubling, which was a latent source of corruption.
_STEALTH_JS_TEMPLATE = r"""
(function() {
    var PORT_HEX   = "__PORT_HEX__";
    var FULL_MODE  = __FULL_MODE__;

    // ---- version-safe export resolution (Frida 16 and 17) ------------------
    function globalExport(name) {
        try {
            if (Module.findGlobalExportByName) {
                var g = Module.findGlobalExportByName(name);
                if (g) return g;
            }
        } catch (e) {}
        // Frida 16 fallback; on 17 the static form throws, which we swallow.
        try { return Module.findExportByName(null, name); } catch (e) {}
        return null;
    }
    function resolveExport(libc, name) {
        var p = libc ? libc.findExportByName(name) : null;
        return p ? p : globalExport(name);
    }

    // ---- coherent fake device identity (used by every spoof below) ---------
    var DEVICE = {
        model:        "Pixel 6",
        manufacturer: "Google",
        brand:        "google",
        device:       "oriole",
        product:      "oriole",
        board:        "oriole",
        hardware:     "oriole",
        type:         "user",
        tags:         "release-keys",
        fingerprint:  "google/oriole/oriole:13/TQ3A.230805.001.S1/10750268:user/release-keys"
    };

    // Native property map. Keys not present here are passed through untouched,
    // so we never return an empty/wrong value for a property the framework needs.
    var PROP_MAP = {
        "ro.kernel.qemu":          "0",
        "ro.boot.qemu":            "0",
        "ro.secure":               "1",
        "ro.debuggable":           "0",
        "ro.hardware":             DEVICE.hardware,
        "ro.boot.hardware":        DEVICE.hardware,
        "ro.product.model":        DEVICE.model,
        "ro.product.manufacturer": DEVICE.manufacturer,
        "ro.product.brand":        DEVICE.brand,
        "ro.product.device":       DEVICE.device,
        "ro.product.name":         DEVICE.product,
        "ro.product.board":        DEVICE.board,
        "ro.build.fingerprint":    DEVICE.fingerprint,
        "ro.build.tags":           DEVICE.tags,
        "ro.build.type":           DEVICE.type,
        "qemu.hw.mainkeys":        "",
        "qemu.sf.lcd_density":     "",
        "init.svc.qemud":          "",
        "init.svc.qemu-props":     ""
    };

    var EMU_DEVICE_PATHS = [
        "/dev/qemu_pipe", "/dev/goldfish_pipe", "/dev/qemu_trace",
        "/dev/socket/qemud", "/dev/socket/genyd", "/dev/socket/baseband_genyd",
        "/sys/qemu_trace"
    ];

    // ---- native layer ------------------------------------------------------
    try {
        var libc = Process.findModuleByName("libc.so");
        if (libc) {
            var openatPtr  = libc.findExportByName("openat") || libc.findExportByName("__openat");
            var readPtr    = libc.findExportByName("read");
            var closePtr   = libc.findExportByName("close");
            var writePtr   = libc.findExportByName("write");
            var lseekPtr   = libc.findExportByName("lseek");
            var syscallPtr = libc.findExportByName("syscall");

            var sys_openat  = openatPtr  ? new NativeFunction(openatPtr,  'int',     ['int', 'pointer', 'int', 'int']) : null;
            var sys_read    = readPtr    ? new NativeFunction(readPtr,    'ssize_t', ['int', 'pointer', 'size_t'])      : null;
            var sys_write   = writePtr   ? new NativeFunction(writePtr,   'ssize_t', ['int', 'pointer', 'size_t'])      : null;
            var sys_lseek   = lseekPtr   ? new NativeFunction(lseekPtr,   'int64',   ['int', 'int64', 'int'])           : null;
            var sys_close   = closePtr   ? new NativeFunction(closePtr,   'int',     ['int'])                           : null;
            var sys_syscall = syscallPtr ? new NativeFunction(syscallPtr, 'int',     ['long', 'pointer', 'uint'])       : null;

            // UTF-8 byte length without strlen() -> no truncation on embedded NUL.
            function utf8ByteLength(str) {
                var n = 0;
                for (var i = 0; i < str.length; i++) {
                    var c = str.charCodeAt(i);
                    if (c < 0x80) n += 1;
                    else if (c < 0x800) n += 2;
                    else if (c >= 0xD800 && c <= 0xDBFF) { n += 4; i++; }
                    else n += 3;
                }
                return n;
            }

            // memfd_create syscall number is architecture-specific.
            function memfdSyscallNr() {
                switch (Process.arch) {
                    case 'arm64': return 279;
                    case 'arm':   return 385;
                    case 'x64':   return 319;
                    case 'ia32':  return 356;
                    default:      return -1;
                }
            }
            var MEMFD_NR = memfdSyscallNr();

            function readRealFile(path) {
                if (!sys_openat || !sys_read || !sys_close) return null;
                var pathBuf = Memory.allocUtf8String(path);
                var fd = sys_openat(-100, pathBuf, 0, 0); // AT_FDCWD
                if (fd < 0) return null;
                var chunks = [];
                var buf = Memory.alloc(8192);
                var n;
                while ((n = sys_read(fd, buf, 8192)) > 0) {
                    var s = buf.readUtf8String(n);
                    if (s) chunks.push(s);
                }
                sys_close(fd);
                return chunks.join("");
            }

            function createSanitizedMemFd(content) {
                if (!sys_syscall || !sys_write || !sys_lseek || MEMFD_NR < 0) return -1;
                var nameBuf = Memory.allocUtf8String("anon_inode");
                var memfd = sys_syscall(MEMFD_NR, nameBuf, 0);
                if (memfd < 0) return -1;
                var dataBuf = Memory.allocUtf8String(content);
                var byteLen = utf8ByteLength(content);
                if (byteLen > 0) sys_write(memfd, dataBuf, byteLen);
                sys_lseek(memfd, 0, 0); // SEEK_SET
                return memfd;
            }

            function sanitizeProcContent(path, raw) {
                if (!raw) return "";
                var lines = raw.split("\n");
                var clean = [];
                for (var i = 0; i < lines.length; i++) {
                    var line = lines[i];

                    if (path.indexOf("maps") !== -1 || path.indexOf("smaps") !== -1) {
                        var lower = line.toLowerCase();
                        if (lower.indexOf("frida")     !== -1 || lower.indexOf("florida")   !== -1 ||
                            lower.indexOf("khalo_")    !== -1 || lower.indexOf("gum-js")    !== -1 ||
                            lower.indexOf("linjector") !== -1 || lower.indexOf("fsl_")      !== -1) {
                            continue;
                        }
                    } else if (path.indexOf("status") !== -1) {
                        if (line.indexOf("TracerPid:") === 0) {
                            line = "TracerPid:\t0";
                        }
                    } else if (path.indexOf("tcp") !== -1) {
                        // Parse the local_address column (index 1) rather than
                        // substring-matching the whole line.
                        var t = line.trim();
                        if (t.indexOf("sl") === 0) { clean.push(line); continue; } // header
                        var parts = t.split(/\s+/);
                        if (parts.length > 1 &&
                            parts[1].toUpperCase().indexOf(":" + PORT_HEX) !== -1) {
                            continue;
                        }
                    } else if (path.indexOf("cpuinfo") !== -1) {
                        var cl = line.toLowerCase();
                        if (cl.indexOf("goldfish") !== -1 || cl.indexOf("ranchu") !== -1 ||
                            cl.indexOf("qemu") !== -1) {
                            continue;
                        }
                        if (line.indexOf("Hardware") === 0) {
                            line = "Hardware\t: " + DEVICE.hardware;
                        }
                    }
                    clean.push(line);
                }
                return clean.join("\n");
            }

            function isSensitiveProc(p) {
                if (p === "/proc/self/maps" || p === "/proc/self/smaps" ||
                    p === "/proc/self/status" || p === "/proc/net/tcp" ||
                    p === "/proc/net/tcp6" || p === "/proc/cpuinfo") return true;
                if (p.indexOf("/proc/") === 0 &&
                    (p.endsWith("/maps") || p.endsWith("/smaps") || p.endsWith("/status"))) return true;
                return false;
            }

            if (openatPtr) {
                Interceptor.attach(openatPtr, {
                    onEnter: function(args) {
                        this.redirectFd = -1;
                        this.forceFail = false;
                        if (args[1].isNull()) return;
                        var p = args[1].readUtf8String();
                        if (!p) return;

                        if (isSensitiveProc(p)) {
                            var raw = readRealFile(p);
                            if (raw !== null) {
                                var scrubbed = sanitizeProcContent(p, raw);
                                this.redirectFd = createSanitizedMemFd(scrubbed);
                            }
                            return;
                        }
                        if (FULL_MODE && EMU_DEVICE_PATHS.indexOf(p) !== -1) {
                            this.forceFail = true;
                        }
                    },
                    onLeave: function(retval) {
                        if (this.redirectFd >= 0) {
                            if (retval.toInt32() >= 0 && sys_close) sys_close(retval.toInt32());
                            retval.replace(this.redirectFd);
                        } else if (this.forceFail) {
                            if (retval.toInt32() >= 0 && sys_close) sys_close(retval.toInt32());
                            retval.replace(ptr(-1)); // ENOENT-style failure
                        }
                    }
                });
            }

            if (FULL_MODE) {
                // Native property reads (covers checks that bypass android.os.Build).
                var spGetPtr = resolveExport(libc, "__system_property_get");
                if (spGetPtr) {
                    Interceptor.attach(spGetPtr, {
                        onEnter: function(args) {
                            this.spName = args[0].isNull() ? null : args[0].readUtf8String();
                            this.spValue = args[1];
                        },
                        onLeave: function(retval) {
                            if (this.spName && PROP_MAP.hasOwnProperty(this.spName) &&
                                !this.spValue.isNull()) {
                                var v = PROP_MAP[this.spName];
                                if (v.length > 91) v = v.substring(0, 91); // PROP_VALUE_MAX - 1
                                this.spValue.writeUtf8String(v);
                                retval.replace(v.length);
                            }
                        }
                    });
                }

                var pthread_setname_np = libc.findExportByName("pthread_setname_np");
                if (pthread_setname_np) {
                    var _nameCtr = 0;
                    Interceptor.attach(pthread_setname_np, {
                        onEnter: function(args) {
                            if (args[1].isNull()) return;
                            var name = args[1].readUtf8String();
                            if (name && (name.indexOf("gum-js") !== -1 || name.indexOf("gmain")   !== -1 ||
                                         name.indexOf("gdbus")  !== -1 || name.indexOf("frida")   !== -1 ||
                                         name.indexOf("florida")!== -1 || name.indexOf("pool-")   !== -1)) {
                                // Distinct, realistic binder-style name.
                                args[1].writeUtf8String("Binder:" + Process.id + "_" + (++_nameCtr));
                            }
                        }
                    });
                }

                var dlopenExt = globalExport("android_dlopen_ext");
                if (dlopenExt) {
                    Interceptor.attach(dlopenExt, {
                        onEnter: function(args) {
                            this.libPath = args[0].isNull() ? "" : args[0].readUtf8String();
                        },
                        onLeave: function(retval) {
                            if (this.libPath && this.libPath.indexOf("/data/") !== -1) {
                                var modName = this.libPath.split("/").pop();
                                var mod = Process.findModuleByName(modName);
                                if (mod) {
                                    try {
                                        var matches = Memory.scanSync(mod.base, mod.size, "01 00 00 d4");
                                        if (matches.length > 0) {
                                            send("[Stealth] Detected " + matches.length +
                                                 " raw 'svc #0' syscall(s) in " + modName);
                                        }
                                    } catch (e) {}
                                }
                            }
                        }
                    });
                }
            }
        }
    } catch (e) {
        try { send("[Stealth] native init error: " + e); } catch (ee) {}
    }

    // ---- Java layer --------------------------------------------------------
    if (FULL_MODE) {
        if (typeof Java === "undefined" || !Java.available) {
            // Frida 17 does not auto-bundle the Java bridge in create_script().
            try {
                send("[Stealth][WARN] Java bridge unavailable: Java-layer anti-detection " +
                     "(Build/Settings/File/SystemProperties) is DISABLED. Native layer still active. " +
                     "Use a frida-compile agent importing frida-java-bridge, or pin Frida 16.x.");
            } catch (e) {}
        } else {
            Java.perform(function() {
                var DEVICE = {
                    model: "Pixel 6", manufacturer: "Google", brand: "google",
                    device: "oriole", product: "oriole", board: "oriole",
                    hardware: "oriole", type: "user", tags: "release-keys",
                    fingerprint: "google/oriole/oriole:13/TQ3A.230805.001.S1/10750268:user/release-keys"
                };
                var PROP_MAP_JS = {
                    "ro.kernel.qemu": "0", "ro.boot.qemu": "0",
                    "ro.secure": "1", "ro.debuggable": "0",
                    "ro.hardware": DEVICE.hardware, "ro.boot.hardware": DEVICE.hardware,
                    "ro.product.model": DEVICE.model, "ro.product.manufacturer": DEVICE.manufacturer,
                    "ro.product.brand": DEVICE.brand, "ro.product.device": DEVICE.device,
                    "ro.product.name": DEVICE.product, "ro.product.board": DEVICE.board,
                    "ro.build.fingerprint": DEVICE.fingerprint, "ro.build.tags": DEVICE.tags,
                    "ro.build.type": DEVICE.type, "qemu.hw.mainkeys": "", "qemu.sf.lcd_density": ""
                };

                try {
                    var Debug = Java.use("android.os.Debug");
                    Debug.isDebuggerConnected.implementation = function() { return false; };
                    Debug.waitingForDebugger.implementation = function() { return false; };
                } catch (e) {}

                try {
                    var SP = Java.use("android.os.SystemProperties");
                    SP.get.overload("java.lang.String").implementation = function(k) {
                        if (PROP_MAP_JS.hasOwnProperty(k)) return PROP_MAP_JS[k];
                        return this.get(k);
                    };
                    SP.get.overload("java.lang.String", "java.lang.String").implementation = function(k, d) {
                        if (PROP_MAP_JS.hasOwnProperty(k)) return PROP_MAP_JS[k];
                        return this.get(k, d);
                    };
                } catch (e) {}

                try {
                    var blockedSettings = ["adb_enabled", "development_settings_enabled", "mock_location"];
                    ["android.provider.Settings$Global", "android.provider.Settings$Secure"].forEach(function(clsName) {
                        try {
                            var SettingsCls = Java.use(clsName);
                            SettingsCls.getInt.overload("android.content.ContentResolver", "java.lang.String", "int").implementation = function(cr, name, def) {
                                if (blockedSettings.indexOf(name) !== -1) return 0;
                                return this.getInt(cr, name, def);
                            };
                            SettingsCls.getInt.overload("android.content.ContentResolver", "java.lang.String").implementation = function(cr, name) {
                                if (blockedSettings.indexOf(name) !== -1) return 0;
                                return this.getInt(cr, name);
                            };
                            SettingsCls.getString.overload("android.content.ContentResolver", "java.lang.String").implementation = function(cr, name) {
                                if (blockedSettings.indexOf(name) !== -1) return "0";
                                return this.getString(cr, name);
                            };
                        } catch (e) {}
                    });
                } catch (e) {}

                try {
                    var File = Java.use("java.io.File");
                    var badSubstrings = ["magisk", "frida", "florida", "fsl_", "xposed",
                                         "busybox", "Superuser.apk", "ksud", "apatch"];
                    File.exists.implementation = function() {
                        var path = this.getAbsolutePath();
                        if (path) {
                            if (path.endsWith("/su") || path.endsWith("/daemonsu") || path.indexOf("/su/") !== -1) {
                                return false;
                            }
                            for (var i = 0; i < badSubstrings.length; i++) {
                                if (path.indexOf(badSubstrings[i]) !== -1) return false;
                            }
                        }
                        return this.exists();
                    };
                } catch (e) {}

                try {
                    var Build = Java.use("android.os.Build");
                    Build.MODEL.value        = DEVICE.model;
                    Build.MANUFACTURER.value = DEVICE.manufacturer;
                    Build.BRAND.value        = DEVICE.brand;
                    Build.DEVICE.value       = DEVICE.device;
                    Build.PRODUCT.value      = DEVICE.product;
                    Build.BOARD.value        = DEVICE.board;
                    Build.HARDWARE.value     = DEVICE.hardware;
                    Build.TYPE.value         = DEVICE.type;
                    Build.TAGS.value         = DEVICE.tags;
                    Build.FINGERPRINT.value  = DEVICE.fingerprint;
                } catch (e) {}

                try {
                    var NetworkInterface = Java.use("java.net.NetworkInterface");
                    NetworkInterface.getName.implementation = function() {
                        var name = this.getName();
                        if (name === "tun0" || name === "ppp0" || name === "wg0") return "wlan0";
                        return name;
                    };
                } catch (e) {}
            });
        }
    }
})();
"""

_RPC_FALLBACK_JS = r"""
rpc.exports = {
    evaljs: function(code) {
        try { return String(eval(code)); } catch (e) { return "Error: " + e.stack; }
    }
};
"""


def build_stealth_prelude_js(mode: str, port: int) -> str:
    if mode == "passive":
        return "// [Stealth Mode: PASSIVE]\n" + _RPC_FALLBACK_JS

    port_hex = f"{port:04X}"
    enable_full = "true" if mode == "full" else "false"
    js = (
        _STEALTH_JS_TEMPLATE
        .replace("__PORT_HEX__", port_hex)
        .replace("__FULL_MODE__", enable_full)
    )
    return js + "\n" + _RPC_FALLBACK_JS
# -----------------------------------------------------------------------------

# ------------------ GLOBAL STATE & THREAD-SAFE ROOT RUNNER--------------------

keep_alive = []
keep_alive_lock = threading.Lock()
instrumented_pids = set()
pid_lock = threading.Lock()
main_pid_event = threading.Event()
main_target_pid = None

server_state = {
    "restored": False,
    "bin_name": None,
    "bin_path": None,
    "port": None,
    "orig_dev_opts": None,
}

try:
    with open(SCRIPT_PATH, "r", encoding="utf-8") as f:
        USER_JS = f.read()
except FileNotFoundError:
    print(f"[!] Warning: {SCRIPT_PATH} not found. Running with stealth prelude only.")
    USER_JS = ""


def adb_root_cmd(cmd: str, timeout: float = 8.0) -> str:
    try:
        res = subprocess.run(
            ["adb", "shell", "su"],
            input=f"{cmd}\nexit\n",
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return res.stdout.strip()
    except subprocess.TimeoutExpired:
        return ""
    except FileNotFoundError:
        print("[!] ERROR: 'adb' not found in PATH.")
        sys.exit(1)


def kill_all_existing_servers():
    ps_out = adb_root_cmd(f"ps -A | grep -E 'florida|frida|{STEALTH_PREFIX}' | grep -v grep")
    if not ps_out:
        print("[*] No running florida-server process detected.")
        return

    pids = []
    print("[*] Detected already-running server process(es):")
    for line in ps_out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            pids.append(parts[1])
            print(f"    -> Killing PID {parts[1]}: {line.strip()}")

    if pids:
        adb_root_cmd(f"kill -9 {' '.join(pids)}")
        time.sleep(0.5)


def locate_existing_server_binary() -> str:
    check_orig = adb_root_cmd(f"ls {ORIGINAL_SERVER_PATH} 2>/dev/null")
    if check_orig == ORIGINAL_SERVER_PATH:
        adb_root_cmd(f"rm -f /data/local/tmp/{STEALTH_PREFIX}*")
        return ORIGINAL_SERVER_PATH

    fallback = adb_root_cmd(f"ls /data/local/tmp/{STEALTH_PREFIX}* 2>/dev/null | head -n 1")
    if fallback:
        print(f"[!] Recovered leftover renamed binary from a previous session: {fallback}")
        return fallback

    print(f"[!] ERROR: Could not find {ORIGINAL_SERVER_PATH} or any /data/local/tmp/{STEALTH_PREFIX}* on device!")
    sys.exit(1)


def start_stealth_environment():
    kill_all_existing_servers()
    current_bin_path = locate_existing_server_binary()

    rand_suffix = "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
    rand_bin_name = f"{STEALTH_PREFIX}{rand_suffix}"
    rand_bin_path = f"/data/local/tmp/{rand_bin_name}"
    rand_port = random.randint(35000, 59999)

    adb_root_cmd(f"mv {current_bin_path} {rand_bin_path} && chmod 755 {rand_bin_path}")
    server_state.update({
        "bin_name": rand_bin_name,
        "bin_path": rand_bin_path,
        "port": rand_port,
    })

    print("[+] Renamed server binary in-place:")
    print(f"    -> OLD NAME : {current_bin_path}")
    print(f"    -> NEW NAME : {rand_bin_path}")
    print(f"    -> NEW PORT : 127.0.0.1:{rand_port} (Hex: {rand_port:04X})")
    print(f"    -> PROFILE  : {STEALTH_MODE.upper()}")

    orig_dev = adb_root_cmd("settings get global development_settings_enabled")
    server_state["orig_dev_opts"] = orig_dev if orig_dev in ("0", "1") else "1"
    adb_root_cmd("settings put global development_settings_enabled 0")

    adb_root_cmd(
        f"cd /data/local/tmp && nohup {rand_bin_path} -l 127.0.0.1:{rand_port} -D "
        f">/data/local/tmp/.fsl.log 2>&1 </dev/null &"
    )

    server_pid = None
    for _ in range(10):
        time.sleep(0.3)
        check_ps = adb_root_cmd(f"ps -A | grep {rand_bin_name} | grep -v grep")
        if check_ps:
            parts = check_ps.splitlines()[0].split()
            server_pid = parts[1] if len(parts) >= 2 else "unknown"
            break

    if not server_pid:
        err_log = adb_root_cmd("cat /data/local/tmp/.fsl.log 2>/dev/null")
        print(f"[!] ERROR: {rand_bin_path} failed to stay running! Log output: {err_log}")
        sys.exit(1)

    print(f"[+] Verified {rand_bin_name} is running (PID: {server_pid})")
    subprocess.run(["adb", "forward", f"tcp:{rand_port}", f"tcp:{rand_port}"], check=True)
    print(f"[+] ADB port forward active: localhost:{rand_port} -> device:{rand_port}")


def restore_original_environment(*_args):
    if server_state["restored"] or not server_state["bin_path"]:
        return
    server_state["restored"] = True

    rand_bin_path = server_state["bin_path"]
    rand_port = server_state["port"]

    print("\n[*] Restoring original device & server state...")
    kill_all_existing_servers()
    subprocess.run(
        ["adb", "forward", "--remove", f"tcp:{rand_port}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )

    if server_state["orig_dev_opts"]:
        adb_root_cmd(f"settings put global development_settings_enabled {server_state['orig_dev_opts']}")

    adb_root_cmd(f"mv {rand_bin_path} {ORIGINAL_SERVER_PATH} && rm -f /data/local/tmp/.fsl.log")
    print("[+] Restored server binary name:")
    print(f"    -> OLD (STEALTH) NAME : {rand_bin_path}")
    print(f"    -> RESTORED NAME      : {ORIGINAL_SERVER_PATH}")

    if RESTART_ORIGINAL_ON_EXIT:
        print(f"[*] Relaunching {ORIGINAL_SERVER_PATH} in background on default port...")
        adb_root_cmd(f"cd /data/local/tmp && nohup {ORIGINAL_SERVER_PATH} -D >/dev/null 2>&1 </dev/null &")


atexit.register(restore_original_environment)
for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
    signal.signal(sig, lambda signum, frame: sys.exit(0))
# -----------------------------------------------------------------------------

# --------THREAD-SAFE INSTRUMENTATION & INTERACTIVE FRIDA-CLI LAUNCHER---------
def on_message(pid, proc_name):
    def _handler(message, data):
        if message["type"] == "send":
            print(f"\n[{proc_name}:{pid}] {message['payload']}")
        elif message["type"] == "error":
            print(f"\n[{proc_name}:{pid} ERROR] {message.get('stack', message)}")
    return _handler


def instrument_process(device, pid, proc_name, combined_js):
    global main_target_pid
    with pid_lock:
        if pid in instrumented_pids:
            return
        instrumented_pids.add(pid)

    try:
        session = device.attach(pid)
        script = session.create_script(combined_js)
        script.on("message", on_message(pid, proc_name))
        script.load()
        with keep_alive_lock:
            keep_alive.append((session, script))
        print(f"[+] Injected [{STEALTH_MODE.upper()}] + {SCRIPT_PATH} into {proc_name} (PID: {pid})")

        with pid_lock:
            if proc_name == TARGET_PKG or main_target_pid is None:
                main_target_pid = pid
                main_pid_event.set()
    except Exception as e:
        # Roll back so a later legitimate spawn with the same pid can retry.
        with pid_lock:
            instrumented_pids.discard(pid)
        print(f"[!] Failed to instrument {proc_name} (PID: {pid}): {e}")


def handle_gated_spawn(device, spawn, combined_js):
    try:
        if spawn.identifier and spawn.identifier.startswith(TARGET_PKG):
            print(f"[*] Gate caught process: {spawn.identifier} (PID: {spawn.pid})")
            instrument_process(device, spawn.pid, spawn.identifier, combined_js)
    finally:
        try:
            device.resume(spawn.pid)
        except Exception:
            pass


def launch_frida_cli(rand_port: int, target_pid: int):
    venv_frida = os.path.join(os.path.dirname(sys.executable), "frida")
    frida_bin = venv_frida if os.path.exists(venv_frida) else shutil.which("frida")

    print("\n" + "=" * 78)
    print(f"[*] Attaching interactive frida-cli to {TARGET_PKG} (PID: {target_pid}) on 127.0.0.1:{rand_port}")
    print(f"[*] Tip: From any other terminal, you can also run:")
    print(f"    frida-ps -H 127.0.0.1:{rand_port}")
    print(f"    frida-trace -H 127.0.0.1:{rand_port} -p {target_pid} -i 'open*'")
    print("[*] Type 'exit' or press Ctrl+D to quit frida-cli and restore florida-server.")
    print("=" * 78 + "\n")

    if frida_bin:
        orig_sigint = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            subprocess.run([frida_bin, "-H", f"127.0.0.1:{rand_port}", "-p", str(target_pid)], check=False)
        finally:
            signal.signal(signal.SIGINT, orig_sigint)
    else:
        print("[!] 'frida' CLI binary not found in PATH; using built-in RPC JS REPL (type 'exit' to quit):")
        with keep_alive_lock:
            primary_script = keep_alive[0][1] if keep_alive else None
        if primary_script is None:
            print("[!] No script was injected; cannot start the RPC REPL.")
            return
        while True:
            try:
                cmd = input(f"[fsl::{TARGET_PKG} (PID {target_pid})]-> ").strip()
                if cmd in ("exit", "quit", ".exit"):
                    break
                if cmd:
                    print(primary_script.exports_sync.evaljs(cmd))
            except EOFError:
                break
            except KeyboardInterrupt:
                print()
# -----------------------------------------------------------------------------

# ----------------MAIN EXECUTION WITH 3-TIER CASCADING SPAWN-------------------
def main():
    start_stealth_environment()
    rand_port = server_state["port"]
    combined_js = build_stealth_prelude_js(STEALTH_MODE, rand_port) + "\n" + USER_JS

    device = None
    spawn_queue = queue.Queue()
    workers = []
    stop_sentinel = object()

    def spawn_worker():
        while True:
            item = spawn_queue.get()
            try:
                if item is stop_sentinel:
                    return
                handle_gated_spawn(device, item, combined_js)
            finally:
                spawn_queue.task_done()

    try:
        device = frida.get_device_manager().add_remote_device(f"127.0.0.1:{rand_port}")

        for _ in range(max(1, SPAWN_WORKERS)):
            t = threading.Thread(target=spawn_worker, daemon=True)
            t.start()
            workers.append(t)

        def on_spawn_added(spawn):
            # Bounded hand-off to the worker pool instead of 1 thread per spawn.
            spawn_queue.put(spawn)

        device.on("spawn-added", on_spawn_added)

        print(f"[*] Force-stopping {TARGET_PKG} for a clean cold start...")
        subprocess.run(["adb", "shell", "am", "force-stop", TARGET_PKG], check=False)

        # Tier 1: Standard Native Spawn (normal apps with CATEGORY_LAUNCHER)
        try:
            print(f"[*] Tier 1: Attempting standard native Frida spawn for {TARGET_PKG}...")
            pid = device.spawn(TARGET_PKG)
            instrument_process(device, pid, TARGET_PKG, combined_js)
            device.enable_spawn_gating()
            device.resume(pid)

        except Exception as e1:
            # Tier 2: Explicit Activity Spawn
            if FULL_ACT:
                print(f"[!] Standard spawn failed ({e1}).")
                print(f"[*] Tier 2: Attempting explicit activity spawn: {TARGET_PKG} -> {FULL_ACT}")
                try:
                    pid = device.spawn(TARGET_PKG, activity=FULL_ACT)
                    instrument_process(device, pid, TARGET_PKG, combined_js)
                    device.enable_spawn_gating()
                    device.resume(pid)
                except Exception as e2:
                    # Tier 3A: ADB Explicit Component Start
                    print(f"[!] Explicit spawn rejected ({e2}).")
                    print(f"[*] Tier 3: Enabling spawn gating & launching {ADB_COMPONENT} via ADB...")
                    device.enable_spawn_gating()
                    subprocess.run(["adb", "shell", "am", "start", "-n", ADB_COMPONENT], check=False)
            else:
                # Tier 3B: ADB Monkey Launcher
                print(f"[!] Standard spawn failed ({e1}) and TARGET_ACT is None.")
                print(f"[*] Tier 3: Enabling spawn gating & launching {TARGET_PKG} via ADB monkey...")
                device.enable_spawn_gating()
                subprocess.run(
                    ["adb", "shell", "monkey", "-p", TARGET_PKG, "-c", "android.intent.category.LAUNCHER", "1"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )

        if LAUNCH_INTERACTIVE_CLI:
            print("[*] Waiting for target process to initialize before attaching frida-cli...")
            if main_pid_event.wait(timeout=10.0) and main_target_pid is not None:
                launch_frida_cli(rand_port, main_target_pid)
            else:
                print("[!] Timed out waiting for target PID; staying in log listener mode (Ctrl+C to stop)...")
                sys.stdin.read()
        else:
            print("[*] Listening for unpacked DEX files (Press Ctrl+C to stop)...")
            sys.stdin.read()

    except KeyboardInterrupt:
        pass
    finally:
        if device is not None:
            try:
                device.disable_spawn_gating()
                for pending in device.enumerate_pending_spawn():
                    device.resume(pending.pid)
            except Exception:
                pass

        # Stop worker threads.
        for _ in workers:
            spawn_queue.put(stop_sentinel)

        with keep_alive_lock:
            sessions = list(keep_alive)
        for session, _ in sessions:
            try:
                session.detach()
            except Exception:
                pass

        restore_original_environment()


if __name__ == "__main__":
    main()
