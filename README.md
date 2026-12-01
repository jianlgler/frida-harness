# Android Frida Stealth Harness

A harness for instrumenting Android apps with Frida while actively hiding the
instrumentation — and the fact that the device is rooted or emulated — from the
target app's anti-tampering, anti-debug, root-detection and emulator-detection
checks. It launches the target under a (hardened "florida" or stock) Frida
server, injects a coherent cloaking payload plus your own script, and drops you
into an interactive session against an already-cloaked process.

It is built for security research and app analysis on a device you control.

## Requirements

- A **rooted** Android device or emulator (`adb shell su` / `adb root`).
- A Frida/florida **server binary** present on the device.
- `adb` and a Frida install on the host.

## What it does

### Coherent fake device identity

Every spoof draws from one consistent profile — a Google **Pixel 6** (`oriole`,
Android 13, `release-keys`) — so the native layer, the Java layer and the
on-device properties all tell the *same* story. There are no mismatches for a
detector to catch (e.g. a stock fingerprint but an emulator CPU).

### Native (libc) cloaking

Applied by hooking libc from inside the target process:

- **Sanitized `/proc` reads.** `openat` is intercepted so that reads of
  sensitive files are served from an in-memory copy with the incriminating
  lines removed:
  - `/proc/<pid>/maps` and `smaps` — strips mappings mentioning Frida, florida,
    gum-js, linjector and the harness's own markers.
  - `/proc/<pid>/status` — forces `TracerPid: 0`, hiding that a tracer/debugger
    is attached.
  - `/proc/net/tcp` and `tcp6` — removes the Frida server's listening port.
  - `/proc/cpuinfo` — strips emulator signatures (goldfish, ranchu, qemu) and
    rewrites the `Hardware` line.
- **Spoofed system properties.** `__system_property_get` returns safe values for
  the properties detectors probe — `ro.secure=1`, `ro.debuggable=0`,
  `ro.kernel.qemu=0`, the `ro.product.*` / `ro.build.fingerprint` identity, and
  QEMU markers blanked out.
- **Disguised Frida threads.** Frida's worker threads (`gum-js`, `gmain`,
  `gdbus`, pool threads) are renamed to realistic `Binder:<pid>_<n>` names.
- **Hidden emulator device files.** Opens of `/dev/qemu_pipe`,
  `/dev/goldfish_pipe`, the qemud/genyd sockets and similar are made to fail.
- **Direct-syscall watch.** Libraries loaded from `/data/` are scanned for raw
  `svc #0` syscall stubs — a common technique to bypass libc hooks — and any
  hits are reported.

### Java (ART) cloaking

Applied inside the app's runtime:

- **`android.os.Build`** fields (model, manufacturer, brand, fingerprint, …) are
  rewritten to the Pixel 6 identity.
- **`SystemProperties.get`** is spoofed to match.
- **`Settings.Global` / `Settings.Secure`** report `adb_enabled`,
  `development_settings_enabled` and `mock_location` as disabled.
- **`File.exists`** hides root/hooking artifacts — `su`, Magisk, Xposed,
  busybox, KernelSU/APatch, Superuser and the harness's own files.
- **`NetworkInterface.getName`** masks VPN interfaces (`tun0`, `ppp0`, `wg0`) as
  `wlan0`.
- **`Debug.isDebuggerConnected` / `waitingForDebugger`** always return false.

### Stealth modes

Choose how much cloaking to apply:

- **`full`** — the native layer *and* the Java layer (everything above).
- **`proc_only`** — the native `/proc` sanitization only; no property/thread
  spoofing, emulator-file hiding, or Java hooks.
- **`passive`** — no cloaking at all, just a lightweight JS eval bridge for
  quick interactive use.

### Stealthy server management

The harness manages the on-device Frida server so *it* is hard to spot too:

- **Renames** the server binary in place to a random, innocuous name on each run.
- Runs it on a **random high port** instead of the well-known default.
- Disables the device's developer-options flag while attached.
- **Restores everything on exit** — the original binary name, the port forward,
  the developer-options flag — and can relaunch the original server afterward.
- **Self-recovers** a leftover renamed binary from a previous crashed session.

### Launching & multi-process apps

- **Resilient cold start.** A cascading launch tries a native Frida spawn first,
  then an explicit-activity spawn (for apps with no launcher activity, i.e.
  "hidden" apps), then an ADB `am start` / `monkey` launch.
- **Child-process coverage.** Spawn gating automatically catches and cloaks
  child processes the target forks, so multi-process apps are fully covered.
- **Your script, cloaked.** A user-supplied script is injected alongside the
  cloaking payload, so your own instrumentation runs in an already-hidden
  process from the very first instruction.

### Interactive session

After launch, it attaches an interactive Frida CLI to the target (and prints
ready-to-use `frida-ps` / `frida-trace` commands for the randomized port). If
the Frida CLI isn't available, it falls back to a built-in JS eval REPL.

## Configuration

There are no command-line flags — behavior is set through constants at the top
of the harness (target package, optional target activity for hidden apps,
stealth mode, the user script path, the on-device server path, and the spawn
worker count). Edit them, then run the harness.

## Versions

Two variants ship side by side, for the two Frida generations:

- **`frida16/`** — for Frida ≤ 16; the entire cloaking payload is one injected
  script.
- **`frida17/`** — for Frida 17, which no longer bundles the Java bridge into
  injected scripts. The native layer is unchanged; the Java layer is delivered
  as a separately-bundled agent so it still runs. The cloaking behavior and the
  spoofed identity are identical between the two.
