# frida17-harness

The Frida 16 `frida-harness.py` (in `../frida16/`), adapted for **Frida
17**. The harness logic — stealth server lifecycle, 3-tier cascading spawn,
spawn gating, interactive frida-cli — is unchanged. The only structural change
is forced by Frida 17 itself.

## Why this is split into a harness + a compiled agent

Frida 17 removed the built-in language bridges from the agent runtime. A script
made with `create_script()` no longer has a global `Java`, so the Java-layer
anti-detection (`Build` / `SystemProperties` / `Settings` / `File.exists` /
`NetworkInterface` / `Debug`) cannot be injected as a raw string any more.

- **Native layer** (`/proc` scrubbing, `openat`, property reads, thread-name
  masking, emulator-path hiding): still plain injected JS, embedded in
  `frida17-harness.py`. Works on 17 with no build step.
- **Java layer**: now `agent/stealth-java.js`, which `import`s
  `frida-java-bridge` and must be bundled with `frida-compile`. The harness
  loads the compiled output and concatenates it in `full` mode.

## Build the Java agent (once, and after editing it)

Requires Node.js + npm.

```bash
cd frida17
npm install
npm run build        # -> agent/stealth-java.compiled.js   (npm run watch to rebuild on save)
```

If `agent/stealth-java.compiled.js` is missing at runtime, the harness prints a
warning and runs **native-only** (identical behavior to unmodified Frida 17).
`proc_only` and `passive` modes never need the agent.

Package versions in `package.json` are caret ranges; if install resolves an
incompatible set, pin to your installed Frida with
`npm install -D frida-compile @types/frida-gum && npm install frida-java-bridge`.

## Run

Same as the original: edit the `CONFIG` block at the top of
`frida17-harness.py` (`TARGET_PKG`, `ORIGINAL_SERVER_PATH` to your on-device
server binary, `STEALTH_MODE`, etc.), drop a `sample_script.js` beside it, then:

```bash
python frida17-harness.py
```

Prerequisites unchanged: a venv with `frida`/`frida-tools` **17.x**, `adb` on
PATH, and a rooted device with a Frida/florida server at `ORIGINAL_SERVER_PATH`.
