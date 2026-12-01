/*
 * Frida 17 Java-layer anti-detection agent.
 *
 * On Frida 17 the language bridges are no longer bundled into create_script()
 * runtimes, so `Java` is undefined in a plain injected script. This module
 * imports the bridge explicitly and is bundled with frida-compile:
 *
 *     npm install && npm run build   # -> stealth-java.compiled.js
 *
 * The Python harness concatenates the compiled output into the injected source
 * in "full" mode. The logic below is a straight port of the Java block that
 * used to live inline in the Frida 16 harness; the device identity is kept
 * consistent with the native layer's PROP_MAP.
 */
import Java from "frida-java-bridge";

const DEVICE = {
    model: "Pixel 6", manufacturer: "Google", brand: "google",
    device: "oriole", product: "oriole", board: "oriole",
    hardware: "oriole", type: "user", tags: "release-keys",
    fingerprint: "google/oriole/oriole:13/TQ3A.230805.001.S1/10750268:user/release-keys"
};

const PROP_MAP_JS = {
    "ro.kernel.qemu": "0", "ro.boot.qemu": "0",
    "ro.secure": "1", "ro.debuggable": "0",
    "ro.hardware": DEVICE.hardware, "ro.boot.hardware": DEVICE.hardware,
    "ro.product.model": DEVICE.model, "ro.product.manufacturer": DEVICE.manufacturer,
    "ro.product.brand": DEVICE.brand, "ro.product.device": DEVICE.device,
    "ro.product.name": DEVICE.product, "ro.product.board": DEVICE.board,
    "ro.build.fingerprint": DEVICE.fingerprint, "ro.build.tags": DEVICE.tags,
    "ro.build.type": DEVICE.type, "qemu.hw.mainkeys": "", "qemu.sf.lcd_density": ""
};

function installJavaHooks() {
    Java.perform(function () {
        try {
            const Debug = Java.use("android.os.Debug");
            Debug.isDebuggerConnected.implementation = function () { return false; };
            Debug.waitingForDebugger.implementation = function () { return false; };
        } catch (e) {}

        try {
            const SP = Java.use("android.os.SystemProperties");
            SP.get.overload("java.lang.String").implementation = function (k) {
                if (PROP_MAP_JS.hasOwnProperty(k)) return PROP_MAP_JS[k];
                return this.get(k);
            };
            SP.get.overload("java.lang.String", "java.lang.String").implementation = function (k, d) {
                if (PROP_MAP_JS.hasOwnProperty(k)) return PROP_MAP_JS[k];
                return this.get(k, d);
            };
        } catch (e) {}

        try {
            const blockedSettings = ["adb_enabled", "development_settings_enabled", "mock_location"];
            ["android.provider.Settings$Global", "android.provider.Settings$Secure"].forEach(function (clsName) {
                try {
                    const SettingsCls = Java.use(clsName);
                    SettingsCls.getInt.overload("android.content.ContentResolver", "java.lang.String", "int").implementation = function (cr, name, def) {
                        if (blockedSettings.indexOf(name) !== -1) return 0;
                        return this.getInt(cr, name, def);
                    };
                    SettingsCls.getInt.overload("android.content.ContentResolver", "java.lang.String").implementation = function (cr, name) {
                        if (blockedSettings.indexOf(name) !== -1) return 0;
                        return this.getInt(cr, name);
                    };
                    SettingsCls.getString.overload("android.content.ContentResolver", "java.lang.String").implementation = function (cr, name) {
                        if (blockedSettings.indexOf(name) !== -1) return "0";
                        return this.getString(cr, name);
                    };
                } catch (e) {}
            });
        } catch (e) {}

        try {
            const File = Java.use("java.io.File");
            const badSubstrings = ["magisk", "frida", "florida", "fsl_", "xposed",
                                   "busybox", "Superuser.apk", "ksud", "apatch"];
            File.exists.implementation = function () {
                const path = this.getAbsolutePath();
                if (path) {
                    if (path.endsWith("/su") || path.endsWith("/daemonsu") || path.indexOf("/su/") !== -1) {
                        return false;
                    }
                    for (let i = 0; i < badSubstrings.length; i++) {
                        if (path.indexOf(badSubstrings[i]) !== -1) return false;
                    }
                }
                return this.exists();
            };
        } catch (e) {}

        try {
            const Build = Java.use("android.os.Build");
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
            const NetworkInterface = Java.use("java.net.NetworkInterface");
            NetworkInterface.getName.implementation = function () {
                const name = this.getName();
                if (name === "tun0" || name === "ppp0" || name === "wg0") return "wlan0";
                return name;
            };
        } catch (e) {}
    });
}

if (Java.available) {
    try {
        installJavaHooks();
        send("[Stealth][Java] frida-java-bridge hooks installed.");
    } catch (e) {
        send("[Stealth][Java] init error: " + e);
    }
} else {
    // Non-ART process (e.g. a pure-native child); native layer still applies.
    send("[Stealth][Java] Java.available is false in this process; skipping Java hooks.");
}
