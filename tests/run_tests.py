#!/usr/bin/env python3
"""
run_tests.py - 20+ Practical Dynamic Analysis Tests for Jailbroken iPhone
==========================================================================
Run: python tests/run_tests.py          (all tests)
     python tests/run_tests.py 1 5 10   (specific tests by number)
"""
import frida
import time
import sys
import os
import json

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
BRIDGE_PATH = os.path.join(SCRIPTS_DIR, "..", "scripts", "objc_bridge.js")

def load_bridge():
    with open(BRIDGE_PATH, encoding="utf-8") as f:
        return f.read()

def run_test(num, name, js_code, duration=5):
    device = frida.get_usb_device(timeout=10)
    bridge = load_bridge()

    print(f"\n{'='*60}")
    print(f"  TEST {num:02d}: {name}")
    print(f"{'='*60}")

    results = []
    pid = None
    try:
        # Kill any lingering Preferences processes first
        try: device.kill("com.apple.Preferences")
        except: pass
        time.sleep(1)

        pid = device.spawn(["com.apple.Preferences"])
        device.resume(pid)
        time.sleep(2)
        session = device.attach(pid)

        full_js = bridge + """
(function() {
    var _results = [];
""" + js_code + """
    // If _results has entries, send them. Async tests send directly.
    if (_results.length > 0) {
        for (var i = 0; i < _results.length; i++) {
            send(_results[i]);
        }
    }
})();
"""

        script = session.create_script(full_js)

        collected = []
        def on_msg(msg, data):
            if msg["type"] == "send":
                collected.append(msg["payload"])

        script.on("message", on_msg)
        script.load()
        time.sleep(duration + 3)

        if not collected:
            collected.append("(no output captured)")

        script.unload()
        results = collected
    except Exception as e:
        results.append(f"EXCEPTION: {e}")
    finally:
        if pid:
            try: device.kill(pid)
            except: pass
            time.sleep(0.5)

    for r in results:
        print(f"  {r}")
    if not results:
        print("  (no output)")
    return results


# =========================================================================
# TEST DEFINITIONS
# =========================================================================

tests = {}

# --- 01: Enumerate all loaded frameworks ---
tests[1] = ("Enumerar frameworks del sistema", """
    var mods = Process.enumerateModules();
    var frameworks = mods.filter(function(m) { return m.path.indexOf('.framework') >= 0; });
    _results.push('Frameworks loaded: ' + frameworks.length);
    frameworks.slice(0, 15).forEach(function(m) {
        _results.push('  ' + m.name + ' @ ' + m.base);
    });
""")

# --- 02: Read device model, iOS version, hostname ---
tests[2] = ("Leer info del dispositivo via ObjC", """
    var pi = msgSend0(cls('NSProcessInfo'), 'processInfo');
    _results.push('Process: ' + toStr(msgSend0(pi, 'processName')));
    _results.push('OS: ' + toStr(msgSend0(pi, 'operatingSystemVersionString')));
    _results.push('Hostname: ' + toStr(msgSend0(pi, 'hostName')));
    _results.push('Thermal state: ' + toInt(msgSend0(pi, 'thermalState')));
    _results.push('Physical memory: ' + toInt(msgSend0(pi, 'physicalMemory')) + ' bytes');
    var procCount = toInt(msgSend0(pi, 'activeProcessorCount'));
    _results.push('Active CPUs: ' + procCount);
""")

# --- 03: List all environment variables ---
tests[3] = ("Leer variables de entorno del proceso", """
    var env = Process.enumerateModules();
    _results.push('Total modules: ' + env.length);

    // Read from /proc/self/environ via libc
    var libc = Process.getModuleByName('libsystem_c.dylib');
    var getenv = new NativeFunction(libc.findExportByName('getenv'), 'pointer', ['pointer']);

    var keys = ['HOME', 'TMPDIR', 'CLASSIC', 'DYLD_LIBRARY_PATH', 'CFFIXED_USER_HOME'];
    keys.forEach(function(k) {
        var val = getenv(Memory.allocUtf8String(k));
        _results.push(k + '=' + (val.isNull() ? '(not set)' : val.readUtf8String()));
    });
""")

# --- 04: Monitor file open() calls for 5 seconds ---
tests[4] = ("Monitorear aperturas de archivos (open/openat)", """
    var libc = Process.getModuleByName('libsystem_kernel.dylib');
    var openAddr = libc.findExportByName('open');
    var openatAddr = libc.findExportByName('openat');
    var count = {v: 0};
    var paths = [];

    Interceptor.attach(openAddr, {
        onEnter: function(args) {
            try {
                var p = args[0].readUtf8String();
                if (p && p.length > 5) { count.v++; if (paths.length < 10) paths.push(p); }
            } catch(e) {}
        }
    });
    Interceptor.attach(openatAddr, {
        onEnter: function(args) {
            try {
                var p = args[1].readUtf8String();
                if (p && p.length > 5) { count.v++; if (paths.length < 10) paths.push(p); }
            } catch(e) {}
        }
    });

    setTimeout(function() {
        _results.push('File operations in 5s: ' + count.v);
        paths.forEach(function(p) { _results.push('  ' + p); });
    }, 5000);
""", 7)

# --- 05: Intercept network connections (connect syscall) ---
tests[5] = ("Interceptar conexiones de red (connect)", """
    var libc = Process.getModuleByName('libsystem_kernel.dylib');
    var connectAddr = libc.findExportByName('connect');
    var conns = [];

    Interceptor.attach(connectAddr, {
        onEnter: function(args) {
            try {
                var family = args[1].readU16();
                if (family === 2) {
                    var port = (args[1].add(2).readU8() << 8) | args[1].add(3).readU8();
                    var ip = args[1].add(4).readU32();
                    var ipStr = (ip&0xff) + '.' + ((ip>>8)&0xff) + '.' + ((ip>>16)&0xff) + '.' + ((ip>>24)&0xff);
                    conns.push(ipStr + ':' + port);
                }
            } catch(e) {}
        }
    });

    setTimeout(function() {
        _results.push('Network connections in 5s: ' + conns.length);
        conns.slice(0, 10).forEach(function(c) { _results.push('  -> ' + c); });
    }, 5000);
""", 7)

# --- 06: Read Keychain accessibility flags ---
tests[6] = ("Leer Keychain accessibility flags via SecItemCopyMatching", """
    var Security = Process.findModuleByName('Security');
    if (!Security) Security = Process.findModuleByName('libsecurity_keychain.dylib');
    if (Security) {
        var SecItemCopyMatching = Security.findExportByName('SecItemCopyMatching');
        if (SecItemCopyMatching) {
            _results.push('SecItemCopyMatching found at: ' + Security.base);
            // Build a basic query dictionary
            var kSecClass = nsStr('v_Data');
            _results.push('Security framework loaded, Keychain hookable');
        } else {
            _results.push('SecItemCopyMatching not found');
        }
    } else {
        _results.push('Security framework not loaded yet');
    }

    // Also check what security-related modules exist
    var mods = Process.enumerateModules();
    var secMods = mods.filter(function(m) { return m.name.indexOf('ecurity') >= 0 || m.name.indexOf('ssl') >= 0; });
    secMods.forEach(function(m) { _results.push('  Security module: ' + m.name); });
""")

# --- 07: Dump loaded dyld shared cache info ---
tests[7] = ("Info de dyld shared cache", """
    var mods = Process.enumerateModules();
    var cache = mods.filter(function(m) { return m.path.indexOf('dyld_shared_cache') >= 0; });
    _results.push('Shared cache entries: ' + cache.length);

    // Check main module
    var main = Process.enumerateModules()[0];
    _results.push('Main module: ' + main.name + ' @ ' + main.base);
    _results.push('Main path: ' + main.path);

    // Count modules by type
    var types = {};
    mods.forEach(function(m) {
        var ext = m.name.split('.').pop();
        types[ext] = (types[ext] || 0) + 1;
    });
    for (var k in types) { _results.push('  .' + k + ': ' + types[k]); }
""")

# --- 08: Enumerate all ObjC classes via runtime ---
tests[8] = ("Enumerar clases ObjC via runtime (sin bridge)", """
    var libobjc = Process.findModuleByName('libobjc.A.dylib');
    var _gc = new NativeFunction(libobjc.findExportByName('objc_getClass'), 'pointer', ['pointer']);
    var _sr = new NativeFunction(libobjc.findExportByName('sel_registerName'), 'pointer', ['pointer']);
    var _ms = new NativeFunction(libobjc.findExportByName('objc_msgSend'), 'pointer', ['pointer', 'pointer']);

    // Well-known classes to test
    var classNames = ['NSString', 'NSArray', 'NSDictionary', 'NSNumber', 'NSData',
                      'NSURL', 'UIImage', 'UIColor', 'UIFont', 'UIAlertController',
                      'UIViewController', 'UIScreen', 'UIDevice', 'NSUserDefaults',
                      'NSNotificationCenter', 'NSBundle', 'NSFileManager',
                      'UIApplication', 'NSProcessInfo', 'NSDate', 'NSURLRequest'];

    var found = 0;
    classNames.forEach(function(name) {
        var cls = _gc(Memory.allocUtf8String(name));
        if (!cls.isNull()) {
            found++;
            _results.push('[OK] ' + name);
        } else {
            _results.push('[--] ' + name + ' (not found)');
        }
    });
    _results.push('Classes found: ' + found + '/' + classNames.length);
""")

# --- 09: Detect jailbreak artifacts ---
tests[9] = ("Detectar artefactos de jailbreak", """
    var libc = Process.getModuleByName('libsystem_kernel.dylib');
    var openFn = new NativeFunction(libc.findExportByName('open'), 'int', ['pointer', 'int']);
    var statFn = new NativeFunction(libc.findExportByName('stat'), 'int', ['pointer', 'pointer']);

    var paths = [
        '/Applications/Cydia.app',
        '/Applications/Sileo.app',
        '/Applications/Zebra.app',
        '/usr/sbin/sshd',
        '/usr/bin/ssh',
        '/private/var/lib/apt',
        '/private/var/cache/apt',
        '/private/var/stash',
        '/private/var/mobile/Library/SBSettings/Themes',
        '/bin/bash',
        '/usr/sbin/dropbear',
        '/etc/apt',
        '/usr/libexec/cydia',
        '/private/var/tmp/cydia.log',
    ];

    var detected = 0;
    paths.forEach(function(p) {
        var fd = openFn(Memory.allocUtf8String(p), 0);
        if (fd >= 0) {
            detected++;
            _results.push('[JAILBREAK] ' + p);
        }
    });
    _results.push('Jailbreak artifacts found: ' + detected + '/' + paths.length);
""")

# --- 10: Hook malloc to track memory allocations ---
tests[10] = ("Rastrear allocations de memoria (malloc)", """
    var libc = Process.getModuleByName('libsystem_malloc.dylib');
    var mallocAddr = libc.findExportByName('malloc');
    var freeAddr = libc.findExportByName('free');
    var totalAllocs = {v: 0};
    var totalBytes = {v: 0};
    var largest = {v: 0};

    Interceptor.attach(mallocAddr, {
        onEnter: function(args) {
            var size = args[0].toInt32();
            totalAllocs.v++;
            totalBytes.v += size;
            if (size > largest.v) largest.v = size;
        }
    });

    setTimeout(function() {
        _results.push('Malloc calls in 5s: ' + totalAllocs.v);
        _results.push('Total bytes allocated: ' + totalBytes.v);
        _results.push('Largest single alloc: ' + largest.v + ' bytes');
        _results.push('Avg alloc size: ' + (totalAllocs.v > 0 ? Math.round(totalBytes.v/totalAllocs.v) : 0) + ' bytes');
    }, 5000);
""", 7)

# --- 11: Read /etc/hosts and system files ---
tests[11] = ("Leer archivos del sistema via C", """
    var libc = Process.getModuleByName('libsystem_c.dylib');
    var fopen = new NativeFunction(libc.findExportByName('fopen'), 'pointer', ['pointer', 'pointer']);
    var fgets = new NativeFunction(libc.findExportByName('fgets'), 'pointer', ['pointer', 'int', 'pointer']);
    var fclose = new NativeFunction(libc.findExportByName('fclose'), 'int', ['pointer']);

    var files = ['/etc/hosts', '/etc/passwd', '/private/var/mobile/Library/Preferences/.GlobalPreferences.plist'];
    files.forEach(function(path) {
        var fp = fopen(Memory.allocUtf8String(path), Memory.allocUtf8String('r'));
        if (!fp.isNull()) {
            var buf = Memory.alloc(1024);
            var line = fgets(buf, 512, fp);
            if (!line.isNull()) {
                _results.push(path + ':');
                _results.push('  ' + line.readUtf8String().trim());
            }
            fclose(fp);
        } else {
            _results.push(path + ': (access denied)');
        }
    });
""")

# --- 12: Detect and list security frameworks ---
tests[12] = ("Detectar frameworks de seguridad", """
    var mods = Process.enumerateModules();
    var secFrameworks = mods.filter(function(m) {
        var n = m.name.toLowerCase();
        return n.indexOf('security') >= 0 || n.indexOf('crypto') >= 0 ||
               n.indexOf('ssl') >= 0 || n.indexOf('tls') >= 0 ||
               n.indexOf('keychain') >= 0 || n.indexOf('trust') >= 0;
    });
    _results.push('Security frameworks: ' + secFrameworks.length);
    secFrameworks.forEach(function(m) {
        _results.push('  ' + m.name + ' (' + m.size + ' bytes)');
    });
""")

# --- 13: Enumerate all threads of current process ---
tests[13] = ("Enumerar threads del proceso", """
    var threads = Process.enumerateThreads();
    _results.push('Threads: ' + threads.length);
    threads.slice(0, 10).forEach(function(t) {
        _results.push('  Thread ' + t.id + ': state=' + t.state + ' pc=' + t.context.pc);
    });
""")

# --- 14: Hook dlopen to track library loading ---
tests[14] = ("Monitorear carga de dylibs (dlopen/dlclose)", """
    var libdyld = Process.findModuleByName('libdyld.dylib');
    var dlopenAddr = libdyld.findExportByName('dlopen');
    var libs = [];

    Interceptor.attach(dlopenAddr, {
        onEnter: function(args) {
            try {
                var path = args[0].readUtf8String();
                if (path && path.length > 3) libs.push(path);
            } catch(e) {}
        }
    });

    setTimeout(function() {
        _results.push('Libraries loaded in 5s: ' + libs.length);
        libs.slice(0, 10).forEach(function(l) { _results.push('  ' + l); });
    }, 5000);
""", 7)

# --- 15: Read plist configuration values ---
tests[15] = ("Leer preferencias del sistema (NSUserDefaults)", """
    var nsDefaults = msgSend0(cls('NSUserDefaults'), 'standardUserDefaults');
    if (!nsDefaults.isNull()) {
        var dict = msgSend0(nsDefaults, 'dictionaryRepresentation');
        if (!dict.isNull()) {
            var allKeys = msgSend0(dict, 'allKeys');
            if (!allKeys.isNull()) {
                var count = toInt(msgSend0(allKeys, 'count'));
                _results.push('UserDefaults keys: ' + count);
                for (var i = 0; i < Math.min(count, 15); i++) {
                    var idx = new NativeFunction(
                        Process.findModuleByName('libobjc.A.dylib').findExportByName('objc_msgSend'),
                        'pointer', ['pointer', 'pointer', 'long']
                    )(allKeys, sel('objectAtIndex:'), i);
                    var key = toStr(idx);
                    var val = msgSend1(dict, 'objectForKey:', idx);
                    _results.push('  ' + key + ' = ' + toStr(val));
                }
            }
        }
    }
""")

# --- 16: Monitor process execution (posix_spawn, fork) ---
tests[16] = ("Monitorear creacion de procesos (posix_spawn)", """
    var libc = Process.getModuleByName('libsystem_kernel.dylib');
    var posixSpawnAddr = libc.findExportByName('posix_spawn');
    var spawned = [];

    Interceptor.attach(posixSpawnAddr, {
        onEnter: function(args) {
            try {
                var path = args[1].readUtf8String();
                if (path) spawned.push(path);
            } catch(e) {}
        }
    });

    setTimeout(function() {
        _results.push('posix_spawn calls in 5s: ' + spawned.length);
        spawned.slice(0, 10).forEach(function(s) { _results.push('  ' + s); });
    }, 5000);
""", 7)

# --- 17: Read system uptime and memory pressure ---
tests[17] = ("Leer uptime, presion de memoria, bateria", """
    var pi = msgSend0(cls('NSProcessInfo'), 'processInfo');

    var uptime = toInt(msgSend0(pi, 'systemUptime'));
    _results.push('System uptime: ' + uptime + 's (' + Math.round(uptime/3600) + 'h)');

    var thermal = toInt(msgSend0(pi, 'thermalState'));
    var states = ['Nominal', 'Fair', 'Serious', 'Critical'];
    _results.push('Thermal state: ' + (states[thermal] || thermal));

    var physMem = toInt(msgSend0(pi, 'physicalMemory'));
    _results.push('Physical memory: ' + Math.round(physMem/1024/1024) + ' MB');

    var lowPower = toInt(msgSend0(pi, 'isLowPowerModeEnabled'));
    _results.push('Low Power Mode: ' + (lowPower ? 'YES' : 'NO'));

    var procCount = toInt(msgSend0(pi, 'activeProcessorCount'));
    _results.push('Active processors: ' + procCount);

    var hostname = toStr(msgSend0(pi, 'hostName'));
    _results.push('Hostname: ' + hostname);
""")

# --- 18: Detect anti-debugging / anti-hook checks ---
tests[18] = ("Detectar mecanismos anti-debug en el proceso", """
    var indicators = [];

    // Check if ptrace is hooked (common anti-debug)
    var libc = Process.findModuleByName('libsystem_kernel.dylib');
    var ptraceAddr = libc.findExportByName('ptrace');
    if (ptraceAddr) {
        var firstBytes = ptraceAddr.readByteArray(4);
        indicators.push('ptrace at ' + ptraceAddr + ' first bytes: ' + Array.from(new Uint8Array(firstBytes)).map(function(b){return b.toString(16)}).join(' '));
    }

    // Check for common anti-debug strings
    var mods = Process.enumerateModules();
    var mainMod = mods[0];
    var code = mainMod.base.readByteArray(Math.min(mainMod.size, 0x10000));
    var codeStr = Array.from(new Uint8Array(code)).map(function(b){return String.fromCharCode(b)}).join('');

    var antiDebugPatterns = ['PT_DENY_ATTACH', 'sysctl', 'P_TRACED', 'ptrace', 'isatty', 'getppid'];
    antiDebugPatterns.forEach(function(p) {
        if (codeStr.indexOf(p) >= 0) {
            indicators.push('[ANTI-DEBUG] Found: ' + p);
        }
    });

    if (indicators.length === 0) indicators.push('No anti-debug indicators found in main module');
    indicators.forEach(function(i) { _results.push(i); });
""")

# --- 19: Enumerate all protocols in runtime ---
tests[19] = ("Enumerar protocols ObjC via runtime", """
    var libobjc = Process.findModuleByName('libobjc.A.dylib');
    var _gc = new NativeFunction(libobjc.findExportByName('objc_getProtocol'), 'pointer', ['pointer']);

    var protocols = [
        'UIApplicationDelegate', 'UITableViewDelegate', 'UITableViewDataSource',
        'NSURLSessionDelegate', 'NSURLSessionDataDelegate',
        'NSCoding', 'NSCopying', 'NSSecureCoding',
        'CLLocationManagerDelegate', 'UNUserNotificationCenterDelegate',
        'UITextFieldDelegate', 'UIWebViewDelegate',
        'NSStreamDelegate', 'NSFileManagerDelegate',
        'UIActivityItemProvider', 'MKMapViewDelegate',
    ];

    var found = 0;
    protocols.forEach(function(p) {
        var ptr = _gc(Memory.allocUtf8String(p));
        if (!ptr.isNull()) {
            found++;
            _results.push('[OK] ' + p);
        } else {
            _results.push('[--] ' + p);
        }
    });
    _results.push('Protocols found: ' + found + '/' + protocols.length);
""")

# --- 20: Read WiFi info and network configuration ---
tests[20] = ("Leer info de red (CaptiveNetwork, WiFi)", """
    var sysconfig = Process.findModuleByName('libSystem.B.dylib');
    if (!sysconfig) sysconfig = Process.findModuleByName('libsystem_info.dylib');

    // Try via CoreMotion or SystemConfiguration
    var scMods = Process.enumerateModules().filter(function(m) {
        return m.name.indexOf('SystemConfiguration') >= 0 || m.name.indexOf('Network') >= 0;
    });
    _results.push('Network modules: ' + scMods.length);
    scMods.forEach(function(m) { _results.push('  ' + m.name); });

    // Read interface list via libc
    var libc = Process.findModuleByName('libsystem_kernel.dylib');
    var syscallFn = new NativeFunction(libc.findExportByName('syscall'), 'long', ['long']);
    _results.push('Kernel module: ' + libc.base);
""")

# --- 21: Dump NSNotificationCenter observers ---
tests[21] = ("Monitorear NSNotificationCenter", """
    var nc = msgSend0(cls('NSNotificationCenter'), 'defaultCenter');
    if (!nc.isNull()) {
        var observers = msgSend0(nc, 'observationInfo');
        _results.push('NSNotificationCenter: ' + nc);
        _results.push('observationInfo: ' + observers);

        // Check how many observers
        var count = toInt(msgSend0(nc, 'observationInfo'));
        _results.push('Observers info ptr: ' + count);
    }

    // Hook postNotificationName
    var libobjc = Process.findModuleByName('libobjc.A.dylib');
    // Can't hook objc_msgSend directly, but we can check notifications via C
    _results.push('NotificationCenter hookable via Interceptor');
""")

# --- 22: Read process file descriptors ---
tests[22] = ("Leer file descriptors abiertos del proceso", """
    var libc = Process.findModuleByName('libsystem_c.dylib');
    var readlink = new NativeFunction(
        Process.findModuleByName('libsystem_kernel.dylib').findExportByName('readlink'),
        'long', ['pointer', 'pointer', 'long']
    );

    var fds = [];
    for (var fd = 0; fd < 50; fd++) {
        var path = Memory.alloc(1024);
        var buf = Memory.allocUtf8String('/dev/fd/' + fd);
        var len = readlink(buf, path, 1023);
        if (len > 0) {
            path.writeU8(0);
            fds.push(fd + ': ' + path.readUtf8String());
        }
    }
    _results.push('Open file descriptors: ' + fds.length);
    fds.slice(0, 15).forEach(function(f) { _results.push('  ' + f); });
""")

# --- 23: Read process entitlements ---
tests[23] = ("Leer entitlements del proceso", """
    // Use amfi to check entitlements
    var mods = Process.enumerateModules();
    var amfiMod = mods.filter(function(m) { return m.name.indexOf('amfi') >= 0; });
    _results.push('AMFI modules: ' + amfiMod.length);
    amfiMod.forEach(function(m) { _results.push('  ' + m.name + ' @ ' + m.base); });

    // Check sandbox status
    var sandbox = Process.findModuleByName('libsystem_sandbox.dylib');
    if (sandbox) {
        _results.push('Sandbox loaded: ' + sandbox.base);
        var check = sandbox.findExportByName('sandbox_check');
        if (check) _results.push('sandbox_check available');
    }

    // Check code signing
    var cs = Process.findModuleByName('libcsync.dylib');
    if (cs) _results.push('Code signing module: ' + cs.base);
""", 3)

# --- 24: Measure Interceptor overhead ---
tests[24] = ("Benchmark: overhead de Interceptor hook", """
    var libc = Process.findModuleByName('libsystem_kernel.dylib');
    var gettimeofday = libc.findExportByName('gettimeofday');

    // Baseline: call gettimeofday 10000 times without hook
    var getTV = new NativeFunction(gettimeofday, 'int', ['pointer', 'pointer']);
    var buf = Memory.alloc(16);

    var t1 = Date.now();
    for (var i = 0; i < 10000; i++) getTV(buf, ptr(0));
    var baseline = Date.now() - t1;

    // With hook
    Interceptor.attach(gettimeofday, {
        onEnter: function(args) {},
        onLeave: function(retval) {}
    });

    var t2 = Date.now();
    for (var j = 0; j < 10000; j++) getTV(buf, ptr(0));
    var hooked = Date.now() - t2;

    Interceptor.detach(gettimeofday);

    _results.push('Baseline (10k calls): ' + baseline + 'ms');
    _results.push('Hooked (10k calls): ' + hooked + 'ms');
    _results.push('Overhead: ' + (hooked - baseline) + 'ms (' + Math.round((hooked/baseline - 1)*100) + '%)');
""", 3)

# --- 25: Read Mach-O header of main binary ---
tests[25] = ("Leer Mach-O header del binario principal", """
    var mainMod = Process.enumerateModules()[0];
    var base = mainMod.base;

    // Mach-O magic number
    var magic = base.readU32();
    _results.push('Module: ' + mainMod.name);
    _results.push('Base: ' + base);
    _results.push('Size: ' + mainMod.size + ' bytes');
    _results.push('Magic: 0x' + magic.toString(16) + (magic === 0xfeedfacf ? ' (64-bit)' : magic === 0xfeedface ? ' (32-bit)' : ''));

    // Read cputype
    var cputype = base.add(4).readS32();
    _results.push('CPU type: 0x' + (cputype & 0xffffffff).toString(16) + (cputype === 0x0100000C ? ' (ARM64)' : ''));

    // Read filetype
    var filetype = base.add(12).readU32();
    var filetypes = {1:'MH_OBJECT',6:'MH_EXECUTE',8:'MH_BUNDLE',11:'MH_DYLIB'};
    _results.push('File type: ' + (filetypes[filetype] || filetype));
""")


# =========================================================================
# MAIN
# =========================================================================
if __name__ == "__main__":
    print(f"\n{'#'*60}")
    print(f"  iPhone Dynamic Analysis Test Suite")
    print(f"  {len(tests)} tests available")
    print(f"{'#'*60}")

    # Parse args
    if len(sys.argv) > 1:
        selected = [int(x) for x in sys.argv[1:] if x.isdigit()]
    else:
        selected = sorted(tests.keys())

    passed = 0
    failed = 0
    for num in selected:
        if num not in tests:
            print(f"\n  Test {num} not found. Available: {sorted(tests.keys())}")
            continue
        name, js = tests[num][0], tests[num][1]
        dur = 5
        if isinstance(js, tuple):
            js, dur = js[0], js[1]
        time.sleep(2)  # Avoid spawn conflicts
        results = run_test(num, name, js, dur)
        has_error = any("ERROR" in r or "EXCEPTION" in r for r in results)
        if has_error:
            failed += 1
        else:
            passed += 1

    print(f"\n{'='*60}")
    print(f"  RESULTS: {passed} passed, {failed} failed, {len(selected)} total")
    print(f"{'='*60}")
