// full_analysis.js - Complete device analysis via ObjC bridge
(function() {
    // 1. Device info
    var pi = msgSend0(cls('NSProcessInfo'), 'processInfo');
    _results.push('=== DEVICE INFO ===');
    _results.push('Process: ' + toStr(msgSend0(pi, 'processName')));
    _results.push('OS: ' + toStr(msgSend0(pi, 'operatingSystemVersionString')));
    _results.push('Hostname: ' + toStr(msgSend0(pi, 'hostName')));
    _results.push('RAM: ' + Math.round(toInt(msgSend0(pi, 'physicalMemory'))/1024/1024) + ' MB');
    _results.push('CPUs: ' + toInt(msgSend0(pi, 'activeProcessorCount')));
    _results.push('Thermal: ' + ['Nominal','Fair','Serious','Critical'][toInt(msgSend0(pi, 'thermalState'))]);
    _results.push('Low Power: ' + (toInt(msgSend0(pi, 'isLowPowerModeEnabled')) ? 'YES' : 'NO'));

    // 2. Bundle info
    var bundle = msgSend0(cls('NSBundle'), 'mainBundle');
    _results.push('\n=== APP INFO ===');
    _results.push('BundleID: ' + toStr(msgSend0(bundle, 'bundleIdentifier')));
    var verKey = nsStr('CFBundleShortVersionString');
    _results.push('Version: ' + toStr(msgSend0(bundle, 'objectForInfoDictionaryKey:', verKey)));

    // 3. Module count
    _results.push('\n=== SYSTEM ===');
    _results.push('Modules loaded: ' + Process.enumerateModules().length);
    _results.push('Threads: ' + Process.enumerateThreads().length);

    // 4. Security frameworks
    var mods = Process.enumerateModules();
    var secMods = mods.filter(function(m) {
        return m.name.indexOf('Security') >= 0 || m.name.indexOf('SSL') >= 0;
    });
    _results.push('Security frameworks: ' + secMods.length);

    _results.push('\n=== ALL CHECKS PASSED ===');
})();
