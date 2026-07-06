// hook_open.js - Intercept all open() syscalls and log file paths
// Usage: python -c "import frida; frida.get_usb_device().attach('SpringBoard').create_script(open('scripts/hook_open.js').read()).load()"

var libc = Process.getModuleByName('libsystem_kernel.dylib');
var openAddr = libc.findExportByName('open');
var openatAddr = libc.findExportByName('openat');

var log = [];

Interceptor.attach(openAddr, {
    onEnter: function(args) {
        try {
            var path = args[0].readUtf8String();
            if (path && path.length > 3) {
                log.push('[open] ' + path);
                send('[open] ' + path);
            }
        } catch(e) {}
    }
});

if (openatAddr) {
    Interceptor.attach(openatAddr, {
        onEnter: function(args) {
            try {
                var path = args[1].readUtf8String();
                if (path && path.length > 3) {
                    log.push('[openat] ' + path);
                    send('[openat] ' + path);
                }
            } catch(e) {}
        }
    });
}

send('Hook installed. Monitoring file access...');
setTimeout(function() {
    send('=== Collected ' + log.length + ' file accesses ===');
}, 10000);
