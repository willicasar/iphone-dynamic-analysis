// hook_nsurlsession.js - Intercept HTTP requests via NSURLSession
// Note: This uses C-level hooking (no ObjC bridge needed)

var libcurl = Process.getModuleByName('libcurl.4.dylib');
if (!libcurl) libcurl = Process.getModuleByName('CFNetwork');

// Hook via libsystem_kernel for raw socket operations
var sendtoAddr = Module.findExportByName('libsystem_kernel.dylib', 'sendto');
var recvfromAddr = Module.findExportByName('libsystem_kernel.dylib', 'recvfrom');

if (sendtoAddr) {
    Interceptor.attach(sendtoAddr, {
        onEnter: function(args) {
            try {
                var fd = args[0].toInt32();
                var buf = args[1];
                var len = args[2].toInt32();
                if (len > 10) {
                    var data = buf.readUtf8String(Math.min(len, 200));
                    if (data && (data.indexOf('GET ') === 0 || data.indexOf('POST ') === 0 ||
                        data.indexOf('HTTP/') === 0 || data.indexOf('Host:') === 0)) {
                        send('[HTTP OUT] ' + data.split('\r\n')[0]);
                    }
                }
            } catch(e) {}
        }
    });
    send('HTTP outgoing hook installed');
}

if (recvfromAddr) {
    Interceptor.attach(recvfromAddr, {
        onLeave: function(retval) {
            try {
                if (retval.toInt32() > 10) {
                    var data = this.context.x2.readUtf8String(Math.min(retval.toInt32(), 200));
                    if (data && data.indexOf('HTTP/') === 0) {
                        send('[HTTP IN] ' + data.split('\r\n')[0]);
                    }
                }
            } catch(e) {}
        }
    });
    send('HTTP incoming hook installed');
}
