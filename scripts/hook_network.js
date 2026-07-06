// hook_network.js - Monitor network connections
// Usage: python -c "import frida; d=frida.get_usb_device(); s=d.attach('SpringBoard'); s.create_script(open('scripts/hook_network.js').read()).load()"

var connectPtr = Module.findExportByName('libsystem_kernel.dylib', 'connect');
var sendPtr = Module.findExportByName('libsystem_kernel.dylib', 'send');
var recvPtr = Module.findExportByName('libsystem_kernel.dylib', 'recv');

if (connectPtr) {
    Interceptor.attach(connectPtr, {
        onEnter: function(args) {
            try {
                var sockaddr = args[1];
                var family = sockaddr.readU16();
                if (family === 2) { // AF_INET
                    var port = ((sockaddr.add(2).readU8() << 8) | sockaddr.add(3).readU8());
                    var ip = sockaddr.add(4).readU32();
                    var ipStr = (ip & 0xff) + '.' + ((ip >> 8) & 0xff) + '.' +
                                ((ip >> 16) & 0xff) + '.' + ((ip >> 24) & 0xff);
                    send('[connect] ' + ipStr + ':' + port);
                }
            } catch(e) {}
        }
    });
    send('Network hook installed');
} else {
    send('connect() not found');
}
