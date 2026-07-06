// hook_keychain.js - Monitor Keychain access
// Usage: python -c "import frida; frida.get_usb_device().attach('SpringBoard').create_script(open('scripts/hook_keychain.js').read()).load()"

var Security = Process.getModuleByName('Security');

if (Security) {
    var SecItemCopyMatching = Security.findExportByName('SecItemCopyMatching');
    var SecItemAdd = Security.findExportByName('SecItemAdd');
    var SecItemUpdate = Security.findExportByName('SecItemUpdate');
    var SecItemDelete = Security.findExportByName('SecItemDelete');

    if (SecItemCopyMatching) {
        Interceptor.attach(SecItemCopyMatching, {
            onEnter: function(args) {
                try {
                    var query = new ObjC.Object(args[0]);
                    send('[Keychain READ] ' + query.toString());
                } catch(e) {
                    send('[Keychain READ] (cannot parse query)');
                }
            },
            onLeave: function(retval) {
                send('[Keychain READ] result: ' + retval);
            }
        });
    }

    if (SecItemAdd) {
        Interceptor.attach(SecItemAdd, {
            onEnter: function(args) {
                try {
                    var attrs = new ObjC.Object(args[0]);
                    send('[Keychain WRITE] ' + attrs.toString());
                } catch(e) {
                    send('[Keychain WRITE]');
                }
            }
        });
    }

    send('Keychain hooks installed');
} else {
    send('Security framework not loaded');
}
