// find_apple_id.js - Search keychain for Apple ID
(function() {
    var kcPath = '/var/Keychains/keychain-2.db';
    var libc = Process.findModuleByName('libsystem_c.dylib');
    var fopen = new NativeFunction(libc.findExportByName('fopen'), 'pointer', ['pointer', 'pointer']);
    var fread = new NativeFunction(libc.findExportByName('fread'), 'long', ['pointer', 'long', 'long', 'pointer']);
    var fseek = new NativeFunction(libc.findExportByName('fseek'), 'int', ['pointer', 'long', 'int']);
    var ftell = new NativeFunction(libc.findExportByName('ftell'), 'long', ['pointer']);

    var fp = fopen(Memory.allocUtf8String(kcPath), Memory.allocUtf8String('rb'));
    if (!fp.isNull()) {
        fseek(fp, 0, 2);
        var size = ftell(fp);
        fseek(fp, 0, 0);
        _results.push('Keychain DB: ' + size + ' bytes');

        var chunk = 65536;
        var allEmails = [];
        var allApple = [];

        while (size > 0) {
            var readSize = Math.min(chunk, size);
            var buf = Memory.alloc(readSize);
            fread(buf, 1, readSize, fp);
            var bytes = new Uint8Array(buf.readByteArray(readSize));
            var str = '';
            for (var k = 0; k < bytes.length; k++) {
                var b = bytes[k];
                if (b >= 32 && b < 127) {
                    str += String.fromCharCode(b);
                } else {
                    if (str.indexOf('@') >= 0 && str.length >= 8 && str.length < 80) {
                        if (allEmails.indexOf(str) < 0) allEmails.push(str);
                    }
                    if (str.toLowerCase().indexOf('appleid') >= 0 || str.toLowerCase().indexOf('apple-id') >= 0) {
                        if (allApple.indexOf(str) < 0) allApple.push(str);
                    }
                    if (str.indexOf('@icloud.com') >= 0 || str.indexOf('@me.com') >= 0 || str.indexOf('@mac.com') >= 0) {
                        if (allEmails.indexOf(str) < 0) allEmails.push(str);
                    }
                    str = '';
                }
            }
            size -= readSize;
        }

        if (allEmails.length > 0) {
            _results.push('Emails in keychain:');
            allEmails.forEach(function(e) { _results.push('  ' + e); });
        } else {
            _results.push('No emails found in keychain');
        }
        if (allApple.length > 0) {
            _results.push('AppleID refs:');
            allApple.forEach(function(e) { _results.push('  ' + e); });
        }
    } else {
        _results.push('Cannot open keychain');
    }

    // Also check accounts3
    var accPath = '/var/mobile/Library/Accounts/Accounts3.sqlite';
    var accFp = fopen(Memory.allocUtf8String(accPath), Memory.allocUtf8String('rb'));
    if (!accFp.isNull()) {
        fseek(accFp, 0, 2);
        var accSize = ftell(accFp);
        fseek(accFp, 0, 0);
        _results.push('Accounts3 DB: ' + accSize + ' bytes');

        if (accSize > 0) {
            var accBuf = Memory.alloc(accSize);
            fread(accBuf, 1, accSize, accFp);
            var accBytes = new Uint8Array(accBuf.readByteArray(accSize));
            var accStr = '';
            var accEmails = [];
            for (var a = 0; a < accBytes.length; a++) {
                var ab = accBytes[a];
                if (ab >= 32 && ab < 127) {
                    accStr += String.fromCharCode(ab);
                } else {
                    if (accStr.indexOf('@') >= 0 && accStr.length >= 8 && accStr.length < 80) {
                        if (accEmails.indexOf(accStr) < 0) accEmails.push(accStr);
                    }
                    accStr = '';
                }
            }
            if (accEmails.length > 0) {
                _results.push('Emails in accounts:');
                accEmails.forEach(function(e) { _results.push('  ' + e); });
            } else {
                _results.push('No emails in accounts DB');
            }
        }
    }
})();
