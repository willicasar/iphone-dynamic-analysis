// objc_bridge.js - ObjC bridge for Frida 17.x on iOS 12
// Solves the missing ObjC.classes by using raw libobjc NativeFunction calls
//
// Load this script BEFORE your hook scripts:
//   bridge = open('scripts/objc_bridge.js').read()
//   session.create_script(bridge + your_hook_code)
//
// API:
//   cls('ClassName')              - Get ObjC class pointer
//   sel('methodName:')            - Get selector pointer
//   nsStr('text')                 - Create NSString
//   toStr(nsPtr)                  - NSString -> JS string
//   _ms0(receiver, sel)           - Call method with 0 extra args
//   _ms1(receiver, sel, arg)      - Call method with 1 extra arg

var libobjc = Process.findModuleByName('libobjc.A.dylib');
var _gc = new NativeFunction(libobjc.findExportByName('objc_getClass'), 'pointer', ['pointer']);
var _sr = new NativeFunction(libobjc.findExportByName('sel_registerName'), 'pointer', ['pointer']);
var _ms0 = new NativeFunction(libobjc.findExportByName('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
var _ms1 = new NativeFunction(libobjc.findExportByName('objc_msgSend'), 'pointer', ['pointer', 'pointer', 'pointer']);

function cls(name) { return _gc(Memory.allocUtf8String(name)); }
function sel(name) { return _sr(Memory.allocUtf8String(name)); }
function nsStr(str) { return _ms1(cls('NSString'), sel('stringWithUTF8String:'), Memory.allocUtf8String(str)); }
function toStr(p) { try { return p.isNull() ? '' : _ms0(p, sel('UTF8String')).readUtf8String(); } catch(e) { return ''; } }
function toInt(p) { return p.isNull() ? 0 : parseInt(p.toString()); }
function msgSend0(recv, selName) { return _ms0(recv, sel(selName)); }
function msgSend1(recv, selName, arg) { return _ms1(recv, sel(selName), arg); }
