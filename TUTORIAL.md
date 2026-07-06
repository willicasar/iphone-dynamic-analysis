# iPhone Dynamic Analysis with Frida - Tutorial Completo

## Requisitos

- Windows 10/11
- iPhone con jailbreak (unc0ver, checkra1n, etc.)
- iPhone conectado por USB
- iTunes instalado (para drivers Apple)
- Python 3.11 (con venv)

## Instalacion

```bash
cd C:\MyTelegramBots\Apple
python -m venv .venv
.venv\Scripts\activate
pip install frida frida-tools paramiko pymobiledevice3 requests wmi pywin32
```

## Paso 1: Preparar el iPhone

### Instalar OpenSSH desde Cydia
1. Abrir **Cydia** en el iPhone
2. Buscar -> **OpenSSH**
3. Instalar el paquete de saurik
4. Respring si se solicita

### Verificar conexion
```bash
# Desde Windows:
cd C:\MyTelegramBots\Apple
Utilidades\libimobiledevice.1.2.1-r1122-win-x64\idevice_id.exe -l
# Deberia mostrar el UDID del dispositivo
```

## Paso 2: Configuracion Automatica

```bash
python apple_analyze.py setup
```

Esto ejecuta:
1. Deteccion del dispositivo via USB
2. Descarga y montaje del Developer Disk Image (DDI)
3. Instalacion de frida-server desde el repositorio de Frida
4. Inicio del servidor y verificacion de conexion

## Paso 3: Uso Diario

### Ver estado del sistema
```bash
python apple_analyze.py status
```

### Listar apps instaladas
```bash
python apple_analyze.py list-apps
```

### Demo: monitorear archivos abiertos por SpringBoard
```bash
python apple_analyze.py hook-spring
```

## Scripts Frida Pre-armados

### hook_open.js - Monitoreo de archivos
```bash
# Carga y ejecuta el script:
python -c "
import frida
d = frida.get_usb_device()
s = d.attach('SpringBoard')
scr = s.create_script(open('scripts/hook_open.js').read())
scr.on('message', lambda m, _: print(m['payload']) if m['type']=='send' else None)
scr.load()
import time; time.sleep(10)
scr.unload(); s.detach()
"
```

### hook_network.js - Monitoreo de conexiones de red
```bash
python -c "
import frida
d = frida.get_usb_device()
s = d.attach('SpringBoard')
scr = s.create_script(open('scripts/hook_network.js').read())
scr.on('message', lambda m, _: print(m['payload']) if m['type']=='send' else None)
scr.load()
import time; time.sleep(10)
scr.unload(); s.detach()
"
```

### hook_keychain.js - Monitoreo del Keychain
```bash
python -c "
import frida
d = frida.get_usb_device()
s = d.attach('SpringBoard')
scr = s.create_script(open('scripts/hook_keychain.js').read())
scr.on('message', lambda m, _: print(m['payload']) if m['type']=='send' else None)
scr.load()
import time; time.sleep(10)
scr.unload(); s.detach()
"
```

### hook_nsurlsession.js - Interceptar HTTP
```bash
python -c "
import frida
d = frida.get_usb_device()
s = d.attach('SpringBoard')
scr = s.create_script(open('scripts/hook_nsurlsession.js').read())
scr.on('message', lambda m, _: print(m['payload']) if m['type']=='send' else None)
scr.load()
import time; time.sleep(15)
scr.unload(); s.detach()
"
```

## Crear Scripts Personalizados

### Estructura basica de un script Frida

```javascript
// Tu script.js
// 1. Encontrar la funcion a hookear
var module = Process.getModuleByName('libnombre.dylib');
var funcAddr = module.findExportByName('nombre_funcion');

// 2. Instalar el interceptor
Interceptor.attach(funcAddr, {
    onEnter: function(args) {
        // args[0], args[1], ... son los argumentos de la funcion
        // args[0].readUtf8String() para leer strings
        // args[0].toInt32() para leer enteros
        send('[hook] argumento: ' + args[0]);
    },
    onLeave: function(retval) {
        // retval es el valor de retorno
        send('[hook] retorno: ' + retval);
    }
});
```

### Cargar desde Python

```python
import frida, time

device = frida.get_usb_device()
session = device.attach("SpringBoard")  # o "NombreApp", o PID

with open("tu_script.js") as f:
    script = session.create_script(f.read())

def on_message(msg, data):
    if msg["type"] == "send":
        print(msg["payload"])

script.on("message", on_message)
script.load()

time.sleep(10)  # Mantener activo

script.unload()
session.detach()
```

## ObjC Bridge (Frida 17.x en iOS 12)

En Frida 17.x, `ObjC.classes` **no se carga automaticamente** en iOS 12 jailbroken.
El problema es que el frida-server del repo Cydia no incluye el modulo ObjC bridge.

### Solucion: scripts/objc_bridge.js

Carga este script ANTES de tu codigo para obtener acceso a ObjC:

```python
import frida, time

device = frida.get_usb_device()
session = device.attach("SpringBoard")

with open('scripts/objc_bridge.js') as f:
    bridge = f.read()

js = bridge + """
(function() {
    // cls(), sel(), nsStr(), toStr(), msgSend0(), msgSend1() disponibles
    var app = msgSend0(cls('UIApplication'), 'sharedApplication');
    var bid = msgSend0(app, 'bundleIdentifier');
    send('BundleID: ' + toStr(bid));
    
    var hello = nsStr('Hello ObjC!');
    send('NSString: ' + toStr(hello));
    
    var pi = msgSend0(cls('NSProcessInfo'), 'processInfo');
    send('Process: ' + toStr(msgSend0(pi, 'processName')));
    send('OS: ' + toStr(msgSend0(pi, 'operatingSystemVersionString')));
})();
"""

def on_message(msg, data):
    if msg["type"] == "send":
        print(msg["payload"])

script.on("message", on_message)
script.load()
time.sleep(3)
script.unload()
session.detach()
```

### API del bridge

| Funcion | Descripcion |
|---------|-------------|
| `cls('ClassName')` | Obtener puntero de clase ObjC |
| `sel('methodName:')` | Obtener selector |
| `nsStr('text')` | Crear NSString desde JS string |
| `toStr(nsPtr)` | NSString a JS string |
| `toInt(nsPtr)` | NSNumber a JS int |
| `msgSend0(recv, 'sel')` | Llamar metodo sin args extra |
| `msgSend1(recv, 'sel', arg)` | Llamar metodo con 1 arg |

### API de nivel C/Native (siempre disponible)

### Encontrar funciones
```javascript
var mod = Process.getModuleByName('libsystem_kernel.dylib');
var addr = mod.findExportByName('nombre_funcion');
```

### Leer memoria
```javascript
var ptr = ptr("0x12345678");
var value = ptr.readU32();
var str = ptr.readUtf8String();
var bytes = ptr.readByteArray(64);
```

### Hooking con Interceptor
```javascript
Interceptor.attach(addr, {
    onEnter: function(args) { /* ... */ },
    onLeave: function(retval) { /* ... */ }
});
```

### Enumerar modulos
```javascript
Process.enumerateModules().forEach(function(m) {
    send(m.name + ' @ ' + m.base + ' size=' + m.size);
});
```

### Stalker (seguir ejecucion)
```javascript
Stalker.follow(threadId, {
    transform: function(iterator) {
        var ins = iterator.next();
        while (ins !== null) {
            iterator.put_callout(function(ctx) {
                send('PC=' + ctx.pc);
            });
            ins = iterator.next();
        }
    }
});
```

### Memoria
```javascript
Memory.scan(ptr, length, "48 89 E5", {
    onMatch: function(address, size) { send('Found at ' + address); },
    onComplete: function() { send('Scan done'); }
});
```

## Desmontar DDI (si necesario)

```bash
pymobiledevice3 mounter umount-developer
```

## Solucion de Problemas

### "No device connected"
- Verificar cable USB
- Ejecutar: `sc query Apple Mobile Device Service` (debe estar RUNNING)
- Reiniciar el servicio si esta detenido

### "SSH connection failed"
- Verificar que OpenSSH este instalado en el iPhone
- Reiniciar iproxy: matar proceso y ejecutar de nuevo
- Contrasena por defecto: `alpine`

### "DDI mount failed"
- Intentar con otra version: `python apple_analyze.py mount-ddi`
- Verificar que el iPhone este desbloqueado y confie en el ordenador

### "frida-server not running"
- Reinstalar: `python apple_analyze.py start-server`
- Verificar espacio en disco en el iPhone
- Intentar iniciar manualmente via SSH: `/usr/sbin/frida-server -D &`

### "ObjC bridge not available"
- En Frida 17.x el ObjC bridge no se carga automaticamente en iOS 12
- **SOLUCION**: Cargar `scripts/objc_bridge.js` antes de tu script (ver seccion "ObjC Bridge")
- Alternativa: usar la API de nivel C (Module, Interceptor, Memory, Stalker)

## Arquitectura del Proyecto

```
C:\MyTelegramBots\Apple\
    apple_analyze.py          # Toolkit principal
    main.py                   # Controlador legacy
    detectIphone.py           # Deteccion USB/WMI
    detectJailbroken.py       # Deteccion jailbreak
    installFrida.py           # Descarga frida-server
    frida_deploy.py           # Deploy via SSH
    setup_frida.py            # Diagnostico
    mount_dev_image.py        # Montaje DDI
    scripts/
        objc_bridge.js          # ObjC bridge para Frida 17.x (cargar primero)
        hook_open.js          # Monitoreo archivos
        hook_network.js       # Monitoreo red
        hook_keychain.js      # Monitoreo Keychain
        hook_nsurlsession.js  # Interceptar HTTP
    downloads/
        DeveloperDiskImage_*.dmg   # DDI descargados
        frida-server-*.xz          # Frida server binaries
    Utilidades/
        libimobiledevice.*/        # Herramientas CLI
```

## Referencias

- [Frida Documentation](https://frida.re/docs/javascript-api/)
- [Frida iOS Tutorial](https://frida.re/docs/ios/)
- [pymobiledevice3](https://github.com/doronz88/pymobiledevice3)
- [DeveloperDiskImage repo](https://github.com/doronz88/DeveloperDiskImage)
