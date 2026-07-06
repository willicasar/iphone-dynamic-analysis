# iPhone Dynamic Analysis Toolkit

Herramienta completa de analisis dinamico para iPhone jailbreakado usando Frida.

## Caracteristicas

- Deteccion automatica de dispositivos USB
- Montaje de Developer Disk Image (DDI)
- Instalacion y gestion de frida-server
- ObjC bridge manual para Frida 17.x en iOS 12
- Suite de 25 pruebas de analisis dinamico
- Scripts pre-armados para hooking

## Requisitos

- Windows 10/11
- Python 3.11+
- iPhone con jailbreak (unc0ver, checkra1n, etc.)
- iTunes instalado (para drivers Apple)
- OpenSSH instalado en el iPhone (via Cydia)

## Instalacion

```bash
git clone https://github.com/TU_USUARIO/iphone-dynamic-analysis.git
cd iphone-dynamic-analysis
python -m venv .venv
.venv\Scripts\activate
pip install frida frida-tools paramiko pymobiledevice3 requests wmi pywin32
```

## Preparar el iPhone

1. Abrir Cydia
2. Buscar e instalar **OpenSSH**
3. Conectar iPhone por USB
4. Verificar conexion: `Utilidades\libimobiledevice.1.2.1-r1122-win-x64\idevice_id.exe -l`

## Uso

### Configuracion inicial
```bash
python apple_analyze.py setup
```

### Comandos disponibles
```bash
python apple_analyze.py status        # Ver estado del sistema
python apple_analyze.py list-apps     # Listar apps instaladas
python apple_analyze.py hook-spring   # Demo de hooking
python apple_analyze.py mount-ddi     # Montar DDI manualmente
python apple_analyze.py start-server  # Iniciar frida-server
```

### Ejecutar pruebas
```bash
python tests/run_tests.py           # Todas las 25 pruebas
python tests/run_tests.py 2 8 9     # Pruebas especificas
```

### Script Frida personalizado
```python
import frida, time

device = frida.get_usb_device()
session = device.attach("SpringBoard")

with open('scripts/objc_bridge.js') as f:
    bridge = f.read()

js = bridge + """
(function() {
    var app = msgSend0(cls('UIApplication'), 'sharedApplication');
    send('Bundle: ' + toStr(msgSend0(app, 'bundleIdentifier')));
})();
"""

def on_msg(msg, data):
    if msg["type"] == "send": print(msg["payload"])

script = session.create_script(js)
script.on("message", on_msg)
script.load()
time.sleep(5)
script.unload()
session.detach()
```

## Estructura del proyecto

```
├── apple_analyze.py          # Toolkit principal
├── detectIphone.py           # Deteccion USB/WMI
├── detectJailbroken.py       # Deteccion jailbreak
├── installFrida.py           # Instalador frida
├── frida_deploy.py           # Deploy via SSH
├── mount_dev_image.py        # Montaje DDI
├── setup_frida.py            # Diagnostico
├── scripts/
│   ├── objc_bridge.js        # ObjC bridge manual
│   ├── hook_open.js          # Monitoreo archivos
│   ├── hook_network.js       # Monitoreo red
│   ├── hook_keychain.js      # Monitoreo Keychain
│   └── hook_nsurlsession.js  # Interceptar HTTP
├── tests/
│   ├── run_tests.py          # 25 pruebas
│   └── find_apple_id.js      # Busqueda Apple ID
├── Docs/
│   ├── documentoFinal.md     # Documentacion completa
│   ├── INFORME_FORENSE_IPHONE6.md
│   └── prompt.md
├── Utilidades/               # libimobiledevice
└── TUTORIAL.md               # Tutorial completo
```

## API del ObjC Bridge

En Frida 17.x, `ObjC.classes` no se carga automaticamente en iOS 12. Usa `scripts/objc_bridge.js`:

| Funcion | Descripcion |
|---------|-------------|
| `cls('ClassName')` | Obtener puntero de clase |
| `sel('methodName:')` | Obtener selector |
| `nsStr('text')` | Crear NSString |
| `toStr(nsPtr)` | NSString a JS string |
| `toInt(nsPtr)` | NSNumber a JS int |
| `msgSend0(recv, 'sel')` | Llamar metodo sin args |
| `msgSend1(recv, 'sel', arg)` | Llamar metodo con 1 arg |

## API de Frida 17.x

```javascript
// Encontrar funciones (NO usar Module.findExportByName)
var mod = Process.getModuleByName('libsystem_kernel.dylib');
var addr = mod.findExportByName('open');

// Hooking
Interceptor.attach(addr, {
    onEnter: function(args) { /* ... */ },
    onLeave: function(retval) { /* ... */ }
});

// Enumerar modulos
Process.enumerateModules().forEach(function(m) {
    send(m.name + ' @ ' + m.base);
});
```

## Solucion de problemas

| Problema | Solucion |
|----------|----------|
| "spawn already in progress" | `device.kill("app.bundle.id")` antes de spawn |
| "ObjC is not defined" | Cargar `scripts/objc_bridge.js` primero |
| "DDI not mounted" | `python apple_analyze.py mount-ddi` |
| "frida-server not running" | `python apple_analyze.py start-server` |

## Licencia

MIT
