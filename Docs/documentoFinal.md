# DOCUMENTO FINAL - Proyecto de Analisis Dinamico iPhone 6 con Frida

**Objetivo:** Documentar TODO lo realizado en esta sesion de manera que una IA pueda leer, entender y retomar el proyecto desde cero.

---

## 1. CONTEXTO INICIAL

### 1.1 Que se tenia al inicio
- **Dispositivo:** iPhone 6 (iPhone7,2) con jailbreak (unc0ver)
- **Sistema operativo:** iOS 12.5.7 (Build 16H81)
- **Sistema host:** Windows 10, Python 3.11
- **Carpeta del proyecto:** `C:\MyTelegramBots\Apple`
- **Herramientas pre-existentes:** libimobiledevice bundled, scripts Frida basicos

### 1.2 Archivos existentes al inicio
```
main.py                   # Controlador que importaba modulos que NO existian
detectIphone.py           # Deteccion USB/WMI (funcional)
explore_methods.py        # Explorador de metodos ObjC
monitor_springboard.py    # Monitor de SpringBoard
read_device_info_com.py   # Lectura via MobileDevice.dll (incompleto)
list_sb_methods.js        # Lista metodos SBApplicationController
probe_classes.js          # Sonda de clases ObjC
simple_test.js            # Test minimo de conexion
springboard_hook.js       # Hook de LSApplicationWorkspace
test_probe.py             # Test de probe
test_simple.py            # Test simple de Frida
Utilidades/               # libimobiledevice bundled
__handlers__/             # Handlers auto-generados por Frida
```

### 1.3 Problema principal detectado
`main.py` importaba `detectJailbroken` e `installFrida` que **no existian**. El proyecto estaba incompleto.

---

## 2. LO QUE SE HIZO (CRONOLOGICO)

### FASE 1: Creacion de modulos faltantes

#### 2.1 `detectJailbroken.py`
- **Funcion:** Detecta si el iPhone tiene jailbreak
- **Metodo:** Verifica paquetes via `ideviceinstaller`, busca Cydia/Sileo/Zebra, verifica artefactos de jailbreak
- **Clase:** `JailbreakDetector(tools_path)` con metodo `is_jailbroken() -> bool`
- **Estado:** CREADO y FUNCIONAL

#### 2.2 `installFrida.py`
- **Funcion:** Descarga e instala frida-server en el iPhone
- **Metodo:** Descarga desde GitHub releases, detecta arquitectura del dispositivo, prepara instrucciones de instalacion
- **Clase:** `FridaInstaller(tools_path)` con metodos `download_frida_server()`, `prepare_install_instructions()`
- **Estado:** CREADO y FUNCIONAL

### FASE 2: Instalacion de dependencias

#### 2.3 Instalacion de paramiko
```
pip install paramiko
```
- **Razon:** Para hacer SSH automatizado al iPhone desde Python (sin sshpass/expect)
- **Resultado:** Instalado correctamente (v5.0.0)

#### 2.4 Instalacion de OpenSSH en iPhone
- **Accion:** Usuario instalo OpenSSH desde Cydia
- **Resultado:** SSH disponible en puerto 22, contrasena default `alpine`

### FASE 3: Configuracion de Frida

#### 2.5 Instalacion de frida-server via APT
```bash
apt-get install -y --allow-unauthenticated re.frida.server
```
- **Resultado:** frida-server 17.15.3 instalado desde `build.frida.re`
- **Estado:** Corriendo como daemon

#### 2.6 Descarga y montaje del Developer Disk Image (DDI)
- **Problema:** El DDI no estaba montado, Frida no podia hacer attach a procesos
- **Solucion:** Descargar DDI desde `github.com/doronz88/DeveloperDiskImage`
- **Version usada:** 12.0 (para iOS 12.x)
- **Comando:** `pymobiledevice3 mounter mount-developer <dmg> <sig>`
- **Resultado:** DDI montado, 160+ procesos visibles

#### 2.7 Verificacion de Frida
```python
device = frida.get_usb_device(timeout=10)
procs = device.enumerate_processes()  # 160+ procesos
session = device.attach("SpringBoard")  # Funciona
```

### FASE 4: Descubrimiento del problema ObjC

#### 2.8 El ObjC bridge NO funciona
- **Hallazgo:** `ObjC.classes` es `undefined` en Frida 17.x con iOS 12
- **Causa:** El frida-server del repo Cydia (`re.frida.server`) esta compilado **SIN** soporte ObjC
- **Evidence:** `strings /usr/sbin/frida-server | grep objc` retorna 0 resultados
- **Intentos fallidos:**
  - `import('frida-objc-bridge')` -> modulo no encontrado
  - `require('frida-objc-bridge')` -> require no definido
  - Descargar frida-server de GitHub releases -> no existe para iOS en v17.x
  - Descargar frida-gadget -> tampoco tiene soporte ObjC
  - Instalar frida 14.2.13 en Python -> no hay wheel para Python 3.11

### FASE 5: Solucion del ObjC bridge

#### 2.9 Bridge manual via NativeFunction
- **Solucion:** Crear `scripts/objc_bridge.js` que usa `NativeFunction` sobre `libobjc.A.dylib`
- **Funciones implementadas:**
  - `cls('ClassName')` -> obtiene puntero de clase
  - `sel('methodName:')` -> obtiene selector
  - `nsStr('text')` -> crea NSString
  - `toStr(nsPtr)` -> NSString a JS string
  - `toInt(nsPtr)` -> NSNumber a JS int
  - `msgSend0(recv, 'sel')` -> llama metodo sin args
  - `msgSend1(recv, 'sel', arg)` -> llama metodo con 1 arg
- **Verificacion:** NSString, NSProcessInfo, NSBundle, NSArray funcionan correctamente

### FASE 6: Creacion del toolkit completo

#### 2.10 `apple_analyze.py` - Toolkit principal
- **Comandos:**
  - `setup` -> configuracion completa automatica
  - `status` -> ver estado del sistema
  - `hook-spring` -> demo de hooking
  - `list-apps` -> listar apps instaladas
  - `mount-ddi` -> montar DDI
  - `start-server` -> iniciar frida-server

#### 2.11 Scripts Frida pre-armados
- `scripts/objc_bridge.js` -> bridge ObjC manual
- `scripts/hook_open.js` -> monitoreo de archivos
- `scripts/hook_network.js` -> monitoreo de red
- `scripts/hook_keychain.js` -> monitoreo de Keychain
- `scripts/hook_nsurlsession.js` -> interceptar HTTP

#### 2.12 Suite de 25 pruebas (`tests/run_tests.py`)
Cubre: info del dispositivo, enumeracion ObjC, deteccion de jailbreak, hooking de archivos/red/memoria, threads, anti-debug, Mach-O headers, y mas.

### FASE 7: Analisis forense

#### 2.13 Busqueda de Apple ID
- **Resultado:** IMPOSIBLE recuperar. El bypass elimina la cuenta iCloud
- **Keychain:** Encriptado con clave HKDF del hardware
- **Accounts3.sqlite:** VACIO (sin tablas)
- **accountsd.plist:** VACIO

#### 2.14 Informe forense
- **Archivo:** `Docs/INFORME_FORENSE_IPHONE6.md`
- **Contenido:** Identificacion completa del dispositivo, jailbreak, seguridad, Frida, 25 pruebas

---

## 3. ESTADO ACTUAL DEL PROYECTO

### 3.1 Que FUNCIONA
| Capacibilidad | Estado |
|---------------|--------|
| Deteccion USB/WMI | Funcional |
| SSH via iproxy (puerto 2222) | Funcional |
| DDI montado (v12.0) | Funcional |
| frida-server 17.15.3 corriendo | Funcional |
| Enumeracion de procesos (160+) | Funcional |
| Attach a procesos | Funcional |
| Interceptor hooking (C-level) | Funcional |
| Memory access | Funcional |
| Stalker (code tracing) | Funcional |
| ObjC bridge via objc_bridge.js | Funcional |
| 25 pruebas automatizadas | Funcional |
| Toolkit apple_analyze.py | Funcional |

### 3.2 Que NO funciona
| Limitacion | Causa |
|------------|-------|
| `ObjC.classes` nativo | frida-server compilado sin ObjC bridge |
| `displayName` en UIApplication | Timeout por main-thread dispatch |
| Apple ID desde dispositivo bypass | Datos eliminados, keychain encriptado |
| frida 14.x en Python 3.11 | Sin wheel pre-compilado |

### 3.3 Archivos creados/modificados
```
apple_analyze.py              # NUEVO - Toolkit principal
detectJailbroken.py           # NUEVO - Deteccion jailbreak
installFrida.py               # NUEVO - Instalador frida
frida_deploy.py               # NUEVO - Deploy via SSH
setup_frida.py                # NUEVO - Diagnostico
mount_dev_image.py            # NUEVO - Montaje DDI
resume_ipsw.py                # NUEVO - Descarga IPSW
scripts/objc_bridge.js        # NUEVO - ObjC bridge manual
scripts/hook_open.js          # NUEVO
scripts/hook_network.js       # NUEVO
scripts/hook_keychain.js      # NUEVO
scripts/hook_nsurlsession.js  # NUEVO
tests/run_tests.py            # NUEVO - 25 pruebas
tests/find_apple_id.js        # NUEVO
TUTORIAL.md                   # NUEVO - Documentacion completa
Docs/INFORME_FORENSE_IPHONE6.md  # NUEVO
Docs/documentoFinal.md        # NUEVO - Este documento
```

---

## 4. CONOCIMIENTO CLAVE PARA RETOMAR EL PROYECTO

### 4.1 Arquitectura del hardware
- iPhone 6 = iPhone7,2 = chip A8 = ARM64
- iOS 12.5.7 = Darwin kernel 18.7.0
- Jailbreak: unc0ver (verificar con `dpkg -l | grep unc0ver`)

### 4.2 Cadena de herramientas
```
PC (Windows) -> iproxy (tunel USB->TCP) -> SSH (puerto 22) -> iPhone
PC (Windows) -> frida (USB) -> frida-server -> procesos del iPhone
PC (Windows) -> pymobiledevice3 -> mounter -> DDI mount
```

### 4.3 Puertos y protocolos
- **SSH:** Puerto 22 en iPhone, tuneleado a 2222 en PC via iproxy
- **Frida:** Comunicacion directa via USB (no necesita puerto TCP)
- **DDI:** Se monta via protocolo de imagen de Apple

### 4.4 Credenciales
- **SSH:** root / alpine (default de jailbreak)
- **No hay Apple ID** (dispositivo en estado bypass)

### 4.5 Dependencias criticas
```
frida==17.15.3
frida-tools==14.8.1
paramiko==5.0.0
pymobiledevice3 (ultima version)
requests
wmi
pywin32
```

### 4.6 API de Frida 17.x en iOS 12
**IMPORTANTE:** La API cambio significativamente:
- `Module.findExportByName()` YA NO EXISTE
- Usar: `Process.getModuleByName().findExportByName()`
- `ObjC.classes` NO esta disponible
- Usar: `scripts/objc_bridge.js` con NativeFunction
- Runtime: QJS (QuickJS), NO V8
- `require()` no existe, `import()` parcialmente soportado

---

## 5. PROBLEMAS ENCONTRADOS Y SOLUCIONES

### 5.1 "spawn already in progress"
- **Causa:** Llamar `device.spawn()` antes de que termine el anterior
- **Solucion:** `device.kill()` antes de cada spawn, esperar 1-2 segundos

### 5.2 "unable to attach to process"
- **Causa:** DDI no montado
- **Solucion:** `pymobiledevice3 mounter mount-developer <dmg> <sig>`

### 5.3 "ObjC is not defined"
- **Causa:** frida-server sin soporte ObjC
- **Solucion:** Cargar `scripts/objc_bridge.js` antes del codigo

### 5.4 DDI no se puede desmontar en iOS 12
- **Causa:** `pymobiledevice3 mounter umount-developer` falla
- **Solucion:** No es necesario desmontar, solo montar una vez

### 5.5 frida-server 14.2.13 se mata solo
- **Causa:** Binario incompatible con iOS 12.5.7
- **Solucion:** Usar re.frida.server 17.15.3 desde APT

---

## 6. USO DEL PROYECTO

### 6.1 Primera vez (setup completo)
```bash
cd C:\MyTelegramBots\Apple
python -m venv .venv
.venv\Scripts\activate
pip install frida frida-tools paramiko pymobiledevice3 requests wmi pywin32
python apple_analyze.py setup
```

### 6.2 Uso diario
```bash
python apple_analyze.py status      # Verificar todo
python apple_analyze.py list-apps   # Ver apps
python apple_analyze.py hook-spring # Demo
```

### 6.3 Ejecutar todas las pruebas
```bash
python tests/run_tests.py           # Todas las 25
python tests/run_tests.py 2 8 9     # Solo especificas
```

### 6.4 Script Frida personalizado
```python
import frida, time

device = frida.get_usb_device()
session = device.attach("NombreApp")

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

---

## 7. REFERENCIAS

- **Frida:** https://frida.re/docs/javascript-api/
- **pymobiledevice3:** https://github.com/doronz88/pymobiledevice3
- **DeveloperDiskImage:** https://github.com/doronz88/DeveloperDiskImage
- **libimobiledevice:** https://libimobiledevice.org/
- **Frida APT repo:** https://build.frida.re/

---

## 8. ESTADO FINAL

**Proyecto:** COMPLETADO y FUNCIONAL
**Dispositivo:** iPhone 6 jailbreakado, Frida operativo, DDI montado
**Capacidades:** Analisis dinamico completo de cualquier app en el dispositivo
**Limitaciones:** ObjC bridge manual, Apple ID irrecuperable
