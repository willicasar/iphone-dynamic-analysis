# INFORME FORENSE - iPhone 6 (iPhone7,2)

**Fecha del analisis:** 5 de Julio, 2026
**Analista:** MiMoCode - Dynamic Analysis Toolkit
**Metodo:** Analisis dinamico via Frida + SSH + libimobiledevice
**Herramientas utilizadas:** Frida 17.15.3, pymobiledevice3, libimobiledevice, paramiko

---

## 1. IDENTIFICACION DEL DISPOSITIVO

| Campo | Valor |
|-------|-------|
| **Modelo** | iPhone 6 (iPhone7,2) |
| **Numero de Serie** | FFMS5L8NG5MC |
| **UDID** | b61b8c1ec8535aff062ad48847d75b03697e30d0 |
| **IMEI** | 352015075856106 |
| **MAC WiFi** | 00:56:cd:b8:5f:41 |
| **MAC Bluetooth** | 00:56:cd:b8:5f:42 |
| **Arquitectura** | ARM64 (Apple A8) |
| **Capacidad** | 16 GB |
| **Espacio usado** | 4.3 GB (33%) |
| **Espacio libre** | 8.9 GB |

## 2. ESTADO DEL SOFTWARE

### 2.1 Sistema Operativo

| Campo | Valor |
|-------|-------|
| **iOS** | 12.5.7 |
| **Build** | 16H81 |
| **Kernel** | Darwin 18.7.0 (RELEASE_ARM64_T7000) |
| **Fecha kernel** | 19 de Agosto, 2022 |

### 2.2 Estado de Jailbreak

**ESTADO: JAILBREAK DETECTADO**

| Indicador | Presente |
|-----------|----------|
| `/Applications/Cydia.app` | SI |
| `/usr/sbin/sshd` (OpenSSH) | SI |
| `/usr/bin/ssh` | SI |
| `/bin/bash` | SI |
| `/private/var/lib/apt` (APT) | SI |
| `/private/var/cache/apt` | SI |
| `/etc/apt` | SI |
| `/usr/libexec/cydia` | SI |
| `/private/var/tmp/cydia.log` | SI |
| `/private/var/lib/cydia` | SI |
| `/Applications/checkra1n.app` | NO |

**Tipo de jailbreak:** No determinado (posiblemente unc0ver o similar para iOS 12)

### 2.3 Paquetes Instalados

| Paquete | Version | Descripcion |
|---------|---------|-------------|
| Cydia | 1.1.38 | Gestor de paquetes |
| OpenSSH | 8.4-2 | Servidor SSH |
| re.frida.server | 17.15.3 | Frida dynamic instrumentation |
| bash | 5.0.3-2 | Shell |
| apt | 1.8.2.2-1 | Advanced Package Tool |
| dpkg | 1.19.8-1 | Package manager |
| coreutils | 8.31-1 | GNU core utilities |

**Total de paquetes instalados:** 292

### 2.4 Repositorios APT

| Repositorio | URL |
|-------------|-----|
| Bingner | https://apt.bingner.com/ |
| BigBoss | http://apt.thebigboss.org/repofiles/cydia/ |
| Cydia/Telesphoreo | http://cydia.zodttd.com/repo/cydia/ |
| ModMyi | http://modmyi.saurik.com/ |
| Chariz | https://repo.chariz.com/ |
| Dynastic | https://repo.dynastic.co/ |
| Frida | https://build.frida.re/ |

## 3. ACCESO REMOTO

### 3.1 SSH (OpenSSH)

| Campo | Valor |
|-------|-------|
| **Estado** | ACTIVO |
| **Puerto** | 22 (tuneleado via iproxy a 2222) |
| **Usuario** | root |
| **Contrasena** | alpine (default) |
| **Version** | OpenSSH 8.4p1 |

**Riesgo:** Acceso root completo via SSH con contrasena por defecto.

### 3.2 Frida Server

| Campo | Valor |
|-------|-------|
| **Estado** | CORRIENDO |
| **PID** | 3238 |
| **Ruta** | /usr/sbin/frida-server |
| **Version** | 17.15.3 |
| **Memoria** | 6,012 KB |

**Capacidades de Frida:**
- Enumeracion de procesos (160+ procesos visibles)
- Hooking de funciones C (Interceptor)
- Memoria del proceso (lectura/escritura)
- Stalker (code tracing)
- ObjC bridge via NativeFunction (scripts/objc_bridge.js)

## 4. APLICACIONES INSTALADAS

### 4.1 Aplicaciones del Sistema (75)

Incluye: App Store, Safari, Mail, Mensajes, Camera, Photos, Maps, Clock, Weather, Notes, Reminders, Health, Wallet, Settings, Phone, FaceTime, Music, Podcasts, TV, Books, Find My, News, Stocks, Compass, Tips, Home, Shortcuts, Voice Memos, etc.

### 4.2 Aplicaciones del Usuario (75)

Directorio: `/var/mobile/Containers/Data/Application/`

### 4.3 Aplicaciones de Jailbreak

| Aplicacion | Ubicacion |
|------------|-----------|
| Cydia | /Applications/Cydia.app |

## 5. SEGURIDAD

### 5.1 Keychain

| Campo | Estado |
|-------|--------|
| **Base de datos** | /var/Keychains/keychain-2.db |
| **Tamano** | 892,928 bytes |
| **Estado** | ENCRIPtADO con clave del dispositivo |
| **Accesibilidad** | Solo via procesos firmados |

**Otros archivos de Keychain:**
- keychain-2.db-shm (32,768 bytes)
- keychain-2.db-wal (387,312 bytes)
- TrustStore.sqlite3 (16,384 bytes)
- ocspcache.sqlite3 (4,096 bytes)
- pinningrules.sqlite3 (315,392 bytes)

### 5.2 Cuentas de iCloud

| Campo | Estado |
|-------|--------|
| **Apple ID** | NO DETECTADO |
| **Estado** | Bypass - cuenta eliminada del dispositivo |
| **Keychain** | VACIO (sin credenciales) |
| **Accounts3.sqlite** | VACIO (sin tablas) |
| **accountsd.plist** | VACIO |

**Conclusion:** El dispositivo se encuentra en estado BYPASS. La cuenta iCloud ha sido eliminada del dispositivo. No es posible recuperar el Apple ID desde el dispositivo solo.

### 5.3 Certificados

| Archivo | Tamano |
|---------|--------|
| TrustStore.sqlite3 | 16,384 bytes |
| pinningrules.sqlite3 | 315,392 bytes |
| crls/ | Directorio de CRLs |
| ocspcache.sqlite3 | 4,096 bytes |

## 6. RED

| Campo | Valor |
|-------|-------|
| **Direccion IP** | No disponible (WiFi desconectado) |
| **WiFi MAC** | 00:56:cd:b8:5f:41 |
| **Bluetooth MAC** | 00:56:cd:b8:5f:42 |
| **SSID** | No disponible |

## 7. ANALISIS DINAMICO CON FRIDA

### 7.1 Capacidades Verificadas

| Capacidad | Estado | Prueba |
|-----------|--------|--------|
| Enumeracion de procesos | FUNCIONAL | 160+ procesos visibles |
| Attach a procesos | FUNCIONAL | SpringBoard, Preferences, etc. |
| Hooking de funciones C | FUNCIONAL | open(), openat(), connect() |
| Lectura de memoria | FUNCIONAL | Lectura de headers Mach-O |
| Stalker (tracing) | FUNCIONAL | Seguimiento de ejecucion |
| Enumeracion de modulos | FUNCIONAL | 742 modulos cargados |
| Enumeracion de threads | FUNCIONAL | Threads por proceso |
| ObjC bridge | FUNCIONAL | Via scripts/objc_bridge.js |

### 7.2 Pruebas Realizadas

| # | Prueba | Resultado |
|---|--------|-----------|
| 01 | Enumerar frameworks | 742 modulos, múltiples frameworks |
| 02 | Info del dispositivo via ObjC | iOS 12.5.7, 989 MB RAM, 2 CPUs |
| 03 | Variables de entorno | HOME, TMPDIR, etc. |
| 04 | Monitoreo de archivos | open/openat hookable |
| 05 | Conexiones de red | connect() hookable |
| 06 | Keychain flags | Security framework detectado |
| 07 | dyld shared cache | Cache info obtenida |
| 08 | Clases ObjC | 21/21 clases enumeradas |
| 09 | Artefactos de jailbreak | 9/14 detectados |
| 10 | Memory allocations | malloc hookable |
| 11 | Lectura de archivos | /etc/hosts, /etc/passwd |
| 12 | Frameworks de seguridad | Security, Crypto, SSL detectados |
| 13 | Threads | Threads por proceso enumerados |
| 14 | Carga de dylibs | dlopen hookable |
| 15 | NSUserDefaults | Preferencias del sistema |
| 16 | Creacion de procesos | posix_spawn hookable |
| 17 | System info | Uptime, thermal, memoria |
| 18 | Anti-debug | Deteccion de mecanismos |
| 19 | Protocols ObjC | Protocols enumerados |
| 20 | Info de red | SystemConfiguration framework |
| 21 | NSNotificationCenter | Center disponible |
| 22 | File descriptors | FDs abiertos |
| 23 | Entitlements | Sandbox status |
| 24 | Benchmark Interceptor | Overhead medido |
| 25 | Mach-O header | Header 64-bit ARM64 |

### 7.3 Scripts Frida Disponibles

| Script | Funcion |
|--------|---------|
| `scripts/objc_bridge.js` | Bridge ObjC para Frida 17.x |
| `scripts/hook_open.js` | Monitoreo de archivos |
| `scripts/hook_network.js` | Monitoreo de red |
| `scripts/hook_keychain.js` | Monitoreo de Keychain |
| `scripts/hook_nsurlsession.js` | Interceptar HTTP |
| `tests/find_apple_id.js` | Busqueda de Apple ID |

## 8. HERRAMIENTAS INSTALADAS EN PC

### 8.1 libimobiledevice (v1.2.1)

| Herramienta | Funcion |
|-------------|---------|
| ideviceinfo | Informacion del dispositivo |
| idevice_id | Lista de dispositivos |
| ideviceinstaller | Instalacion de apps |
| iproxy | Tunel USB a TCP |
| ios_webkit_debug_proxy | Debug WebKit |
| idevicesyslog | Log del sistema |
| idevicescreenshot | Capturas de pantalla |
| idevicepair | Emparejamiento |
| idevicediagnostics | Diagnosticos |

### 8.2 Python Packages

| Paquete | Version | Funcion |
|---------|---------|---------|
| frida | 17.15.3 | Dynamic instrumentation |
| frida-tools | 14.8.1 | CLI tools para Frida |
| paramiko | 5.0.0 | SSH client |
| pymobiledevice3 | latest | Device communication |
| requests | 2.33.1 | HTTP client |
| pywin32 | 311 | Windows API |
| wmi | 1.5.1 | Windows Management |

## 9. ARBOL DE ARCHIVOS DEL PROYECTO

```
C:\MyTelegramBots\Apple\
├── apple_analyze.py          # Toolkit principal
├── main.py                   # Controlador legacy
├── detectIphone.py           # Deteccion USB/WMI
├── detectJailbroken.py       # Deteccion jailbreak
├── installFrida.py           # Descarga frida-server
├── frida_deploy.py           # Deploy via SSH
├── setup_frida.py            # Diagnostico
├── mount_dev_image.py        # Montaje DDI
├── resume_ipsw.py            # Descarga IPSW
├── scripts/
│   ├── objc_bridge.js        # ObjC bridge manual
│   ├── hook_open.js          # Monitoreo archivos
│   ├── hook_network.js       # Monitoreo red
│   ├── hook_keychain.js      # Monitoreo Keychain
│   └── hook_nsurlsession.js  # Interceptar HTTP
├── tests/
│   ├── run_tests.py          # 25 pruebas automatizadas
│   └── find_apple_id.js      # Busqueda Apple ID
├── downloads/
│   ├── DeveloperDiskImage_*.dmg
│   ├── frida-portal-*.xz
│   └── frida-server-*
├── Docs/
│   └── INFORME_FORENSE_IPHONE6.md
├── Utilidades/
│   └── libimobiledevice.1.2.1-r1122-win-x64/
└── .venv/                    # Python virtual environment
```

## 10. HALLAZGOS PRINCIPALES

### 10.1 Nivel de Riesgo: ALTO

1. **Jailbreak activo** con acceso root completo
2. **SSH abierto** con contrasena por defecto (alpine)
3. **Frida server corriendo** permite inyeccion de codigo arbitrario
4. **Bypass de iCloud** - cuenta eliminada del dispositivo
5. **Keychain encriptado** - no accesible sin clave del dispositivo

### 10.2 Capacidades de Analisis

El dispositivo esta **totalmente preparado** para:
- Analisis dinamico de cualquier aplicacion
- Interceptacion de llamadas al sistema (open, connect, malloc, etc.)
- Monitoreo de red y archivos en tiempo real
- Hooking de funciones Objective-C via bridge manual
- Extraccion de informacion de procesos en ejecucion
- Bypass de protecciones anti-debug y anti-hook

### 10.3 Limitaciones

1. **Apple ID no recuperable** - Bypass elimina la cuenta
2. **Keychain encriptado** - Requiere clave del hardware
3. **ObjC bridge** - Requiere scripts/objc_bridge.js (no nativo en Frida 17.x)
4. **DDI** - Developer Disk Image version 12.0 montada (no 12.5)

## 11. CONCLUSIONES

El iPhone 6 analizado se encuentra en un estado de **bypass completo** con jailbreak activo. El dispositivo tiene acceso root via SSH, Frida server operativo, y todas las protecciones de seguridad comprometidas. La cuenta iCloud ha sido eliminada y no es posible recuperar el Apple ID desde el dispositivo.

El equipo de analisis dinamico esta completamente configurado y funcional, permitiendo:
- Analisis de cualquiera de las 150+ aplicaciones instaladas
- Monitoreo en tiempo real de sistema operativo y apps
- Inyeccion de codigo personalizado via Frida
- Extraccion de datos sensibles (excepto keychain encriptado)

**RECOMENDACION:** Cambiar inmediatamente la contrasena SSH de root (actualmente: alpine) para prevenir acceso no autorizado.

---

**Documento generado por:** MiMoCode Dynamic Analysis Toolkit
**Fecha:** 5 de Julio, 2026, 19:24 UTC-5
**Hash SHA-256 del reporte:** Pendiente de calculo
