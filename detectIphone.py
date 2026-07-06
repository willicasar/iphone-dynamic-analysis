# detectIphone.py
import wmi
import subprocess
import os
import time
import logging
import re

class IPhoneDetector:
    def __init__(self):
        self.tools_path = r"Utilidades\libimobiledevice.1.2.1-r1122-win-x64"
        self.ideviceinfo = os.path.join(self.tools_path, "ideviceinfo.exe")
        self.wmi_handle = wmi.WMI()
        self.previous_devices = set()
        self._inject_apple_dlls()

    def _inject_apple_dlls(self):
        common_program_files = os.environ.get("CommonProgramFiles", "C:\\Program Files\\Common Files")
        common_program_files_x86 = os.environ.get("CommonProgramFiles(x86)", "C:\\Program Files (x86)\\Common Files")

        apple_dirs = [
            os.path.join(common_program_files, "Apple", "Mobile Device Support"),
            os.path.join(common_program_files, "Apple", "Apple Application Support"),
            os.path.join(common_program_files, "Apple", "CoreVideo"),
            os.path.join(common_program_files_x86, "Apple", "Mobile Device Support"),
            os.path.join(common_program_files_x86, "Apple", "Apple Application Support"),
        ]

        found_at_least_one = False
        for d in apple_dirs:
            if os.path.exists(d):
                os.environ["PATH"] = d + os.pathsep + os.environ["PATH"]
                logging.debug(f"Añadido al PATH: {d}")
                found_at_least_one = True

        if not found_at_least_one:
            logging.warning("No se encontraron las librerías de Apple.")

    def ensure_service_running(self):
        try:
            query = subprocess.run(["sc", "query", "Apple Mobile Device Service"], capture_output=True, text=True)
            if "RUNNING" not in query.stdout:
                logging.info("El servicio de Apple está detenido. Iniciando...")
                subprocess.run(["sc", "start", "Apple Mobile Device Service"], capture_output=True)
                time.sleep(2)
            return True
        except Exception as e:
            logging.error(f"Error al gestionar el servicio: {e}")
            return False

    def get_info_field(self, key):
        try:
            result = subprocess.run(
                f'"{self.ideviceinfo}" -k {key}',
                capture_output=True,
                text=True,
                timeout=5,
                shell=True
            )
            if result.returncode == 0:
                return result.stdout.strip()
        except Exception:
            pass
        return None

    def get_device_info_normal(self):
        self.ensure_service_running()
        logging.info("--- Intentando conectar con el iPhone (Modo Normal) ---")

        udid = self.get_info_field("UniqueDeviceID")
        if not udid:
            time.sleep(1)
            udid = self.get_info_field("UniqueDeviceID")

        if not udid:
            logging.warning("No se pudo obtener el UDID. Verifica confianza.")
            return None

        return {
            "udid": udid,
            "modelo_code": self.get_info_field("ProductType"),
            "ios": self.get_info_field("ProductVersion"),
            "imei": self.get_info_field("InternationalMobileEquipmentIdentity"),
            "serial": self.get_info_field("SerialNumber"),
            "nombre": self.get_info_field("DeviceName")
        }

    def parse_device_info_from_wmi(self, device_id):
        info = {"SRNM": None, "ECID": None, "CPID": None, "IBFL": None, "PID": None, "VID": None}
        vid_match = re.search(r'VID_([0-9A-F]{4})', device_id.upper())
        pid_match = re.search(r'PID_([0-9A-F]{4})', device_id.upper())
        if vid_match: info["VID"] = vid_match.group(1)
        if pid_match: info["PID"] = pid_match.group(1)

        srnm_match = re.search(r'SRNM:\[([^\]]+)\]', device_id)
        if srnm_match: info["SRNM"] = srnm_match.group(1)
        ecid_match = re.search(r'ECID:([0-9A-F]+)', device_id)
        if ecid_match: info["ECID"] = ecid_match.group(1)
        cpid_match = re.search(r'CPID:([0-9A-F]+)', device_id)
        if cpid_match: info["CPID"] = cpid_match.group(1)
        ibfl_match = re.search(r'IBFL:([0-9A-F]+)', device_id)
        if ibfl_match: info["IBFL"] = ibfl_match.group(1)
        return info

    def identify_mode_from_wmi_info(self, info):
        pid = info.get("PID")
        cpid = info.get("CPID")
        ibfl = info.get("IBFL")
        if pid == "1281":
            return "RECOVERY" if cpid and ibfl else "DFU"
        elif pid == "12A8":
            return "NORMAL"
        else:
            return "OTRO"

    def get_current_apple_devices(self):
        current_devices = set()
        for dev in self.wmi_handle.Win32_PnPEntity():
            if dev.DeviceID and "VID_05AC" in dev.DeviceID.upper():
                current_devices.add(dev.DeviceID)
        return current_devices

    def log_device_info(self, device_id, event_type):
        wmi_info = self.parse_device_info_from_wmi(device_id)
        mode = self.identify_mode_from_wmi_info(wmi_info)
        print(f"\n[{event_type}] Modo: {mode}")
        print(f"  PID: {wmi_info['PID']}, VID: {wmi_info['VID']}")

        if wmi_info['SRNM']: print(f"  Número de serie (WMI): {wmi_info['SRNM']}")
        if wmi_info['ECID']: print(f"  ECID (WMI): {wmi_info['ECID']}")
        if wmi_info['CPID']: print(f"  CPID (WMI): {wmi_info['CPID']}")
        if wmi_info['IBFL']: print(f"  IBFL (WMI): {wmi_info['IBFL']}")

        if mode == "NORMAL":
            print("  Intentando obtener info detallada via ideviceinfo...")
            detailed_info = self.get_device_info_normal()
            if detailed_info:
                print(f"  Nombre: {detailed_info['nombre']}")
                print(f"  Modelo: {detailed_info['modelo_code']}")
                print(f"  iOS: {detailed_info['ios']}")
                print(f"  IMEI: {detailed_info['imei']}")
                print(f"  Serial: {detailed_info['serial']}")
                print(f"  UDID: {detailed_info['udid']}")
                # Devolver la info para que otros módulos puedan usarla
                return detailed_info
            else:
                print("  Info detallada: No disponible (verifica confianza)")
        print("-" * 50)
        return None

    def monitor(self, interval=2):
        print("Iniciando monitoreo de dispositivos Apple (Ctrl+C para detener)...")
        try:
            while True:
                current_devices = self.get_current_apple_devices()
                new_devices = current_devices - self.previous_devices
                for device_id in new_devices:
                    info = self.log_device_info(device_id, "+ CONECTADO")
                    if info and info.get("udid"): # Si se detectó un dispositivo confiable
                        self.on_device_connected(info)

                removed_devices = self.previous_devices - current_devices
                for device_id in removed_devices:
                    print(f"\n[- DESCONECTADO] DeviceID: {device_id}")
                    print("-" * 50)

                self.previous_devices = current_devices
                time.sleep(interval)

        except KeyboardInterrupt:
            print("\n\nMonitoreo detenido por el usuario.")

    def on_device_connected(self, device_info):
        """Callback para cuando se conecta un dispositivo en modo Normal."""
        # Este método puede ser sobrescrito o llamado por otros módulos
        pass