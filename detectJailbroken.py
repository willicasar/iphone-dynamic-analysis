import subprocess
import os
import logging
import re

class JailbreakDetector:
    def __init__(self, tools_path):
        self.tools_path = tools_path
        self.ideviceinfo = os.path.join(tools_path, "ideviceinfo.exe")
        self.ideviceinstaller = os.path.join(tools_path, "ideviceinstaller.exe")
        self.idevice_id = os.path.join(tools_path, "idevice_id.exe")
        self._jailbreak_indicators = []

    def _run_tool(self, tool, args=None, timeout=10):
        cmd = [tool]
        if args:
            cmd.extend(args)
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout
            )
            return result.stdout.strip(), result.stderr.strip(), result.returncode
        except FileNotFoundError:
            return None, "Tool not found", -1
        except subprocess.TimeoutExpired:
            return None, "Timeout", -1
        except Exception as e:
            return None, str(e), -1

    def _check_device_connected(self):
        out, err, rc = self._run_tool(self.idevice_id, ["-l"])
        if rc == 0 and out and out.strip():
            return True
        return False

    def _check_package_manager(self):
        out, err, rc = self._run_tool(self.ideviceinstaller, ["-l"], timeout=15)
        if rc == 0 and out:
            lines = [l.strip() for l in out.splitlines() if l.strip() and not l.startswith("Total")]
            if len(lines) > 0:
                self._jailbreak_indicators.append(f"Package manager accessible ({len(lines)} packages)")
                return True
        return False

    def _check_cydia_installed(self):
        out, err, rc = self._run_tool(self.ideviceinstaller, ["-l"])
        if rc == 0 and out:
            if "cydia" in out.lower() or "sileo" in out.lower() or "zebra" in out.lower() or " Installer" in out:
                self._jailbreak_indicators.append("Jailbreak store detected in installed packages")
                return True
        return False

    def _check_ssh(self):
        out, err, rc = self._run_tool(self.ideviceinfo, ["-k", "WiFiAddress"])
        if rc == 0 and out:
            pass
        out2, err2, rc2 = self._run_tool(
            self.ideviceinfo, ["-k", "PasswordConfigured"]
        )
        return False

    def _check_filesystem_via_afc(self):
        try:
            result = subprocess.run(
                ["dir", "\\\\?\\usb#vid_05ac&pid_12a8"],
                capture_output=True, text=True, timeout=5
            )
        except:
            pass
        return False

    def _check_ideviceinfo_indicators(self):
        checks = {
            "PasswordProtected": None,
            "FirmwareVersion": None,
            "BasebandFirmwareVersion": None,
        }
        for key in checks:
            out, err, rc = self._run_tool(self.ideviceinfo, ["-k", key])
            if rc == 0 and out:
                checks[key] = out.strip()

        firmware = checks.get("FirmwareVersion", "")
        if firmware and ("CydiaSubstrate" in firmware or "SubstrateLoader" in firmware):
            self._jailbreak_indicators.append("CydiaSubstrate detected in firmware")
            return True
        return False

    def _check_jailbreak_via_app_list(self):
        out, err, rc = self._run_tool(self.ideviceinstaller, ["-l"])
        if rc != 0 or not out:
            return False

        jailbreak_apps = [
            "cydia", "sileo", "zebra", " Installer",
            "substrate", "activator", "PreferenceLoader",
            "Substitute", "libhooker", "Ellekit",
            "filza", "terminal", "openssh", "dropbear",
            "iFile", "NewTerm", "AltStore", "TrollStore"
        ]
        out_lower = out.lower()
        found = [app for app in jailbreak_apps if app.lower() in out_lower]
        if found:
            self._jailbreak_indicators.append(f"Jailbreak packages found: {', '.join(found)}")
            return True
        return False

    def _check_tweaks_via_ideviceinfo(self):
        out, err, rc = self._run_tool(self.ideviceinfo, ["-k", "ProductVersion"])
        if rc == 0 and out:
            ios_version = out.strip()
            major = int(ios_version.split(".")[0]) if ios_version else 0
            if major >= 12:
                out2, err2, rc2 = self._run_tool(
                    self.ideviceinfo, ["-k", "PasswordProtected"]
                )
        return False

    def is_jailbroken(self):
        self._jailbreak_indicators = []

        if not self._check_device_connected():
            logging.warning("No device connected via USB")
            return False

        logging.info("Device detected via USB, running jailbreak checks...")

        checks = [
            ("Package manager", self._check_package_manager),
            ("Cydia/Sileo/Zebra", self._check_cydia_installed),
            ("Known jailbreak apps", self._check_jailbreak_via_app_list),
            ("Firmware indicators", self._check_ideviceinfo_indicators),
        ]

        results = {}
        for name, check_fn in checks:
            try:
                results[name] = check_fn()
            except Exception as e:
                logging.debug(f"Check '{name}' failed: {e}")
                results[name] = False

        is_jb = any(results.values())

        if is_jb:
            logging.info(f"Jailbreak DETECTED. Indicators: {self._jailbreak_indicators}")
        else:
            logging.info("No jailbreak indicators found")

        return is_jb

    def get_jailbreak_details(self):
        details = {
            "is_jailbroken": self.is_jailbroken(),
            "indicators": self._jailbreak_indicators.copy(),
        }

        out, err, rc = self._run_tool(self.ideviceinstaller, ["-l"])
        if rc == 0 and out:
            details["installed_packages_raw"] = out
            lines = [l.strip() for l in out.splitlines() if l.strip() and not l.startswith("Total")]
            details["package_count"] = len(lines)

        return details
