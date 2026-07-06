import os
import sys
import json
import zipfile
import shutil
import subprocess
import logging
import tempfile
import struct
import re
import io

try:
    import requests
except ImportError:
    requests = None

FRIDA_GITHUB_API = "https://api.github.com/repos/frida/frida/releases"
FRIDA_RELEASES_URL = "https://github.com/frida/frida/releases/download"

ARCH_MAP = {
    "arm": "frida-server-{version}-ios-arm.xz",
    "arm64": "frida-server-{version}-ios-arm64.xz",
}

class FridaInstaller:
    def __init__(self, tools_path):
        self.tools_path = tools_path
        self.ideviceinfo = os.path.join(tools_path, "ideviceinfo.exe")
        self.idevice_id = os.path.join(tools_path, "idevice_id.exe")
        self.ideviceinstaller = os.path.join(tools_path, "ideviceinstaller.exe")
        self.iproxy = os.path.join(tools_path, "iproxy.exe")
        self.download_dir = os.path.join(os.path.dirname(tools_path), "frida_downloads")
        os.makedirs(self.download_dir, exist_ok=True)

    def _get_local_frida_version(self):
        try:
            import frida
            return frida.__version__
        except ImportError:
            return None

    def _get_latest_release_tag(self):
        if not requests:
            return None
        try:
            resp = requests.get(FRIDA_GITHUB_API + "/latest", timeout=15)
            if resp.status_code == 200:
                data = resp.json()
                tag = data.get("tag_name", "")
                return tag.lstrip("v") if tag else None
        except Exception as e:
            logging.debug(f"Failed to fetch latest release: {e}")
        return None

    def _get_device_arch(self):
        try:
            result = subprocess.run(
                [self.ideviceinfo, "-k", "CPUArchitecture"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0 and result.stdout.strip():
                arch = result.stdout.strip().lower()
                if "arm64" in arch or "aarch64" in arch:
                    return "arm64"
                elif "arm" in arch:
                    return "arm"
        except Exception:
            pass

        try:
            result = subprocess.run(
                [self.ideviceinfo, "-k", "ProductType"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0 and result.stdout.strip():
                model = result.stdout.strip().lower()
                arm64_models = ["iphone6", "iphone6,", "iphone7", "iphone8", "iphone x",
                                "iphone10", "iphone11", "iphone12", "iphone13",
                                "iphone14", "iphone15", "ipad5", "ipad6", "ipad7",
                                "ipad8", "ipad pro", "ipod7"]
                for m in arm64_models:
                    if m in model:
                        return "arm64"
                return "arm"
        except Exception:
            pass

        return "arm64"

    def _get_ios_version(self):
        try:
            result = subprocess.run(
                [self.ideviceinfo, "-k", "ProductVersion"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
        except Exception:
            pass
        return None

    def download_frida_server(self, version=None, arch=None):
        if not requests:
            raise RuntimeError("'requests' library not installed. Run: pip install requests")

        local_ver = self._get_local_frida_version()
        if version is None:
            version = self._get_latest_release_tag()
            if version is None:
                version = local_ver
        if version is None:
            raise RuntimeError("Cannot determine Frida version. Specify manually.")

        if arch is None:
            arch = self._get_device_arch()

        logging.info(f"Target: frida-server {version} for {arch}")

        filename = ARCH_MAP.get(arch)
        if not filename:
            raise ValueError(f"Unsupported architecture: {arch}. Use 'arm' or 'arm64'.")

        filename = filename.format(version=version)
        download_url = f"{FRIDA_RELEASES_URL}/v{version}/{filename}"
        output_path = os.path.join(self.download_dir, filename)

        if os.path.exists(output_path):
            logging.info(f"File already downloaded: {output_path}")
            return output_path

        logging.info(f"Downloading: {download_url}")
        try:
            resp = requests.get(download_url, stream=True, timeout=60, allow_redirects=True)
            if resp.status_code != 200:
                raise RuntimeError(f"HTTP {resp.status_code} downloading frida-server")

            total = int(resp.headers.get("content-length", 0))
            downloaded = 0
            with open(output_path, "wb") as f:
                for chunk in resp.iter_content(chunk_size=8192):
                    f.write(chunk)
                    downloaded += len(chunk)
                    if total > 0:
                        pct = (downloaded / total) * 100
                        print(f"\r  Downloading: {pct:.1f}% ({downloaded}/{total})", end="", flush=True)
            print()

            logging.info(f"Downloaded: {output_path} ({downloaded} bytes)")
            return output_path

        except Exception as e:
            if os.path.exists(output_path):
                os.remove(output_path)
            raise RuntimeError(f"Download failed: {e}")

    def extract_server(self, xz_path):
        if xz_path.endswith(".xz"):
            import lzma
            base = xz_path[:-3]
            if os.path.exists(base):
                logging.info(f"Already extracted: {base}")
                return base
            logging.info(f"Extracting: {xz_path}")
            with lzma.open(xz_path, "rb") as f_in:
                with open(base, "wb") as f_out:
                    shutil.copyfileobj(f_in, f_out)
            logging.info(f"Extracted to: {base}")
            return base
        return xz_path

    def prepare_install_instructions(self, binary_path):
        ios_ver = self._get_ios_version()
        arch = self._get_device_arch()

        print("\n" + "=" * 60)
        print("  FRIDA-SERVER INSTALLATION GUIDE")
        print("=" * 60)
        print(f"\n  Binary:    {os.path.basename(binary_path)}")
        print(f"  Device:    {arch}")
        print(f"  iOS:       {ios_ver or 'unknown'}")
        print(f"  Size:      {os.path.getsize(binary_path)} bytes")

        print("\n--- METHOD 1: via SSH (recommended) ---")
        print("  1. Start SSH tunnel:")
        print(f'     "{self.iproxy}" 2222 22 &')
        print("  2. In another terminal, SSH into device:")
        print("     ssh root@127.0.0.1 -p 2222")
        print("  3. Upload and install:")
        print(f'     scp -P 2222 "{binary_path}" root@127.0.0.1:/tmp/frida-server')
        print("     ssh root@127.0.0.1 -p 2222")
        print("     cp /tmp/frida-server /usr/sbin/frida-server")
        print("     chmod 755 /usr/sbin/frida-server")
        print("     /usr/sbin/frida-server &")

        print("\n--- METHOD 2: via AFC2 (if AFC2 is installed) ---")
        afc_path = self._get_afc2_path()
        if afc_path:
            print(f"  Device AFC2 mount: {afc_path}")
            print(f'  Copy "{os.path.basename(binary_path)}" to:')
            print(f"     {afc_path}\\usr\\sbin\\frida-server")
        else:
            print("  AFC2 not detected. Install OpenSSH or AFC2 from Cydia/Sileo.")

        print("\n--- METHOD 3: via frida-tools (if device already has frida) ---")
        print(f'  frida-server {os.path.basename(binary_path)} --listen=0.0.0.0')
        print("  Then from PC: frida-ps -H 127.0.0.1:27042")

        print("\n--- VERIFY INSTALLATION ---")
        print("  After starting frida-server on device:")
        print("  frida-ps -U          (list processes)")
        print("  frida-ps -Uai        (list installed apps)")
        print("  frida-trace -U -i open   (trace open() calls)")
        print("=" * 60)

        return {
            "binary": binary_path,
            "arch": arch,
            "ios_version": ios_ver,
            "methods": ["ssh", "afc2", "frida-tools"]
        }

    def _get_afc2_path(self):
        try:
            result = subprocess.run(
                ["ifuse", "--list"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    if "AFC2" in line or "afc2" in line:
                        return line.split()[-1] if line.split() else None
        except:
            pass
        return None

    def verify_frida_server(self):
        """Check if frida-server is running on device"""
        try:
            device = __import__("frida").get_usb_device(timeout=5)
            logging.info(f"Frida can see device: {device.name}")
            procs = device.enumerate_processes()
            for p in procs:
                if "frida-server" in p.name.lower():
                    logging.info(f"frida-server running (PID: {p.pid})")
                    return True
            logging.warning("frida-server not found in running processes")
            return False
        except Exception as e:
            logging.error(f"Cannot verify frida-server: {e}")
            return False

    def get_frida_version_info(self):
        info = {
            "local_frida_version": self._get_local_frida_version(),
            "latest_release": self._get_latest_release_tag(),
            "device_arch": self._get_device_arch(),
            "ios_version": self._get_ios_version(),
            "server_running": self.verify_frida_server() if self._check_device_connected() else False,
        }
        return info

    def _check_device_connected(self):
        try:
            result = subprocess.run(
                [self.idevice_id, "-l"],
                capture_output=True, text=True, timeout=10
            )
            return result.returncode == 0 and bool(result.stdout.strip())
        except:
            return False
