import subprocess
import os
import sys
import time
import logging
import shutil

try:
    import frida
except ImportError:
    frida = None

try:
    import requests
except ImportError:
    requests = None

TOOLS_PATH = os.path.join(os.path.dirname(__file__), "Utilidades", "libimobiledevice.1.2.1-r1122-win-x64")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("setup")


class FridaSetup:
    def __init__(self):
        self.ideviceinfo = os.path.join(TOOLS_PATH, "ideviceinfo.exe")
        self.idevice_id = os.path.join(TOOLS_PATH, "idevice_id.exe")
        self.ideviceimagemounter = os.path.join(TOOLS_PATH, "ideviceimagemounter.exe")
        self.iproxy = os.path.join(TOOLS_PATH, "iproxy.exe")
        self.ideviceinstaller = os.path.join(TOOLS_PATH, "ideviceinstaller.exe")
        self.download_dir = os.path.join(os.path.dirname(__file__), "downloads")
        os.makedirs(self.download_dir, exist_ok=True)

    def _run(self, cmd, timeout=15):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.stdout.strip(), r.stderr.strip(), r.returncode
        except FileNotFoundError:
            return None, "not found", -1
        except subprocess.TimeoutExpired:
            return None, "timeout", -1
        except Exception as e:
            return None, str(e), -1

    def device_info(self):
        out, _, rc = self._run([self.ideviceinfo, "-k", "ProductType"])
        model = out if rc == 0 else "?"
        out, _, rc = self._run([self.ideviceinfo, "-k", "ProductVersion"])
        ios = out if rc == 0 else "?"
        out, _, rc = self._run([self.ideviceinfo, "-k", "BuildVersion"])
        build = out if rc == 0 else "?"
        out, _, rc = self._run([self.ideviceinfo, "-k", "DeviceName"])
        name = out if rc == 0 else "?"
        out, _, rc = self._run([self.ideviceinfo, "-k", "CPUArchitecture"])
        arch = out if rc == 0 else "?"
        return {"model": model, "ios": ios, "build": build, "name": name, "arch": arch}

    def is_device_connected(self):
        out, _, rc = self._run([self.idevice_id, "-l"])
        return rc == 0 and bool(out and out.strip())

    def is_ddi_mounted(self):
        out, _, rc = self._run([self.ideviceimagemounter, "--list"])
        if rc == 0 and out:
            return "DeveloperDiskImage" in out or "mounted" in out.lower()
        return False

    def is_frida_server_running(self):
        if not frida:
            return False
        try:
            device = frida.get_usb_device(timeout=5)
            procs = device.enumerate_processes()
            for p in procs:
                if "frida-server" in p.name.lower() or "frida" in p.name.lower():
                    return True
        except:
            pass
        return False

    def can_frida_attach(self):
        if not frida:
            return False
        try:
            device = frida.get_usb_device(timeout=5)
            session = device.attach("SpringBoard")
            session.detach()
            return True
        except:
            return False

    def diagnose(self):
        print("\n" + "=" * 60)
        print("  FRIDA DIAGNOSTIC REPORT")
        print("=" * 60)

        connected = self.is_device_connected()
        print(f"\n  [1] USB Connected:       {'YES' if connected else 'NO'}")
        if not connected:
            print("      -> Connect iPhone via USB and tap 'Trust'")
            return False

        info = self.device_info()
        print(f"  [2] Device:              {info['name']} ({info['model']})")
        print(f"      iOS:                 {info['ios']} ({info['build']})")
        print(f"      Arch:                {info['arch']}")

        ddi = self.is_ddi_mounted()
        print(f"\n  [3] DDI Mounted:         {'YES' if ddi else 'NO'}")
        if not ddi:
            print("      -> Developer Disk Image is NOT mounted")
            print("      -> Frida CANNOT attach to any process without it")
            print("      -> Solution: mount DDI (see below)")

        frida_running = self.is_frida_server_running()
        print(f"\n  [4] frida-server running: {'YES' if frida_running else 'NO'}")

        can_attach = self.can_frida_attach()
        print(f"\n  [5] Frida can attach:    {'YES' if can_attach else 'NO'}")

        ssh_works = False
        try:
            import socket
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(("127.0.0.1", 2222))
            s.close()
            ssh_works = True
        except:
            pass
        print(f"\n  [6] SSH (port 2222):     {'YES' if ssh_works else 'NO'}")

        print("\n" + "-" * 60)
        if can_attach:
            print("  STATUS: FRIDA IS READY!")
        elif ddi and not frida_running:
            print("  STATUS: DDI mounted, but frida-server not running")
            print("  -> Upload and start frida-server on the device")
        elif not ddi:
            print("  STATUS: BLOCKED - DDI not mounted")
            print("  -> Must mount Developer Disk Image first")
        else:
            print("  STATUS: Multiple issues detected")
        print("-" * 60)

        return can_attach

    def mount_ddi_manual(self, dmg_path):
        if not os.path.exists(dmg_path):
            log.error(f"File not found: {dmg_path}")
            return False

        sig = dmg_path + ".signature"
        cmd = [self.ideviceimagemounter, dmg_path]
        if os.path.exists(sig):
            cmd.append(sig)

        out, err, rc = self._run(cmd, timeout=30)
        log.info(f"Mount output: {out}")
        if err:
            log.warning(f"Mount stderr: {err}")

        return rc == 0 or (err and "already" in err.lower())

    def install_openssh_guide(self):
        print("\n" + "=" * 60)
        print("  STEP-BY-STEP: Install OpenSSH on your iPhone")
        print("=" * 60)
        print()
        print("  1. On your iPhone, open Cydia (or Sileo)")
        print()
        print("  2. Tap 'Sources' -> 'Edit' -> 'Add'")
        print("     Add: https://cydia.akemi.ai/  (BigBoss)")
        print("     (usually already included)")
        print()
        print("  3. Search for: OpenSSH")
        print("     Install 'OpenSSH' by saurik")
        print()
        print("  4. After install, search for: AFC2")
        print("     Install 'Apple File Conduit \"2\"' by saurik")
        print("     (gives full filesystem access via USB)")
        print()
        print("  5. Respring or reboot if prompted")
        print()
        print("  After installation, come back here and run:")
        print("    python setup_frida.py --auto")
        print("=" * 60)

    def install_frida_server(self, arch="arm64"):
        if not requests:
            raise RuntimeError("pip install requests")

        try:
            import frida
            local_ver = frida.__version__
        except:
            local_ver = None

        ver = local_ver
        if not ver:
            log.warning("Cannot detect local frida version")
            ver = input("Enter frida version (e.g. 16.x.x): ").strip()
            if not ver:
                raise RuntimeError("Version required")

        arch_suffix = "arm64" if "arm64" in arch or "aarch64" in arch else "arm"
        filename = f"frida-server-{ver}-ios-{arch_suffix}.xz"
        url = f"https://github.com/frida/frida/releases/download/v{ver}/{filename}"
        xz_path = os.path.join(self.download_dir, filename)

        if not os.path.exists(xz_path):
            log.info(f"Downloading: {url}")
            resp = requests.get(url, stream=True, timeout=60)
            if resp.status_code != 200:
                raise RuntimeError(f"HTTP {resp.status_code}")
            total = int(resp.headers.get("content-length", 0))
            dl = 0
            with open(xz_path, "wb") as f:
                for chunk in resp.iter_content(8192):
                    f.write(chunk)
                    dl += len(chunk)
                    if total:
                        print(f"\r  {dl*100//total}%", end="", flush=True)
            print()

        # Extract
        import lzma
        bin_path = xz_path.replace(".xz", "")
        if not os.path.exists(bin_path):
            log.info("Extracting...")
            with lzma.open(xz_path, "rb") as fi:
                with open(bin_path, "wb") as fo:
                    shutil.copyfileobj(fi, fo)

        log.info(f"frida-server binary: {bin_path} ({os.path.getsize(bin_path)} bytes)")
        return bin_path

    def upload_via_afc2(self, local_path, remote_path):
        try:
            result = subprocess.run(
                ["ifuse", "--afc2", remote_path, local_path],
                capture_output=True, text=True, timeout=30
            )
            return result.returncode == 0
        except:
            return False

    def auto_setup(self):
        print("\n" + "=" * 60)
        print("  FRIDA AUTO-SETUP")
        print("=" * 60)

        if not self.is_device_connected():
            print("\n  ERROR: No device connected")
            return False

        info = self.device_info()
        print(f"\n  Device: {info['name']} | iOS {info['ios']} | {info['arch']}")

        # Check DDI
        ddi = self.is_ddi_mounted()
        if not ddi:
            print("\n  [!] DDI not mounted. Attempting mount...")
            local_ddis = self._find_local_ddi()
            if local_ddis:
                for ddi_path in local_ddis:
                    if self.mount_ddi_manual(ddi_path):
                        print("  [OK] DDI mounted!")
                        ddi = True
                        break

            if not ddi:
                print("  [FAIL] No DDI file found locally")
                print("\n  You need to mount the Developer Disk Image.")
                print("  Options:")
                print("  a) On a Mac with Xcode: run Xcode once with device connected")
                print("  b) Download DDI manually and place in Utilidades/frida_downloads/")
                print(f"     File needed: DeveloperDiskImage_12.5.dmg (for iOS {info['ios']})")
                print("  c) Use: ideviceimagemounter <path_to_dmg>")
                return False

        # Check frida-server
        frida_ok = self.is_frida_server_running()
        if not frida_ok:
            print("\n  [!] frida-server not running on device")
            print("  You need to upload and start frida-server.")
            print("  Run: python setup_frida.py --install-server")
        else:
            print("  [OK] frida-server is running!")

        # Final check
        can = self.can_frida_attach()
        if can:
            print("\n  [SUCCESS] Frida is ready for dynamic analysis!")
        else:
            print("\n  [PENDING] Additional steps needed")

        return can

    def _find_local_ddi(self):
        candidates = []
        search = [
            os.path.join(os.path.dirname(__file__), "downloads"),
            os.path.dirname(TOOLS_PATH),
            TOOLS_PATH,
        ]
        for d in search:
            if not os.path.isdir(d):
                continue
            for f in os.listdir(d):
                if "DeveloperDiskImage" in f and f.endswith(".dmg"):
                    candidates.append(os.path.join(d, f))
        return candidates


def main():
    setup = FridaSetup()

    if "--diagnose" in sys.argv or len(sys.argv) == 1:
        setup.diagnose()
    elif "--install-openssh" in sys.argv:
        setup.install_openssh_guide()
    elif "--install-server" in sys.argv:
        arch = setup.device_info().get("arch", "arm64")
        bin_path = setup.install_frida_server(arch)
        print(f"\n  Binary ready: {bin_path}")
        print("\n  To upload to device (after OpenSSH is installed):")
        print(f"    1. iproxy 2222 22")
        print(f"    2. scp -P 2222 \"{bin_path}\" root@127.0.0.1:/tmp/frida-server")
        print(f"    3. ssh -p 2222 root@127.0.0.1")
        print(f"    4. chmod 755 /tmp/frida-server")
        print(f"    5. cp /tmp/frida-server /usr/sbin/frida-server")
        print(f"    6. /usr/sbin/frida-server &")
    elif "--mount-ddi" in sys.argv:
        idx = sys.argv.index("--mount-ddi") + 1
        if idx < len(sys.argv):
            ok = setup.mount_ddi_manual(sys.argv[idx])
            print("Mounted!" if ok else "Failed!")
        else:
            print("Usage: --mount-ddi <path_to_dmg>")
    elif "--auto" in sys.argv:
        setup.auto_setup()
    else:
        print("Usage:")
        print("  python setup_frida.py                # diagnose")
        print("  python setup_frida.py --auto          # auto setup")
        print("  python setup_frida.py --install-openssh")
        print("  python setup_frida.py --install-server")
        print("  python setup_frida.py --mount-ddi <file.dmg>")


if __name__ == "__main__":
    main()
