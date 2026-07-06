#!/usr/bin/env python3
"""
apple_analyze.py - Automated iPhone Dynamic Analysis Setup & Toolkit
=====================================================================
Complete automation for setting up Frida-based dynamic analysis on a jailbroken iPhone.

Usage:
    python apple_analyze.py setup          # Full setup: detect, DDI, frida-server, verify
    python apple_analyze.py status        # Quick status check
    python apple_analyze.py mount-ddi     # Mount Developer Disk Image only
    python apple_analyze.py start-server  # Start frida-server on device
    python apple_analyze.py hook-spring   # Demo: hook SpringBoard open()
    python apple_analyze.py list-apps     # List installed apps
    python apple_analyze.py hook-app <bundle_id>  # Hook a specific app
"""
import subprocess
import os
import sys
import time
import logging
import socket
import json
import argparse

try:
    import paramiko
except ImportError:
    paramiko = None

try:
    import requests
except ImportError:
    requests = None

try:
    import frida
except ImportError:
    frida = None

TOOLS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "Utilidades", "libimobiledevice.1.2.1-r1122-win-x64")
DOWNLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "downloads")
SCRIPTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts")

HOST = "127.0.0.1"
SSH_PORT = 2222
SSH_USER = "root"
SSH_PASS = "alpine"

DDI_VERSIONS = {
    "12.0": "https://github.com/doronz88/DeveloperDiskImage/raw/main/DeveloperDiskImages/12.0/DeveloperDiskImage.dmg",
    "12.4": "https://github.com/doronz88/DeveloperDiskImage/raw/main/DeveloperDiskImages/12.4/DeveloperDiskImage.dmg",
}

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("apple")


# ---------------------------------------------------------------------------
# SSH Client
# ---------------------------------------------------------------------------
class DeviceSSH:
    def __init__(self):
        self.client = None
        self.iproxy_proc = None

    def _port_open(self, port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(("127.0.0.1", port))
            s.close()
            return True
        except:
            return False

    def ensure_iproxy(self):
        if self._port_open(SSH_PORT):
            return True
        iproxy = os.path.join(TOOLS_PATH, "iproxy.exe")
        if not os.path.exists(iproxy):
            log.error(f"iproxy not found: {iproxy}")
            return False
        self.iproxy_proc = subprocess.Popen(
            [iproxy, str(SSH_PORT), "22"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        time.sleep(2)
        return self._port_open(SSH_PORT)

    def connect(self, password=SSH_PASS):
        if not paramiko:
            raise RuntimeError("pip install paramiko")
        if not self.ensure_iproxy():
            raise RuntimeError("Cannot start iproxy tunnel")
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        self.client.connect(HOST, port=SSH_PORT, username=SSH_USER,
                           password=password, timeout=10, allow_agent=False,
                           look_for_keys=False)
        return True

    def run(self, cmd, timeout=30):
        if not self.client:
            raise RuntimeError("Not connected")
        _, stdout, stderr = self.client.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode("utf-8", errors="ignore").strip()
        err = stderr.read().decode("utf-8", errors="ignore").strip()
        return out, err

    def upload(self, local, remote):
        sftp = self.client.open_sftp()
        sftp.put(local, remote)
        sftp.close()

    def close(self):
        if self.client:
            self.client.close()
        if self.iproxy_proc:
            self.iproxy_proc.terminate()


# ---------------------------------------------------------------------------
# Device Info
# ---------------------------------------------------------------------------
def get_device_info(ssh):
    info = {}
    for key, cmd in [
        ("udid", "idevice_id -l 2>/dev/null"),
        ("model", "uname -m"),
        ("kernel", "uname -a"),
        ("ios", "sw_vers 2>/dev/null || cat /System/Library/CoreVersion/SystemVersion.plist 2>/dev/null | grep -A1 ProductVersion"),
        ("disk", "df -h / | tail -1"),
    ]:
        out, _ = ssh.run(cmd, timeout=10)
        info[key] = out
    return info


# ---------------------------------------------------------------------------
# DDI Management
# ---------------------------------------------------------------------------
def download_ddi(version="12.0"):
    os.makedirs(DOWNLOAD_DIR, exist_ok=True)
    dmg_path = os.path.join(DOWNLOAD_DIR, f"DeveloperDiskImage_{version}.dmg")
    sig_path = dmg_path + ".signature"

    if os.path.exists(dmg_path) and os.path.getsize(dmg_path) > 1000000:
        log.info(f"DDI already downloaded: {dmg_path}")
        return dmg_path, sig_path

    base_url = DDI_VERSIONS.get(version)
    if not base_url:
        raise ValueError(f"No DDI URL for version {version}")

    log.info(f"Downloading DDI {version}...")
    for name, out_path in [("DeveloperDiskImage.dmg", dmg_path),
                           ("DeveloperDiskImage.dmg.signature", sig_path)]:
        url = f"{base_url.rsplit('/', 1)[0]}/{name}"
        resp = requests.get(url, timeout=120, allow_redirects=True)
        if resp.status_code == 200:
            with open(out_path, "wb") as f:
                f.write(resp.content)
            log.info(f"  {name}: {len(resp.content)} bytes")
        else:
            log.warning(f"  {name}: HTTP {resp.status_code}")

    return dmg_path, sig_path


def mount_ddi(version="12.0"):
    dmg, sig = download_ddi(version)
    cmd = [
        os.path.join(TOOLS_PATH, "ideviceimagemounter.exe"),
        dmg, sig
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if "ImageMountFailed" in result.stdout or "ImageMountFailed" in result.stderr:
        log.warning("Mount failed via ideviceimagemounter, trying pymobiledevice3...")
        try:
            subprocess.run([
                sys.executable, "-m", "pymobiledevice3", "mounter",
                "mount-developer", dmg, sig
            ], check=True, timeout=30)
            log.info("DDI mounted via pymobiledevice3!")
            return True
        except Exception as e:
            log.error(f"pymobiledevice3 mount failed: {e}")
            return False
    log.info(f"DDI mounted: {result.stdout.strip()}")
    return True


def check_ddi_mounted(ssh):
    out, _ = ssh.run("mount | grep Developer", timeout=5)
    return bool(out.strip())


# ---------------------------------------------------------------------------
# Frida Server Management
# ---------------------------------------------------------------------------
def install_frida_server(ssh):
    log.info("Installing frida-server via apt...")
    out, err = ssh.run(
        "apt-get install -y --allow-unauthenticated re.frida.server 2>&1",
        timeout=120
    )
    if "Setting up re.frida.server" in out or "is already the newest version" in out:
        log.info("frida-server installed successfully")
        return True
    log.error(f"Install failed: {out[-300:]}")
    return False


def start_frida_server(ssh):
    ssh.run("killall frida-server 2>/dev/null")
    time.sleep(1)
    ssh.run("nohup /usr/sbin/frida-server -D &")
    time.sleep(3)
    out, _ = ssh.run("ps aux | grep frida-server | grep -v grep", timeout=5)
    running = "frida-server" in out
    if running:
        log.info(f"frida-server running: {out.split()[1] if len(out.split()) > 1 else 'OK'}")
    else:
        log.error("frida-server not running after start")
    return running


def verify_frida_connection():
    if not frida:
        return False, "frida Python package not installed"
    try:
        device = frida.get_usb_device(timeout=10)
        procs = device.enumerate_processes()
        return True, f"Connected to {device.name}, {len(procs)} processes visible"
    except Exception as e:
        return False, str(e)


# ---------------------------------------------------------------------------
# Hooking Demos
# ---------------------------------------------------------------------------
def hook_open_calls(duration=5):
    device = frida.get_usb_device(timeout=10)
    pid = device.spawn(["com.apple.Preferences"])
    device.resume(pid)
    session = device.attach(pid)
    js = """
    var libc = Process.getModuleByName('libsystem_kernel.dylib');
    var openAddr = libc.findExportByName('open');
    var openatAddr = libc.findExportByName('openat');
    var files = [];
    Interceptor.attach(openAddr, {
        onEnter: function(args) {
            try {
                var path = args[0].readUtf8String();
                if (path && path.length > 5) files.push(path);
            } catch(e) {}
        }
    });
    if (openatAddr) {
        Interceptor.attach(openatAddr, {
            onEnter: function(args) {
                try {
                    var path = args[1].readUtf8String();
                    if (path && path.length > 5) files.push(path);
                } catch(e) {}
            }
        });
    }
    setTimeout(function() {
        send(JSON.stringify(files.slice(0, 30)));
    }, """ + str(duration * 1000) + """);
    """
    results = []
    script = session.create_script(js)
    script.on("message", lambda msg, d: results.append(msg.get("payload", "")) if msg.get("type") == "send" else None)
    script.load()
    time.sleep(duration + 1)
    script.unload()
    session.detach()
    return results[0] if results else "No results"


def list_installed_apps():
    device = frida.get_usb_device(timeout=10)
    cmd = device.enumerate_applications()
    return [(a.identifier, a.name, a.pid) for a in cmd]


# ---------------------------------------------------------------------------
# Main Commands
# ---------------------------------------------------------------------------
def cmd_status():
    print("\n=== iPhone Dynamic Analysis Status ===\n")

    if frida:
        print(f"  Frida Python: {frida.__version__}")
    else:
        print("  Frida Python: NOT INSTALLED")

    ssh = DeviceSSH()
    try:
        if ssh.connect():
            print("  SSH: Connected")
            info = get_device_info(ssh)
            print(f"  Model: {info.get('model', '?')}")
            print(f"  iOS: {info.get('ios', '?')[:50]}")

            ddi = check_ddi_mounted(ssh)
            print(f"  DDI mounted: {'YES' if ddi else 'NO'}")

            out, _ = ssh.run("ps aux | grep frida-server | grep -v grep", timeout=5)
            print(f"  frida-server: {'RUNNING' if 'frida-server' in out else 'NOT RUNNING'}")

            ok, msg = verify_frida_connection()
            print(f"  Frida connection: {'OK - ' + msg if ok else 'FAIL - ' + msg}")
        else:
            print("  SSH: FAILED")
    except Exception as e:
        print(f"  SSH: ERROR - {e}")
    finally:
        ssh.close()
    print()


def cmd_setup():
    print("\n=== Full Setup ===\n")

    ssh = DeviceSSH()
    try:
        print("[1/5] Connecting to device...")
        ssh.connect()
        info = get_device_info(ssh)
        print(f"  Model: {info.get('model')}, iOS: {info.get('ios', '')[:30]}")

        print("\n[2/5] Mounting DDI...")
        ddi_ok = check_ddi_mounted(ssh)
        if ddi_ok:
            print("  DDI already mounted")
        else:
            ios_ver = info.get("ios", "12.0")
            major_minor = ".".join(ios_ver.split(".")[:2]) if ios_ver else "12.0"
            ver = "12.4" if major_minor in ("12.5", "12.4") else major_minor
            mount_ddi(ver)

        print("\n[3/5] Installing frida-server...")
        install_frida_server(ssh)

        print("\n[4/5] Starting frida-server...")
        start_frida_server(ssh)

        print("\n[5/5] Verifying connection...")
        ok, msg = verify_frida_connection()
        if ok:
            print(f"  {msg}")
            print("\n  SETUP COMPLETE!")
        else:
            print(f"  Connection issue: {msg}")
            print("  Try: python apple_analyze.py status")

    except Exception as e:
        print(f"\n  ERROR: {e}")
    finally:
        ssh.close()


def cmd_hook_demo():
    print("\nHooking open() calls in SpringBoard for 5 seconds...\n")
    result = hook_open_calls(5)
    print(f"Files accessed: {result}")


def cmd_list_apps():
    print("\nInstalled Applications:\n")
    apps = list_installed_apps()
    for bid, name, pid in sorted(apps, key=lambda x: x[1]):
        status = f"PID {pid}" if pid > 0 else "not running"
        print(f"  {name:<30} {bid:<45} [{status}]")


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="iPhone Dynamic Analysis Toolkit")
    parser.add_argument("command", nargs="?", default="status",
                       choices=["setup", "status", "mount-ddi", "start-server",
                                "hook-spring", "list-apps"],
                       help="Command to run")
    args = parser.parse_args()

    commands = {
        "setup": cmd_setup,
        "status": cmd_status,
        "mount-ddi": lambda: mount_ddi("12.0"),
        "start-server": lambda: (ssh := DeviceSSH(), ssh.connect(), start_frida_server(ssh), ssh.close()),
        "hook-spring": cmd_hook_demo,
        "list-apps": cmd_list_apps,
    }

    fn = commands.get(args.command)
    if fn:
        fn()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
