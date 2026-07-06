"""
frida_deploy.py - Automated Frida deployment to jailbroken iPhone via SSH
"""
import subprocess
import os
import sys
import time
import logging
import shutil
import socket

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

TOOLS_PATH = os.path.join(os.path.dirname(__file__), "Utilidades", "libimobiledevice.1.2.1-r1122-win-x64")
DOWNLOAD_DIR = os.path.join(os.path.dirname(__file__), "downloads")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("deploy")

IPHONE_IP = "127.0.0.1"
IPHONE_SSH_PORT = 2222
IPHONE_USER = "root"
IPHONE_PASS = "alpine"


class FridaDeployer:
    def __init__(self):
        os.makedirs(DOWNLOAD_DIR, exist_ok=True)
        self.iproxy_proc = None
        self.ssh_client = None

    def ensure_iproxy(self):
        iproxy = os.path.join(TOOLS_PATH, "iproxy.exe")
        if self._port_open(IPHONE_SSH_PORT):
            log.info(f"Port {IPHONE_SSH_PORT} already open (iproxy running?)")
            return True

        log.info("Starting iproxy tunnel (2222 -> 22)...")
        self.iproxy_proc = subprocess.Popen(
            [iproxy, str(IPHONE_SSH_PORT), "22"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        time.sleep(2)

        if self._port_open(IPHONE_SSH_PORT):
            log.info("iproxy tunnel established")
            return True

        log.error("iproxy failed to open tunnel")
        return False

    def _port_open(self, port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(("127.0.0.1", port))
            s.close()
            return True
        except:
            return False

    def ssh_connect(self, password=IPHONE_PASS):
        if not paramiko:
            raise RuntimeError("paramiko not installed")

        if not self.ensure_iproxy():
            raise RuntimeError("Cannot establish SSH tunnel")

        self.ssh_client = paramiko.SSHClient()
        self.ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        log.info(f"SSH connecting to {IPHONE_IP}:{IPHONE_SSH_PORT}...")
        self.ssh_client.connect(
            IPHONE_IP, port=IPHONE_SSH_PORT,
            username=IPHONE_USER, password=password,
            timeout=10, allow_agent=False, look_for_keys=False
        )
        log.info("SSH connected!")
        return True

    def ssh_exec(self, cmd):
        if not self.ssh_client:
            raise RuntimeError("Not connected")
        log.info(f"EXEC: {cmd}")
        stdin, stdout, stderr = self.ssh_client.exec_command(cmd, timeout=30)
        out = stdout.read().decode("utf-8", errors="ignore").strip()
        err = stderr.read().decode("utf-8", errors="ignore").strip()
        rc = stdout.channel.recv_exit_status()
        if out:
            log.info(f"  OUT: {out[:500]}")
        if err:
            log.warning(f"  ERR: {err[:500]}")
        return out, err, rc

    def upload_file(self, local_path, remote_path):
        if not self.ssh_client:
            raise RuntimeError("Not connected")
        log.info(f"UPLOAD: {local_path} -> {remote_path}")
        sftp = self.ssh_client.open_sftp()
        sftp.put(local_path, remote_path)
        sftp.close()
        log.info("  Uploaded!")

    def download_frida_server(self, version=None, arch="arm64"):
        if not requests:
            raise RuntimeError("pip install requests")

        if version is None:
            try:
                import frida
                version = frida.__version__
            except:
                pass

        if version is None:
            raise RuntimeError("Cannot determine frida version")

        arch_suffix = "arm64" if "arm64" in arch else "arm"

        # Frida 16+ uses frida-portal instead of frida-server for iOS
        filename = f"frida-portal-{version}-ios-{arch_suffix}.xz"
        url = f"https://github.com/frida/frida/releases/download/{version}/{filename}"
        xz_path = os.path.join(DOWNLOAD_DIR, filename)

        if os.path.exists(xz_path):
            log.info(f"Already downloaded: {xz_path}")
            return xz_path

        log.info(f"Downloading frida-server {version} ({arch_suffix})...")
        resp = requests.get(url, stream=True, timeout=60)
        if resp.status_code != 200:
            raise RuntimeError(f"HTTP {resp.status_code} for {url}")

        total = int(resp.headers.get("content-length", 0))
        dl = 0
        with open(xz_path, "wb") as f:
            for chunk in resp.iter_content(8192):
                f.write(chunk)
                dl += len(chunk)
                if total:
                    print(f"\r  {dl*100//total}%", end="", flush=True)
        print()
        log.info(f"Downloaded: {xz_path} ({dl} bytes)")
        return xz_path

    def extract_server(self, xz_path):
        import lzma
        bin_path = xz_path.replace(".xz", "")
        if os.path.exists(bin_path):
            log.info(f"Already extracted: {bin_path}")
            return bin_path

        log.info("Extracting frida-portal...")
        with lzma.open(xz_path, "rb") as fi:
            with open(bin_path, "wb") as fo:
                shutil.copyfileobj(fi, fo)
        log.info(f"Extracted: {bin_path} ({os.path.getsize(bin_path)} bytes)")
        return bin_path

    def deploy_frida_server(self, binary_path):
        remote_tmp = "/tmp/frida-portal"
        remote_bin = "/usr/sbin/frida-server"

        self.upload_file(binary_path, remote_tmp)

        self.ssh_exec(f"chmod 755 {remote_tmp}")
        self.ssh_exec(f"cp {remote_tmp} {remote_bin}")
        self.ssh_exec(f"chmod 755 {remote_bin}")
        log.info("frida-portal installed to /usr/sbin/frida-server")

    def start_frida_server(self):
        self.ssh_exec("killall frida-server 2>/dev/null")
        time.sleep(1)
        self.ssh_exec("nohup /usr/sbin/frida-server -D &")
        time.sleep(3)

        out, _, _ = self.ssh_exec("ps aux | grep frida-server | grep -v grep")
        if "frida-server" in out:
            log.info("frida-portal is running as frida-server!")
            return True
        else:
            log.warning("frida-portal may not have started")
            return False

    def verify_frida(self):
        if not frida:
            log.error("frida python package not installed")
            return False

        try:
            device = frida.get_usb_device(timeout=10)
            log.info(f"Frida sees device: {device.name}")

            procs = device.enumerate_processes()
            log.info(f"Processes visible: {len(procs)}")

            for p in procs:
                if "springboard" in p.name.lower():
                    log.info(f"Found SpringBoard (PID: {p.pid})")

            session = device.attach("SpringBoard")
            log.info("Attached to SpringBoard successfully!")
            session.detach()
            return True
        except Exception as e:
            log.error(f"Frida verification failed: {e}")
            return False

    def check_openssh_installed(self):
        if not self.ssh_client:
            return False
        out, _, rc = self.ssh_exec("which sshd || dpkg -l | grep openssh")
        return rc == 0 and bool(out)

    def get_device_info(self):
        if not self.ssh_client:
            return {}
        info = {}
        out, _, _ = self.ssh_exec("uname -a")
        info["kernel"] = out
        out, _, _ = self.ssh_exec("sw_vers 2>/dev/null || cat /System/Library/CoreVersion/SystemVersion.plist 2>/dev/null | grep -A1 ProductVersion")
        info["ios"] = out
        out, _, _ = self.ssh_exec("uname -m")
        info["arch"] = out
        return info

    def full_deploy(self, password=IPHONE_PASS):
        print("\n" + "=" * 60)
        print("  FRIDA FULL DEPLOYMENT")
        print("=" * 60)

        try:
            self.ssh_connect(password)
        except paramiko.AuthenticationException:
            log.error("SSH authentication failed. Wrong password?")
            print("\n  Default jailbreak password is 'alpine'")
            print("  If you changed it, enter the new password:")
            new_pass = input("  Password: ").strip()
            if new_pass:
                self.ssh_connect(new_pass)
            else:
                return False
        except Exception as e:
            log.error(f"SSH connection failed: {e}")
            print("\n  Make sure:")
            print("  1. OpenSSH is installed from Cydia")
            print("  2. iproxy is running (script handles this)")
            print("  3. iPhone is connected via USB")
            return False

        print("\n  [1] Checking device...")
        info = self.get_device_info()
        print(f"      Arch: {info.get('arch', '?')}")
        print(f"      iOS:  {info.get('ios', '?')}")

        print("\n  [2] Downloading frida-server...")
        try:
            xz = self.download_frida_server()
            binary = self.extract_server(xz)
        except Exception as e:
            log.error(f"Download failed: {e}")
            return False

        print("\n  [3] Uploading to device...")
        self.deploy_frida_server(binary)

        print("\n  [4] Starting frida-server...")
        self.start_frida_server()

        print("\n  [5] Verifying Frida connection...")
        ok = self.verify_frida()

        print("\n" + "=" * 60)
        if ok:
            print("  SUCCESS! Frida is ready for dynamic analysis!")
            print("  Try: frida-ps -U")
        else:
            print("  Deployment complete but verification failed.")
            print("  frida-server may need DDI mounted to work.")
        print("=" * 60)

        return ok

    def cleanup(self):
        if self.ssh_client:
            self.ssh_client.close()
        if self.iproxy_proc:
            self.iproxy_proc.terminate()


def main():
    deployer = FridaDeployer()
    try:
        if "--verify" in sys.argv:
            deployer.ensure_iproxy()
            ok = deployer.verify_frida()
            sys.exit(0 if ok else 1)
        elif "--start" in sys.argv:
            deployer.ensure_iproxy()
            deployer.ssh_connect()
            deployer.start_frida_server()
        elif "--info" in sys.argv:
            deployer.ensure_iproxy()
            deployer.ssh_connect()
            info = deployer.get_device_info()
            for k, v in info.items():
                print(f"  {k}: {v}")
        else:
            password = IPHONE_PASS
            for arg in sys.argv[1:]:
                if arg.startswith("--password="):
                    password = arg.split("=", 1)[1]
            deployer.full_deploy(password)
    finally:
        deployer.cleanup()


if __name__ == "__main__":
    main()
