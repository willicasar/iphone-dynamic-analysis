import subprocess
import os
import sys
import logging
import glob
import struct

try:
    import requests
except ImportError:
    requests = None

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

TOOLS_PATH = r"Utilidades\libimobiledevice.1.2.1-r1122-win-x64"

APPLE_DDI_CDN = "https://secure-appldnld.apple.com/ios/Developer_Disk_Image_{version}.dmg"
APPLE_DDI_CDN_14_5 = "https://github.com/nickolaj-jepsen/ios-app-signer/raw/refs/heads/master/DeveloperDiskImages/DeveloperDiskImage_{version}.dmg"

KNOWN_DDI_VERSIONS = [
    ("12.0",  "16A366"),
    ("12.1",  "16B5089b"),
    ("12.2",  "16E227"),
    ("12.3",  "16F203"),
    ("12.4",  "16G77"),
    ("12.5",  "16H22"),
    ("12.5.1","16H22"),
    ("12.5.2","16H30"),
    ("12.5.3","16H41"),
    ("12.5.4","16H50"),
    ("12.5.5","16H62"),
    ("12.5.7","17H35"),
]

IOS_VERSION_TO_DDI = {}
for ver, build in KNOWN_DDI_VERSIONS:
    IOS_VERSION_TO_DDI[ver] = build


def get_tools():
    ideviceinfo = os.path.join(TOOLS_PATH, "ideviceinfo.exe")
    idevice_id = os.path.join(TOOLS_PATH, "idevice_id.exe")
    ideviceimagemounter = os.path.join(TOOLS_PATH, "ideviceimagemounter.exe")
    return ideviceinfo, idevice_id, ideviceimagemounter


def run_tool(tool, args=None, timeout=15):
    cmd = [tool] + (args or [])
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout.strip(), result.stderr.strip(), result.returncode
    except FileNotFoundError:
        return None, f"Tool not found: {tool}", -1
    except subprocess.TimeoutExpired:
        return None, "Timeout", -1
    except Exception as e:
        return None, str(e), -1


def get_ios_version():
    ideviceinfo, _, _ = get_tools()
    out, err, rc = run_tool(ideviceinfo, ["-k", "ProductVersion"])
    if rc == 0 and out:
        return out.strip()
    return None


def get_ios_build():
    ideviceinfo, _, _ = get_tools()
    out, err, rc = run_tool(ideviceinfo, ["-k", "BuildVersion"])
    if rc == 0 and out:
        return out.strip()
    return None


def find_local_ddi():
    search_dirs = [
        os.path.join(TOOLS_PATH),
        os.path.dirname(TOOLS_PATH),
        os.path.join(os.environ.get("ProgramFiles", "C:\\Program Files"), "Common Files", "Apple", "Mobile Device Support"),
        os.path.join(os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)"), "Common Files", "Apple", "Mobile Device Support"),
    ]

    found = []
    for d in search_dirs:
        if not os.path.isdir(d):
            continue
        for root, dirs, files in os.walk(d):
            for f in files:
                if "DeveloperDiskImage" in f and f.endswith(".dmg"):
                    found.append(os.path.join(root, f))
                if "DeveloperDiskImage" in f and f.endswith(".dmg.signature"):
                    pass

    return found


def get_ddi_download_url(version, build):
    urls = [
        APPLE_DDI_CDN.format(version=version),
        f"https://github.com/nickolaj-jepsen/ios-app-signer/raw/refs/heads/master/DeveloperDiskImages/DeveloperDiskImage_{version}.dmg",
        f"https://github.com/nickolaj-jepsen/ios-app-signer/raw/refs/heads/master/DeveloperDiskImages/DeveloperDiskImage_{build}.dmg",
    ]
    return urls


def download_ddi(version, build=None, force=False):
    if not requests:
        raise RuntimeError("'requests' library not installed. Run: pip install requests")

    download_dir = os.path.join(TOOLS_PATH, "..", "frida_downloads")
    os.makedirs(download_dir, exist_ok=True)

    filename = f"DeveloperDiskImage_{version}.dmg"
    sig_filename = f"DeveloperDiskImage_{version}.dmg.signature"
    output_path = os.path.join(download_dir, filename)
    sig_path = os.path.join(download_dir, sig_filename)

    if os.path.exists(output_path) and os.path.exists(sig_path) and not force:
        logging.info(f"DDI already downloaded: {output_path}")
        return output_path, sig_path

    urls = get_ddi_download_url(version, build or version)

    for url in urls:
        logging.info(f"Trying: {url}")
        try:
            resp = requests.get(url, stream=True, timeout=60, allow_redirects=True)
            if resp.status_code == 200:
                total = int(resp.headers.get("content-length", 0))
                downloaded = 0
                with open(output_path, "wb") as f:
                    for chunk in resp.iter_content(chunk_size=8192):
                        f.write(chunk)
                        downloaded += len(chunk)
                        if total > 0:
                            pct = (downloaded / total) * 100
                            print(f"\r  Downloading: {pct:.1f}%", end="", flush=True)
                print()

                if downloaded < 1000:
                    logging.warning(f"File too small ({downloaded} bytes), probably 404 page")
                    os.remove(output_path)
                    continue

                sig_url = url + ".signature"
                logging.info(f"Downloading signature: {sig_url}")
                resp_sig = requests.get(sig_url, timeout=30, allow_redirects=True)
                if resp_sig.status_code == 200 and len(resp_sig.content) > 10:
                    with open(sig_path, "wb") as f:
                        f.write(resp_sig.content)
                    logging.info(f"Signature downloaded: {sig_path}")
                else:
                    logging.warning("No signature file found, creating empty one")
                    with open(sig_path, "wb") as f:
                        f.write(b"")

                logging.info(f"DDI downloaded: {output_path} ({downloaded} bytes)")
                return output_path, sig_path
            else:
                logging.debug(f"HTTP {resp.status_code} for {url}")
        except Exception as e:
            logging.debug(f"Failed: {e}")
            continue

    raise RuntimeError(f"Could not download DDI for iOS {version}")


def mount_ddi(dmg_path, sig_path=None):
    ideviceimagemounter = os.path.join(TOOLS_PATH, "ideviceimagemounter.exe")

    cmd = [ideviceimagemounter]
    if sig_path and os.path.exists(sig_path):
        cmd.append(dmg_path)
        cmd.append(sig_path)
    else:
        cmd.append(dmg_path)

    logging.info(f"Mounting: {' '.join(cmd)}")
    out, err, rc = run_tool(cmd, timeout=30)

    if out:
        logging.info(f"Output: {out}")
    if err:
        logging.warning(f"Stderr: {err}")

    if rc == 0:
        logging.info("DDI mounted successfully!")
        return True
    else:
        logging.error(f"Mount failed (exit code {rc})")
        if err and "already" in err.lower():
            logging.info("DDI appears to be already mounted")
            return True
        return False


def list_mounted_images():
    ideviceimagemounter = os.path.join(TOOLS_PATH, "ideviceimagemounter.exe")
    out, err, rc = run_tool([ideviceimagemounter, "--list"], timeout=10)
    return out


def main():
    print("=" * 60)
    print("  iOS DEVELOPER DISK IMAGE MOUNTER")
    print("  Required for Frida to work on iOS")
    print("=" * 60)

    ios_ver = get_ios_version()
    ios_build = get_ios_build()
    print(f"\n  Device iOS: {ios_ver or 'unknown'} (Build: {ios_build or 'unknown'})")

    if not ios_ver:
        print("\n  ERROR: Cannot detect device. Is it connected and trusted?")
        return

    print("\n--- Checking local DDI files ---")
    local_ddis = find_local_ddi()
    if local_ddis:
        print(f"  Found {len(local_ddis)} DDI file(s):")
        for d in local_ddis:
            print(f"    {d}")
    else:
        print("  No local DDI files found")

    print("\n--- Checking mounted DDI ---")
    mounted = list_mounted_images()
    if mounted:
        print(f"  {mounted}")
    else:
        print("  No DDI currently mounted")

    major_minor = ".".join(ios_ver.split(".")[:2])
    build = ios_build or IOS_VERSION_TO_DDI.get(major_minor, ios_ver)

    print(f"\n--- Downloading DDI for iOS {major_minor} ---")
    try:
        dmg_path, sig_path = download_ddi(major_minor, build)
    except Exception as e:
        print(f"  Download failed: {e}")
        print("\n  Manual alternative:")
        print(f"    Download from Xcode on a Mac:")
        print(f"    /Applications/Xcode.app/Contents/Developer/Platforms/iPhoneOS.platform/DeviceSupport/{ios_ver}/")
        print(f"    Copy DeveloperDiskImage.dmg to this folder")
        return

    print("\n--- Mounting DDI ---")
    success = mount_ddi(dmg_path, sig_path)

    if success:
        print("\n" + "=" * 60)
        print("  SUCCESS! DDI is now mounted.")
        print("  Frida can now attach to processes on the device.")
        print("=" * 60)
        print("\n  Next steps:")
        print("  1. Upload frida-server to device")
        print("  2. Run: frida-server &")
        print("  3. From PC: frida-ps -U")
    else:
        print("\n  Mount failed. Try these alternatives:")
        print("  1. Reconnect the device and tap 'Trust'")
        print("  2. Run Xcode briefly to mount DDI automatically")
        print("  3. Use: ideviceimagemounter --list to check")


if __name__ == "__main__":
    main()
