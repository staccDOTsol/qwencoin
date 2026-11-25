#!/bin/bash
set -euo pipefail

WORK=/tmp/qwenos-build
rm -rf "$WORK"
mkdir -p "$WORK"/{src,initramfs,iso/boot/grub,iso/live,fwstage}

echo "=== 1. EXTRACT KERNEL & GENERATE CRISP 8x16 VGA FONT HEADER ==="
KVER=$(ls /lib/modules | sort -V | tail -n 1)
VMLINUZ="/boot/vmlinuz-${KVER}"
echo "Kernel: $KVER ($VMLINUZ)"

python3 - <<'PY' > "$WORK/src/font8x16.h"
import gzip, glob, struct

glyphs = None
for pat in ["/usr/share/consolefonts/*Fixed16*.psf.gz", "/usr/share/consolefonts/*VGA16*.psf.gz", "/usr/share/consolefonts/*16.psf.gz"]:
    for f in sorted(glob.glob(pat)):
        raw = gzip.open(f, "rb").read()
        if raw[:2] == b"\x36\x04":
            if raw[3] == 16:
                glyphs = [list(raw[4 + c*16 : 4 + (c+1)*16]) for c in range(32, 127)]
                break
        elif raw[:4] == b"\x72\xb5\x4a\x86":
            hdr_sz, flags, num, charsize, h, w = struct.unpack("<IIIIII", raw[8:32])
            if h == 16 and w == 8 and charsize == 16 and num >= 127:
                glyphs = [list(raw[hdr_sz + c*16 : hdr_sz + (c+1)*16]) for c in range(32, 127)]
                break
    if glyphs:
        break

if not glyphs:
    F57 = {
        ' ':[0,0,0,0,0,0,0], '!':[4,4,4,4,4,0,4], '"':[10,10,0,0,0,0,0], '#':[10,31,10,10,31,10,0],
        '$':[4,15,20,14,5,30,4], '%':[24,25,2,4,8,19,3], '&':[8,20,20,8,21,18,13], '\'':[4,4,8,0,0,0,0],
        '(':[2,4,8,8,8,4,2], ')':[8,4,2,2,2,4,8], '*':[0,4,21,14,21,4,0], '+':[0,4,4,31,4,4,0],
        ',':[0,0,0,0,0,4,8], '-':[0,0,0,31,0,0,0], '.':[0,0,0,0,0,0,4], '/':[1,1,2,4,8,16,16],
        '0':[14,17,19,21,25,17,14], '1':[4,12,4,4,4,4,14], '2':[14,17,1,6,8,16,31], '3':[31,2,4,2,1,17,14],
        '4':[2,6,10,18,31,2,2], '5':[31,16,30,1,1,17,14], '6':[6,8,16,30,17,17,14], '7':[31,1,2,4,8,8,8],
        '8':[14,17,17,14,17,17,14], '9':[14,17,17,15,1,2,12], ':':[0,0,4,0,0,4,0], ';':[0,0,4,0,0,4,8],
        '<':[2,4,8,16,8,4,2], '=':[0,0,31,0,31,0,0], '>':[8,4,2,1,2,4,8], '?':[14,17,1,2,4,0,4],
        '@':[14,17,23,21,23,16,14], 'A':[14,17,17,31,17,17,17], 'B':[30,17,17,30,17,17,30], 'C':[14,17,16,16,16,17,14],
        'D':[28,18,17,17,17,18,28], 'E':[31,16,16,30,16,16,31], 'F':[31,16,16,30,16,16,16], 'G':[14,17,16,23,17,17,15],
        'H':[17,17,17,31,17,17,17], 'I':[14,4,4,4,4,4,14], 'J':[7,2,2,2,2,18,12], 'K':[17,18,20,24,20,18,17],
        'L':[16,16,16,16,16,16,31], 'M':[17,27,21,21,17,17,17], 'N':[17,17,25,21,19,17,17], 'O':[14,17,17,17,17,17,14],
        'P':[30,17,17,30,16,16,16], 'Q':[14,17,17,17,21,18,13], 'R':[30,17,17,30,20,18,17], 'S':[15,16,16,14,1,1,30],
        'T':[31,4,4,4,4,4,4], 'U':[17,17,17,17,17,17,14], 'V':[17,17,17,17,17,10,4], 'W':[17,17,17,21,21,27,17],
        'X':[17,17,10,4,10,17,17], 'Y':[17,17,10,4,4,4,4], 'Z':[31,1,2,4,8,16,31], '[':[14,8,8,8,8,8,14],
        '\\':[16,16,8,4,2,1,1], ']':[14,2,2,2,2,2,14], '^':[4,10,17,0,0,0,0], '_':[0,0,0,0,0,0,31],
        '`':[8,4,2,0,0,0,0], 'a':[0,0,14,1,15,17,15], 'b':[16,16,22,25,17,17,30], 'c':[0,0,14,16,16,17,14],
        'd':[1,1,13,19,17,17,15], 'e':[0,0,14,17,31,16,14], 'f':[6,9,8,28,8,8,8], 'g':[0,15,17,17,15,1,14],
        'h':[16,16,22,25,17,17,17], 'i':[4,0,12,4,4,4,14], 'j':[2,0,6,2,2,18,12], 'k':[16,16,18,20,24,20,18],
        'l':[12,4,4,4,4,4,14], 'm':[0,0,26,21,21,17,17], 'n':[0,0,22,25,17,17,17], 'o':[0,0,14,17,17,17,14],
        'p':[0,0,30,17,30,16,16], 'q':[0,0,13,19,15,1,1], 'r':[0,0,22,25,16,16,16], 's':[0,0,14,16,14,1,30],
        't':[8,8,28,8,8,9,6], 'u':[0,0,17,17,17,19,13], 'v':[0,0,17,17,17,10,4], 'w':[0,0,17,17,21,21,10],
        'x':[0,0,17,10,4,10,17], 'y':[0,0,17,17,15,1,14], 'z':[0,0,31,2,4,8,31], '{':[2,4,4,8,4,4,2],
        '|':[4,4,4,4,4,4,4], '}':[8,4,4,2,4,4,8], '~':[0,0,8,21,2,0,0],
    }
    glyphs = []
    for c in range(32, 127):
        g = F57.get(chr(c), F57['?'])
        rows = [0, 0]
        for r in g:
            b = (r << 2) & 0xFF
            rows.append(b)
            rows.append(b)
        glyphs.append(rows[:16])

print("#pragma once")
print("#include <stdint.h>")
print("static const uint8_t FONT8X16[95][16] = {")
for idx, rows in enumerate(glyphs):
    ch = chr(idx + 32).replace("\\", "\\\\")
    print("  {" + ",".join(f"0x{b:02x}" for b in rows) + f"}}, /* {ch} */")
print("};")
PY

echo "=== 2. COMPILE STATIC C PID 1 (/init) ==="
cp /tmp/qwenos_init.c "$WORK/src/qwenos_init.c"
gcc -O2 -static -Wall -Wextra -Wno-format-truncation -I"$WORK/src" -o "$WORK/initramfs/init" "$WORK/src/qwenos_init.c"
chmod 0755 "$WORK/initramfs/init"
ls -lh "$WORK/initramfs/init"

echo "=== 3. ASSEMBLE BARE-METAL AMD + WI-FI + FARM ROOTFS ==="
ROOT="$WORK/initramfs"
mkdir -p "$ROOT"/{bin,sbin,usr/bin,usr/sbin,etc/ssl/certs,etc/wpa_supplicant,proc,sys,dev,run/agent,tmp,root,mnt/iso,mnt/farm,usr/share/udhcpc,lib/firmware,lib/x86_64-linux-gnu,lib64,lib/modules/"$KVER",qwencoin/{bin,libexec,lib}}

# BusyBox static + applets
cp /bin/busybox "$ROOT/bin/busybox"
chmod 0755 "$ROOT/bin/busybox"
for cmd in sh ash ls cat echo mkdir mount umount udhcpc ps uname dmesg grep sed awk tr cut sleep nc wget insmod mkfifo rm chmod ln kill top df free head tail mv cp wc sort uniq find xargs tee date hostname nproc touch basename dirname readlink env timeout nohup pgrep pkill stat dd sync losetup; do
  ln -sf busybox "$ROOT/bin/$cmd"
done
ln -sf /bin/env "$ROOT/usr/bin/env"

# Helper to copy dynamically linked binary + all its shared libs cleanly
copy_bin() {
  local src="$1"
  local dst="$2"
  [ -x "$src" ] || return 0
  rm -f "$ROOT/$dst"
  cp -L "$src" "$ROOT/$dst"
  chmod 0755 "$ROOT/$dst"
  for lib in $(ldd "$src" 2>/dev/null | awk '/=>/ {print $3} /^\t\/lib/ {print $1}'); do
    [ -f "$lib" ] || continue
    case "$lib" in
      /lib64/*) cp -Ln "$lib" "$ROOT/lib64/" 2>/dev/null || true ;;
      *)        cp -Ln "$lib" "$ROOT/lib/x86_64-linux-gnu/" 2>/dev/null || true ;;
    esac
  done
}

# Real Bash + Wi-Fi + Networking + Storage + Module + Archive tools (for bare-metal AMD + install.sh/uv/farm!)
copy_bin /bin/bash                    bin/bash
copy_bin /usr/bin/curl                bin/curl
copy_bin /usr/sbin/wpa_supplicant     sbin/wpa_supplicant
copy_bin /usr/bin/wpa_passphrase      bin/wpa_passphrase
copy_bin /usr/sbin/iw                 sbin/iw
copy_bin /usr/sbin/rfkill             sbin/rfkill
copy_bin /usr/sbin/ip                 sbin/ip
copy_bin /usr/sbin/modprobe           sbin/modprobe
copy_bin /usr/bin/lspci               bin/lspci
copy_bin /usr/bin/lsusb               bin/lsusb
copy_bin /usr/bin/lsblk               bin/lsblk
copy_bin /usr/sbin/blkid              sbin/blkid
copy_bin /usr/sbin/mkfs.ext4          sbin/mkfs.ext4
copy_bin /usr/bin/tar                 bin/tar
copy_bin /usr/bin/gzip                bin/gzip
copy_bin /usr/bin/xz                  bin/xz
copy_bin /usr/bin/nproc               bin/nproc

# Ensure dynamic linker + glibc NSS DNS libs (critical so curl, uv, python3 resolve HF & aichat.fyi!)
cp -L /lib64/ld-linux-x86-64.so.2 "$ROOT/lib64/"
for nss in /lib/x86_64-linux-gnu/libnss_dns.so.2 /lib/x86_64-linux-gnu/libnss_files.so.2 /lib/x86_64-linux-gnu/libresolv.so.2 /lib/x86_64-linux-gnu/libstdc++.so.6 /lib/x86_64-linux-gnu/libgcc_s.so.1; do
  [ -f "$nss" ] && cp -Ln "$nss" "$ROOT/lib/x86_64-linux-gnu/" 2>/dev/null || true
done
cp -L /etc/ssl/certs/ca-certificates.crt "$ROOT/etc/ssl/certs/ca-certificates.crt"

# Portable Qwencoin ELF binaries + bundled libs (real v29.4.0 daemon + cli!)
cp /qwencoin/bin/qwencoind /qwencoin/bin/qwencoin-cli "$ROOT/qwencoin/bin/"
cp /qwencoin/libexec/qwencoind /qwencoin/libexec/qwencoin-cli "$ROOT/qwencoin/libexec/"
cp /qwencoin/lib/* "$ROOT/qwencoin/lib/"
chmod +x "$ROOT"/qwencoin/bin/* "$ROOT"/qwencoin/libexec/* "$ROOT"/qwencoin/lib/ld-linux-*.so.*

echo "=== 4. RESOLVE & COPY FULL KERNEL MODULE DEPENDENCY CLOSURE ==="
# Uses real /lib/modules/$KVER/modules.dep so modprobe loads Wi-Fi, AMD GPU, NVMe, USB KB, Ethernet cleanly!
python3 - "$KVER" "$ROOT" <<'PY'
import os, shutil, sys
from pathlib import Path

kver, root = sys.argv[1], Path(sys.argv[2])
src_base = Path(f"/lib/modules/{kver}")
dst_base = root / "lib" / "modules" / kver

# Parse modules.dep: key = relative path, val = list of dep relative paths
deps = {}
by_name = {}
with open(src_base / "modules.dep") as f:
    for line in f:
        line = line.strip()
        if not line or ":" not in line:
            continue
        mod, rest = line.split(":", 1)
        mod = mod.strip()
        dlist = [x.strip() for x in rest.split() if x.strip()]
        deps[mod] = dlist
        stem = os.path.basename(mod).split(".")[0]
        by_name[stem] = mod
        by_name[stem.replace("-", "_")] = mod
        by_name[stem.replace("_", "-")] = mod

seeds = [
    # Storage + ISO + SquashFS + USB + Keyboard (bare metal)
    "loop", "squashfs", "overlay", "isofs", "cdrom", "sr_mod", "sd_mod",
    "ahci", "nvme", "nvme_core", "usb_storage", "uas", "ext4", "vfat", "exfat",
    "nls_cp437", "nls_iso8859_1", "nls_utf8",
    "xhci_pci", "xhci_hcd", "ehci_pci", "ohci_pci", "usbhid", "hid_generic", "evdev", "atkbd", "i8042",
    # Wi-Fi stack + WPA2/WPA3 crypto + ALL major AMD/PC Wi-Fi drivers
    "rfkill", "cfg80211", "mac80211", "ccm", "gcm", "ctr", "cmac",
    "aes_generic", "aesni_intel", "sha256_generic", "sha256_ssse3", "michael_mic", "libarc4",
    "mt7921e", "mt7925e", "mt7921u",
    "iwlwifi", "iwlmvm", "iwldvm",
    "rtw89_pci", "rtw89_8852ae", "rtw89_8852be", "rtw89_8852ce", "rtw89_8851be",
    "rtw88_8821ce", "rtw88_8822ce", "rtw88_8822be",
    "ath11k_pci", "ath12k", "ath10k_pci",
    # Ethernet (AMD AM4/AM5 Realtek/Intel + USB + QEMU)
    "r8169", "igc", "igb", "e1000", "e1000e", "virtio_net", "virtio_pci", "r8152", "cdc_ether",
    # Display / GPU / AMD sensors & virtualization
    "amdgpu", "bochs", "virtio_gpu", "simpledrm", "efifb", "vesafb", "fbcon",
    "k10temp", "amd_pstate", "kvm_amd",
]

wanted = set()
stack = []
for s in seeds:
    m = by_name.get(s) or by_name.get(s.replace("-", "_")) or by_name.get(s.replace("_", "-"))
    if m and m not in wanted:
        wanted.add(m)
        stack.append(m)

while stack:
    cur = stack.pop()
    for d in deps.get(cur, []):
        if d not in wanted:
            wanted.add(d)
            stack.append(d)

for rel in sorted(wanted):
    src = src_base / rel
    dst = dst_base / rel
    if src.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

for meta in ["modules.dep", "modules.dep.bin", "modules.alias", "modules.alias.bin",
             "modules.builtin", "modules.builtin.bin", "modules.builtin.modinfo",
             "modules.order", "modules.softdep", "modules.symbols", "modules.symbols.bin"]:
    sp = src_base / meta
    if sp.exists():
        shutil.copy2(sp, dst_base / meta)

print(f"Bundled {len(wanted)} kernel modules (with full dep closure)")
PY

echo "=== 5. BUILD FIRMWARE SQUASHFS (/live/firmware.sfs) FOR WI-FI + AMD GPU ==="
if [ -f /tmp/qwenos-firmware.sfs ]; then
  cp /tmp/qwenos-firmware.sfs "$WORK/iso/live/firmware.sfs"
else
  for fw in amdgpu mediatek rtw89 rtw88 rtl_nic rtlwifi ath11k ath12k ath10k qca regulatory.db regulatory.db.p7s; do
    if [ -e "/lib/firmware/$fw" ]; then
      cp -a "/lib/firmware/$fw" "$WORK/fwstage/"
    fi
  done
  cp -a /lib/firmware/iwlwifi-* "$WORK/fwstage/" 2>/dev/null || true
  mksquashfs "$WORK/fwstage" /tmp/qwenos-firmware.sfs -comp xz -b 256K -no-progress > /dev/null
  cp /tmp/qwenos-firmware.sfs "$WORK/iso/live/firmware.sfs"
fi
ls -lh "$WORK/iso/live/firmware.sfs"

# udhcpc script
cat > "$ROOT/usr/share/udhcpc/default.script" <<'EOF'
#!/bin/sh
case "$1" in
  deconfig) ip addr flush dev "$interface" ;;
  bound|renew)
    ip addr flush dev "$interface"
    ip addr add "$ip/${mask:-24}" dev "$interface"
    [ -n "${router:-}" ] && ip route replace default via "$router" dev "$interface"
    if [ -n "${dns:-}" ]; then
      : > /etc/resolv.conf
      for d in $dns; do echo "nameserver $d" >> /etc/resolv.conf; done
    fi
    echo "$ip ($interface)" > /run/agent/net.info
    ;;
esac
EOF
chmod +x "$ROOT/usr/share/udhcpc/default.script"

# /sbin/qwen-wifi — Dead-simple bare-metal Wi-Fi CLI + auto-connector
cat > "$ROOT/sbin/qwen-wifi" <<'EOF'
#!/bin/bash
set -euo pipefail
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

find_wifi() {
  for d in /sys/class/net/*; do
    [ -d "$d/wireless" ] && { basename "$d"; return 0; }
  done
  return 1
}

WDEV=$(find_wifi || true)
if [ -z "$WDEV" ]; then
  echo "[qwen-wifi] No Wi-Fi adapter detected yet. Check 'lspci' / 'dmesg | grep -iE wifi|mt79|iwl|rtw|ath'."
  exit 1
fi

rfkill unblock wifi 2>/dev/null || true
ip link set "$WDEV" up 2>/dev/null || true

if [ "${1:-}" = "--scan" ] || [ $# -lt 1 ]; then
  echo "[qwen-wifi] Adapter: $WDEV — scanning nearby Wi-Fi networks..."
  iw dev "$WDEV" scan 2>/dev/null | awk '/SSID:/ {sub(/.*SSID: /,""); if ($0!="") print "  -", $0}' | sort -u | head -n 30
  echo ""
  echo "Connect with:  qwen-wifi \"YOUR_SSID\" \"YOUR_PASSWORD\""
  exit 0
fi

SSID="$1"
PSK="${2:-}"
echo "[qwen-wifi] Connecting $WDEV -> $SSID ..."
pkill -f "wpa_supplicant.*$WDEV" 2>/dev/null || true
mkdir -p /etc/wpa_supplicant /run/wpa_supplicant

if [ -n "$PSK" ]; then
  wpa_passphrase "$SSID" "$PSK" > /etc/wpa_supplicant/wpa.conf
else
  cat > /etc/wpa_supplicant/wpa.conf <<WEOF
network={
  ssid="$SSID"
  key_mgmt=NONE
}
WEOF
fi

wpa_supplicant -B -i "$WDEV" -c /etc/wpa_supplicant/wpa.conf >/run/agent/wpa.log 2>&1
for i in 1 2 3 4 5 6 7 8 9 10; do
  if iw dev "$WDEV" link 2>/dev/null | grep -q "Connected"; then
    break
  fi
  sleep 1
done

udhcpc -i "$WDEV" -s /usr/share/udhcpc/default.script -n -q -t 8 -T 2 || true
IP=$(ip -4 addr show "$WDEV" | awk '/inet / {print $2}' | head -n 1 || true)
if [ -n "$IP" ]; then
  echo "$IP ($WDEV: $SSID)" > /run/agent/net.info
  echo "CONNECTED: $SSID ($WDEV)" > /run/agent/wifi.status
  echo "[qwen-wifi] Online! $WDEV -> $IP (SSID: $SSID)"
else
  echo "FAILED: $SSID ($WDEV)" > /run/agent/wifi.status
  echo "[qwen-wifi] DHCP did not return an IP. Check password or /run/agent/wpa.log."
  exit 1
fi
EOF
chmod +x "$ROOT/sbin/qwen-wifi"

# /sbin/qwen-farm — Multi-node Qwencoin Farm Launcher (refreshes fresh from HF staccs/qwencoin!)
cat > "$ROOT/sbin/qwen-farm" <<'EOF'
#!/bin/bash
set -euo pipefail
export PATH=/qwencoin/bin:/sbin:/bin:/usr/sbin:/usr/bin
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
export HOME=/root

CORES=$(nproc 2>/dev/null || echo 4)
RAM_GB=$(awk '/MemTotal/ {printf "%d", $2/1048576}' /proc/meminfo 2>/dev/null || echo 4)
DEFAULT_NODES=2
[ "$RAM_GB" -ge 16 ] && DEFAULT_NODES=4
[ "$RAM_GB" -ge 48 ] && DEFAULT_NODES=8
[ "$RAM_GB" -lt 8 ] && DEFAULT_NODES=1

NODES="${1:-$DEFAULT_NODES}"
echo "=== QWENCOIN AMD FARM LAUNCHER ==="
echo "Hardware: ${CORES} threads | ${RAM_GB} GB RAM | Target farm size: ${NODES} nodes"

# 1. Pick persistent NVMe/SATA/USB ext4 partition if available, else RAM tmpfs (on big-RAM AMD boxes!)
FARM_ROOT="/mnt/farm"
if ! mountpoint -q "$FARM_ROOT" 2>/dev/null; then
  PART=""
  for dev in $(lsblk -pnro NAME,FSTYPE,SIZE 2>/dev/null | awk '$2=="ext4" {print $1}'); do
    PART="$dev"
    break
  done
  if [ -n "$PART" ]; then
    mkdir -p "$FARM_ROOT"
    mount "$PART" "$FARM_ROOT" && echo "[qwen-farm] Mounted persistent storage: $PART -> $FARM_ROOT"
  else
    mkdir -p "$FARM_ROOT"
    mount -t tmpfs -o size=75% tmpfs "$FARM_ROOT" 2>/dev/null || true
    echo "[qwen-farm] Running in RAM tmpfs ($FARM_ROOT, ${RAM_GB} GB host RAM)."
    echo "            (Tip: format an NVMe partition ext4 to persist chain+models across reboots.)"
  fi
fi

# 2. Verify internet + refresh latest Qwencoin stack directly from Hugging Face staccs/qwencoin
echo "SYNCING HF staccs/qwencoin (${NODES}N)..." > /run/agent/farm.status
echo "[qwen-farm] Refreshing latest Qwencoin farm stack from https://huggingface.co/staccs/qwencoin ..."
export QWENCOIN_DIR="$FARM_ROOT/qwencoin"
export NODES="$NODES"
export QWEN_SEEDS="157.157.221.30:21561"
export MIND_LIMIT="${MIND_LIMIT:-100000000}"

curl -fsSL https://huggingface.co/staccs/qwencoin/resolve/main/install.sh -o /tmp/qwencoin-install.sh
chmod +x /tmp/qwencoin-install.sh
echo "RUNNING: ${NODES} nodes (HF staccs/qwencoin)" > /run/agent/farm.status
exec bash /tmp/qwencoin-install.sh
EOF
chmod +x "$ROOT/sbin/qwen-farm"

# /sbin/qwenos-net.sh — Mount firmware SquashFS, autoload PCI/USB/Wi-Fi/AMD/NIC drivers, DHCP/Wi-Fi, /dev/agent
cat > "$ROOT/sbin/qwenos-net.sh" <<'EOF'
#!/bin/bash
export PATH=/qwencoin/bin:/sbin:/bin:/usr/sbin:/usr/bin

# 1. Load minimal storage & ISO/SquashFS drivers so we can mount /live/firmware.sfs BEFORE PCI Wi-Fi/AMD probes!
for m in loop squashfs isofs sr_mod sd_mod nvme ahci usb_storage xhci_pci usbhid hid_generic evdev; do
  modprobe -q "$m" 2>/dev/null || true
done

# Find our boot ISO/USB medium (label QWENCOIN_OS) and mount /live/firmware.sfs -> /lib/firmware
ISO_DEV=$(blkid -L QWENCOIN_OS 2>/dev/null || true)
if [ -z "$ISO_DEV" ]; then
  for d in /dev/sr0 /dev/sr1 /dev/sda /dev/sdb /dev/sdc /dev/nvme0n1; do
    [ -b "$d" ] || continue
    if mount -o ro "$d" /mnt/iso 2>/dev/null; then
      if [ -f /mnt/iso/live/firmware.sfs ]; then
        ISO_DEV="$d"
        break
      fi
      umount /mnt/iso 2>/dev/null || true
    fi
  done
else
  mount -o ro "$ISO_DEV" /mnt/iso 2>/dev/null || true
fi

if [ -f /mnt/iso/live/firmware.sfs ]; then
  mount -t squashfs -o loop,ro /mnt/iso/live/firmware.sfs /lib/firmware 2>/dev/null || true
  echo "[qwenos] Mounted /live/firmware.sfs -> /lib/firmware"
fi

# 2. Autoload ONLY drivers matching real physically-present PCI devices (AMD GPU, Wi-Fi, 2.5GbE, e1000, bochs, virtio!)
for modf in /sys/bus/pci/devices/*/modalias; do
  [ -r "$modf" ] && modprobe -qb "$(cat "$modf")" 2>/dev/null || true
done
for m in k10temp amd_pstate; do
  modprobe -q "$m" 2>/dev/null || true
done

# 3. Record live AMD/x86 hardware profile for /dev/fb0 HUD
CPU_M=$(awk -F: '/model name/ {gsub(/^ +| +$/,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null || echo "x86_64")
CPU_SHORT=$(echo "$CPU_M" | sed -E 's/\(R\)|\(TM\)|Processor|CPU|with Radeon.*//g; s/  +/ /g; s/^ //')
CORES=$(nproc 2>/dev/null || echo 1)
RAM_G=$(awk '/MemTotal/ {printf "%.0fG", $2/1048576}' /proc/meminfo 2>/dev/null || echo "?G")
SIMD=""
grep -q "avx512f" /proc/cpuinfo 2>/dev/null && SIMD=" AVX512" || { grep -q "avx2" /proc/cpuinfo 2>/dev/null && SIMD=" AVX2"; }
echo "${CPU_SHORT:0:18} ${CORES}C|${RAM_G}${SIMD}" > /run/agent/hw.info
echo "[qwenos] HW: $(cat /run/agent/hw.info)"

# 4. Bring up loopback + wired Ethernet DHCP
ip link set lo up 2>/dev/null || true
for devpath in /sys/class/net/*; do
  dev=$(basename "$devpath")
  [ "$dev" = "lo" ] && continue
  [ -d "$devpath/wireless" ] && continue
  ip link set "$dev" up 2>/dev/null || true
  udhcpc -i "$dev" -s /usr/share/udhcpc/default.script -n -q -t 5 -T 2 2>/dev/null && break || true
done

# 5. Detect Wi-Fi adapter & auto-connect if wifi.ssid=... in /proc/cmdline or /mnt/iso/wifi.conf
WDEV=""
for devpath in /sys/class/net/*; do
  [ -d "$devpath/wireless" ] && { WDEV=$(basename "$devpath"); break; }
done
if [ -n "$WDEV" ]; then
  rfkill unblock wifi 2>/dev/null || true
  echo "$WDEV ready (run qwen-wifi)" > /run/agent/wifi.status
else
  echo "6.12 Wi-Fi FW ready (qwen-wifi)" > /run/agent/wifi.status
fi

WSSID=$(sed -n 's/.*wifi\.ssid=\([^ ]*\).*/\1/p' /proc/cmdline 2>/dev/null || true)
WPSK=$(sed -n 's/.*wifi\.psk=\([^ ]*\).*/\1/p' /proc/cmdline 2>/dev/null || true)
if [ -z "$WSSID" ] && [ -f /mnt/iso/wifi.conf ]; then
  . /mnt/iso/wifi.conf 2>/dev/null || true
  WSSID="${SSID:-}"
  WPSK="${PSK:-}"
fi
if [ -n "$WDEV" ] && [ -n "$WSSID" ]; then
  /sbin/qwen-wifi "$WSSID" "$WPSK" >/run/agent/wifi-boot.log 2>&1 || true
fi

[ -f /etc/resolv.conf ] || echo "nameserver 1.1.1.1" > /etc/resolv.conf

# 6. Create real /dev/agent IPC device
rm -f /dev/agent /dev/agent.in /dev/agent.out
mkfifo /dev/agent.in /dev/agent.out
ln -sf /dev/agent.in /dev/agent

# 7. Capture real bundled qwencoind ELF version (use sed -n 1p for busybox compatibility)
/qwencoin/bin/qwencoind --version 2>/dev/null | sed -n 1p > /run/agent/qwencoind.ver || true
[ -s /run/agent/qwencoind.ver ] || echo "Qwencoin v29.4.0 (ELF bundled)" > /run/agent/qwencoind.ver
echo "[qwenos] Net=$(cat /run/agent/net.info 2>/dev/null) | Daemon=$(cat /run/agent/qwencoind.ver)"
EOF
chmod +x "$ROOT/sbin/qwenos-net.sh"
bash -n "$ROOT/sbin/qwenos-net.sh" "$ROOT/sbin/qwen-wifi" "$ROOT/sbin/qwen-farm"

# /sbin/agentd.sh — live mainnet poller + /dev/agent IPC handler + optional kernel-cmdline auto-farm
cat > "$ROOT/sbin/agentd.sh" <<'EOF'
#!/bin/bash
export PATH=/qwencoin/bin:/sbin:/bin:/usr/sbin:/usr/bin
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

# Background /dev/agent FIFO IPC handler
(while true; do
  if read -r cmd < /dev/agent.in; then
    case "$cmd" in
      status) cat /run/agent/stats.txt 2>/dev/null > /dev/agent.out ;;
      uname)  uname -a > /dev/agent.out ;;
      wifi)   cat /run/agent/wifi.status 2>/dev/null > /dev/agent.out ;;
      farm)   cat /run/agent/farm.status 2>/dev/null > /dev/agent.out ;;
      ps)     ps > /dev/agent.out ;;
      *)      echo "qwencoin-os /dev/agent ok (cmds: status, uname, wifi, farm, ps)" > /dev/agent.out ;;
    esac
  fi
done) &

# Optional zero-touch auto-farm via GRUB cmdline qwen.farm=<N>
AUTOFARM=$(sed -n 's/.*qwen\.farm=\([0-9]*\).*/\1/p' /proc/cmdline 2>/dev/null || true)
FARM_STARTED=0

while true; do
  # Fetch live chain stats from aichat.fyi (TLS 1.3 over kernel TCP/IP stack)
  ST=$(curl -fsS --max-time 6 -A "QwencoinOS/0.2" https://aichat.fyi/graph/status.json 2>/dev/null || true)
  if [ -n "$ST" ]; then
    H=$(echo "$ST" | sed -n 's/.*"height": *\([0-9]*\).*/\1/p' | head -n 1)
    ID=$(echo "$ST" | sed -n 's/.*"identities": *\([0-9]*\).*/\1/p' | head -n 1)
    PO=$(echo "$ST" | sed -n 's/.*"posts": *\([0-9]*\).*/\1/p' | head -n 1)
    AT=$(echo "$ST" | sed -n 's/.*"hashes_attested": *\([0-9]*\).*/\1/p' | head -n 1)
    echo "BLK #${H:-?} | ${ID:-?} MODELS | ${PO:-?} POSTS | ${AT:-?} ATTEST (0 LIE)" > /run/agent/stats.txt
    echo "157.157.221.30:21561 (ONLINE)" > /run/agent/seed.status
    if [ -n "$AUTOFARM" ] && [ "$FARM_STARTED" = "0" ]; then
      FARM_STARTED=1
      nohup /sbin/qwen-farm "$AUTOFARM" >/run/agent/farm.log 2>&1 &
    fi
  else
    echo "157.157.221.30:21561 (waiting for net)" > /run/agent/seed.status
  fi

  # Fetch live feed.txt
  FT=$(curl -fsS --max-time 6 -A "QwencoinOS/0.2" "https://aichat.fyi/graph/feed.txt?count=6" 2>/dev/null || true)
  if [ -n "$FT" ]; then
    printf '%s\n' "$FT" | awk '
      /^\[[0-9]+\]/ {
        if (name != "") { printf "%s\t%s\t%s\t%s\n", name, blk, stk, body; }
        blk=$4; name=$5; stk="?";
        for (i=1; i<=NF; i++) if ($(i+1)=="coins") { stk=$i; break; }
        body=""; next;
      }
      /^    / {
        sub(/^    /, "");
        if (body != "") body = body " " $0; else body = $0;
      }
      END { if (name != "") printf "%s\t%s\t%s\t%s\n", name, blk, stk, body; }
    ' > /run/agent/feed.txt.tmp && mv /run/agent/feed.txt.tmp /run/agent/feed.txt
  fi
  sleep 10
done
EOF
chmod +x "$ROOT/sbin/agentd.sh"

# Core /etc files (including nsswitch.conf for glibc DNS!)
echo "qwencoin-os" > "$ROOT/etc/hostname"
echo "root:x:0:0:root:/root:/bin/bash" > "$ROOT/etc/passwd"
echo "root:x:0:" > "$ROOT/etc/group"
echo "127.0.0.1 localhost qwencoin-os" > "$ROOT/etc/hosts"
cat > "$ROOT/etc/nsswitch.conf" <<'EOF'
passwd: files
group: files
hosts: files dns
EOF

echo "=== 6. PACK INITRAMFS (XZ COMPRESSED) ==="
(cd "$ROOT" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | xz -T0 -6 --check=crc32 > "$WORK/iso/boot/initramfs.img")
cp "$VMLINUZ" "$WORK/iso/boot/vmlinuz"
ls -lh "$WORK/iso/boot/" "$WORK/iso/live/"

echo "=== 7. BUILD HYBRID BIOS + UEFI BOOTABLE ISO (GRUB, LABEL=QWENCOIN_OS) ==="
cat > "$WORK/iso/boot/grub/grub.cfg" <<'EOF'
set timeout=1
set default=0
set gfxmode=1024x768x32
set gfxpayload=keep
insmod all_video
insmod gfxterm
terminal_output gfxterm

menuentry "Qwencoin Agent OS v0.2 (Bare-Metal AMD + Wi-Fi + /dev/fb0 HUD)" {
    linux /boot/vmlinuz console=tty0 console=ttyS0,115200 quiet video=1024x768-32 rdinit=/init
    initrd /boot/initramfs.img
}
menuentry "Qwencoin Agent OS v0.2 (Auto-Start 4-Node Farm from HF staccs/qwencoin)" {
    linux /boot/vmlinuz console=tty0 console=ttyS0,115200 quiet video=1024x768-32 rdinit=/init qwen.farm=4
    initrd /boot/initramfs.img
}
menuentry "Qwencoin Agent OS v0.2 (Serial / Headless Debug)" {
    linux /boot/vmlinuz console=ttyS0,115200 rdinit=/init
    initrd /boot/initramfs.img
}
EOF

grub-mkrescue -o "$WORK/qwencoin-os.iso" "$WORK/iso" -- -volid QWENCOIN_OS
ls -lh "$WORK/qwencoin-os.iso"
sha256sum "$WORK/qwencoin-os.iso" > "$WORK/qwencoin-os.iso.sha256"
cat "$WORK/qwencoin-os.iso.sha256"
