#!/bin/bash
# restore-apt-layer.sh — re-add the Kali + deadsnakes APT sources after a VM
# reboot wipes the system apt layer (4th wipe seen 2026-11-23 ~09:27 UTC).
# Rootfs is ephemeral; home (~/workspace/shikari) persists.
# Run as root (cell-root). Idempotent: safe to re-run.
set -u
KALI_KEY=/usr/share/keyrings/kali-archive-keyring.gpg
DEAD_KEY=/usr/share/keyrings/deadsnakes-ppa.gpg

echo "== Kali key =="
if [ ! -f "$KALI_KEY" ]; then
  curl -fsSL https://archive.kali.org/archive-key.asc | gpg --dearmor -o "$KALI_KEY"
  echo "kali key installed"
else
  echo "kali key already present"
fi
chmod 644 "$KALI_KEY"

echo "== Kali source =="
cat > /etc/apt/sources.list.d/kali-rolling.list <<'EOF'
deb [signed-by=/usr/share/keyrings/kali-archive-keyring.gpg] https://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware
EOF

echo "== Kali pin (priority 100: Ubuntu always preferred) =="
cat > /etc/apt/preferences.d/kali-pin <<'EOF'
Package: *
Pin: release o=Kali
Pin-Priority: 100
EOF

echo "== deadsnakes key =="
if [ ! -f "$DEAD_KEY" ]; then
  # fingerprint F23C5A6CF475977595C89F51BA6932366A755776 (from Launchpad API)
  gpg --keyserver keyserver.ubuntu.com --recv-keys F23C5A6CF475977595C89F51BA6932366A755776 2>/dev/null
  gpg --export F23C5A6CF475977595C89F51BA6932366A755776 > "$DEAD_KEY"
  echo "deadsnakes key installed"
else
  echo "deadsnakes key already present"
fi
chmod 644 "$DEAD_KEY"

echo "== deadsnakes source =="
cat > /etc/apt/sources.list.d/deadsnakes-ubuntu-ppa-noble.sources <<'EOF'
Types: deb
URIs: https://ppa.launchpadcontent.net/deadsnakes/ppa/ubuntu
Suites: noble
Components: main
Signed-By: /usr/share/keyrings/deadsnakes-ppa.gpg
EOF

echo "== apt-get update =="
apt-get update 2>&1 | tail -3
echo "== candidates =="
apt-cache policy metasploit-framework rustscan burpsuite ghidra python3.11 2>/dev/null | grep -E "^  [a-z]|Candidate" | head -12
echo "RESTORE-APT-LAYER DONE"
