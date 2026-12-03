#!/data/data/com.termux/files/usr/bin/bash
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
SOURCE="$ROOT/scripts/termux-boot/50-bughunter-api"
BOOT_DIR="$HOME/.termux/boot"
DEST="$BOOT_DIR/50-bughunter-api"

if [ ! -f "$ROOT/cbh/api.py" ] || [ ! -f "$SOURCE" ]; then
  echo "Run this installer from the BugHunterAI repository checkout." >&2
  exit 1
fi

mkdir -p "$BOOT_DIR"
chmod 700 "$BOOT_DIR"
chmod 700 "$SOURCE"
ln -sfn "$SOURCE" "$DEST"
echo "Installed automatic BugHunterAI startup:"
echo "  $DEST -> $SOURCE"
echo "Termux:Boot must be installed and opened once. Reboot to test automatic startup."
echo "Then open BugHunterAI; its saved token will reconnect automatically."
