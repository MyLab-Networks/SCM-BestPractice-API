#!/bin/bash
# Packages the Windows and macOS distributions into dist/.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
SRC="$ROOT/src"; DIST="$ROOT/dist"
VERSION=$(grep -m1 "TOOL_VERSION = " "$SRC/macos/BPA-Report.js" | sed -E 's/.*"([^"]+)".*/\1/')

# Guard: Windows PowerShell 5.1 reads BOM-less .ps1 files as ANSI, so keep sources ASCII.
for f in "$SRC"/windows/*.ps1 "$SRC"/windows/*.cmd "$SRC"/macos/*.js "$SRC"/macos/*.command "$SRC/report-template.html" "$SRC"/*.txt; do
  if LC_ALL=C grep -q '[^ -~[:space:]]' "$f"; then echo "Non-ASCII characters found in $f" >&2; exit 1; fi
done

rm -rf "$DIST"; mkdir -p "$DIST/BPA-Report-Windows" "$DIST/BPA-Report-macOS"

W="$DIST/BPA-Report-Windows"
cp "$SRC/report-template.html" "$W/"
# CRLF line endings for Windows text files (scripts, launchers, guides)
for src in "$SRC"/windows/*.ps1 "$SRC"/windows/*.cmd "$SRC"/README.txt "$SRC"/SETUP-GUIDE.txt; do
  sed 's/\r$//; s/$/\r/' "$src" > "$W/$(basename "$src")"
done

M="$DIST/BPA-Report-macOS"
cp "$SRC"/macos/*.js "$SRC"/macos/*.command "$SRC/report-template.html" "$SRC/README.txt" "$SRC/SETUP-GUIDE.txt" "$M/"
chmod +x "$M"/*.command

(cd "$DIST" && zip -qrX "BPA-Report-Windows-$VERSION.zip" BPA-Report-Windows && zip -qrX "BPA-Report-macOS-$VERSION.zip" BPA-Report-macOS)
ls -la "$DIST"
