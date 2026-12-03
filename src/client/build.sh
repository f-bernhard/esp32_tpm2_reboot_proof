#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Fabian Bernhard
#
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build, sign and encrypt app, partition table and bootloader. Optionally
# flash them. Local equivalent of the Jenkins pipeline.
#
# The app version follows the Jenkins scheme <branch>-<build>-<commit>.
# The bootloader's anti-rollback counter uses <build>: it must be >= the
# counter stored in the TPM, otherwise the image is rejected.

set -euo pipefail

usage() {
  cat <<EOF
Usage: $(basename "$0") -n BUILD_NUMBER [-f] [-m] [-p PORT] [-b BAUD]

  -n BUILD_NUMBER  build number for anti-rollback (or env BUILD_NUMBER)
  -f               flash bootloader, partition table and app (factory), erases otadata
  -m               open the serial monitor afterwards
  -p PORT          serial port (default: /dev/ttyUSB0)
  -b BAUD          flash baud rate (default: 460800)

Keys: secrets/sb_signing_key.pem, secrets/flash_encryption_key.bin
For provisioning secure boot and flash_encryption, see README.md
EOF
}

error() {
  echo "error: $*" >&2
  exit 1
}

BUILD_NUMBER="${BUILD_NUMBER:-}"
PORT="/dev/ttyUSB0"
BAUD="460800"
FLASH=0
MONITOR=0

while getopts "n:p:b:fmh" opt; do
  case "$opt" in
    n) BUILD_NUMBER="$OPTARG" ;;
    p) PORT="$OPTARG" ;;
    b) BAUD="$OPTARG" ;;
    f) FLASH=1 ;;
    m) MONITOR=1 ;;
    h) usage; exit 0 ;;
    *) usage; exit 1 ;;
  esac
done

[[ "$BUILD_NUMBER" =~ ^[0-9]+$ ]] || { usage; error "build number missing or non numeric"; }

cd "$(dirname "$(readlink -f "$0")")"

SIGNING_KEY="secrets/sb_signing_key.pem"
ENCRYPTION_KEY="secrets/flash_encryption_key.bin"
[[ -f "$SIGNING_KEY" ]] || error "$SIGNING_KEY not found"
[[ -f "$ENCRYPTION_KEY" ]] || error "$ENCRYPTION_KEY not found"

# esp-idf environment
if ! command -v idf.py >/dev/null 2>&1; then
  IDF_EXPORT="${IDF_EXPORT:-$HOME/esp/esp-idf-v5.5.4/export.sh}"
  [[ -f "$IDF_EXPORT" ]] || error "idf.py not in PATH and $IDF_EXPORT not found"
  . "$IDF_EXPORT" >/dev/null
fi

# version <branch>-<build>-<commit>. the bootloader parses the digits after the
# first '-', so the branch name must not contain '-'
BRANCH="$(git rev-parse --abbrev-ref HEAD | tr '/-' '__')"
COMMIT="$(git rev-parse --short=8 HEAD)"
VERSION="${BRANCH}-${BUILD_NUMBER}-${COMMIT}"
# esp_app_desc_t.version holds 31 chars, the build number must not be cut off
(( ${#VERSION} <= 31 )) || error "version '$VERSION' longer than 31 chars"

echo "Building version $VERSION"
idf.py -DPROJECT_VER="$VERSION" build

# offsets, file names and chip from the build (match the partition table)
read -r CHIP APP_OFF APP_BIN PT_OFF PT_BIN BL_OFF BL_BIN OTADATA_OFF < <(
  python3 - <<'EOF'
import json
d = json.load(open("build/flasher_args.json"))
print(d["extra_esptool_args"]["chip"],
      d["app"]["offset"], d["app"]["file"],
      d["partition-table"]["offset"], d["partition-table"]["file"],
      d["bootloader"]["offset"], d["bootloader"]["file"],
      d["otadata"]["offset"])
EOF
)

OUT="build/release"
mkdir -p "$OUT"

# sign_encrypt <offset> <input> <name>
# <name>_signed.bin      signed
# <name>_signed_enc.bin  signed and encrypted
sign_encrypt() {
  local offset="$1" input="$2" name="$3"
  espsecure.py sign_data --version 2 --keyfile "$SIGNING_KEY" \
    --output "$OUT/${name}_signed.bin" "build/$input"
  espsecure.py encrypt_flash_data --aes_xts --keyfile "$ENCRYPTION_KEY" \
    --address "$offset" --output "$OUT/${name}_signed_enc.bin" \
    "$OUT/${name}_signed.bin"
}

echo "Signing and encrypting"
APP_NAME="$(basename "$APP_BIN" .bin)"
sign_encrypt "$APP_OFF" "$APP_BIN" "$APP_NAME"
sign_encrypt "$PT_OFF" "$PT_BIN" "partition-table"
sign_encrypt "$BL_OFF" "$BL_BIN" "bootloader"

(cd "$OUT" && sha256sum ./*.bin > sha256sums.txt)

echo "Version $VERSION, artifacts in $OUT:"
cat "$OUT/sha256sums.txt"

if (( FLASH )); then
  [[ -e "$PORT" ]] || error "port $PORT not found"
  echo "Flashing to $PORT"
  echo "Erasing otadata"
  esptool.py --chip "$CHIP" -p "$PORT" erase_region "$OTADATA_OFF" 0x2000 --force
  esptool.py --chip "$CHIP" -p "$PORT" -b "$BAUD" \
    --before default_reset --after hard_reset \
    write_flash --flash_mode keep --flash_freq keep --flash_size keep \
    "$BL_OFF" "$OUT/bootloader_signed_enc.bin" \
    "$PT_OFF" "$OUT/partition-table_signed_enc.bin" \
    "$APP_OFF" "$OUT/${APP_NAME}_signed_enc.bin"
fi

if (( MONITOR )); then
  idf.py -p "$PORT" monitor
fi
