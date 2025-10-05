#!/usr/bin/env bash
set -euo pipefail

# Files (assumed present in working directory)
MSG="message.txt"
KEYFILE="key.hex"
IVFILE="iv.hex"

# quick sanity checks
for f in "$MSG" "$KEYFILE"; do
  if [[ ! -f "$f" ]]; then
    echo "Missing required file: $f" >&2
    exit 2
  fi
done

# Read hex key and iv (strip newlines/whitespace)
KEY_HEX="$(tr -d '[:space:]' < "$KEYFILE")"
IV_HEX=""
if [[ -f "$IVFILE" ]]; then
  IV_HEX="$(tr -d '[:space:]' < "$IVFILE")"
fi

# MAC1: HMAC-SHA256 (use hex key)
MAC1="$(openssl dgst -sha256 -mac HMAC -macopt hexkey:"$KEY_HEX" -binary "$MSG" | xxd -p -c 256)"
# MAC2: CMAC with AES-128 in CBC mode (use hex key)
# Note: cipher option is provided via macopt cipher:aes-128-cbc
MAC2="$(openssl dgst -mac CMAC -macopt cipher:aes-128-cbc -macopt hexkey:"$KEY_HEX" -binary "$MSG" | xxd -p -c 256)"
# MAC3: GMAC with AES-128 GCM (use hex key and IV)
if [[ -z "$IV_HEX" ]]; then
  echo "Warning: iv.hex not found or empty — GMAC requires an IV. Exiting." >&2
  exit 3
fi
MAC3="$(openssl dgst -mac GMAC -macopt cipher:aes-128-gcm -macopt hexiv:"$IV_HEX" -macopt hexkey:"$KEY_HEX" -binary "$MSG" | xxd -p -c 256)"

# lowercase (flag accepted case-insensitive, keep consistent)
MAC1="$(echo "$MAC1" | tr 'A-F' 'a-f')"
MAC2="$(echo "$MAC2" | tr 'A-F' 'a-f')"
MAC3="$(echo "$MAC3" | tr 'A-F' 'a-f')"

# Print the flag
echo "cs409m{${MAC1}_${MAC2}_${MAC3}}"
