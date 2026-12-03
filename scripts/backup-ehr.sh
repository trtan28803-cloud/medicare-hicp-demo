#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Vui lòng chạy với quyền sudo: sudo bash scripts/backup-ehr.sh"
  exit 1
fi
command -v openssl >/dev/null || { echo "Cần cài openssl."; exit 1; }

DATA_DIR="${HICP_DATA_DIR:-/var/lib/hicp-ehr}"
BACKUP_DIR="${HICP_BACKUP_DIR:-/var/backups/hicp-ehr-vault}"
export HICP_BACKUP_KEY="${HICP_BACKUP_KEY:-HICP-Hospital-Offline-Vault-Key-2026}"
TIMESTAMP=$(date -u +"%Y%m%dT%H%M%SZ")

[ -f "${DATA_DIR}/ehr.db" ] || { echo "Không thấy ${DATA_DIR}/ehr.db"; exit 1; }
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

umask 077
TMP_DB=$(mktemp /tmp/ehr_snapshot_XXXXXX)
trap 'rm -f "$TMP_DB"' EXIT
# Dùng sqlite3 của Python nên không cần cài thêm công cụ sqlite3
python3 - "${DATA_DIR}/ehr.db" "$TMP_DB" <<'PY'
import sqlite3, sys
src, dst = sqlite3.connect(sys.argv[1]), sqlite3.connect(sys.argv[2])
with dst:
    src.backup(dst)
src.close()
dst.close()
PY

OUT="${BACKUP_DIR}/ehr_${TIMESTAMP}.db.enc"
openssl enc -aes-256-cbc -salt -pbkdf2 -iter 200000 -in "$TMP_DB" -out "$OUT" -pass env:HICP_BACKUP_KEY
chmod 400 "$OUT"
echo "[!] Bản sao lưu KHÔNG chứa khoá mã hoá bệnh án (/etc/hicp-ehr/phi.key). Hãy cất khoá ở nơi khác."
echo "[+] Đã sao lưu và mã hóa AES-256 thành công: $OUT"
