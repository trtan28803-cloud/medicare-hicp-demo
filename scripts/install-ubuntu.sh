#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Vui lòng chạy với quyền sudo: sudo bash scripts/install-ubuntu.sh"
  exit 1
fi

command -v python3 >/dev/null || { echo "Cần cài đặt Python 3 trước."; exit 1; }
command -v systemctl >/dev/null || { echo "Máy này không dùng systemd; hãy chạy trực tiếp: python3 app.py"; exit 1; }
SOURCE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# Thư mục cài đặt: đặt HICP_INSTALL_DIR để chọn; máy lab cũ đã có /home/trtan/hicp-demo thì dùng tiếp; còn lại /opt/hicp-ehr
if [ -n "${HICP_INSTALL_DIR:-}" ]; then
  TARGET_DIR="$HICP_INSTALL_DIR"
elif [ -d /home/trtan/hicp-demo ]; then
  TARGET_DIR="/home/trtan/hicp-demo"
else
  TARGET_DIR="/opt/hicp-ehr"
fi
TARGET_DIR="$(realpath -m "$TARGET_DIR")"
# Bước 2 xoá sạch TARGET_DIR trước khi chép, nên chặn các đường dẫn nguy hiểm
case "$TARGET_DIR" in
  /|/home|/opt|/usr|/var|/etc|/root|/tmp) echo "Thư mục cài đặt không hợp lệ: $TARGET_DIR"; exit 1 ;;
  *[[:space:]\|]*) echo "Thư mục cài đặt không được chứa khoảng trắng: $TARGET_DIR"; exit 1 ;;
esac
case "$SOURCE_DIR/" in
  "$TARGET_DIR"/?*) echo "Mã nguồn đang nằm bên trong $TARGET_DIR. Hãy giải nén ra thư mục khác rồi chạy lại."; exit 1 ;;
esac
case "$TARGET_DIR/" in
  "$SOURCE_DIR"/?*) echo "HICP_INSTALL_DIR không được nằm trong thư mục mã nguồn $SOURCE_DIR."; exit 1 ;;
esac
DATA_DIR="/var/lib/hicp-ehr"

echo "[1/6] Dừng dịch vụ hicp-ehr cũ (nếu đang chạy)..."
systemctl stop hicp-ehr 2>/dev/null || true
systemctl disable hicp-ehr 2>/dev/null || true

echo "[2/6] Dọn thư mục cài đặt cũ (dữ liệu được GIỮ LẠI, thêm --reset để xoá sạch)..."
if [ "${1:-}" = "--reset" ]; then
  rm -rf "$DATA_DIR"
fi
python3 -c "import cryptography" 2>/dev/null || { apt-get update && apt-get install -y python3-cryptography; }
if [ "$SOURCE_DIR" != "$TARGET_DIR" ]; then
  rm -rf "$TARGET_DIR"
  mkdir -p "$TARGET_DIR"
  cp -R "$SOURCE_DIR"/. "$TARGET_DIR"/
fi
rm -rf "$TARGET_DIR"/__pycache__

echo "[3/6] Khởi tạo user hệ thống hicp-ehr và thư mục dữ liệu $DATA_DIR..."
id hicp-ehr >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin hicp-ehr
mkdir -p "$DATA_DIR"

echo "[4/6] Khởi tạo 4 tài khoản RBAC mặc định (admin, doctor, nurse, patient)..."
if [ ! -f "$DATA_DIR/ehr.db" ]; then
  HICP_DATA_DIR="$DATA_DIR" HICP_NONINTERACTIVE="${HICP_NONINTERACTIVE:-1}" python3 "$TARGET_DIR/scripts/setup.py"
fi

# Khoá mã hoá bệnh án và cấu hình email nằm ngoài thư mục dữ liệu; không bao giờ ghi đè file đã có
install -d -m 750 -o root -g hicp-ehr /etc/hicp-ehr
if [ ! -f /etc/hicp-ehr/phi.key ]; then
  (umask 027; head -c 32 /dev/urandom | base64 > /etc/hicp-ehr/phi.key)
  echo "[!] Đã tạo khoá /etc/hicp-ehr/phi.key - hãy sao lưu riêng, mất khoá là mất toàn bộ bệnh án."
fi
if [ ! -f /etc/hicp-ehr/app.env ]; then
  printf '# Bỏ dấu # và điền để bật gửi email qua Gmail (dùng Mật khẩu ứng dụng)
#HICP_SMTP_USER=ten@gmail.com
#HICP_SMTP_PASSWORD=xxxx xxxx xxxx xxxx
' > /etc/hicp-ehr/app.env
fi
# Chỉ dịch vụ đọc được khoá (Wazuh nằm trong nhóm hicp-ehr nên không cấp quyền theo nhóm)
chown hicp-ehr:hicp-ehr /etc/hicp-ehr/phi.key
chmod 400 /etc/hicp-ehr/phi.key
chmod 600 /etc/hicp-ehr/app.env

case "$TARGET_DIR" in
  /home/trtan/*) chown -R trtan:hicp-ehr "$TARGET_DIR" 2>/dev/null || chown -R root:hicp-ehr "$TARGET_DIR"; chmod 755 /home/trtan ;;
  *) chown -R root:hicp-ehr "$TARGET_DIR" ;;
esac
chmod -R 750 "$TARGET_DIR"
chmod +x "$TARGET_DIR/app.py" "$TARGET_DIR"/scripts/* "$TARGET_DIR"/deploy/*.sh

chown -R hicp-ehr:hicp-ehr "$DATA_DIR"
chmod 750 "$DATA_DIR"
touch "$DATA_DIR/audit.jsonl"
chown hicp-ehr:hicp-ehr "$DATA_DIR/audit.jsonl"
chmod 640 "$DATA_DIR/audit.jsonl"

echo "[5/6] Cấp quyền đọc log cho Wazuh SIEM và cập nhật bộ Rule 100510-100525..."
if id wazuh >/dev/null 2>&1; then
  usermod -aG hicp-ehr wazuh 2>/dev/null || true
  setfacl -m u:wazuh:r "$DATA_DIR/audit.jsonl" 2>/dev/null || true
  if [ -d /var/ossec/etc/rules ]; then
    if [ -f /var/ossec/etc/rules/local_rules.xml ] && ! cmp -s "$TARGET_DIR/deploy/wazuh-lab-rules.xml" /var/ossec/etc/rules/local_rules.xml; then
      cp -a /var/ossec/etc/rules/local_rules.xml "/var/ossec/etc/rules/local_rules.xml.bak-hicp-$(date +%Y%m%d%H%M%S)"
    fi
    cp "$TARGET_DIR/deploy/wazuh-lab-rules.xml" /var/ossec/etc/rules/local_rules.xml
    chown root:wazuh /var/ossec/etc/rules/local_rules.xml
    chmod 640 /var/ossec/etc/rules/local_rules.xml
  fi
  # Khai báo nguồn log (audit.jsonl + Suricata eve.json) trong ossec.conf nếu chưa có
  if [ -f /var/ossec/etc/ossec.conf ] && ! grep -q "/var/lib/hicp-ehr/audit.jsonl" /var/ossec/etc/ossec.conf; then
    cp /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-hicp
    TARGET_DIR="$TARGET_DIR" python3 - <<'PYEOF'
import os, re
conf = "/var/ossec/etc/ossec.conf"
block = open(os.environ["TARGET_DIR"] + "/deploy/wazuh-localfile.xml", encoding="utf-8").read()
block = re.sub(r"<!--.*?-->", "", block, flags=re.S)
text = open(conf, encoding="utf-8").read()
idx = text.rfind("</ossec_config>")
if idx != -1:
    open(conf, "w", encoding="utf-8").write(text[:idx] + block + chr(10) + text[idx:])
PYEOF
  fi
  systemctl restart wazuh-manager 2>/dev/null || true
fi

echo "[6/6] Kích hoạt dịch vụ Systemd hicp-ehr trên cổng 80..."
sed "s|/opt/hicp-ehr|$TARGET_DIR|g" "$TARGET_DIR/deploy/hicp-ehr.service" > /etc/systemd/system/hicp-ehr.service
chmod 644 /etc/systemd/system/hicp-ehr.service
systemctl daemon-reload
systemctl enable hicp-ehr
systemctl restart hicp-ehr
systemctl --no-pager status hicp-ehr

echo "======================================================================"
echo "[+] CÀI ĐẶT THÀNH CÔNG MEDICARE EHR v2.2!"
echo "    - Thư mục cài đặt: $TARGET_DIR"
echo "    - Kiểm tra nhanh: wget -qO- http://127.0.0.1/health"
echo "    - Tài khoản mặc định:"
echo "      * admin   / Admin@Hicp2026!   (Quản trị hạ tầng & SIEM - Cấm xem PHI)"
echo "      * doctor  / Doctor@Hicp2026!  (Bác sĩ - Toàn quyền Thêm/Xem/Sửa/Xóa)"
echo "      * nurse   / Nurse@Hicp2026!   (Y tá - Chỉ đọc bệnh án & xem lịch trình)"
echo "      * patient / Patient@Hicp2026! (Bệnh nhân - Cá nhân & Đặt lịch 07h-15h)"
echo "      * doctor_timmach / doctor_noitiet / doctor_tmh (Bác sĩ chuyên khoa - mật khẩu như doctor)"
echo "======================================================================"
