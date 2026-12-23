#!/usr/bin/env python3

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import struct
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:
    sys.exit("Thiếu thư viện mã hoá. Cài đặt: sudo apt install python3-cryptography (hoặc: pip install cryptography)")

# Windows console mặc định cp1252 -> in tiếng Việt gây UnicodeEncodeError. Ép UTF-8.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = Path(os.environ.get("HICP_DATA_DIR", os.environ.get("HICP_DATA", "/var/lib/hicp-ehr")))
DB_PATH = DATA_DIR / "ehr.db"
USERS_PATH = DATA_DIR / "users.json"
AUDIT_JSONL_PATH = DATA_DIR / "audit.jsonl"

HOST = os.environ.get("HICP_HOST", os.environ.get("HOST", "0.0.0.0"))
PORT = int(os.environ.get("HICP_PORT", os.environ.get("PORT", "80")))
TRUST_LOCAL_PROXY = os.environ.get("TRUST_LOCAL_PROXY", "0") == "1"
# Chỉ bật khi đứng sau Cloudflare Tunnel, nếu không client tự đặt được header này
TRUST_CF_IP = os.environ.get("HICP_TRUST_CF_IP", "0") == "1"
TLS_ENABLED = os.environ.get("HICP_TLS_ENABLED", "0") == "1"
TLS_CERT_PATH = os.environ.get("HICP_TLS_CERT", "").strip()
TLS_KEY_PATH = os.environ.get("HICP_TLS_KEY", "").strip()

# Tham số bảo mật theo chuẩn HICP
REQUIRE_MFA = os.environ.get("REQUIRE_MFA", "0") == "1"
MFA_SHARED_SECRET = os.environ.get("HICP_MFA_SECRET", "JBSWY3DPEHPK3PXP")
IOMT_DEVICE_KEY = os.environ.get("HICP_IOMT_KEY", "HICP-ICU-MON-2026-KEY")

SESSION_TIMEOUT_SECONDS = int(os.environ.get("HICP_SESSION_TIMEOUT", "900"))
# Tham số IDS / IPS chống dò mật khẩu: khoá theo (IP + tài khoản) và theo IP, chỉ dùng thông tin máy chủ tự thấy
IDS_WARN_WINDOW_SECONDS = int(os.environ.get("HICP_IDS_WARN_WINDOW", "300"))          # 5 phút (300s)
IDS_WARN_THRESHOLD = int(os.environ.get("HICP_IDS_WARN_THRESHOLD", "2"))              # Từ 2 lần đăng nhập sai trong 5 phút -> Cảnh báo IDS
IPS_FAIL_WINDOW_SECONDS = int(os.environ.get("HICP_IPS_FAIL_WINDOW", "600"))          # 10 phút (600s)
IPS_FAIL_THRESHOLD = int(os.environ.get("HICP_IPS_FAIL_THRESHOLD", "5"))              # 5 lần sai cùng IP + tài khoản trong 10 phút -> khoá cặp đó
IPS_IP_THRESHOLD = int(os.environ.get("HICP_IPS_IP_THRESHOLD", "20"))                 # 20 lần sai từ 1 IP (mọi tài khoản) -> khoá cả IP
IPS_BASE_BLOCK_SECONDS = int(os.environ.get("HICP_IPS_BASE_BLOCK", "300"))            # Khóa cơ bản 5 phút (300s)
IPS_RECIDIVISM_WINDOW_SECONDS = int(os.environ.get("HICP_IPS_RECIDIVISM_WINDOW", "600"))  # Tái phạm trong 10 phút kế -> Tăng gấp đôi thời gian khóa
EXPORT_WINDOW_SECONDS = 300
EXPORT_MAX_COUNT = 2
OTP_EXPIRY_SECONDS = 180
OTP_RESEND_SECONDS = int(os.environ.get("HICP_OTP_RESEND_SECONDS", "60"))

# Khoá mã hoá bệnh án (32 byte, base64). Triển khai thật nên đặt ngoài DATA_DIR để bản sao lưu CSDL không kèm khoá
PHI_KEY_FILE_ENV = os.environ.get("HICP_PHI_KEY_FILE", "").strip()
PHI_KEY_PATH = Path(PHI_KEY_FILE_ENV) if PHI_KEY_FILE_ENV else DATA_DIR / "phi.key"
PHI_PREFIX = "enc:v1:"
PHI_CIPHER = None  # khởi tạo trong init_storage()
# Bảng -> (các cột được mã hoá, các cột định danh gắn vào AAD để bản mã không thể bị tráo sang hồ sơ khác)
PHI_COLUMNS = {
    "users": (("full_name", "birth_year", "phone", "address", "email"), ("username",)),
    "medical_records": (("full_name", "birth_year", "phone", "address", "diagnosis", "treatment_plan", "care_note"), ("id",)),
    "record_revisions": (("old_values_json", "new_values_json", "diff_summary"), ("record_id",)),
    "appointments": (("patient_name", "reason"), ("user_id", "appointment_date")),
}

# Gửi email (Gmail: dùng "Mật khẩu ứng dụng", không dùng mật khẩu đăng nhập)
SMTP_HOST = os.environ.get("HICP_SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("HICP_SMTP_PORT", "587"))
SMTP_USER = os.environ.get("HICP_SMTP_USER", "").strip()
SMTP_PASSWORD = os.environ.get("HICP_SMTP_PASSWORD", "").replace(" ", "")
MAIL_OUTBOX = os.environ.get("HICP_MAIL_OUTBOX", "").strip()  # chỉ để kiểm thử: ghi thư ra file thay vì gửi
EMAIL_PATTERN = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")

# Chính sách lưu trữ & cân bằng tải Hồ sơ bệnh án
SAVE_COOLDOWN_SECONDS = float(os.environ.get("HICP_SAVE_COOLDOWN_SECONDS", "60"))
REVISION_RETENTION_DAYS = int(os.environ.get("HICP_REVISION_RETENTION_DAYS", "15"))
REVISION_MIN_KEEP_COUNT = int(os.environ.get("HICP_REVISION_MIN_KEEP_COUNT", "2"))

# Cấu hình khung giờ đặt lịch khám (07:00 - 15:00) & thời gian đặt trước tối thiểu 30 phút
APPOINTMENT_START_MINUTE = 7 * 60   # 07:00 -> 420 phút
APPOINTMENT_END_MINUTE = 15 * 60    # 15:00 -> 900 phút
APPOINTMENT_MIN_LEAD_MINUTES = int(os.environ.get("HICP_APPOINTMENT_LEAD_MINUTES", "30"))
ENFORCE_REALTIME_BOOKING_CLOCK = os.environ.get("HICP_ENFORCE_BOOKING_CLOCK", "0") == "1"

VALID_ROLES = ("admin", "doctor", "nurse", "patient")
DEPARTMENTS = (
    "Nội tổng quát",
    "Tim mạch",
    "Nội tiết",
    "Tai Mũi Họng",
    "Khám sức khỏe định kỳ",
)
CLINICAL_PHI_FIELDS = ("diagnosis", "treatment_plan", "care_note", "note")

LOCK = threading.RLock()
SESSIONS: dict[str, dict] = {}
FAILURES: dict[str, list[float]] = {}
AUTH_FAILS: dict[str, list[float]] = {}
LOGIN_BLOCKS: dict[str, dict] = {}
EXPORT_TRACKER: dict[str, list[float]] = {}
USER_SAVE_TRACKER: dict[str, float] = {}
RESET_OTPS: dict[str, dict] = {}
LAST_MEM_PRUNE_EPOCH: float = 0.0

# Hồ sơ bệnh án mẫu DEMO-001..036 (kèm Bác sĩ điều trị)
SYNTHETIC_PATIENTS = [
    ("DEMO-001", "Nguyễn An (giả lập)", 1985, "0901000001", "Quận 1, TP.HCM (giả lập)", "HQ", "Tăng huyết áp độ 1 (giả lập)", "Kiểm soát huyết áp bằng Amlodipin 5mg", "Theo dõi huyết áp định kỳ tại HQ.", "BS.CKI Trần Minh Quân"),
    ("DEMO-002", "Trần Bình (giả lập)", 1992, "0901000002", "Quận 3, TP.HCM (giả lập)", "Branch", "Viêm mũi dị ứng (giả lập)", "Xịt mũi corticosteroid tại chỗ", "Khám ban đầu tại chi nhánh Branch.", "BS.CKI Vũ Đức Anh"),
    ("DEMO-003", "Lê Chi (giả lập)", 1978, "0901000003", "Quận 5, TP.HCM (giả lập)", "HQ", "Đái tháo đường type 2 (giả lập)", "Metformin 500mg ngày 2 lần", "Kiểm tra HbA1c mỗi 3 tháng (giả lập).", "BS.CKII Phạm Thu Hà"),
    ("DEMO-004", "Phạm Dũng (giả lập)", 2001, "0901000004", "Quận 7, TP.HCM (giả lập)", "Branch", "Cúm mùa lành tính (giả lập)", "Hạ sốt Paracetamol, bù điện giải", "Hướng dẫn nghỉ ngơi, bù nước (giả lập).", "BS.CKI Trần Minh Quân"),
    ("DEMO-005", "Hoàng Em (giả lập)", 1969, "0901000005", "Tân Bình, TP.HCM (giả lập)", "HQ", "Rối loạn lipid máu (giả lập)", "Atorvastatin 10mg buổi tối", "Điều chỉnh chế độ ăn (giả lập).", "ThS.BS Lê Hoàng Nam"),
    ("DEMO-006", "Vũ Phương (giả lập)", 1995, "0901000006", "Bình Thạnh, TP.HCM (giả lập)", "Branch", "Khám sức khỏe tổng quát (giả lập)", "Không dùng thuốc", "Các chỉ số sinh hiệu ổn định (giả lập).", "BS.CKI Trần Minh Quân"),
    ("DEMO-007", "Đỗ Gia Bảo (giả lập)", 1988, "0901000007", "Phú Nhuận, TP.HCM (giả lập)", "HQ", "Viêm dạ dày tá tràng (giả lập)", "Esomeprazol 40mg trước ăn sáng", "Hạn chế đồ cay nóng, nội soi định kỳ.", "BS.CKI Trần Minh Quân"),
    ("DEMO-008", "Ngô Hải Yến (giả lập)", 2003, "0901000008", "Thủ Đức, TP.HCM (giả lập)", "Branch", "Thiếu máu nhẹ do thiếu sắt (giả lập)", "Viên sắt + Acid Folic mỗi ngày", "Bổ sung viên sắt và dinh dưỡng.", "BS.CKII Phạm Thu Hà"),
    ("DEMO-009", "Bùi Khắc Huy (giả lập)", 1972, "0901000009", "Quận 10, TP.HCM (giả lập)", "HQ", "Bệnh mạch vành ổn định (giả lập)", "Aspirin 81mg + Bisoprolol 2.5mg", "Tuân thủ đơn thuốc tim mạch, tái khám tháng tới.", "ThS.BS Lê Hoàng Nam"),
    ("DEMO-010", "Đặng Linh Đan (giả lập)", 1998, "0901000010", "Quận 4, TP.HCM (giả lập)", "Branch", "Viêm họng cấp (giả lập)", "Súc họng nước muối sinh lý, giảm đau", "Kê kháng sinh và hạ sốt 5 ngày.", "BS.CKI Vũ Đức Anh"),
    ("DEMO-011", "Mai Nhật Minh (giả lập)", 1981, "0901000011", "Quận 6, TP.HCM (giả lập)", "HQ", "Gan nhiễm mỡ độ 1 (giả lập)", "Chế độ ăn Địa Trung Hải, tập thể dục", "Tăng cường vận động thể lực, giảm tinh bột.", "BS.CKI Trần Minh Quân"),
    ("DEMO-012", "Trịnh Oanh Kiều (giả lập)", 1990, "0901000012", "Quận 8, TP.HCM (giả lập)", "Branch", "Rối loạn tiền đình (giả lập)", "Betahistin 16mg ngày 2 lần", "Nghỉ ngơi hợp lý, tránh thức khuya.", "BS.CKI Vũ Đức Anh"),
    ("DEMO-013", "Cao Phúc Lâm (giả lập)", 1965, "0901000013", "Quận 11, TP.HCM (giả lập)", "HQ", "Thoái hóa cột sống thắt lưng (giả lập)", "Vật lý trị liệu kéo giãn cột sống", "Vật lý trị liệu kết hợp giảm đau.", "BS.CKI Trần Minh Quân"),
    ("DEMO-014", "Phan Quỳnh Nga (giả lập)", 2000, "0901000014", "Quận 12, TP.HCM (giả lập)", "Branch", "Dị ứng thức ăn nhẹ (giả lập)", "Loratadin 10mg khi có triệu chứng", "Dừng thực phẩm gây dị ứng, theo dõi tại nhà.", "BS.CKII Phạm Thu Hà"),
    ("DEMO-015", "Lương Tấn Phát (giả lập)", 1975, "0901000015", "Gò Vấp, TP.HCM (giả lập)", "HQ", "Tăng acid uric máu / Gout (giả lập)", "Allopurinol 300mg sau ăn", "Hạn chế đạm động vật và bia rượu.", "BS.CKII Phạm Thu Hà"),
    ("DEMO-016", "Dương Uyên Thư (giả lập)", 1993, "0901000016", "Tân Phú, TP.HCM (giả lập)", "Branch", "Viêm kết mạc dị ứng (giả lập)", "Olopatadin 0.1% nhỏ mắt", "Nhỏ mắt kháng histamine theo đơn.", "BS.CKI Vũ Đức Anh"),
    ("DEMO-017", "Hà Văn Khoa (giả lập)", 1987, "0901000017", "Quận 1, TP.HCM (giả lập)", "HQ", "Viêm phế quản cấp (giả lập)", "Long đờm, uống nhiều nước ấm", "Tái khám nếu sốt kéo dài quá 3 ngày.", "BS.CKI Trần Minh Quân"),
    ("DEMO-018", "Lý Thị Hồng (giả lập)", 1971, "0901000018", "Quận 3, TP.HCM (giả lập)", "Branch", "Suy giáp (giả lập)", "Levothyroxin 50mcg buổi sáng khi đói", "Kiểm tra TSH sau 6 tuần.", "BS.CKII Phạm Thu Hà"),
    ("DEMO-019", "Tạ Quốc Bình (giả lập)", 1958, "0901000019", "Quận 5, TP.HCM (giả lập)", "HQ", "Rung nhĩ không do bệnh van tim (giả lập)", "Thuốc chống đông đường uống, kiểm soát tần số tim", "Theo dõi dấu hiệu chảy máu.", "ThS.BS Lê Hoàng Nam"),
    ("DEMO-020", "Châu Mỹ Linh (giả lập)", 1999, "0901000020", "Quận 7, TP.HCM (giả lập)", "Branch", "Viêm xoang cấp (giả lập)", "Rửa mũi nước muối, xịt corticosteroid", "Tái khám sau 10 ngày.", "BS.CKI Vũ Đức Anh"),
    ("DEMO-021", "Đinh Công Thành (giả lập)", 1983, "0901000021", "Tân Bình, TP.HCM (giả lập)", "HQ", "Hội chứng ruột kích thích (giả lập)", "Điều chỉnh chế độ ăn, thuốc giảm co thắt", "Ghi nhật ký thực phẩm gây khó chịu.", "BS.CKI Trần Minh Quân"),
    ("DEMO-022", "Võ Thị Thanh Trúc (giả lập)", 1996, "0901000022", "Bình Thạnh, TP.HCM (giả lập)", "Branch", "Đái tháo đường thai kỳ (theo dõi sau sinh) (giả lập)", "Chế độ ăn kiểm soát đường huyết", "Làm nghiệm pháp dung nạp glucose sau sinh 6-12 tuần.", "BS.CKII Phạm Thu Hà"),
    ("DEMO-023", "Phùng Gia Hưng (giả lập)", 1962, "0901000023", "Phú Nhuận, TP.HCM (giả lập)", "HQ", "Suy tim phân suất tống máu giảm (giả lập)", "Thuốc ức chế men chuyển, chẹn beta, lợi tiểu", "Cân hằng ngày, hạn chế muối.", "ThS.BS Lê Hoàng Nam"),
    ("DEMO-024", "Lâm Ngọc Diệp (giả lập)", 2005, "0901000024", "Thủ Đức, TP.HCM (giả lập)", "Branch", "Viêm amidan cấp (giả lập)", "Kháng sinh theo đơn, giảm đau hạ sốt", "Uống đủ liệu trình kháng sinh.", "BS.CKI Vũ Đức Anh"),
    ("DEMO-025", "Trương Minh Đức (giả lập)", 1979, "0901000025", "Quận 10, TP.HCM (giả lập)", "HQ", "Trào ngược dạ dày thực quản (giả lập)", "Thuốc ức chế bơm proton trước ăn sáng", "Không nằm ngay sau ăn.", "BS.CKI Trần Minh Quân"),
    ("DEMO-026", "Nguyễn Thị Kim Ngân (giả lập)", 1967, "0901000026", "Quận 4, TP.HCM (giả lập)", "Branch", "Loãng xương sau mãn kinh (giả lập)", "Bổ sung calci, vitamin D, thuốc chống huỷ xương", "Đo mật độ xương lại sau 1 năm.", "BS.CKII Phạm Thu Hà"),
    ("DEMO-027", "Huỳnh Tấn Lộc (giả lập)", 1974, "0901000027", "Quận 6, TP.HCM (giả lập)", "HQ", "Tăng huyết áp độ 2 (giả lập)", "Phối hợp 2 thuốc hạ áp", "Đo huyết áp tại nhà sáng và tối.", "ThS.BS Lê Hoàng Nam"),
    ("DEMO-028", "Mạc Thảo Vy (giả lập)", 2010, "0901000028", "Quận 8, TP.HCM (giả lập)", "Branch", "Viêm tai giữa cấp (giả lập)", "Giảm đau, kháng sinh khi có chỉ định", "Giữ tai khô, tái khám sau 1 tuần.", "BS.CKI Vũ Đức Anh"),
    ("DEMO-029", "Đoàn Hữu Phước (giả lập)", 1990, "0901000029", "Quận 11, TP.HCM (giả lập)", "HQ", "Đau đầu căng cơ (giả lập)", "Paracetamol khi đau, tập giãn cơ cổ vai", "Ngủ đủ giấc, giảm thời gian nhìn màn hình.", "BS.CKI Trần Minh Quân"),
    ("DEMO-030", "Kiều Bích Hạnh (giả lập)", 1986, "0901000030", "Quận 12, TP.HCM (giả lập)", "Branch", "Cường giáp (Basedow) (giả lập)", "Thuốc kháng giáp tổng hợp", "Kiểm tra công thức máu và chức năng giáp định kỳ.", "BS.CKII Phạm Thu Hà"),
    ("DEMO-031", "Tôn Thất Vĩnh (giả lập)", 1955, "0901000031", "Gò Vấp, TP.HCM (giả lập)", "HQ", "Sau đặt stent mạch vành (giả lập)", "Kháng kết tập tiểu cầu kép, statin", "Không tự ý ngưng thuốc.", "ThS.BS Lê Hoàng Nam"),
    ("DEMO-032", "Dương Khánh Chi (giả lập)", 2002, "0901000032", "Tân Phú, TP.HCM (giả lập)", "Branch", "Viêm thanh quản cấp (giả lập)", "Hạn chế nói, khí dung theo chỉ định", "Khám lại nếu khàn tiếng quá 3 tuần.", "BS.CKI Vũ Đức Anh"),
    ("DEMO-033", "Lưu Đức Trí (giả lập)", 1969, "0901000033", "Bình Tân, TP.HCM (giả lập)", "HQ", "Bệnh phổi tắc nghẽn mạn tính (giả lập)", "Thuốc giãn phế quản dạng hít", "Cai thuốc lá, tiêm phòng cúm.", "BS.CKI Trần Minh Quân"),
    ("DEMO-034", "Ông Thị Mỹ Duyên (giả lập)", 1994, "0901000034", "Nhà Bè, TP.HCM (giả lập)", "Branch", "Hội chứng buồng trứng đa nang (giả lập)", "Thay đổi lối sống, điều hoà kinh nguyệt", "Theo dõi cân nặng và đường huyết.", "BS.CKII Phạm Thu Hà"),
    ("DEMO-035", "Hồ Anh Tuấn (giả lập)", 1981, "0901000035", "Hóc Môn, TP.HCM (giả lập)", "HQ", "Ngoại tâm thu thất lành tính (giả lập)", "Hạn chế cà phê, chất kích thích", "Đo Holter điện tim sau 3 tháng.", "ThS.BS Lê Hoàng Nam"),
    ("DEMO-036", "Quách Phương Nam (giả lập)", 1976, "0901000036", "Củ Chi, TP.HCM (giả lập)", "Branch", "Giảm thính lực dẫn truyền (giả lập)", "Lấy nút ráy tai, đo thính lực", "Đo lại thính lực sau 1 tháng.", "BS.CKI Vũ Đức Anh"),
]


def utc_now_iso(epoch: float | None = None) -> str:
    dt = datetime.fromtimestamp(epoch if epoch is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000).hex()
    return salt.hex(), derived


def verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    try:
        _, derived = hash_password(password, salt_hex)
        return hmac.compare_digest(derived, expected_hash_hex)
    except Exception:
        return False


def validate_password_complexity(pw: str) -> tuple[bool, str]:
    if len(pw) < 10:
        return False, "Mật khẩu phải có độ dài tối thiểu 10 ký tự."
    if not re.search(r"[A-Z]", pw):
        return False, "Mật khẩu phải chứa ít nhất 1 chữ cái in hoa (A-Z)."
    if not re.search(r"[a-z]", pw):
        return False, "Mật khẩu phải chứa ít nhất 1 chữ cái thường (a-z)."
    if not re.search(r"[0-9]", pw):
        return False, "Mật khẩu phải chứa ít nhất 1 chữ số (0-9)."
    if not re.search(r"[^A-Za-z0-9]", pw):
        return False, "Mật khẩu phải chứa ít nhất 1 ký tự đặc biệt (!@#$%^&*...)."
    return True, ""


def generate_totp(secret_b32: str, time_step: int = 30, offset: int = 0) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8))
    counter = int(time.time() // time_step) + offset
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    pos = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[pos : pos + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_totp(token: str) -> bool:
    token = (token or "").strip()
    if not token.isdigit() or len(token) != 6:
        return False
    return any(hmac.compare_digest(token, generate_totp(MFA_SHARED_SECRET, offset=o)) for o in (-1, 0, 1))


def ensure_column(conn: sqlite3.Connection, table: str, column: str, col_def: str) -> None:
    cur = conn.execute(f"PRAGMA table_info({table})")
    cols = [r[1] for r in cur.fetchall()]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")


def phi_aad(table: str, column: str, row) -> bytes:
    keys = PHI_COLUMNS[table][1]
    return ":".join([table, column] + [str(row[k]) for k in keys]).encode("utf-8")


def encrypt_phi(table: str, column: str, row, value) -> str:
    text = "" if value is None else str(value)
    if not text:
        return ""  # giữ ô trống là trống để điều kiện kiểu email != '' vẫn đúng
    nonce = secrets.token_bytes(12)
    sealed = PHI_CIPHER.encrypt(nonce, text.encode("utf-8"), phi_aad(table, column, row))
    return PHI_PREFIX + base64.b64encode(nonce + sealed).decode("ascii")


def encrypt_fields(table: str, row, values: dict) -> dict:
    """Mã hoá các cột nhạy cảm có trong values, giữ nguyên các cột khác."""
    columns = PHI_COLUMNS[table][0]
    return {k: encrypt_phi(table, k, row, v) if k in columns else v for k, v in values.items()}


def decrypt_row(table: str, row) -> dict:
    """Trả về bản sao của dòng CSDL với các cột nhạy cảm đã giải mã. Sai khoá hoặc bản mã bị sửa sẽ ném InvalidTag."""
    item = dict(row)
    for column in PHI_COLUMNS[table][0]:
        value = item.get(column)
        if isinstance(value, str) and value.startswith(PHI_PREFIX):
            blob = base64.b64decode(value[len(PHI_PREFIX):])
            item[column] = PHI_CIPHER.decrypt(blob[:12], blob[12:], phi_aad(table, column, item)).decode("utf-8")
            if column == "birth_year":
                item[column] = int(item[column])
    return item


def init_phi_encryption(conn: sqlite3.Connection) -> None:
    """Nạp khoá và mã hoá mọi giá trị PHI còn ở dạng rõ (dữ liệu cũ hoặc dữ liệu mẫu)."""
    global PHI_CIPHER
    has_ciphertext = any(
        conn.execute(f"SELECT 1 FROM {table} WHERE {column} LIKE ? LIMIT 1", (PHI_PREFIX + "%",)).fetchone()
        for table, (columns, _) in PHI_COLUMNS.items()
        for column in columns
    )
    if not PHI_KEY_PATH.is_file():
        # Tạo khoá mới khi đã có bản mã sẽ làm mất dữ liệu vĩnh viễn, nên dừng lại
        if has_ciphertext or PHI_KEY_FILE_ENV:
            sys.exit(f"Không tìm thấy khoá mã hoá {PHI_KEY_PATH}. Khôi phục đúng file khoá rồi khởi động lại.")
        fd = os.open(str(PHI_KEY_PATH), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(base64.b64encode(secrets.token_bytes(32)).decode("ascii") + "\n")
    key = base64.b64decode(PHI_KEY_PATH.read_text(encoding="ascii").strip())
    if len(key) != 32:
        sys.exit(f"Khoá mã hoá {PHI_KEY_PATH} không hợp lệ (cần 32 byte dạng base64).")
    PHI_CIPHER = AESGCM(key)

    conn.row_factory = sqlite3.Row
    migrated = 0
    for table, (columns, _) in PHI_COLUMNS.items():
        for row in conn.execute(f"SELECT * FROM {table}").fetchall():
            try:
                decrypt_row(table, row)
            except Exception:
                sys.exit(f"Không giải mã được dữ liệu bảng {table}: sai khoá hoặc dữ liệu đã bị thay đổi.")
            todo = [c for c in columns if row[c] not in (None, "") and not str(row[c]).startswith(PHI_PREFIX)]
            if todo:
                conn.execute(
                    f"UPDATE {table} SET {', '.join(c + ' = ?' for c in todo)} WHERE id = ?",
                    [encrypt_phi(table, c, row, row[c]) for c in todo] + [row["id"]],
                )
                migrated += 1
    conn.commit()
    if migrated:
        conn.execute("VACUUM")  # xoá bản rõ còn sót trong các trang trống của file SQLite


def mail_enabled() -> bool:
    return bool(MAIL_OUTBOX or (SMTP_USER and SMTP_PASSWORD))


def send_email(to_addr: str, subject: str, body: str) -> bool:
    msg = EmailMessage()
    msg["From"] = SMTP_USER or "no-reply@medicare.local"
    msg["To"] = to_addr
    msg["Subject"] = " ".join(subject.split())
    msg.set_content(body + "\n\n— Hệ thống MediCare (thư tự động, vui lòng không trả lời)")
    try:
        if MAIL_OUTBOX:
            Path(MAIL_OUTBOX).mkdir(parents=True, exist_ok=True)
            (Path(MAIL_OUTBOX) / f"{time.time_ns()}-{secrets.token_hex(4)}.eml").write_bytes(bytes(msg))
        else:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as smtp:
                smtp.starttls(context=ssl.create_default_context())
                smtp.login(SMTP_USER, SMTP_PASSWORD)
                smtp.send_message(msg)
        return True
    except (OSError, smtplib.SMTPException) as exc:
        print(f"Gửi email thất bại: {type(exc).__name__}: {exc}", file=sys.stderr)
        return False


def mask_email(addr: str) -> str:
    name, _, domain = addr.partition("@")
    return f"{name[:2]}***@{domain}"


def email_appointment_status(appt: dict, status: str, doctor_name: str) -> None:
    """Báo cho bệnh nhân khi lịch được xác nhận hoặc huỷ. Không đưa lý do khám vào thư."""
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT username, email FROM users WHERE id = ? AND role = 'patient' AND is_active = 1", (appt["user_id"],)).fetchone()
    email = decrypt_row("users", row)["email"] if row else ""
    if not email or not mail_enabled():
        return
    appt = decrypt_row("appointments", appt)
    label = "ĐÃ ĐƯỢC XÁC NHẬN" if status == "confirmed" else "ĐÃ BỊ HUỶ"
    sent = send_email(
        email,
        f"MediCare: Lịch khám ngày {appt['appointment_date']} {label.lower()}",
        f"Xin chào {appt['patient_name']},\n\nLịch khám của bạn {label}.\n"
        f"Thời gian: {appt['appointment_time']} ngày {appt['appointment_date']}\n"
        f"Khoa: {appt['department']} ({appt['branch']})\nBác sĩ: {doctor_name}",
    )
    write_audit("system", "system", "127.0.0.1", "notification_sent" if sent else "notification_failed", f"APPT-{appt['id']}", 200 if sent else 502)


def init_storage() -> None:
    """Khởi tạo CSDL SQLite với đầy đủ các bảng Users (kèm Khoa), Medical_Records (kèm Bác sĩ điều trị), Record_Revisions, Audit_Logs, Appointments (kèm Bác sĩ & Trạng thái xác nhận)."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    now_epoch = time.time()
    now_iso = utc_now_iso(now_epoch)

    with sqlite3.connect(DB_PATH, timeout=15) as conn:
        conn.execute("PRAGMA foreign_keys = ON")

        # 1. Bảng users (có thêm cột department cho Bác sĩ & Y tá)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                full_name TEXT NOT NULL DEFAULT '',
                department TEXT NOT NULL DEFAULT '',
                birth_year INTEGER NOT NULL DEFAULT 1990,
                phone TEXT NOT NULL DEFAULT '',
                address TEXT NOT NULL DEFAULT '',
                linked_patient_id TEXT DEFAULT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        ensure_column(conn, "users", "department", "TEXT NOT NULL DEFAULT ''")
        ensure_column(conn, "users", "email", "TEXT NOT NULL DEFAULT ''")

        # 2. Bảng medical_records (có cột attending_doctor lưu tên Bác sĩ điều trị)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS medical_records (
                id TEXT PRIMARY KEY,
                patient_user_id INTEGER DEFAULT NULL,
                full_name TEXT NOT NULL,
                birth_year INTEGER NOT NULL,
                phone TEXT NOT NULL DEFAULT '',
                address TEXT NOT NULL DEFAULT '',
                site TEXT NOT NULL DEFAULT 'HQ',
                diagnosis TEXT NOT NULL,
                treatment_plan TEXT NOT NULL DEFAULT '',
                care_note TEXT NOT NULL DEFAULT '',
                attending_doctor TEXT NOT NULL DEFAULT 'BS.CKI Trần Minh Quân',
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT 'system',
                last_saved_epoch REAL NOT NULL DEFAULT 0
            )
            """
        )
        ensure_column(conn, "medical_records", "attending_doctor", "TEXT NOT NULL DEFAULT 'BS.CKI Trần Minh Quân'")

        # 3. Bảng record_revisions
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS record_revisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                action TEXT NOT NULL,
                changed_fields TEXT NOT NULL,
                old_values_json TEXT NOT NULL,
                new_values_json TEXT NOT NULL,
                diff_summary TEXT NOT NULL,
                edited_at TEXT NOT NULL,
                edited_epoch REAL NOT NULL
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_revisions_record_epoch ON record_revisions(record_id, edited_epoch DESC)")

        # 4. Bảng audit_logs
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                user_id INTEGER DEFAULT NULL,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                event TEXT NOT NULL,
                target TEXT NOT NULL,
                status INTEGER NOT NULL,
                detail TEXT NOT NULL DEFAULT ''
            )
            """
        )

        # 4B. Bảng login_blocks (các lệnh khoá IPS đang hiệu lực hoặc còn theo dõi tái phạm)
        conn.execute("DROP TABLE IF EXISTS mac_blacklist")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS login_blocks (
                block_key TEXT PRIMARY KEY,
                last_ip TEXT NOT NULL DEFAULT '',
                last_username TEXT NOT NULL DEFAULT '',
                strike_count INTEGER NOT NULL DEFAULT 1,
                fail_count INTEGER NOT NULL DEFAULT 0,
                blocked_until_epoch REAL NOT NULL DEFAULT 0,
                last_unlocked_epoch REAL NOT NULL DEFAULT 0,
                reason TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            )
            """
        )

        # 5. Bảng appointments (Đặt lịch khám trực tuyến & Lịch trình bác sĩ)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS appointments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                username TEXT NOT NULL,
                patient_id TEXT DEFAULT NULL,
                patient_name TEXT NOT NULL,
                branch TEXT NOT NULL DEFAULT 'HQ',
                department TEXT NOT NULL DEFAULT 'Nội tổng quát',
                doctor_username TEXT NOT NULL DEFAULT '',
                doctor_name TEXT NOT NULL DEFAULT '',
                appointment_date TEXT NOT NULL,
                appointment_time TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                source_ip TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(user_id, appointment_date)
            )
            """
        )
        ensure_column(conn, "appointments", "doctor_username", "TEXT NOT NULL DEFAULT ''")
        ensure_column(conn, "appointments", "doctor_name", "TEXT NOT NULL DEFAULT ''")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_appointments_doc_date ON appointments(doctor_username, appointment_date, appointment_time, status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_appointments_status_date ON appointments(status, appointment_date)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(id DESC)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_records_patient_uid ON medical_records(patient_user_id)")

        # Danh sách hồ sơ tài khoản mặc định (Bao gồm đội ngũ Bác sĩ các khoa & Y tá)
        default_profiles = {
            "admin": ("Quản trị viên Hệ thống", "Quản trị hệ thống", 1988, "0909000111", "Phòng CNTT - Trụ sở HQ", None),
            "doctor": ("BS.CKI Trần Minh Quân", "Nội tổng quát", 1980, "0909000222", "Khoa Nội tổng quát - HQ", None),
            "doctor_timmach": ("ThS.BS Lê Hoàng Nam", "Tim mạch", 1979, "0909000223", "Khoa Tim mạch - HQ", None),
            "doctor_noitiet": ("BS.CKII Phạm Thu Hà", "Nội tiết", 1982, "0909000224", "Khoa Nội tiết - HQ", None),
            "doctor_tmh": ("BS.CKI Vũ Đức Anh", "Tai Mũi Họng", 1984, "0909000225", "Khoa Tai Mũi Họng - Branch", None),
            "nurse": ("ĐD. Nguyễn Thị Mai Hương", "Nội tổng quát", 1994, "0909000333", "Khoa Nội tổng quát - HQ", None),
            "patient": ("Nguyễn An (giả lập)", "", 1985, "0901000001", "Quận 1, TP.HCM (giả lập)", "DEMO-001"),
        }

        loaded_users: dict[str, dict] = {}
        if USERS_PATH.is_file():
            try:
                loaded_users = json.loads(USERS_PATH.read_text(encoding="utf-8"))
            except Exception:
                print(f"Bỏ qua {USERS_PATH}: không đọc được", file=sys.stderr)

        for uname, udata in loaded_users.items():
            role = udata.get("role", "patient")
            if role == "viewer":
                role = "patient"
            prof = default_profiles.get(uname, (f"Người dùng {uname}", "", 1990, "0900000000", "TP.HCM", None))
            conn.execute(
                """
                INSERT OR IGNORE INTO users
                (username, role, password_salt, password_hash, full_name, department, birth_year, phone, address, linked_patient_id, is_active, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    uname,
                    role,
                    udata["salt"],
                    udata["hash"],
                    udata.get("full_name", prof[0]),
                    udata.get("department", prof[1]),
                    int(udata.get("birth_year", prof[2])),
                    udata.get("phone", prof[3]),
                    udata.get("address", prof[4]),
                    udata.get("linked_patient_id", prof[5]),
                    now_iso,
                    now_iso,
                ),
            )

        default_pw_map = {
            "admin": os.environ.get("HICP_PASS_ADMIN", "Admin@Hicp2026!"),
            "doctor": os.environ.get("HICP_PASS_DOCTOR", "Doctor@Hicp2026!"),
            "doctor_timmach": os.environ.get("HICP_PASS_DOCTOR", "Doctor@Hicp2026!"),
            "doctor_noitiet": os.environ.get("HICP_PASS_DOCTOR", "Doctor@Hicp2026!"),
            "doctor_tmh": os.environ.get("HICP_PASS_DOCTOR", "Doctor@Hicp2026!"),
            "nurse": os.environ.get("HICP_PASS_NURSE", "Nurse@Hicp2026!"),
            "patient": os.environ.get("HICP_PASS_PATIENT", "Patient@Hicp2026!"),
        }
        seed_accounts = [
            ("admin", "admin"),
            ("doctor", "doctor"),
            ("doctor_timmach", "doctor"),
            ("doctor_noitiet", "doctor"),
            ("doctor_tmh", "doctor"),
            ("nurse", "nurse"),
            ("patient", "patient"),
        ]
        for uname, role in seed_accounts:
            cur = conn.execute("SELECT id, department, phone FROM users WHERE username = ?", (uname,)).fetchone()
            prof = default_profiles[uname]
            if not cur:
                salt_hex, hash_hex = hash_password(default_pw_map[uname])
                conn.execute(
                    """
                    INSERT INTO users
                    (username, role, password_salt, password_hash, full_name, department, birth_year, phone, address, linked_patient_id, is_active, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (uname, role, salt_hex, hash_hex, prof[0], prof[1], prof[2], prof[3], prof[4], prof[5], now_iso, now_iso),
                )
            else:
                if not cur[1] and prof[1]:
                    conn.execute("UPDATE users SET department = ? WHERE username = ?", (prof[1], uname))
                if not cur[2] and prof[3]:
                    conn.execute("UPDATE users SET phone = ? WHERE username = ?", (prof[3], uname))

        pat_row = conn.execute("SELECT id FROM users WHERE username = 'patient'").fetchone()
        patient_uid = pat_row[0] if pat_row else None

        # Khởi tạo hồ sơ bệnh án mẫu
        for p in SYNTHETIC_PATIENTS:
            pid, fname, byear, phone, addr, site, diag, treat, cnote, att_doc = p
            linked_uid = patient_uid if pid == "DEMO-001" else None
            conn.execute(
                """
                INSERT OR IGNORE INTO medical_records
                (id, patient_user_id, full_name, birth_year, phone, address, site, diagnosis, treatment_plan, care_note, attending_doctor, updated_at, updated_by, last_saved_epoch)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'system', 0)
                """,
                (pid, linked_uid, fname, byear, phone, addr, site, diag, treat, cnote, att_doc, now_iso),
            )
            conn.execute(
                "UPDATE medical_records SET attending_doctor = ? WHERE id = ? AND (attending_doctor = 'doctor' OR attending_doctor = '')",
                (att_doc, pid),
            )

        # Khởi tạo một số lịch trình mẫu trong tuần hiện tại cho bác sĩ (không chạm vào user patient để patient tự do test đặt lịch)
        appt_count = conn.execute("SELECT COUNT(*) FROM appointments").fetchone()[0]
        if appt_count == 0:
            today = datetime.now().date()
            monday = today - timedelta(days=today.weekday())
            doc_row = conn.execute("SELECT id FROM users WHERE username = 'doctor'").fetchone()
            doc_tm_row = conn.execute("SELECT id FROM users WHERE username = 'doctor_timmach'").fetchone()
            doc_nt_row = conn.execute("SELECT id FROM users WHERE username = 'doctor_noitiet'").fetchone()
            if doc_row and doc_tm_row and doc_nt_row:
                sample_appts = [
                    (doc_row[0], "DEMO-004", "DEMO-004", "Phạm Dũng (giả lập)", "HQ", "Nội tổng quát", "doctor", "BS.CKI Trần Minh Quân", (monday + timedelta(days=0)).isoformat(), "09:15", "Khám nội tổng quát định kỳ", "confirmed"),
                    (doc_row[0], "DEMO-006", "DEMO-006", "Vũ Phương (giả lập)", "HQ", "Nội tổng quát", "doctor", "BS.CKI Trần Minh Quân", (monday + timedelta(days=2)).isoformat(), "08:30", "Theo dõi sức khỏe tổng quát", "confirmed"),
                    (doc_tm_row[0], "DEMO-009", "DEMO-009", "Bùi Khắc Huy (giả lập)", "HQ", "Tim mạch", "doctor_timmach", "ThS.BS Lê Hoàng Nam", (monday + timedelta(days=4)).isoformat(), "10:00", "Tái khám tim mạch", "confirmed"),
                    (doc_nt_row[0], "DEMO-003", "DEMO-003", "Lê Chi (giả lập)", "HQ", "Nội tiết", "doctor_noitiet", "BS.CKII Phạm Thu Hà", (monday + timedelta(days=5)).isoformat(), "07:30", "Kiểm tra đường huyết", "cancelled"),
                ]
                for sa in sample_appts:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO appointments
                        (user_id, username, patient_id, patient_name, branch, department, doctor_username, doctor_name, appointment_date, appointment_time, reason, status, source_ip, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '10.20.10.50', ?)
                        """,
                        (*sa, now_iso),
                    )

        conn.commit()
        init_phi_encryption(conn)
        conn.row_factory = sqlite3.Row
        for blk in conn.execute("SELECT * FROM login_blocks").fetchall():
            LOGIN_BLOCKS[blk["block_key"]] = dict(blk)
    # users.json chỉ dùng để nạp tài khoản lần đầu; xoá để không còn họ tên, SĐT và mã băm mật khẩu dạng rõ
    if loaded_users:
        USERS_PATH.unlink(missing_ok=True)


def device_mac(ip: str) -> str:
    """MAC chỉ để ghi log, lấy từ bảng ARP của máy chủ (client cùng mạng L2). Qua router/VPN thì để trống."""
    try:
        for line in Path("/proc/net/arp").read_text(encoding="utf-8").splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 4 and parts[0] == ip and parts[3] != "00:00:00:00:00:00":
                return parts[3].upper()
    except OSError:
        pass
    return ""


def block_keys(ip: str, username: str) -> tuple[tuple[str, int], tuple[str, int]]:
    """(khoá, ngưỡng): một cho cặp IP + tài khoản, một cho cả IP."""
    return (f"{ip}|{username.lower()[:64]}", IPS_FAIL_THRESHOLD), (ip, IPS_IP_THRESHOLD)


def check_login_block(ip: str, username: str, now: float | None = None) -> tuple[bool, int, dict | None]:
    if now is None:
        now = time.time()
    with LOCK:
        for key, _ in block_keys(ip, username):
            entry = LOGIN_BLOCKS.get(key)
            if entry and now < float(entry["blocked_until_epoch"]):
                return True, int(float(entry["blocked_until_epoch"]) - now) + 1, dict(entry)
    return False, 0, None


def record_auth_failure(ip: str, username: str, role: str = "none", user_id: int | None = None, now: float | None = None) -> dict:
    """Ghi nhận một lần xác thực sai và thực thi IDS / IPS (không bao giờ khoá tài khoản):
    - IDS: cùng IP + tài khoản sai từ 2 lần trong 5 phút -> cảnh báo ids_bruteforce_warning.
    - IPS: cùng IP + tài khoản sai 5 lần trong 10 phút -> khoá cặp đó (ips_temp_blocked).
      Một IP sai 20 lần trên mọi tài khoản -> khoá cả IP (ips_ip_blocked, Wazuh chặn ở tường lửa).
    Tái phạm trong 10 phút sau khi hết khoá thì thời gian khoá tăng gấp đôi.
    """
    if now is None:
        now = time.time()
    username = username or "anonymous"
    blocks = []
    count_5m = 0
    with LOCK:
        for index, (key, threshold) in enumerate(block_keys(ip, username)):
            history = [t for t in AUTH_FAILS.get(key, []) if now - t <= IPS_FAIL_WINDOW_SECONDS]
            history.append(now)
            AUTH_FAILS[key] = history
            if index == 0:
                count_5m = sum(1 for t in history if now - t <= IDS_WARN_WINDOW_SECONDS)
            if len(history) < threshold:
                continue

            prev = LOGIN_BLOCKS.get(key)
            repeat = prev and now - float(prev["last_unlocked_epoch"]) <= IPS_RECIDIVISM_WINDOW_SECONDS
            strike = int(prev["strike_count"]) + 1 if repeat else 1
            duration = IPS_BASE_BLOCK_SECONDS * (2 ** (strike - 1))
            scope = "ip" if index else "account"
            entry = {
                "block_key": key,
                "last_ip": ip,
                "last_username": username,
                "strike_count": strike,
                "fail_count": len(history),
                "blocked_until_epoch": now + duration,
                "last_unlocked_epoch": now + duration,
                "reason": f"Sai {len(history)} lần trong 10 phút (phạm vi {scope}), lần phạt #{strike}, khoá {duration}s",
                "updated_at": utc_now_iso(now),
            }
            LOGIN_BLOCKS[key] = entry
            AUTH_FAILS[key] = []
            blocks.append((scope, duration, strike, len(history)))
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.execute(
                    f"INSERT OR REPLACE INTO login_blocks ({', '.join(entry)}) VALUES ({', '.join('?' * len(entry))})",
                    list(entry.values()),
                )

    ids_warning = count_5m >= IDS_WARN_THRESHOLD
    for scope, duration, strike, fails in blocks:
        write_audit(
            username, role, ip,
            "ips_ip_blocked" if scope == "ip" else "ips_temp_blocked",
            f"IP:{ip}",
            HTTPStatus.TOO_MANY_REQUESTS,
            user_id=user_id,
            detail=f"IPS blocked {scope} for {duration}s (strike #{strike}, {fails} fails in 10m; account NOT locked)",
        )
    if ids_warning and not blocks:
        write_audit(
            username, role, ip, "ids_bruteforce_warning", f"IP:{ip}", HTTPStatus.UNAUTHORIZED,
            user_id=user_id, detail=f"IDS Alert: {count_5m} failed password attempts in 5m (account: {username})",
        )
    return {
        "count_5m": count_5m,
        "ids_warning": ids_warning,
        "ips_blocked": bool(blocks),
        "block_duration": max((b[1] for b in blocks), default=0),
        "strike_count": max((b[2] for b in blocks), default=0),
    }


def write_audit(
    username: str,
    role: str,
    source_ip: str,
    event: str,
    target: str,
    status: int,
    user_id: int | None = None,
    detail: str = "",
) -> None:
    record = {
        "timestamp": utc_now_iso(),
        "app": "hicp_ehr",
        "user_id": user_id,
        "username": username or "anonymous",
        "role": role or "none",
        "source_ip": source_ip,
        "mac_address": device_mac(source_ip),
        "event": event,
        "target": target,
        "status": int(status),
        "detail": detail,
    }
    with LOCK:
        with sqlite3.connect(DB_PATH, timeout=10) as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (timestamp, user_id, username, role, source_ip, event, target, status, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["timestamp"],
                    record["user_id"],
                    record["username"],
                    record["role"],
                    record["source_ip"],
                    record["event"],
                    record["target"],
                    record["status"],
                    record["detail"],
                ),
            )
            conn.commit()
        with open(AUDIT_JSONL_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")


def prune_record_revisions(conn: sqlite3.Connection, record_id: str, now_epoch: float | None = None) -> int:
    if now_epoch is None:
        now_epoch = time.time()
    cutoff_seconds = REVISION_RETENTION_DAYS * 86400.0
    rows = conn.execute(
        "SELECT id, edited_epoch FROM record_revisions WHERE record_id = ? ORDER BY edited_epoch DESC, id DESC",
        (record_id,),
    ).fetchall()

    ids_to_delete = []
    for idx, (rev_id, edited_epoch) in enumerate(rows):
        age_seconds = now_epoch - float(edited_epoch)
        if idx >= REVISION_MIN_KEEP_COUNT and age_seconds > cutoff_seconds:
            ids_to_delete.append(rev_id)

    if ids_to_delete:
        placeholders = ",".join("?" for _ in ids_to_delete)
        conn.execute(f"DELETE FROM record_revisions WHERE id IN ({placeholders})", ids_to_delete)
    return len(ids_to_delete)


def record_to_dict(row: sqlite3.Row) -> dict:
    d = decrypt_row("medical_records", row)
    d["name"] = d["full_name"]
    d["birth"] = d["birth_year"]
    d["branch"] = d["site"]
    d["note"] = d["care_note"]
    d["updated"] = d["updated_at"]
    return d


def compute_diff_and_log_revision(
    conn: sqlite3.Connection,
    record_id: str,
    sess: dict,
    source_ip: str,
    action: str,
    old_obj: dict,
    new_obj: dict,
    now_epoch: float | None = None,
) -> dict:
    if now_epoch is None:
        now_epoch = time.time()
    now_iso = utc_now_iso(now_epoch)

    tracked_keys = ["full_name", "birth_year", "phone", "address", "site", "diagnosis", "treatment_plan", "care_note", "attending_doctor"]
    changed_fields = []
    old_filtered = {}
    new_filtered = {}
    summary_parts = []

    for k in tracked_keys:
        ov = old_obj.get(k)
        nv = new_obj.get(k)
        if ov != nv:
            changed_fields.append(k)
            old_filtered[k] = ov
            new_filtered[k] = nv
            summary_parts.append(f"{k}: '{ov}' -> '{nv}'")

    if not changed_fields and action == "UPDATE":
        changed_fields = ["no_change"]

    diff_summary = "; ".join(summary_parts) if summary_parts else f"Thao tác {action} trên hồ sơ {record_id}"

    conn.execute(
        """
        INSERT INTO record_revisions
        (record_id, user_id, username, role, source_ip, action, changed_fields, old_values_json, new_values_json, diff_summary, edited_at, edited_epoch)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record_id,
            int(sess.get("user_id") or 0),
            sess["username"],
            sess["role"],
            source_ip,
            action,
            json.dumps(changed_fields, ensure_ascii=False),
            encrypt_phi("record_revisions", "old_values_json", {"record_id": record_id}, json.dumps(old_filtered, ensure_ascii=False)),
            encrypt_phi("record_revisions", "new_values_json", {"record_id": record_id}, json.dumps(new_filtered, ensure_ascii=False)),
            encrypt_phi("record_revisions", "diff_summary", {"record_id": record_id}, diff_summary),
            now_iso,
            now_epoch,
        ),
    )
    pruned_count = prune_record_revisions(conn, record_id, now_epoch=now_epoch)
    return {
        "changed_fields": changed_fields,
        "old_values": old_filtered,
        "new_values": new_filtered,
        "pruned_revisions": pruned_count,
        "edited_at": now_iso,
    }


def revision_metadata(rev_row: sqlite3.Row) -> dict:
    """Chỉ trả siêu dữ liệu: ai sửa, lúc nào, từ đâu, trường nào. Không giải mã và không trả nội dung bệnh án."""
    item = dict(rev_row)
    for column in PHI_COLUMNS["record_revisions"][0]:
        item.pop(column, None)
    item["changed_fields"] = json.loads(item["changed_fields"] or "[]")
    return item


def validate_appointment_time_window(time_str: str, date_str: str | None = None) -> tuple[bool, str]:
    m = re.match(r"^(\d{2}):(\d{2})$", (time_str or "").strip())
    if not m:
        return False, "Định dạng giờ khám không hợp lệ (cần nhập HH:MM, ví dụ 08:30)."
    hh, mm = int(m.group(1)), int(m.group(2))
    if not (0 <= hh <= 23 and 0 <= mm <= 59):
        return False, "Giờ hoặc phút không hợp lệ."
    total_minutes = hh * 60 + mm
    if not (APPOINTMENT_START_MINUTE <= total_minutes <= APPOINTMENT_END_MINUTE):
        return False, "Giới hạn thời gian: Hệ thống chỉ cho phép đặt lịch khám trong khung giờ từ 07:00 đến 15:00."

    now_local = datetime.now()
    if date_str:
        try:
            appt_dt = datetime.strptime(f"{date_str.strip()} {hh:02d}:{mm:02d}", "%Y-%m-%d %H:%M")
        except ValueError:
            return False, "Ngày khám hoặc giờ khám không hợp lệ."
        earliest_dt = now_local.replace(second=0, microsecond=0) + timedelta(minutes=APPOINTMENT_MIN_LEAD_MINUTES)
        if appt_dt < earliest_dt:
            earliest_str = earliest_dt.strftime("%H:%M ngày %Y-%m-%d")
            return (
                False,
                f"Giới hạn thời gian: Lịch khám phải cách thời điểm hiện tại tối thiểu {APPOINTMENT_MIN_LEAD_MINUTES} phút (Sớm nhất có thể đặt là từ {earliest_str}).",
            )

    if ENFORCE_REALTIME_BOOKING_CLOCK:
        now_min = now_local.hour * 60 + now_local.minute
        if not (APPOINTMENT_START_MINUTE <= now_min <= APPOINTMENT_END_MINUTE):
            return False, "Ngoài khung giờ tiếp nhận đặt lịch trực tuyến (07:00 - 15:00)."
    return True, ""


def prune_expired_memory_state(now: float | None = None) -> None:
    """Tự động dọn dẹp định kỳ (mỗi 60s) các phiên hết hạn, mã OTP hết hạn và cửa sổ bộ đếm cũ trong RAM để chống rò rỉ bộ nhớ."""
    global LAST_MEM_PRUNE_EPOCH
    if now is None:
        now = time.time()
    if now - LAST_MEM_PRUNE_EPOCH < 60.0:
        return
    with LOCK:
        if now - LAST_MEM_PRUNE_EPOCH < 60.0:
            return
        LAST_MEM_PRUNE_EPOCH = now
        expired_sids = [sid for sid, s in SESSIONS.items() if now - float(s.get("last_seen", 0)) > SESSION_TIMEOUT_SECONDS]
        for sid in expired_sids:
            SESSIONS.pop(sid, None)
        expired_otps = [u for u, o in RESET_OTPS.items() if float(o.get("expires_at", 0)) < now]
        for u in expired_otps:
            RESET_OTPS.pop(u, None)
        for key in list(AUTH_FAILS):
            kept = [t for t in AUTH_FAILS[key] if now - t <= IPS_FAIL_WINDOW_SECONDS]
            if kept:
                AUTH_FAILS[key] = kept
            else:
                AUTH_FAILS.pop(key, None)
        for ip_k in list(EXPORT_TRACKER.keys()):
            kept_ex = [t for t in EXPORT_TRACKER[ip_k] if now - t < EXPORT_WINDOW_SECONDS]
            if kept_ex:
                EXPORT_TRACKER[ip_k] = kept_ex
            else:
                EXPORT_TRACKER.pop(ip_k, None)


class HICPRequestHandler(BaseHTTPRequestHandler):
    server_version = "MediCareEHR/2.1"

    def log_message(self, fmt: str, *args) -> None:
        return

    def client_ip(self) -> str:
        raw_ip = self.client_address[0]
        if TRUST_LOCAL_PROXY and raw_ip in ("127.0.0.1", "::1"):
            # Chỉ tin header do chính nginx ghi đè; X-Forwarded-For giữ lại giá trị client tự gửi nên không dùng
            names = ("CF-Connecting-IP", "X-Real-IP") if TRUST_CF_IP else ("X-Real-IP",)
            for name in names:
                value = self.headers.get(name, "").strip()
                if value:
                    return value
        return raw_ip

    def is_https_request(self) -> bool:
        if TLS_ENABLED:
            return True
        if TRUST_LOCAL_PROXY and self.client_address[0] in ("127.0.0.1", "::1"):
            proto = self.headers.get("X-Forwarded-Proto", "").strip().lower()
            if proto == "https":
                return True
            cf_visitor = self.headers.get("CF-Visitor", "").strip().lower().replace(" ", "")
            if '"scheme":"https"' in cf_visitor:
                return True
        return False

    def send_security_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if self.is_https_request():
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    def send_json(self, status: int, payload: dict | list, extra_headers: list[tuple[str, str]] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def current_session(self) -> dict | None:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except Exception:
            return None
        morsel = cookie.get("hicp_session")
        if not morsel:
            return None
        sid = morsel.value
        now = time.time()
        prune_expired_memory_state(now)
        with LOCK:
            sess = SESSIONS.get(sid)
            if not sess:
                return None
            if now - sess["last_seen"] > SESSION_TIMEOUT_SECONDS:
                del SESSIONS[sid]
                return None
            sess["last_seen"] = now
            return sess

    def verify_csrf(self, sess: dict) -> bool:
        csrf_hdr = self.headers.get("X-CSRF-Token", "")
        return bool(csrf_hdr and hmac.compare_digest(csrf_hdr, sess["csrf"]))

    def read_json_body(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 32768:
                return None
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            # Chỉ chấp nhận JSON object; list/số/chuỗi sẽ làm các handler gọi .get() bị lỗi 500
            return parsed if isinstance(parsed, dict) and parsed else None
        except Exception:
            return None

    # GET ENDPOINTS
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        ip = self.client_ip()

        if path == "/health":
            self.send_json(HTTPStatus.OK, {"status": "ok", "service": "hicp_ehr", "version": "2.1"})
            return

        if path == "/demo/ids-probe":
            sess = self.current_session()
            write_audit(
                sess["username"] if sess else "anonymous",
                sess["role"] if sess else "none",
                ip,
                "ids_probe",
                "/demo/ids-probe",
                HTTPStatus.OK,
                user_id=sess["user_id"] if sess else None,
            )
            self.send_json(HTTPStatus.OK, {"message": "HICP IDS test marker only. Check actual Suricata/Wazuh logs."})
            return

        if path == "/api/me":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            self.send_json(
                HTTPStatus.OK,
                {
                    "user_id": sess["user_id"],
                    "username": sess["username"],
                    "role": sess["role"],
                    "full_name": sess.get("full_name", ""),
                    "department": sess.get("department", ""),
                    "linked_patient_id": sess.get("linked_patient_id"),
                    "csrf": sess["csrf"],
                    "source_ip": ip,
                    "mfa_enabled": REQUIRE_MFA,
                    "save_cooldown_seconds": SAVE_COOLDOWN_SECONDS,
                    "revision_retention_days": REVISION_RETENTION_DAYS,
                },
            )
            return

        # DANH SÁCH KHOA & BÁC SĨ (/api/doctors) - Phục vụ dropdown chọn Khoa -> Bác sĩ
        if path == "/api/doctors":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT id, username, full_name, department FROM users WHERE role = 'doctor' AND is_active = 1"
                ).fetchall()
            doctors = sorted((decrypt_row("users", r) for r in rows), key=lambda d: (d["department"], d["full_name"]))
            depts = list(DEPARTMENTS)
            for d in doctors:
                if d["department"] and d["department"] not in depts:
                    depts.append(d["department"])
            self.send_json(HTTPStatus.OK, {"departments": depts, "doctors": doctors})
            return

        # 1. API HỒ SƠ BỆNH ÁN (/api/patients)
        #    - Admin: TUYỆT ĐỐI CẤM xem nội dung hồ sơ bệnh án (403 Forbidden)
        #    - Doctor / Nurse: Xem toàn bộ danh sách hồ sơ bệnh án (Nurse chỉ đọc)
        #    - Patient: Chỉ xem được hồ sơ bệnh án của chính mình (Read-only)
        if path == "/api/patients":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return

            if sess["role"] == "admin":
                write_audit(
                    sess["username"],
                    sess["role"],
                    ip,
                    "admin_phi_access_blocked",
                    "medical_records_list",
                    HTTPStatus.FORBIDDEN,
                    user_id=sess["user_id"],
                    detail="System Admin attempted to view clinical medical records",
                )
                self.send_json(
                    HTTPStatus.FORBIDDEN,
                    {
                        "error": "Vi phạm chính sách HICP & Zero Trust: Admin hệ thống không được phép xem hoặc can thiệp nội dung hồ sơ bệnh án!"
                    },
                )
                return

            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                if sess["role"] in ("doctor", "nurse"):
                    rows = conn.execute("SELECT * FROM medical_records ORDER BY id ASC").fetchall()
                elif sess["role"] == "patient":
                    linked_id = sess.get("linked_patient_id")
                    rows = conn.execute(
                        "SELECT * FROM medical_records WHERE patient_user_id = ? OR id = ? ORDER BY id ASC",
                        (sess["user_id"], linked_id or ""),
                    ).fetchall()
                else:
                    rows = []

            records = [record_to_dict(r) for r in rows]
            write_audit(
                sess["username"],
                sess["role"],
                ip,
                "view_records",
                "patients_list",
                HTTPStatus.OK,
                user_id=sess["user_id"],
                detail=f"Returned {len(records)} record(s)",
            )
            self.send_json(HTTPStatus.OK, records)
            return

        # 2. API LỊCH SỬ CHỈNH SỬA & DIFF (/api/revisions & /api/patients/<id>/revisions)
        #    - Chỉ Admin hệ thống được phép xem lịch sử chỉnh sửa (Doctor, Nurse, Patient bị chặn 403)
        if path == "/api/revisions" or (path.startswith("/api/patients/") and path.endswith("/revisions")):
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            if sess["role"] != "admin":
                write_audit(
                    sess["username"],
                    sess["role"],
                    ip,
                    "access_denied",
                    "record_revisions",
                    HTTPStatus.FORBIDDEN,
                    user_id=sess["user_id"],
                )
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Quản trị viên hệ thống (Admin) mới có quyền xem lịch sử chỉnh sửa."})
                return

            record_filter = None
            if path.startswith("/api/patients/"):
                parts = path.strip("/").split("/")
                if len(parts) >= 3:
                    record_filter = parts[2]
            elif "record_id" in query:
                record_filter = query["record_id"][0]

            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                if record_filter:
                    prune_record_revisions(conn, record_filter)
                    conn.commit()
                    rows = conn.execute(
                        "SELECT * FROM record_revisions WHERE record_id = ? ORDER BY edited_epoch DESC, id DESC LIMIT 100",
                        (record_filter,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM record_revisions ORDER BY edited_epoch DESC, id DESC LIMIT 200"
                    ).fetchall()

            result = [revision_metadata(r) for r in rows]
            write_audit(
                sess["username"],
                sess["role"],
                ip,
                "view_revisions",
                record_filter or "all_revisions",
                HTTPStatus.OK,
                user_id=sess["user_id"],
            )
            self.send_json(HTTPStatus.OK, result)
            return

        # 3. API THÔNG TIN CÁ NHÂN (/api/profile)
        if path == "/api/profile":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                u = conn.execute(
                    "SELECT id, username, role, full_name, department, birth_year, phone, address, email, linked_patient_id, created_at, updated_at FROM users WHERE id = ?",
                    (sess["user_id"],),
                ).fetchone()
            if not u:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy hồ sơ tài khoản."})
                return
            self.send_json(HTTPStatus.OK, decrypt_row("users", u))
            return

        # 4. API ĐẶT LỊCH KHÁM & LỊCH TRÌNH BÁC SĨ (/api/appointments)
        #    - Patient: xem danh sách lịch hẹn của chính mình (pending, confirmed, cancelled)
        #    - Doctor / Nurse: xem danh sách lịch hẹn & lịch trình bác sĩ
        if path == "/api/appointments":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Bắt buộc phải đăng nhập mới được xem hoặc đặt lịch khám."})
                return
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                if sess["role"] == "patient":
                    rows = conn.execute(
                        "SELECT * FROM appointments WHERE user_id = ? ORDER BY appointment_date DESC, appointment_time ASC",
                        (sess["user_id"],),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM appointments ORDER BY appointment_date ASC, appointment_time ASC LIMIT 300"
                    ).fetchall()
            self.send_json(HTTPStatus.OK, [decrypt_row("appointments", r) for r in rows])
            return

        # Danh sách bệnh nhân có thể nhận thông báo (không trả địa chỉ email)
        if path == "/api/recipients":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            if sess["role"] not in ("doctor", "admin"):
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Bác sĩ hoặc Admin được gửi thông báo."})
                return
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute("SELECT username, full_name, email FROM users WHERE role = 'patient' AND is_active = 1").fetchall()
            patients = sorted((decrypt_row("users", r) for r in rows), key=lambda p: p["full_name"])
            self.send_json(
                HTTPStatus.OK,
                {
                    "mail_enabled": mail_enabled(),
                    "patients": [{"username": p["username"], "full_name": p["full_name"], "has_email": bool(p["email"])} for p in patients],
                },
            )
            return

        # 5. API QUẢN LÝ TÀI KHOẢN & PHÂN QUYỀN (/api/users) - Chỉ Admin
        if path == "/api/users":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            if sess["role"] != "admin":
                write_audit(sess["username"], sess["role"], ip, "access_denied", "users_management", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Admin hệ thống mới có quyền quản lý và phân quyền tài khoản."})
                return
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT id, username, role, full_name, department, birth_year, phone, address, email, linked_patient_id, is_active, created_at, updated_at FROM users ORDER BY id ASC"
                ).fetchall()
            self.send_json(HTTPStatus.OK, [decrypt_row("users", r) for r in rows])
            return

        # 5B. API DANH SÁCH KHOÁ ĐĂNG NHẬP (GET /api/login-blocks) - Chỉ Admin
        if path == "/api/login-blocks":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            if sess["role"] != "admin":
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Admin hệ thống mới có quyền xem danh sách thiết bị bị hạn chế."})
                return
            now = time.time()
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute("SELECT * FROM login_blocks ORDER BY updated_at DESC").fetchall()
            items = []
            for r in rows:
                d = dict(r)
                rem = max(0, int(float(d["blocked_until_epoch"]) - now))
                d["remaining_seconds"] = rem
                d["status"] = "blocked" if rem > 0 else "expired_watching_recidivism"
                items.append(d)
            self.send_json(HTTPStatus.OK, items)
            return

        # 6. API GIÁM SÁT HẠ TẦNG, WAZUH SIEM & SURICATA IDS (/api/system/status) - Chỉ Admin
        if path == "/api/system/status":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            if sess["role"] != "admin":
                write_audit(sess["username"], sess["role"], ip, "access_denied", "system_status", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Admin hệ thống mới có quyền giám sát hạ tầng & SIEM."})
                return
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                record_count = conn.execute("SELECT COUNT(*) FROM medical_records").fetchone()[0]
                revision_count = conn.execute("SELECT COUNT(*) FROM record_revisions").fetchone()[0]
                audit_count = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
                appt_count = conn.execute("SELECT COUNT(*) FROM appointments").fetchone()[0]
                security_alerts = conn.execute(
                    "SELECT COUNT(*) FROM audit_logs WHERE status >= 400 OR event IN ('ids_probe', 'iomt_alert', 'dlp_export_blocked', 'admin_phi_access_blocked', 'record_save_cooldown_blocked', 'account_sensitive_change')"
                ).fetchone()[0]

            self.send_json(
                HTTPStatus.OK,
                {
                    "server_ip": "10.20.10.50",
                    "vlan": "VLAN 20 Server (10.20.10.0/24)",
                    "vpn_topology": "Site-to-Site IPsec IKEv2 chứng chỉ (HQ 192.168.226.133 <-> Branch 192.168.226.134) + OpenVPN truy cập từ xa",
                    "siem_agent": "Wazuh Manager & Localfile JSON Collector (/var/lib/hicp-ehr/audit.jsonl)",
                    "ids_engine": "Suricata NIDS/IPS Ready (/var/log/suricata/eve.json)",
                    "metrics": {
                        "total_users": user_count,
                        "total_records_metadata": record_count,
                        "total_revisions": revision_count,
                        "total_audit_events": audit_count,
                        "total_appointments": appt_count,
                        "security_alerts_count": security_alerts,
                    },
                },
            )
            return

        # 7. API XUẤT DỮ LIỆU CSV (/api/export) - Chỉ Bác sĩ
        if path == "/api/export":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            if sess["role"] == "admin":
                write_audit(
                    sess["username"],
                    sess["role"],
                    ip,
                    "admin_phi_access_blocked",
                    "export_csv",
                    HTTPStatus.FORBIDDEN,
                    user_id=sess["user_id"],
                )
                self.send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Admin hệ thống không được phép trích xuất nội dung hồ sơ bệnh án (Tuân thủ HICP Least Privilege)."},
                )
                return
            if sess["role"] != "doctor":
                write_audit(sess["username"], sess["role"], ip, "access_denied", "export_csv", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Bác sĩ điều trị mới có quyền kết xuất hồ sơ chuyên môn."})
                return

            now = time.time()
            with LOCK:
                history = [t for t in EXPORT_TRACKER.get(ip, []) if now - t < EXPORT_WINDOW_SECONDS]
                if len(history) >= EXPORT_MAX_COUNT:
                    EXPORT_TRACKER[ip] = history
                    write_audit(
                        sess["username"],
                        sess["role"],
                        ip,
                        "dlp_export_blocked",
                        "all_synthetic_patients",
                        HTTPStatus.TOO_MANY_REQUESTS,
                        user_id=sess["user_id"],
                    )
                    self.send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {"error": "Cảnh báo Active DLP: Vượt ngưỡng xuất dữ liệu CSV cho phép (tối đa 2 lần/5 phút)."},
                    )
                    return
                history.append(now)
                EXPORT_TRACKER[ip] = history

            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute("SELECT * FROM medical_records ORDER BY id ASC").fetchall()

            buf = io.StringIO()
            writer = csv.writer(buf)
            columns = ["id", "full_name", "birth_year", "site", "diagnosis", "treatment_plan", "care_note", "attending_doctor", "updated_at", "updated_by"]
            writer.writerow(columns)
            for r in rows:
                plain = decrypt_row("medical_records", r)
                writer.writerow([plain[c] for c in columns])
            csv_bytes = buf.getvalue().encode("utf-8")

            write_audit(sess["username"], sess["role"], ip, "export_records", "all_synthetic_patients", HTTPStatus.OK, user_id=sess["user_id"])
            self.send_response(HTTPStatus.OK)
            self.send_security_headers()
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="medicare_records.csv"')
            self.send_header("Content-Length", str(len(csv_bytes)))
            self.end_headers()
            self.wfile.write(csv_bytes)
            return

        # 8. API NHẬT KÝ HỆ THỐNG (/api/audit) - Chỉ Admin
        if path == "/api/audit":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            if sess["role"] != "admin":
                write_audit(sess["username"], sess["role"], ip, "access_denied", "audit_log", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Tài khoản không có quyền xem nhật ký kiểm toán hệ thống."})
                return
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT id, timestamp, user_id, username, role, source_ip, event, target, status, detail FROM audit_logs ORDER BY id DESC LIMIT 250"
                ).fetchall()
            self.send_json(HTTPStatus.OK, [dict(r) for r in rows])
            return

        # Phục vụ Static Files
        rel = "index.html" if path == "/" else path.lstrip("/")
        target_file = (STATIC_DIR / rel).resolve()
        if not str(target_file).startswith(str(STATIC_DIR.resolve())) or not target_file.is_file():
            self.send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy tài nguyên."})
            return

        ext_map = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".woff2": "font/woff2",
        }
        ctype = ext_map.get(target_file.suffix, "application/octet-stream")
        content = target_file.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_security_headers()
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    # POST ENDPOINTS
    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        ip = self.client_ip()

        # 1. ĐĂNG NHẬP (/api/login)
        if path == "/api/login":
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu đăng nhập không hợp lệ."})
                return
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", ""))
            otp_code = str(data.get("otp", "")).strip()
            now = time.time()
            # Kiểm tra lệnh khoá IPS
            # (Thực hiện TRƯỚC khi chạy PBKDF2 200,000 vòng để chống DDoS làm nghẽn CPU)
            is_blocked, wait_sec, blk_info = check_login_block(ip, username, now)
            if is_blocked:
                strike_no = blk_info["strike_count"] if blk_info else 1
                write_audit(
                    username or "anonymous",
                    "none",
                    ip,
                    "login_throttled",
                    f"IP:{ip}",
                    HTTPStatus.TOO_MANY_REQUESTS,
                    detail=f"Blocked login attempt ({wait_sec}s remaining, strike #{strike_no})",
                )
                self.send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "error": f"Thiết bị bị tạm khoá {wait_sec} giây, vẫn có thể thực hiện đăng nhập trên thiết bị khác",
                        "ips_blocked": True,
                        "retry_after_seconds": wait_sec,
                        "strike_count": strike_no,
                    },
                )
                return

            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                uinfo = conn.execute("SELECT * FROM users WHERE username = ? AND is_active = 1", (username,)).fetchone()

            if not uinfo or not verify_password(password, uinfo["password_salt"], uinfo["password_hash"]):
                write_audit(
                    username or "anonymous",
                    uinfo["role"] if uinfo else "none",
                    ip,
                    "login_failed",
                    "login",
                    HTTPStatus.UNAUTHORIZED,
                    user_id=uinfo["id"] if uinfo else None,
                    detail="Failed password",
                )
                sec_res = record_auth_failure(
                    ip,
                    username,
                    role=uinfo["role"] if uinfo else "none",
                    user_id=uinfo["id"] if uinfo else None,
                    now=now,
                )
                if sec_res["ips_blocked"]:
                    self.send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {
                            "error": f"Thiết bị bị tạm khoá {sec_res['block_duration']} giây, vẫn có thể thực hiện đăng nhập trên thiết bị khác",
                            "ips_blocked": True,
                            "block_duration": sec_res["block_duration"],
                            "retry_after_seconds": sec_res["block_duration"],
                            "strike_count": sec_res["strike_count"],
                        },
                    )
                    return
                if sec_res["ids_warning"]:
                    self.send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {
                            "error": "Nhập sai mật khẩu 5 lần thiết bị sẽ bị tạm khoá đăng nhập",
                            "ids_warning": True,
                            "fail_count_5m": sec_res["count_5m"],
                        },
                    )
                    return
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Sai tên đăng nhập hoặc mật khẩu."})
                return

            if REQUIRE_MFA and not verify_totp(otp_code):
                write_audit(username, uinfo["role"], ip, "mfa_failed", "login", HTTPStatus.UNAUTHORIZED, user_id=uinfo["id"])
                sec_mfa = record_auth_failure(ip, username, role=uinfo["role"], user_id=uinfo["id"], now=now)
                if sec_mfa["ips_blocked"]:
                    self.send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {
                            "error": f"Thiết bị bị tạm khoá {sec_mfa['block_duration']} giây, vẫn có thể thực hiện đăng nhập trên thiết bị khác",
                            "ips_blocked": True,
                            "block_duration": sec_mfa["block_duration"],
                            "retry_after_seconds": sec_mfa["block_duration"],
                            "strike_count": sec_mfa["strike_count"],
                        },
                    )
                    return
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Mã xác thực đa yếu tố (MFA/OTP) không hợp lệ."})
                return

            sid = secrets.token_urlsafe(32)
            csrf = secrets.token_hex(16)
            with LOCK:
                # Chỉ xoá bộ đếm của tài khoản này; bộ đếm theo IP giữ nguyên để không reset được bằng tài khoản riêng
                AUTH_FAILS.pop(block_keys(ip, username)[0][0], None)
                uinfo = decrypt_row("users", uinfo)
                SESSIONS[sid] = {
                    "user_id": uinfo["id"],
                    "username": username,
                    "role": uinfo["role"],
                    "full_name": uinfo["full_name"],
                    "department": uinfo["department"],
                    "linked_patient_id": uinfo["linked_patient_id"],
                    "csrf": csrf,
                    "last_seen": now,
                }

            write_audit(username, uinfo["role"], ip, "login_success", "login", HTTPStatus.OK, user_id=uinfo["id"])
            cookie_header = f"hicp_session={sid}; HttpOnly; Path=/; SameSite=Strict"
            if self.is_https_request():
                cookie_header += "; Secure"
            self.send_json(
                HTTPStatus.OK,
                {
                    "user_id": uinfo["id"],
                    "username": username,
                    "role": uinfo["role"],
                    "full_name": uinfo["full_name"],
                    "department": uinfo["department"],
                    "linked_patient_id": uinfo["linked_patient_id"],
                    "csrf": csrf,
                    "source_ip": ip,
                },
                extra_headers=[("Set-Cookie", cookie_header)],
            )
            return

        # 1B. QUÊN MẬT KHẨU DÀNH CHO BỆNH NHÂN QUA XÁC NHẬN SỐ ĐIỆN THOẠI (OTP)
        if path == "/api/forgot-password/request-otp":
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu không hợp lệ."})
                return
            username = str(data.get("username", "")).strip()
            phone = str(data.get("phone", "")).strip()
            if not username or not phone:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Vui lòng nhập đầy đủ Tên tài khoản và Số điện thoại đã đăng ký."})
                return

            now = time.time()
            is_blk, wait_s, _ = check_login_block(ip, username, now)
            if is_blk:
                self.send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "error": f"Thiết bị bị tạm khoá {wait_s} giây, vẫn có thể thực hiện đăng nhập trên thiết bị khác",
                        "ips_blocked": True,
                        "retry_after_seconds": wait_s,
                    },
                )
                return

            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                uinfo = conn.execute("SELECT * FROM users WHERE username = ? AND is_active = 1", (username,)).fetchone()
            uinfo = decrypt_row("users", uinfo) if uinfo else None

            # Chỉ cho phép tài khoản Bệnh nhân (patient) tự khôi phục mật khẩu qua SĐT
            if not uinfo or uinfo["role"] != "patient" or not uinfo["phone"] or uinfo["phone"].strip() != phone:
                sec_fp = record_auth_failure(ip, username, now=now)
                write_audit(
                    username or "anonymous",
                    uinfo["role"] if uinfo else "none",
                    ip,
                    "password_reset_failed",
                    "forgot_password_otp",
                    HTTPStatus.BAD_REQUEST,
                    user_id=uinfo["id"] if uinfo else None,
                    detail="Invalid patient username or phone mismatch",
                )
                if sec_fp["ips_blocked"]:
                    self.send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {
                            "error": f"Thiết bị bị tạm khoá {sec_fp['block_duration']} giây, vẫn có thể thực hiện đăng nhập trên thiết bị khác",
                            "ips_blocked": True,
                            "block_duration": sec_fp["block_duration"],
                        },
                    )
                    return
                self.send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Thông tin tài khoản bệnh nhân hoặc số điện thoại xác nhận không chính xác."},
                )
                return

            if not mail_enabled():
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Hệ thống chưa cấu hình gửi email. Vui lòng liên hệ quản trị viên."})
                return
            if not uinfo["email"]:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Tài khoản chưa đăng ký Gmail. Vui lòng liên hệ quản trị viên."})
                return

            otp_code = f"{secrets.randbelow(900000) + 100000:06d}"
            with LOCK:
                previous = RESET_OTPS.get(username)
                # Giãn cách giữa 2 lần gửi: chống dội thư và chống xin mã mới liên tục để xoá bộ đếm nhập sai
                if previous and now - previous["sent_at"] < OTP_RESEND_SECONDS:
                    wait = int(OTP_RESEND_SECONDS - (now - previous["sent_at"])) + 1
                    self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": f"Vui lòng đợi {wait} giây trước khi yêu cầu mã mới."})
                    return
                RESET_OTPS[username] = {
                    "otp": otp_code,
                    "phone": phone,
                    "sent_at": now,
                    "expires_at": now + OTP_EXPIRY_SECONDS,
                    "attempts": 0,
                }

            sent = send_email(
                uinfo["email"],
                "MediCare: Mã xác thực đặt lại mật khẩu",
                f"Mã OTP của bạn: {otp_code}\nMã có hiệu lực {OTP_EXPIRY_SECONDS // 60} phút.\n\n"
                "Nếu bạn không yêu cầu đặt lại mật khẩu, hãy bỏ qua thư này. Không chia sẻ mã cho bất kỳ ai.",
            )
            if not sent:
                with LOCK:
                    RESET_OTPS.pop(username, None)
            write_audit(
                username,
                "patient",
                ip,
                "password_reset_otp_sent" if sent else "password_reset_otp_send_error",
                f"email:{mask_email(uinfo['email'])}",
                HTTPStatus.OK if sent else HTTPStatus.BAD_GATEWAY,
                user_id=uinfo["id"],
            )
            if not sent:
                self.send_json(HTTPStatus.BAD_GATEWAY, {"error": "Không gửi được email lúc này. Vui lòng thử lại sau."})
                return
            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "expires_in": OTP_EXPIRY_SECONDS,
                    "message": f"Mã xác nhận OTP đã được gửi tới email {mask_email(uinfo['email'])}.",
                },
            )
            return

        if path == "/api/forgot-password/reset":
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu không hợp lệ."})
                return
            username = str(data.get("username", "")).strip()
            phone = str(data.get("phone", "")).strip()
            otp_input = str(data.get("otp", "")).strip()
            new_password = str(data.get("new_password", ""))

            now = time.time()
            is_blk, wait_s, _ = check_login_block(ip, username, now)
            if is_blk:
                self.send_json(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "error": f"Thiết bị bị tạm khoá {wait_s} giây, vẫn có thể thực hiện đăng nhập trên thiết bị khác",
                        "ips_blocked": True,
                        "retry_after_seconds": wait_s,
                    },
                )
                return
            with LOCK:
                otp_entry = RESET_OTPS.get(username)
                if not otp_entry or otp_entry["expires_at"] < now or otp_entry["phone"] != phone:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Mã xác nhận OTP không tồn tại hoặc đã hết hạn (3 phút)."})
                    return
                otp_entry["attempts"] += 1
                if otp_entry["attempts"] > 5:
                    # Giữ lại bản ghi để thời gian giãn cách gửi mã vẫn có hiệu lực
                    self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Nhập sai OTP quá 5 lần. Vui lòng yêu cầu mã mới."})
                    return
                if not hmac.compare_digest(otp_entry["otp"], otp_input):
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Mã xác nhận OTP không chính xác."})
                    return

                ok_pw, pw_msg = validate_password_complexity(new_password)
                if not ok_pw:
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": pw_msg})
                    return

                salt_hex, hash_hex = hash_password(new_password)
                now_iso = utc_now_iso(now)
                with sqlite3.connect(DB_PATH, timeout=10) as conn:
                    cur = conn.execute(
                        "UPDATE users SET password_salt = ?, password_hash = ?, updated_at = ? WHERE username = ? AND role = 'patient'",
                        (salt_hex, hash_hex, now_iso, username),
                    )
                    conn.commit()
                    if cur.rowcount == 0:
                        self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Không thể cập nhật mật khẩu cho tài khoản này."})
                        return
                RESET_OTPS.pop(username, None)

            write_audit(username, "patient", ip, "password_reset_success", "forgot_password", HTTPStatus.OK, detail="Patient reset password via email OTP")
            self.send_json(HTTPStatus.OK, {"ok": True, "message": "Đổi mật khẩu thành công. Vui lòng đăng nhập bằng mật khẩu mới."})
            return

        # 2. ĐĂNG XUẤT (/api/logout)
        if path == "/api/logout":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            if not self.verify_csrf(sess):
                write_audit(sess["username"], sess["role"], ip, "access_denied", "csrf_logout", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "CSRF token không hợp lệ."})
                return
            raw_cookie = SimpleCookie(self.headers.get("Cookie", ""))
            morsel = raw_cookie.get("hicp_session")
            if morsel:
                with LOCK:
                    SESSIONS.pop(morsel.value, None)
            write_audit(sess["username"], sess["role"], ip, "logout", "logout", HTTPStatus.OK, user_id=sess["user_id"])
            logout_cookie = "hicp_session=; HttpOnly; Path=/; Max-Age=0; SameSite=Strict"
            if self.is_https_request():
                logout_cookie += "; Secure"
            self.send_json(
                HTTPStatus.OK,
                {"ok": True},
                extra_headers=[("Set-Cookie", logout_cookie)],
            )
            return

        # 3. THÊM HỒ SƠ BỆNH ÁN MỚI (POST /api/patients)
        #    - Chỉ Bác sĩ (doctor) được quyền thêm mới hồ sơ bệnh án!
        #    - Y tá (nurse), Bệnh nhân (patient) và Admin bị chặn 403 Forbidden.
        if path == "/api/patients":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            if not self.verify_csrf(sess):
                write_audit(sess["username"], sess["role"], ip, "access_denied", "csrf_create_record", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "CSRF token không hợp lệ."})
                return

            if sess["role"] == "admin":
                write_audit(sess["username"], sess["role"], ip, "admin_phi_access_blocked", "create_record", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Admin hệ thống tuyệt đối không được tạo hoặc can thiệp hồ sơ bệnh án."})
                return
            if sess["role"] != "doctor":
                write_audit(sess["username"], sess["role"], ip, "rbac_medical_record_violation", "create_record", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Bác sĩ điều trị mới có quyền thêm hoặc chỉnh sửa hồ sơ bệnh án."})
                return

            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu hồ sơ không hợp lệ."})
                return

            record_id = str(data.get("id", "")).strip().upper()
            full_name = str(data.get("full_name", "")).strip()
            birth_year = int(data.get("birth_year", 0) or 0)
            phone = str(data.get("phone", "")).strip()
            address = str(data.get("address", "")).strip()
            site = str(data.get("site", "HQ")).strip()
            diagnosis = str(data.get("diagnosis", "")).strip()
            treatment_plan = str(data.get("treatment_plan", "")).strip()
            care_note = str(data.get("note", data.get("care_note", ""))).strip()
            attending_doctor = str(data.get("attending_doctor", sess.get("full_name") or sess["username"])).strip()

            if not re.match(r"^[A-Z0-9\-]{4,24}$", record_id):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Mã hồ sơ không hợp lệ (ví dụ: DEMO-037)."})
                return
            if not full_name or not (1900 <= birth_year <= datetime.now().year) or not diagnosis:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Vui lòng nhập đầy đủ Họ tên, Năm sinh hợp lệ và Chẩn đoán."})
                return
            if (
                len(full_name) > 120
                or len(phone) > 20
                or len(address) > 250
                or len(diagnosis) > 500
                or len(treatment_plan) > 2000
                or len(care_note) > 2000
                or len(attending_doctor) > 120
            ):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Một hoặc nhiều trường vượt quá độ dài cho phép."})
                return
            if site not in ("HQ", "Branch"):
                site = "HQ"

            now_epoch = time.time()
            with LOCK:
                last_user_save = USER_SAVE_TRACKER.get(sess["username"], 0.0)
                if now_epoch - last_user_save < SAVE_COOLDOWN_SECONDS:
                    wait_sec = int(SAVE_COOLDOWN_SECONDS - (now_epoch - last_user_save)) + 1
                    write_audit(
                        sess["username"],
                        sess["role"],
                        ip,
                        "record_save_cooldown_blocked",
                        record_id,
                        HTTPStatus.TOO_MANY_REQUESTS,
                        user_id=sess["user_id"],
                        detail=f"Cooldown active ({wait_sec}s remaining)",
                    )
                    self.send_json(
                        HTTPStatus.TOO_MANY_REQUESTS,
                        {"error": f"Để cân bằng tải, mỗi lần lưu dữ liệu bệnh án cần cách nhau tối thiểu 1 phút (60 giây). Vui lòng đợi {wait_sec} giây nữa."},
                    )
                    return

                with sqlite3.connect(DB_PATH, timeout=10) as conn:
                    conn.row_factory = sqlite3.Row
                    existing = conn.execute("SELECT id FROM medical_records WHERE id = ?", (record_id,)).fetchone()
                    if existing:
                        self.send_json(HTTPStatus.CONFLICT, {"error": f"Mã hồ sơ {record_id} đã tồn tại."})
                        return

                    now_iso = utc_now_iso(now_epoch)
                    new_obj = {
                        "id": record_id,
                        "full_name": full_name,
                        "birth_year": birth_year,
                        "phone": phone,
                        "address": address,
                        "site": site,
                        "diagnosis": diagnosis,
                        "treatment_plan": treatment_plan,
                        "care_note": care_note,
                        "attending_doctor": attending_doctor,
                    }
                    sealed = encrypt_fields("medical_records", {"id": record_id}, new_obj)
                    conn.execute(
                        """
                        INSERT INTO medical_records
                        (id, patient_user_id, full_name, birth_year, phone, address, site, diagnosis, treatment_plan, care_note, attending_doctor, updated_at, updated_by, last_saved_epoch)
                        VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            record_id,
                            *(sealed[c] for c in ("full_name", "birth_year", "phone", "address", "site", "diagnosis", "treatment_plan", "care_note")),
                            attending_doctor,
                            now_iso,
                            sess["username"],
                            now_epoch,
                        ),
                    )
                    diff_meta = compute_diff_and_log_revision(
                        conn,
                        record_id,
                        sess,
                        ip,
                        "CREATE",
                        {},
                        new_obj,
                        now_epoch=now_epoch,
                    )
                    conn.commit()
                    USER_SAVE_TRACKER[sess["username"]] = now_epoch

            write_audit(
                sess["username"],
                sess["role"],
                ip,
                "create_record",
                record_id,
                HTTPStatus.CREATED,
                user_id=sess["user_id"],
                detail=f"Created record {record_id} ({site})",
            )
            self.send_json(HTTPStatus.CREATED, {"ok": True, "id": record_id, "attending_doctor": attending_doctor, "revision": diff_meta})
            return

        # 4. ĐẶT LỊCH KHÁM BỆNH TRỰC TUYẾN (POST /api/appointments)
        #    - Bắt buộc đăng nhập.
        #    - Chọn Khoa (bắt buộc) và Bác sĩ thuộc Khoa đó (có thể để trống).
        #    - Sau khi đặt lịch, trạng thái là 'pending' ("Đang chờ xác nhận").
        if path == "/api/appointments":
            sess = self.current_session()
            if not sess:
                write_audit("anonymous", "none", ip, "access_denied", "book_appointment_unauth", HTTPStatus.UNAUTHORIZED)
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Bắt buộc phải đăng nhập mới được quyền đặt lịch khám."})
                return
            if not self.verify_csrf(sess):
                write_audit(sess["username"], sess["role"], ip, "access_denied", "csrf_appointment", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "CSRF token không hợp lệ."})
                return

            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu đặt lịch không hợp lệ."})
                return

            appointment_date = str(data.get("appointment_date", "")).strip()
            appointment_time = str(data.get("appointment_time", "")).strip()
            branch = str(data.get("branch", "HQ")).strip()
            department = str(data.get("department", "")).strip()
            doctor_username = str(data.get("doctor_username", "")).strip()
            reason = str(data.get("reason", "")).strip()
            patient_name = str(data.get("patient_name", sess.get("full_name") or sess["username"])).strip()

            if not department:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Vui lòng chọn Khoa đăng ký khám bệnh."})
                return
            if not re.match(r"^\d{4}-\d{2}-\d{2}$", appointment_date):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Ngày khám phải có định dạng YYYY-MM-DD."})
                return
            if not reason or len(reason) > 500:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Vui lòng nhập lý do khám / triệu chứng (tối đa 500 ký tự)."})
                return

            # Kiểm tra khung giờ 07:00 - 15:00
            ok_time, time_err = validate_appointment_time_window(appointment_time, appointment_date)
            if not ok_time:
                write_audit(
                    sess["username"],
                    sess["role"],
                    ip,
                    "appointment_rejected_time_window",
                    f"{appointment_date} {appointment_time}",
                    HTTPStatus.BAD_REQUEST,
                    user_id=sess["user_id"],
                    detail=time_err,
                )
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": time_err})
                return

            now_iso = utc_now_iso()
            with LOCK:
                with sqlite3.connect(DB_PATH, timeout=10) as conn:
                    conn.row_factory = sqlite3.Row

                    # Kiểm tra bác sĩ được chọn (nếu không bỏ trống) có thuộc đúng khoa không
                    doctor_name = ""
                    if doctor_username:
                        doc_row = conn.execute(
                            "SELECT username, full_name, department FROM users WHERE username = ? AND role = 'doctor' AND is_active = 1",
                            (doctor_username,),
                        ).fetchone()
                        if not doc_row:
                            self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Bác sĩ được chọn không tồn tại trong hệ thống."})
                            return
                        if doc_row["department"] and doc_row["department"] != department:
                            self.send_json(HTTPStatus.BAD_REQUEST, {"error": f"Bác sĩ {decrypt_row('users', doc_row)['full_name']} không thuộc khoa {department}."})
                            return
                        doctor_name = decrypt_row("users", doc_row)["full_name"]

                    # Kiểm tra giới hạn tối đa 01 lịch khám / 01 ngày cho mỗi tài khoản cá nhân
                    existing = conn.execute(
                        "SELECT id, appointment_time FROM appointments WHERE user_id = ? AND appointment_date = ?",
                        (sess["user_id"], appointment_date),
                    ).fetchone()
                    if existing:
                        write_audit(
                            sess["username"],
                            sess["role"],
                            ip,
                            "appointment_rejected_daily_limit",
                            appointment_date,
                            HTTPStatus.TOO_MANY_REQUESTS,
                            user_id=sess["user_id"],
                            detail=f"User already booked appointment #{existing['id']} on {appointment_date}",
                        )
                        self.send_json(
                            HTTPStatus.TOO_MANY_REQUESTS,
                            {
                                "error": f"Giới hạn tần suất: Mỗi tài khoản cá nhân chỉ được phép đặt tối đa 01 lịch khám trong 01 ngày (Đã có lịch khám lúc {existing['appointment_time']} ngày {appointment_date})."
                            },
                        )
                        return

                    cur = conn.execute(
                        """
                        INSERT INTO appointments
                        (user_id, username, patient_id, patient_name, branch, department, doctor_username, doctor_name, appointment_date, appointment_time, reason, status, source_ip, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                        """,
                        (
                            sess["user_id"],
                            sess["username"],
                            sess.get("linked_patient_id"),
                            encrypt_phi("appointments", "patient_name", {"user_id": sess["user_id"], "appointment_date": appointment_date}, patient_name),
                            branch if branch in ("HQ", "Branch") else "HQ",
                            department,
                            doctor_username,
                            doctor_name,
                            appointment_date,
                            appointment_time,
                            encrypt_phi("appointments", "reason", {"user_id": sess["user_id"], "appointment_date": appointment_date}, reason),
                            ip,
                            now_iso,
                        ),
                    )
                    appt_id = cur.lastrowid
                    conn.commit()

            write_audit(
                sess["username"],
                sess["role"],
                ip,
                "appointment_booked",
                f"APPT-{appt_id}:{appointment_date}_{appointment_time}",
                HTTPStatus.CREATED,
                user_id=sess["user_id"],
                detail=f"Booked {department} (doctor={doctor_username or 'unassigned'}) on {appointment_date} {appointment_time} [status=pending]",
            )
            self.send_json(
                HTTPStatus.CREATED,
                {
                    "ok": True,
                    "id": appt_id,
                    "appointment_date": appointment_date,
                    "appointment_time": appointment_time,
                    "branch": branch,
                    "department": department,
                    "doctor_username": doctor_username,
                    "doctor_name": doctor_name,
                    "status": "pending",
                },
            )
            return

        # 5. QUẢN LÝ TÀI KHOẢN: THÊM TÀI KHOẢN MỚI (POST /api/users) - Chỉ Admin
        if path == "/api/users":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            if not self.verify_csrf(sess):
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "CSRF token không hợp lệ."})
                return
            if sess["role"] != "admin":
                write_audit(sess["username"], sess["role"], ip, "access_denied", "create_user", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Admin hệ thống mới có quyền thêm tài khoản."})
                return

            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu không hợp lệ."})
                return
            new_username = str(data.get("username", "")).strip()
            new_role = str(data.get("role", "")).strip()
            new_password = str(data.get("password", ""))
            full_name = str(data.get("full_name", new_username)).strip()
            department = str(data.get("department", "")).strip()
            birth_year = int(data.get("birth_year", 1990) or 1990)
            phone = str(data.get("phone", "")).strip()
            address = str(data.get("address", "")).strip()
            linked_patient_id = str(data.get("linked_patient_id", "")).strip() or None
            email = str(data.get("email", "")).strip()
            if email and not EMAIL_PATTERN.match(email):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Địa chỉ email không hợp lệ."})
                return

            if not re.match(r"^[a-zA-Z0-9_.\-]{3,32}$", new_username):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Tên tài khoản không hợp lệ (3-32 ký tự chữ, số, gạch dưới)."})
                return
            if new_role not in VALID_ROLES:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": f"Vai trò phải thuộc: {', '.join(VALID_ROLES)}."})
                return
            ok_pw, pw_msg = validate_password_complexity(new_password)
            if not ok_pw:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": pw_msg})
                return

            salt_hex, hash_hex = hash_password(new_password)
            now_iso = utc_now_iso()
            with LOCK:
                with sqlite3.connect(DB_PATH, timeout=10) as conn:
                    exists = conn.execute("SELECT id FROM users WHERE username = ?", (new_username,)).fetchone()
                    if exists:
                        self.send_json(HTTPStatus.CONFLICT, {"error": "Tài khoản đã tồn tại."})
                        return
                    sealed = encrypt_fields(
                        "users",
                        {"username": new_username},
                        {"full_name": full_name, "birth_year": birth_year, "phone": phone, "address": address, "email": email},
                    )
                    cur = conn.execute(
                        """
                        INSERT INTO users
                        (username, role, password_salt, password_hash, full_name, department, birth_year, phone, address, linked_patient_id, email, is_active, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                        """,
                        (new_username, new_role, salt_hex, hash_hex, sealed["full_name"], department, sealed["birth_year"], sealed["phone"],
                         sealed["address"], linked_patient_id, sealed["email"], now_iso, now_iso),
                    )
                    new_uid = cur.lastrowid
                    conn.commit()

            write_audit(
                sess["username"],
                sess["role"],
                ip,
                "user_created",
                f"{new_username}({new_role})",
                HTTPStatus.CREATED,
                user_id=sess["user_id"],
                detail=f"Created user id={new_uid} role={new_role} dept={department}",
            )
            self.send_json(HTTPStatus.CREATED, {"ok": True, "id": new_uid, "username": new_username, "role": new_role, "department": department})
            return

        # GỬI THÔNG BÁO QUA EMAIL (POST /api/notifications): Bác sĩ gửi cho 1 bệnh nhân; Admin được gửi thêm cho tất cả
        if path == "/api/notifications":
            sess = self.current_session()
            if not sess:
                self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
                return
            if not self.verify_csrf(sess):
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "CSRF token không hợp lệ."})
                return
            if sess["role"] not in ("doctor", "admin"):
                write_audit(sess["username"], sess["role"], ip, "access_denied", "send_notification", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Bác sĩ hoặc Admin được gửi thông báo."})
                return
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu không hợp lệ."})
                return
            recipient = str(data.get("recipient", "")).strip()
            kind = str(data.get("kind", "general")).strip()
            subject = str(data.get("subject", "")).strip()
            message = str(data.get("message", "")).strip()
            date_str = str(data.get("followup_date", "")).strip()
            time_str = str(data.get("followup_time", "")).strip()

            if kind not in ("general", "followup") or not recipient:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Vui lòng chọn người nhận và loại thông báo."})
                return
            if len(subject) > 150 or len(message) > 2000:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Tiêu đề hoặc nội dung vượt quá độ dài cho phép."})
                return
            if kind == "followup":
                # strptime ném ValueError khi sai định dạng -> _guard_handler trả 400
                followup = datetime.strptime(date_str, "%Y-%m-%d").date()
                if time_str:
                    datetime.strptime(time_str, "%H:%M")
                if followup < datetime.now().date():
                    self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Ngày tái khám không được ở trong quá khứ."})
                    return
                subject = subject or f"Nhắc lịch tái khám ngày {followup.strftime('%d/%m/%Y')}"
            elif not subject or not message:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Thông báo chung cần có tiêu đề và nội dung."})
                return
            if recipient == "all_patients" and sess["role"] != "admin":
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Admin được gửi thông báo cho toàn bộ bệnh nhân."})
                return
            if not mail_enabled():
                self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Hệ thống chưa cấu hình gửi email."})
                return

            query = "SELECT username, full_name, email FROM users WHERE role = 'patient' AND is_active = 1"
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                if recipient == "all_patients":
                    targets = conn.execute(query).fetchall()
                else:
                    targets = conn.execute(query + " AND username = ?", (recipient,)).fetchall()
            if not targets:
                self.send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy bệnh nhân nhận thông báo."})
                return

            sent = failed = no_email = 0
            # shortcut: gửi tuần tự ngay trong request, cần hàng đợi khi số bệnh nhân lên tới hàng trăm
            for target in targets:
                patient = decrypt_row("users", target)
                full_name, email = patient["full_name"], patient["email"]
                if not email:
                    no_email += 1
                    continue
                body = f"Xin chào {full_name},\n\n"
                if kind == "followup":
                    body += f"Bạn có lịch tái khám {('lúc ' + time_str + ' ') if time_str else ''}ngày {followup.strftime('%d/%m/%Y')}.\n\n"
                body += (message + "\n\n" if message else "") + f"Người gửi: {sess.get('full_name') or sess['username']}"
                if send_email(email, f"MediCare: {subject}", body):
                    sent += 1
                else:
                    failed += 1

            status = HTTPStatus.OK if sent else (HTTPStatus.BAD_GATEWAY if failed else HTTPStatus.BAD_REQUEST)
            # Không ghi nội dung thư vào nhật ký vì có thể chứa thông tin sức khoẻ
            write_audit(
                sess["username"], sess["role"], ip, "notification_sent" if sent else "notification_failed",
                f"{kind}:{recipient}", status, user_id=sess["user_id"], detail=f"sent={sent} failed={failed} no_email={no_email}",
            )
            summary = f"Đã gửi {sent} email" + (f", lỗi {failed}" if failed else "") + (f", {no_email} bệnh nhân chưa có Gmail" if no_email else "") + "."
            self.send_json(status, {"ok": bool(sent), "sent": sent, "failed": failed, "no_email": no_email, ("message" if sent else "error"): summary})
            return

        # 6. CỔNG TIẾP NHẬN THIẾT BỊ Y TẾ IoMT (POST /api/iomt/telemetry)
        if path == "/api/iomt/telemetry":
            dev_key = self.headers.get("X-Medical-Device-Key", "")
            data = self.read_json_body() or {}
            device_id = str(data.get("device_id", "UNKNOWN-DEVICE")).strip()
            patient_id = str(data.get("patient_id", "DEMO-001")).strip()
            heart_rate = data.get("heart_rate", 0)
            spo2 = data.get("spo2", 0)

            if not hmac.compare_digest(dev_key, IOMT_DEVICE_KEY):
                write_audit(device_id, "iomt_device", ip, "iomt_alert", f"unauth_device:{device_id}", HTTPStatus.FORBIDDEN)
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Thiết bị y tế IoMT không có khóa xác thực hợp lệ."})
                return

            if not isinstance(heart_rate, int) or not isinstance(spo2, int) or not (20 <= heart_rate <= 250) or not (50 <= spo2 <= 100):
                write_audit(device_id, "iomt_device", ip, "iomt_alert", f"spoofed_vitals:{patient_id}", HTTPStatus.BAD_REQUEST)
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Phát hiện bất thường dữ liệu sinh hiệu IoMT (Data Tampering)."})
                return

            write_audit(device_id, "iomt_device", ip, "iomt_telemetry_ok", patient_id, HTTPStatus.OK)
            self.send_json(HTTPStatus.OK, {"status": "recorded", "device_id": device_id, "patient_id": patient_id})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy API."})

    # PUT ENDPOINTS
    def do_PUT(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        ip = self.client_ip()

        sess = self.current_session()
        if not sess:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
            return
        if not self.verify_csrf(sess):
            write_audit(sess["username"], sess["role"], ip, "access_denied", "csrf_put", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "CSRF token không hợp lệ."})
            return

        # 1. CẬP NHẬT THÔNG TIN CÁ NHÂN CỦA BỆNH NHÂN (PUT /api/profile)
        if path == "/api/profile":
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu không hợp lệ."})
                return

            if sess["role"] == "patient" and any(k in data for k in ("diagnosis", "treatment_plan", "care_note", "note")):
                write_audit(
                    sess["username"],
                    sess["role"],
                    ip,
                    "rbac_medical_record_violation",
                    "profile_phi_tamper",
                    HTTPStatus.FORBIDDEN,
                    user_id=sess["user_id"],
                    detail="Patient attempted to modify clinical PHI via profile endpoint",
                )
                self.send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Bệnh nhân chỉ được phép chỉnh sửa thông tin cá nhân, không được phép can thiệp hồ sơ bệnh án!"},
                )
                return

            full_name = str(data.get("full_name", "")).strip()
            birth_year = int(data.get("birth_year", 1990) or 1990)
            phone = str(data.get("phone", "")).strip()
            address = str(data.get("address", "")).strip()

            if not full_name or not (1900 <= birth_year <= datetime.now().year):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Họ tên và năm sinh không hợp lệ."})
                return

            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.row_factory = sqlite3.Row
                current = decrypt_row(
                    "users",
                    conn.execute("SELECT username, email, password_salt, password_hash FROM users WHERE id = ?", (sess["user_id"],)).fetchone(),
                )
            email = str(data.get("email", current["email"])).strip()
            if email and not EMAIL_PATTERN.match(email):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Địa chỉ email không hợp lệ."})
                return
            # Email là nơi nhận OTP, nên đổi email phải xác nhận mật khẩu (chống chiếm tài khoản qua phiên bị bỏ quên)
            if email != current["email"]:
                if check_login_block(ip, sess["username"])[0]:
                    self.send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Thiết bị đang bị tạm khoá, vui lòng thử lại sau."})
                    return
                if not verify_password(str(data.get("current_password", "")), current["password_salt"], current["password_hash"]):
                    record_auth_failure(ip, sess["username"])
                    write_audit(sess["username"], sess["role"], ip, "access_denied", "change_email", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                    self.send_json(HTTPStatus.FORBIDDEN, {"error": "Cần nhập đúng mật khẩu hiện tại để đổi email."})
                    return

            now_iso = utc_now_iso()
            with LOCK:
                with sqlite3.connect(DB_PATH, timeout=10) as conn:
                    values = {"full_name": full_name, "birth_year": birth_year, "phone": phone, "address": address}
                    sealed = encrypt_fields("users", {"username": current["username"]}, {**values, "email": email})
                    conn.execute(
                        "UPDATE users SET full_name = ?, birth_year = ?, phone = ?, address = ?, email = ?, updated_at = ? WHERE id = ?",
                        (*sealed.values(), now_iso, sess["user_id"]),
                    )
                    if sess.get("linked_patient_id"):
                        conn.execute(
                            "UPDATE medical_records SET full_name = ?, birth_year = ?, phone = ?, address = ? WHERE id = ?",
                            (*encrypt_fields("medical_records", {"id": sess["linked_patient_id"]}, values).values(), sess["linked_patient_id"]),
                        )
                    conn.commit()
                sess["full_name"] = full_name

            write_audit(
                sess["username"],
                sess["role"],
                ip,
                "update_personal_profile",
                sess["username"],
                HTTPStatus.OK,
                user_id=sess["user_id"],
            )
            self.send_json(HTTPStatus.OK, {"ok": True, "full_name": full_name, "birth_year": birth_year, "phone": phone, "address": address, "email": email})
            return

        # 2. XÁC NHẬN HOẶC BÁO HỦY LỊCH HẸN KHÁM (PUT /api/appointments/<id>/status)
        #    - Chỉ Bác sĩ (doctor) được phép xác nhận hoặc báo hủy lịch khám!
        #    - Y tá (nurse), Bệnh nhân (patient), Admin bị chặn 403 Forbidden.
        #    - Khi xác nhận ('confirmed'): Kiểm tra không bị trùng lịch với lịch đã xác nhận khác của bác sĩ đó.
        #    - Khi báo hủy ('cancelled'): Giữ lại bản ghi trên lịch trình với trạng thái 'cancelled' ("Lịch đã huỷ").
        if path.startswith("/api/appointments/") and path.endswith("/status"):
            parts = path.strip("/").split("/")
            if len(parts) != 4 or not parts[2].isdigit():
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Mã lịch hẹn không hợp lệ."})
                return
            appt_id = int(parts[2])

            if sess["role"] != "doctor":
                write_audit(
                    sess["username"],
                    sess["role"],
                    ip,
                    "access_denied",
                    f"appointment_status:{appt_id}",
                    HTTPStatus.FORBIDDEN,
                    user_id=sess["user_id"],
                    detail=f"Role {sess['role']} attempted to modify appointment schedule",
                )
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Bác sĩ mới có quyền xác nhận hoặc báo huỷ lịch khám."})
                return

            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu không hợp lệ."})
                return
            new_status = str(data.get("status", "")).strip()
            if new_status not in ("confirmed", "cancelled"):
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Trạng thái lịch hẹn chỉ nhận 'confirmed' hoặc 'cancelled'."})
                return

            with LOCK:
                with sqlite3.connect(DB_PATH, timeout=10) as conn:
                    conn.row_factory = sqlite3.Row
                    appt = conn.execute("SELECT * FROM appointments WHERE id = ?", (appt_id,)).fetchone()
                    if not appt:
                        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy lịch hẹn."})
                        return

                    # Nếu lịch hẹn đã chỉ định đích danh một bác sĩ khác thì bác sĩ hiện tại không sửa thay
                    if appt["doctor_username"] and appt["doctor_username"] != sess["username"]:
                        self.send_json(
                            HTTPStatus.FORBIDDEN,
                            {"error": f"Lịch hẹn này thuộc phụ trách của {appt['doctor_name'] or appt['doctor_username']}."},
                        )
                        return

                    assigned_doc_user = appt["doctor_username"] or sess["username"]
                    assigned_doc_name = appt["doctor_name"] or sess.get("full_name") or sess["username"]

                    if new_status == "confirmed":
                        # Kiểm tra chống trùng lịch cho bác sĩ tại cùng ngày và cùng giờ
                        conflict = conn.execute(
                            """
                            SELECT id, user_id, appointment_date, patient_name FROM appointments
                            WHERE doctor_username = ? AND appointment_date = ? AND appointment_time = ?
                              AND status = 'confirmed' AND id != ?
                            """,
                            (assigned_doc_user, appt["appointment_date"], appt["appointment_time"], appt_id),
                        ).fetchone()
                        if conflict:
                            self.send_json(
                                HTTPStatus.CONFLICT,
                                {
                                    "error": f"Trùng lịch trình: Bạn đã có lịch khám được xác nhận cho bệnh nhân {decrypt_row('appointments', conflict)['patient_name']} vào lúc {appt['appointment_time']} ngày {appt['appointment_date']}."
                                },
                            )
                            return

                    conn.execute(
                        "UPDATE appointments SET status = ?, doctor_username = ?, doctor_name = ? WHERE id = ?",
                        (new_status, assigned_doc_user, assigned_doc_name, appt_id),
                    )
                    conn.commit()

            ev_name = "appointment_confirmed" if new_status == "confirmed" else "appointment_cancelled"
            write_audit(
                sess["username"],
                sess["role"],
                ip,
                ev_name,
                f"APPT-{appt_id}",
                HTTPStatus.OK,
                user_id=sess["user_id"],
                detail=f"Doctor {assigned_doc_user} set status={new_status} on {appt['appointment_date']} {appt['appointment_time']}",
            )
            if appt["status"] != new_status:
                # Gửi ở luồng phụ để bác sĩ không phải chờ máy chủ mail
                threading.Thread(target=email_appointment_status, args=(dict(appt), new_status, assigned_doc_name), daemon=True).start()
            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "id": appt_id,
                    "status": new_status,
                    "doctor_username": assigned_doc_user,
                    "doctor_name": assigned_doc_name,
                },
            )
            return

        # 3. CẬP NHẬT HỒ SƠ BỆNH ÁN (PUT /api/patients/<id>)
        #    - Chỉ Bác sĩ (doctor) có quyền chỉnh sửa hồ sơ bệnh án!
        #    - Y tá (nurse) chỉ được tìm kiếm và xem (chặn 403 khi gọi PUT).
        #    - Admin bị chặn tuyệt đối (403 Forbidden - admin_phi_access_blocked).
        #    - Patient bị chặn tuyệt đối (403 Forbidden - rbac_medical_record_violation).
        if path.startswith("/api/patients/"):
            patient_id = path.split("/")[-1].strip()
            if sess["role"] == "admin":
                write_audit(
                    sess["username"],
                    sess["role"],
                    ip,
                    "admin_phi_access_blocked",
                    patient_id,
                    HTTPStatus.FORBIDDEN,
                    user_id=sess["user_id"],
                    detail="System Admin attempted to modify medical record",
                )
                self.send_json(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Vi phạm chính sách HICP: Admin hệ thống tuyệt đối không được chỉnh sửa nội dung hồ sơ bệnh án!"},
                )
                return

            if sess["role"] != "doctor":
                write_audit(
                    sess["username"],
                    sess["role"],
                    ip,
                    "rbac_medical_record_violation",
                    patient_id,
                    HTTPStatus.FORBIDDEN,
                    user_id=sess["user_id"],
                    detail=f"Role {sess['role']} attempted to modify medical record {patient_id}",
                )
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Bác sĩ điều trị mới có quyền chỉnh sửa hồ sơ bệnh án."})
                return

            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu không hợp lệ."})
                return

            diagnosis = str(data.get("diagnosis", "")).strip()
            care_note = str(data.get("note", data.get("care_note", ""))).strip()
            treatment_plan = str(data.get("treatment_plan", "")).strip()

            if not diagnosis or len(diagnosis) > 500 or len(care_note) > 2000:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Chẩn đoán không được để trống hoặc vượt quá độ dài cho phép."})
                return

            now_epoch = time.time()
            with LOCK:
                with sqlite3.connect(DB_PATH, timeout=10) as conn:
                    conn.row_factory = sqlite3.Row
                    old_row = conn.execute("SELECT * FROM medical_records WHERE id = ?", (patient_id,)).fetchone()
                    if not old_row:
                        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy hồ sơ bệnh nhân."})
                        return

                    # Kiểm tra Cooldown tối thiểu 1 phút (60 giây) giữa các lần lưu
                    last_rec_save = float(old_row["last_saved_epoch"] or 0.0)
                    last_usr_save = USER_SAVE_TRACKER.get(sess["username"], 0.0)
                    most_recent_save = max(last_rec_save, last_usr_save)

                    if most_recent_save > 0 and (now_epoch - most_recent_save) < SAVE_COOLDOWN_SECONDS:
                        wait_sec = int(SAVE_COOLDOWN_SECONDS - (now_epoch - most_recent_save)) + 1
                        write_audit(
                            sess["username"],
                            sess["role"],
                            ip,
                            "record_save_cooldown_blocked",
                            patient_id,
                            HTTPStatus.TOO_MANY_REQUESTS,
                            user_id=sess["user_id"],
                            detail=f"Save cooldown triggered ({wait_sec}s left)",
                        )
                        self.send_json(
                            HTTPStatus.TOO_MANY_REQUESTS,
                            {
                                "error": f"Để cân bằng tải, mỗi lần lưu dữ liệu bệnh án cần cách nhau tối thiểu 1 phút (60 giây). Vui lòng đợi {wait_sec} giây nữa."
                            },
                        )
                        return

                    old_obj = decrypt_row("medical_records", old_row)
                    full_name = str(data.get("full_name", old_obj["full_name"])).strip()
                    birth_year = int(data.get("birth_year", old_obj["birth_year"]) or old_obj["birth_year"])
                    phone = str(data.get("phone", old_obj["phone"])).strip()
                    address = str(data.get("address", old_obj["address"])).strip()
                    site = str(data.get("site", old_obj["site"])).strip()
                    attending_doctor = str(data.get("attending_doctor", old_obj.get("attending_doctor") or sess.get("full_name") or sess["username"])).strip()
                    if not treatment_plan:
                        treatment_plan = old_obj["treatment_plan"]

                    now_iso = utc_now_iso(now_epoch)
                    new_obj = {
                        "full_name": full_name,
                        "birth_year": birth_year,
                        "phone": phone,
                        "address": address,
                        "site": site,
                        "diagnosis": diagnosis,
                        "treatment_plan": treatment_plan,
                        "care_note": care_note,
                        "attending_doctor": attending_doctor,
                    }

                    sealed = encrypt_fields("medical_records", {"id": patient_id}, new_obj)
                    conn.execute(
                        """
                        UPDATE medical_records
                        SET full_name = ?, birth_year = ?, phone = ?, address = ?, site = ?,
                            diagnosis = ?, treatment_plan = ?, care_note = ?, attending_doctor = ?,
                            updated_at = ?, updated_by = ?, last_saved_epoch = ?
                        WHERE id = ?
                        """,
                        (
                            *(sealed[c] for c in ("full_name", "birth_year", "phone", "address", "site", "diagnosis", "treatment_plan", "care_note")),
                            attending_doctor,
                            now_iso,
                            sess["username"],
                            now_epoch,
                            patient_id,
                        ),
                    )
                    diff_meta = compute_diff_and_log_revision(
                        conn,
                        patient_id,
                        sess,
                        ip,
                        "UPDATE",
                        old_obj,
                        new_obj,
                        now_epoch=now_epoch,
                    )
                    conn.commit()
                    USER_SAVE_TRACKER[sess["username"]] = now_epoch

            write_audit(
                sess["username"],
                sess["role"],
                ip,
                "update_record",
                patient_id,
                HTTPStatus.OK,
                user_id=sess["user_id"],
                detail=f"Changed fields: {','.join(diff_meta['changed_fields'])}",
            )
            self.send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "id": patient_id,
                    "updated_at": now_iso,
                    "updated_by": sess["username"],
                    "attending_doctor": attending_doctor,
                    "revision": diff_meta,
                },
            )
            return

        # 4. CẬP NHẬT PHÂN QUYỀN / TÀI KHOẢN (PUT /api/users/<username>) - Chỉ Admin
        if path.startswith("/api/users/"):
            if sess["role"] != "admin":
                write_audit(sess["username"], sess["role"], ip, "access_denied", "update_user", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Admin hệ thống mới có quyền sửa phân quyền tài khoản."})
                return
            target_uname = path.split("/")[-1].strip()
            data = self.read_json_body()
            if not data:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu không hợp lệ."})
                return

            with LOCK:
                with sqlite3.connect(DB_PATH, timeout=10) as conn:
                    conn.row_factory = sqlite3.Row
                    u = conn.execute("SELECT * FROM users WHERE username = ?", (target_uname,)).fetchone()
                    if not u:
                        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy tài khoản."})
                        return
                    u = decrypt_row("users", u)

                    new_role = str(data.get("role", u["role"])).strip()
                    if new_role not in VALID_ROLES:
                        self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Vai trò không hợp lệ."})
                        return
                    full_name = str(data.get("full_name", u["full_name"])).strip()
                    department = str(data.get("department", u["department"])).strip()
                    is_active = int(data.get("is_active", u["is_active"]))
                    linked_pid = data.get("linked_patient_id", u["linked_patient_id"])
                    email = str(data.get("email", u["email"])).strip()
                    if email and not EMAIL_PATTERN.match(email):
                        self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Địa chỉ email không hợp lệ."})
                        return

                    salt_hex, hash_hex = u["password_salt"], u["password_hash"]
                    if data.get("password"):
                        ok_pw, pw_msg = validate_password_complexity(str(data["password"]))
                        if not ok_pw:
                            self.send_json(HTTPStatus.BAD_REQUEST, {"error": pw_msg})
                            return
                        salt_hex, hash_hex = hash_password(str(data["password"]))

                    now_iso = utc_now_iso()
                    conn.execute(
                        """
                        UPDATE users
                        SET role = ?, password_salt = ?, password_hash = ?, full_name = ?, department = ?, linked_patient_id = ?, email = ?, is_active = ?, updated_at = ?
                        WHERE username = ?
                        """,
                        (
                            new_role, salt_hex, hash_hex, encrypt_phi("users", "full_name", u, full_name), department,
                            linked_pid, encrypt_phi("users", "email", u, email), is_active, now_iso, target_uname,
                        ),
                    )
                    conn.commit()

            # Đổi mật khẩu / vai trò / email / hồ sơ liên kết có thể dùng để mượn quyền xem bệnh án: ghi log riêng và báo chủ tài khoản
            sensitive = [
                label
                for label, changed in (
                    ("mật khẩu", hash_hex != u["password_hash"]),
                    ("vai trò", new_role != u["role"]),
                    ("email", email != u["email"]),
                    ("hồ sơ liên kết", (linked_pid or None) != (u["linked_patient_id"] or None)),
                )
                if changed
            ]
            if sensitive and target_uname != sess["username"]:
                write_audit(
                    sess["username"], sess["role"], ip, "account_sensitive_change", target_uname, HTTPStatus.OK,
                    user_id=sess["user_id"], detail=f"Admin changed: {', '.join(sensitive)}",
                )
                notify_to = u["email"] or email  # ưu tiên địa chỉ cũ để người đổi email không che được
                if notify_to and mail_enabled():
                    threading.Thread(
                        target=send_email,
                        args=(
                            notify_to,
                            "MediCare: Tài khoản của bạn vừa được quản trị viên thay đổi",
                            f"Tài khoản {target_uname} vừa được đổi: {', '.join(sensitive)}.\n"
                            "Nếu bạn không yêu cầu, hãy báo ngay cho bộ phận an toàn thông tin.",
                        ),
                        daemon=True,
                    ).start()

            write_audit(
                sess["username"],
                sess["role"],
                ip,
                "user_updated",
                f"{target_uname}->role:{new_role}",
                HTTPStatus.OK,
                user_id=sess["user_id"],
            )
            self.send_json(HTTPStatus.OK, {"ok": True, "username": target_uname, "role": new_role, "department": department})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy API."})

    # DELETE ENDPOINTS
    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        ip = self.client_ip()

        sess = self.current_session()
        if not sess:
            self.send_json(HTTPStatus.UNAUTHORIZED, {"error": "Chưa đăng nhập."})
            return
        if not self.verify_csrf(sess):
            write_audit(sess["username"], sess["role"], ip, "access_denied", "csrf_delete", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
            self.send_json(HTTPStatus.FORBIDDEN, {"error": "CSRF token không hợp lệ."})
            return

        # 1. XÓA HỒ SƠ BỆNH ÁN (DELETE /api/patients/<id>) - Chỉ Bác sĩ (Doctor)
        if path.startswith("/api/patients/"):
            patient_id = path.split("/")[-1].strip()
            if sess["role"] == "admin":
                write_audit(
                    sess["username"],
                    sess["role"],
                    ip,
                    "admin_phi_access_blocked",
                    f"delete:{patient_id}",
                    HTTPStatus.FORBIDDEN,
                    user_id=sess["user_id"],
                )
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Admin hệ thống tuyệt đối không được xóa hồ sơ bệnh án!"})
                return
            if sess["role"] != "doctor":
                write_audit(
                    sess["username"],
                    sess["role"],
                    ip,
                    "rbac_medical_record_violation",
                    f"delete:{patient_id}",
                    HTTPStatus.FORBIDDEN,
                    user_id=sess["user_id"],
                    detail=f"Role {sess['role']} attempted to delete record {patient_id}",
                )
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Bác sĩ (Doctor) mới có quyền xóa hồ sơ bệnh án."})
                return

            now_epoch = time.time()
            with LOCK:
                with sqlite3.connect(DB_PATH, timeout=10) as conn:
                    conn.row_factory = sqlite3.Row
                    old_row = conn.execute("SELECT * FROM medical_records WHERE id = ?", (patient_id,)).fetchone()
                    if not old_row:
                        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy hồ sơ bệnh án."})
                        return
                    old_obj = decrypt_row("medical_records", old_row)
                    conn.execute("DELETE FROM medical_records WHERE id = ?", (patient_id,))
                    diff_meta = compute_diff_and_log_revision(
                        conn,
                        patient_id,
                        sess,
                        ip,
                        "DELETE",
                        old_obj,
                        {},
                        now_epoch=now_epoch,
                    )
                    conn.commit()

            write_audit(
                sess["username"],
                sess["role"],
                ip,
                "delete_record",
                patient_id,
                HTTPStatus.OK,
                user_id=sess["user_id"],
                detail=f"Deleted medical record {patient_id}",
            )
            self.send_json(HTTPStatus.OK, {"ok": True, "deleted_id": patient_id, "revision": diff_meta})
            return

        # 2. XÓA TÀI KHOẢN (DELETE /api/users/<username>) - Chỉ Admin hệ thống
        if path.startswith("/api/users/"):
            if sess["role"] != "admin":
                write_audit(sess["username"], sess["role"], ip, "access_denied", "delete_user", HTTPStatus.FORBIDDEN, user_id=sess["user_id"])
                self.send_json(HTTPStatus.FORBIDDEN, {"error": "Chỉ Admin hệ thống mới có quyền xóa tài khoản."})
                return
            target_uname = path.split("/")[-1].strip()
            if target_uname == sess["username"]:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Không thể tự xóa tài khoản Admin đang đăng nhập."})
                return

            with LOCK:
                with sqlite3.connect(DB_PATH, timeout=10) as conn:
                    cur = conn.execute("DELETE FROM users WHERE username = ?", (target_uname,))
                    conn.commit()
                    if cur.rowcount == 0:
                        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy tài khoản."})
                        return

            write_audit(sess["username"], sess["role"], ip, "user_deleted", target_uname, HTTPStatus.OK, user_id=sess["user_id"])
            self.send_json(HTTPStatus.OK, {"ok": True, "deleted_username": target_uname})
            return

        self.send_json(HTTPStatus.NOT_FOUND, {"error": "Không tìm thấy API."})


def _guard_handler(fn):
    """Bọc các hàm do_GET/POST/PUT/DELETE: dữ liệu đầu vào sai kiểu (vd. birth_year='abc', id lịch hẹn không phải số)
    trả về 400 thay vì làm sập luồng xử lý và ngắt kết nối; lỗi bất ngờ trả về 500 JSON và ghi traceback ra stderr."""

    def wrapper(self):
        try:
            fn(self)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except (ValueError, TypeError, OverflowError):
            try:
                self.send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu gửi lên không hợp lệ (sai kiểu hoặc sai định dạng)."})
            except Exception:
                pass
        except Exception:
            import traceback

            traceback.print_exc()
            try:
                self.send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Lỗi hệ thống nội bộ."})
            except Exception:
                pass

    wrapper.__name__ = fn.__name__
    return wrapper


for _verb in ("do_GET", "do_POST", "do_PUT", "do_DELETE"):
    setattr(HICPRequestHandler, _verb, _guard_handler(getattr(HICPRequestHandler, _verb)))


if __name__ == "__main__":
    init_storage()
    server = ThreadingHTTPServer((HOST, PORT), HICPRequestHandler)
    scheme = "http"
    if TLS_CERT_PATH and TLS_KEY_PATH and Path(TLS_CERT_PATH).is_file() and Path(TLS_KEY_PATH).is_file():
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.load_cert_chain(certfile=TLS_CERT_PATH, keyfile=TLS_KEY_PATH)
        server.socket = ssl_ctx.wrap_socket(server.socket, server_side=True)
        TLS_ENABLED = True
        scheme = "https"
    print(f"Hệ thống MediCare listening on {scheme}://{HOST}:{PORT}")
    server.serve_forever()
