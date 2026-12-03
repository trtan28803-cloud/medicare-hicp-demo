# MediCare EHR (HICP & Zero Trust) — Tài liệu duy nhất của dự án

Đồ án tốt nghiệp: mô hình mạng y tế an toàn đa chi nhánh (Site-to-Site VPN, IDS/IPS, DLP, SIEM) theo khung **HICP (HHS 405(d))** và **Zero Trust / Least Privilege**.
Ứng dụng là một máy chủ EHR giả lập viết bằng **Python** (thư viện chuẩn và duy nhất một gói ngoài là `cryptography`), lưu dữ liệu bằng SQLite, giao diện HTML/CSS/JS thuần.

---

## 1. Cấu trúc thư mục

```text
<thư mục dự án>/          # tên thư mục tuỳ ý (source_code khi giải nén, medicare-hicp-demo khi git clone)
├── app.py                 # Backend (HTTP server, Auth, RBAC, IDS/IPS theo MAC, OTP, Audit, Lịch hẹn, IoMT, DLP)
├── static/                # Giao diện: index.html, app.js, style.css
├── data_vault/users.json  # Tài khoản mẫu; 36 bệnh án giả lập DEMO-001..036 nằm trong app.py
│                          # (ehr.db và audit.jsonl do app tự tạo khi chạy)
├── scripts/
│   ├── install-ubuntu.sh        # Cài trọn gói lên Ubuntu Server (systemd + Wazuh)
│   ├── setup.py                 # Khởi tạo 7 tài khoản mặc định
│   ├── test-app.py              # Bộ kiểm thử end-to-end
│   ├── deploy-domain-https.sh   # Bật HTTPS lab / Cloudflare Tunnel / Let's Encrypt
│   ├── dns-lab.py               # Giả lập DNS Tunneling (60 truy vấn *.hicp-demo.invalid)
│   └── backup-ehr.sh            # Sao lưu SQLite mã hóa AES-256
└── deploy/                # Cấu hình hạ tầng: systemd, nginx, Suricata, Wazuh, schema Postgres/MySQL
```

## 2. Chạy nhanh

Lấy mã nguồn bằng `git clone` hoặc giải nén `source_code.zip` (`unzip source_code.zip && cd source_code`), rồi chạy mọi lệnh dưới đây từ thư mục đó. Dùng `python3` trên Linux, `python` trên Windows.

Yêu cầu: Python 3.8+ và `cryptography` (Ubuntu: `sudo apt install python3-cryptography`; máy khác: `pip install cryptography`). Đã thử trên 3.13 với bản này.

```bash
# Chạy thử trên máy cá nhân (Windows/Linux)
HICP_PORT=8080 HICP_DATA_DIR=./data python3 app.py     # mở http://127.0.0.1:8080
# PowerShell: $env:HICP_PORT=8080; $env:HICP_DATA_DIR=".\data"; python app.py

# Kiểm thử tự động (tự chọn cổng trống và thư mục tạm, không đụng dữ liệu thật)
python3 scripts/test-app.py        # kết quả mong đợi: dòng "PASS: ..."

# Cài lên Ubuntu Server (VMware) — chạy cổng 80 qua systemd
sudo bash scripts/install-ubuntu.sh          # giữ dữ liệu cũ; thêm --reset để xoá sạch
# Chọn nơi cài khác: sudo HICP_INSTALL_DIR=/opt/ten-khac bash scripts/install-ubuntu.sh
wget -qO- http://127.0.0.1/health  # {"status": "ok", ...}
sudo bash scripts/backup-ehr.sh    # sao lưu CSDL mã hoá vào /var/backups/hicp-ehr-vault
```

`install-ubuntu.sh` chép mã vào `/opt/hicp-ehr` (máy lab cũ đã có `/home/trtan/hicp-demo` thì cài tiếp vào đó) và **xoá sạch thư mục đích trước khi chép**, nên không trỏ `HICP_INSTALL_DIR` vào thư mục đang chứa dữ liệu khác. Đường dẫn không được có khoảng trắng và người dùng `hicp-ehr` phải đọc được (tránh đặt trong thư mục home riêng tư).

### Biến môi trường

| Biến | Mặc định | Ý nghĩa |
| :-- | :-- | :-- |
| `HICP_HOST` / `HICP_PORT` | `0.0.0.0` / `80` | Địa chỉ và cổng lắng nghe |
| `HICP_DATA_DIR` | `/var/lib/hicp-ehr` | Nơi lưu `ehr.db`, `users.json`, `audit.jsonl` |
| `HICP_PASS_ADMIN/DOCTOR/NURSE/PATIENT` | xem mục 3 | Mật khẩu khởi tạo (**nên đặt lại khi triển khai thật**) |
| `HICP_IOMT_KEY`, `HICP_MFA_SECRET`, `REQUIRE_MFA` | khoá mẫu trong mã, `0` | Khoá thiết bị IoMT, bí mật MFA |
| `TRUST_LOCAL_PROXY` | `0` | `1` khi đứng sau nginx/Cloudflare: tin `X-Forwarded-For`/`CF-Connecting-IP`, bật cờ `Secure` + HSTS |
| `HICP_TLS_CERT`, `HICP_TLS_KEY` | rỗng | Bật HTTPS trực tiếp trong app |
| `HICP_PHI_KEY_FILE` | `<DATA_DIR>/phi.key` (tự tạo) | Khoá mã hoá bệnh án. Service dùng `/etc/hicp-ehr/phi.key` |
| `HICP_SMTP_USER`, `HICP_SMTP_PASSWORD` | rỗng | Gmail gửi thư và **Mật khẩu ứng dụng** |
| `HICP_SMTP_HOST`, `HICP_SMTP_PORT` | `smtp.gmail.com`, `587` | Máy chủ SMTP (STARTTLS) |
| `HICP_OTP_RESEND_SECONDS` | `60` | Giãn cách giữa hai lần xin OTP |
| `HICP_MAIL_OUTBOX` | rỗng | Chỉ để kiểm thử: ghi thư ra thư mục thay vì gửi |
| `HICP_SESSION_TIMEOUT` | `900` | Hết phiên (giây) |
| `HICP_IDS_WARN_WINDOW/THRESHOLD` | `300` / `2` | Cảnh báo IDS: ≥2 lần sai trong 5 phút |
| `HICP_IPS_FAIL_WINDOW/THRESHOLD` | `600` / `5` | Khóa IPS: ≥5 lần sai trong 10 phút |
| `HICP_IPS_BASE_BLOCK`, `HICP_IPS_RECIDIVISM_WINDOW` | `300`, `600` | Thời gian khóa cơ bản; tái phạm thì nhân đôi |
| `HICP_SAVE_COOLDOWN_SECONDS` | `60` | Cooldown giữa hai lần lưu bệnh án |
| `HICP_REVISION_RETENTION_DAYS`, `HICP_REVISION_MIN_KEEP_COUNT` | `15`, `2` | Lưu lịch sử sửa 15 ngày, quá hạn giữ 2 bản gần nhất |
| `HICP_APPOINTMENT_LEAD_MINUTES` | `30` | Đặt lịch trước tối thiểu |
| `HICP_INSTALL_DIR` | `/opt/hicp-ehr` | Thư mục cài đặt (dùng cho `install-ubuntu.sh`, `deploy-domain-https.sh`) |
| `HICP_SERVER_IP` | IP đầu tiên của máy | IP ghi vào chứng chỉ và Nginx khi bật HTTPS |

## 3. Tài khoản mặc định (RBAC 4 vai trò)

| Tài khoản | Vai trò | Mật khẩu mặc định | Quyền hạn |
| :-- | :-- | :-- | :-- |
| `admin` | Quản trị | `Admin@Hicp2026!` | Quản lý tài khoản, xem lịch sử sửa (`/api/revisions`), danh sách đen MAC, nhật ký. **Cấm tuyệt đối chạm hồ sơ bệnh án (403, Rule 100517)** |
| `doctor`, `doctor_timmach`, `doctor_noitiet`, `doctor_tmh` | Bác sĩ (Nội TQ / Tim mạch / Nội tiết / TMH) | `Doctor@Hicp2026!` | CRUD bệnh án, xuất CSV, xác nhận/báo huỷ lịch hẹn, xem lịch tuần. Không xem lịch sử sửa |
| `nurse` | Y tá | `Nurse@Hicp2026!` | Chỉ đọc bệnh án và lịch bác sĩ; thêm/sửa/xoá bị 403 (Rule 100518) |
| `patient` | Bệnh nhân (`DEMO-001`) | `Patient@Hicp2026!` | Xem bệnh án của mình, sửa hồ sơ cá nhân, đặt lịch, tự khôi phục mật khẩu (SĐT `0901000001` + OTP gửi về Gmail đã khai báo) |

## 4. Tính năng bảo mật

| # | Tính năng | Chi tiết |
| :-: | :-- | :-- |
| 1 | IDS/IPS theo MAC | Sai ≥2 lần/5 phút: cảnh báo (Rule 100514). Sai 5 lần/10 phút: khóa thiết bị 300s, tái phạm nhân đôi (Rule 100515). Khóa theo thiết bị chứ không khóa tài khoản, nên bác sĩ vẫn đăng nhập được từ máy khác. MAC không hiển thị trên UI nhưng ghi vào `audit.jsonl` |
| 2 | Băm mật khẩu | PBKDF2-HMAC-SHA256, 200.000 vòng, so sánh hằng thời gian |
| 3 | RBAC và cô lập PHI | 4 vai trò, Admin bị chặn khỏi bệnh án |
| 4 | Y tá chỉ đọc | Mọi ghi vào bệnh án/lịch hẹn bị 403 |
| 5 | Quên mật khẩu bệnh nhân | Xác nhận username + SĐT, OTP 6 số **gửi qua Gmail** (hiệu lực 180s, tối đa 5 lần thử, xin lại sau 60s), chỉ cho vai trò patient |
| 6 | Audit trail | Diff trước/sau, ghi user, IP, thời gian; chỉ Admin xem |
| 7 | Lưu trữ + cooldown | Giữ mọi bản sửa 15 ngày, quá hạn giữ 2 bản gần nhất; lưu liên tiếp <60s trả 429 |
| 8 | Đặt lịch | Khung 07:00–15:00, trước ≥30 phút, 1 lịch/ngày/tài khoản, chống trùng giờ bác sĩ (409) |
| 9 | Phiên và web | Cookie `HttpOnly` + `SameSite=Strict`, CSRF token, CSP, X-Frame-Options |
| 10 | Chống giả mạo IP | Bỏ qua `X-Real-IP` giả khi `TRUST_LOCAL_PROXY=0` |
| 11 | DLP | Xuất CSV >2 lần/5 phút bị 429; Suricata bắt DNS Tunneling (SID 1001003) |
| 12 | IoMT và sao lưu | Cổng `/api/iomt/telemetry` xác thực bằng `X-Medical-Device-Key`; backup AES-256 |
| 13 | Mã hoá bệnh án | AES-256-GCM cho chẩn đoán, phác đồ, ghi chú, lịch sử sửa và lý do khám (xem mục 4A) |
| 14 | Thông báo qua Gmail | Nhắc tái khám, thông báo chung, tự báo khi lịch được xác nhận hoặc huỷ (xem mục 4B) |

Sự kiện ghi ra `audit.jsonl` (JSON Lines) để Wazuh thu thập, ví dụ: `admin_phi_access_blocked`, `rbac_medical_record_violation`, `ids_bruteforce_warning`, `ips_mac_temp_blocked`, `record_save_cooldown_blocked`, `appointment_*`, `password_reset_*`, `iomt_alert`, `dlp_export_blocked`. Mật khẩu không bao giờ được ghi vào log (có kiểm thử).

## 4A. Mã hoá bệnh án

- Được mã hoá trong `ehr.db`: `medical_records` (chẩn đoán, phác đồ, ghi chú), `record_revisions` (giá trị cũ/mới, tóm tắt), `appointments.reason`. Họ tên, SĐT, địa chỉ vẫn lưu dạng rõ.
- Mỗi giá trị gắn với đúng bảng, cột và hồ sơ của nó, nên không thể chép bản mã sang hồ sơ khác.
- Dữ liệu cũ được mã hoá tự động ở lần khởi động đầu. **Sao lưu `ehr.db` trước khi nâng cấp**; sau khi mã hoá, bản app cũ không đọc được.
- **Khoá `/etc/hicp-ehr/phi.key` phải được sao lưu riêng.** Mất khoá là mất toàn bộ bệnh án. Thiếu khoá hoặc sai khoá thì app từ chối khởi động.
- Giới hạn: bảo vệ file CSDL và bản sao lưu bị lấy cắp. Không chống được người đã chiếm quyền root hoặc tài khoản bác sĩ. File CSV xuất ra là bản rõ.

## 4B. Gmail: OTP và thông báo

1. Bật Xác minh 2 bước cho tài khoản Google, rồi tạo **Mật khẩu ứng dụng** (App password).
2. Trên server: `sudo nano /etc/hicp-ehr/app.env`, bỏ dấu `#` và điền `HICP_SMTP_USER`, `HICP_SMTP_PASSWORD`; sau đó `sudo systemctl restart hicp-ehr`.
3. pfSense phải cho server (`10.20.10.50`) đi ra Internet qua **TCP 587** và phân giải DNS.
4. Khai báo Gmail cho bệnh nhân: Admin nhập ở *Quản lý tài khoản*, hoặc bệnh nhân tự nhập ở *Thông tin cá nhân* (cần mật khẩu hiện tại).

| Ai | Gửi được gì |
| :-- | :-- |
| Bác sĩ | Nhắc tái khám hoặc thông báo cho từng bệnh nhân (mục *Gửi thông báo*) |
| Admin | Như bác sĩ, thêm gửi cho toàn bộ bệnh nhân |
| Tự động | Email khi bác sĩ xác nhận hoặc huỷ lịch (không kèm lý do khám) |

Không ghi chẩn đoán hay đơn thuốc vào email. Nội dung thư không được ghi vào nhật ký. Chưa cấu hình Gmail thì chức năng quên mật khẩu và thông báo bị tắt.

## 5. Kiểm thử

`scripts/test-app.py` khởi động server thật trên cổng ngẫu nhiên với dữ liệu tạm, rồi kiểm tra: static file và chống path traversal, RBAC cả 4 vai trò, OTP, đặt lịch (khung giờ, giới hạn, xác nhận/huỷ), cooldown 429, retention 15 ngày, IDS/IPS (cảnh báo, khóa, tái phạm, tài khoản vẫn dùng được từ MAC khác), chống giả IP, IoMT sai khóa, và đủ 16 sự kiện audit cần thiết.
Bản hiện tại còn kiểm tra mã hoá trong file CSDL, từ chối sai khoá, OTP qua email (ghi ra thư mục thử) và phân quyền thông báo. Chưa thử gửi qua Gmail thật.

## 6. Hạ tầng lab (VMware)

### Địa chỉ

| Vùng | Thiết bị | Địa chỉ |
| :-- | :-- | :-- |
| WAN giả lập (VMnet tuỳ chỉnh, tắt DHCP) | pfSense HQ / Branch | `192.168.226.133/24` / `.134/24` |
| HQ quản trị | LAN pfSense HQ | `10.110.10.1/24` |
| HQ Staff (VLAN 10) | Gateway / Client | `10.10.10.1` / `10.10.10.100` |
| HQ Server (VLAN 20) | Gateway / Ubuntu (EHR + Wazuh) | `10.20.10.1` / `10.20.10.50` |
| Branch LAN | Gateway / Client | `10.30.10.1` / `10.30.10.100` |
| Truy cập từ xa (OpenVPN) | Dải cấp cho bác sĩ | `10.8.0.0/24` (máy chủ `10.8.0.1`) |

### VPN trong lab (pfSense 2.9 CE)

Lab dùng hai loại VPN: **Site-to-Site IPsec** giữa trụ sở và chi nhánh, và **OpenVPN** cho bác sĩ truy cập từ ngoài. Cả hai xác thực bằng chứng chỉ do một CA nội bộ cấp.

**CA và chứng chỉ** (`System > Certificates`)

| Tên | Dùng cho | Ghi chú |
| :-- | :-- | :-- |
| `MediCare-VPN-CA` | CA gốc | ECDSA P-256, hiệu lực 5 năm, O = `MediCare HICP Lab` |
| `HQ-IPsec-Cert` | IPsec trụ sở | CN `hq.medicare.vpn`, SAN là IP WAN trụ sở |
| `Branch-IPsec-Cert-signed` | IPsec chi nhánh | Chi nhánh tự tạo CSR, trụ sở ký; khoá riêng không rời router chi nhánh |
| `HQ-OpenVPN-Cert` | Máy chủ OpenVPN | CN `openvpn.medicare.vpn` |
| `bs.quan`, `bs.nam` | Người dùng OpenVPN | Mỗi người một chứng chỉ riêng, cấp từ CA trên |

Hai router phải chạy NTP cho khớp giờ, nếu lệch vài phút thì chứng chỉ mới có thể bị báo "chưa có hiệu lực".

**Site-to-Site IPsec** (`VPN > IPsec`)

- Phase 1: IKEv2, xác thực **Mutual Certificate**, AES-256-GCM (ICV 128), PRF SHA-256, nhóm DH 19 (ECP-256).
- Phase 2: mạng `10.20.10.0/24` ↔ `10.30.10.0/24`, ESP AES-256-GCM, PFS nhóm 19.
- Kiểm tra: `Status > IPsec` ở trạng thái Established; log ghi `ECDSA_WITH_SHA256` ở cả hai đầu; từ `Diagnostics > Test Port` của chi nhánh (nguồn VLAN30) tới `10.20.10.50:80` thành công, `:22` thất bại.
- Đổi cấu hình xong phải **Disconnect rồi Connect** phiên cũ, vì áp dụng không tự thương lượng lại.
- Khoá chia sẻ (PSK) cũ vẫn còn lưu trong cấu hình nhưng không dùng nữa.

**OpenVPN truy cập từ xa** (`VPN > OpenVPN`)

- Máy chủ `MediCare Remote Access - bac si`: chế độ *Remote Access (SSL/TLS + User Auth)*, cơ sở người dùng nội bộ, UDP 1194 trên WAN, TLS-crypt, chỉ dùng AES-256-GCM, SHA-256, dải `10.8.0.0/24`, tối đa 5 máy, kiểm tra tên người dùng trùng CN chứng chỉ.
- Chỉ đẩy tuyến tới `10.20.10.50/32`, **không** chuyển toàn bộ lưu lượng khách qua VPN.
- Luật trên WAN: Pass UDP 1194 tới địa chỉ WAN (bật Log). Luật trên tab OpenVPN: Pass TCP `10.8.0.0/24 → 10.20.10.50` cổng 80 và 443 (Log), rồi **Block any** (Log).
- Xuất file cho khách bằng gói `openvpn-client-export` (*Most Clients*). File `.ovpn` chứa khoá riêng của người dùng nên chỉ chuyển tận tay, không đưa lên chat, Drive hay git, và xoá khi dùng xong.
- Mật khẩu người dùng VPN do chủ dự án tự đặt, không lưu trong tài liệu.

**Thu hồi chứng chỉ**

`System > Certificates > Revocation`: tạo `MediCare-VPN-CRL` cho CA, thêm chứng chỉ cần thu hồi (lý do *Privilege Withdrawn*), rồi gán CRL vào máy chủ OpenVPN (mục *Peer Certificate Revocation list*) và lưu. Lưu máy chủ làm khởi động lại dịch vụ và ngắt các phiên đang chạy.

**Đổi khoá TLS-crypt:** trên form máy chủ, xoá nội dung ô TLS Key, lưu một lần để bị báo lỗi, tick *Automatically generate a TLS Key* rồi lưu lại. Sau đó **mọi file `.ovpn` cũ vô hiệu**, phải xuất lại.

**Kết quả kiểm thử (2/12/2026)** từ `Client_Branch`, ngắt card chi nhánh để chỉ còn đường ra ngoài:

| Phép thử | Kết quả |
| :-- | :-- |
| `bs.quan` kết nối bằng chứng chỉ và mật khẩu | Thành công, nhận `10.8.0.2`, mã hoá AES-256-GCM |
| Truy cập `10.20.10.50` cổng 80 và 443 | Cho qua |
| Truy cập `10.20.10.50` cổng 22 | Bị chặn |
| Trang quản trị router `10.20.10.1:80` (kể cả khi tự thêm tuyến) | Bị chặn |
| `bs.nam` sau khi bị thu hồi | Bị từ chối: `certificate revoked`, `TLS handshake failed` |

Không có đường hầm dự phòng: chưa làm WireGuard cùng định tuyến động, vì IPsec kiểu policy-based không tự chuyển đường (cần VTI).

### Firewall (Default Deny, thứ tự trên xuống, bật Log)

HQ (tab IPsec): Pass TCP `10.30.10.0/24 → 10.20.10.50:80,443`; Pass UDP 53 tới `10.20.10.50`; **Block** `10.30.10.0/24 → 10.10.10.0/24`; Block any còn lại. Branch: chỉ Pass web tới `10.20.10.50` và Internet cần thiết, Block + Log phần còn lại. **Xoá mọi luật Allow-All trước khi demo.**

### Suricata (IDS)

Đặt trên pfSense HQ hoặc Ubuntu Server, lắng nghe interface VPN (thấy lưu lượng đã giải mã), `HOME_NET=[10.10.10.0/24,10.20.10.0/24,10.30.10.0/24]`, nạp `deploy/suricata-lab.rules` (chế độ alert; dùng `suricata-ips.rules` chỉ khi chạy Inline), bật EVE JSON. SID: `1001001` HTTP probe, `1001002` SYN burst, `1001003` DNS Tunneling (≥50 truy vấn/60s), `1001004` ICMP flood. Kiểm tra cú pháp: `suricata -T -c /etc/suricata/suricata.yaml -S deploy/suricata-lab.rules`.

### Wazuh SIEM (trên Ubuntu `10.20.10.50`)

- `scripts/install-ubuntu.sh` chép `deploy/wazuh-lab-rules.xml` thành `local_rules.xml` (Rule 100510–100523) và khai báo `audit.jsonl` + `eve.json` vào `ossec.conf`.
- Nếu Suricata chạy trên pfSense: bật Remote Syslog về `10.20.10.50:514/udp` và thêm khối `<remote>` syslog vào `ossec.conf`.
- Active Response: chép `deploy/wazuh-active-response-ips.sh` thành `/var/ossec/active-response/bin/hicp-ips-block.sh` (`chmod 750`, `chown root:wazuh`), khai báo `<command>` và `<active-response>` cho rule `100515,100516,100522`.
- Kiểm tra: dán một dòng `audit.jsonl` vào `/var/ossec/bin/wazuh-logtest` phải khớp Rule `1005xx`.

### Bản đồ Wazuh Rule

| Rule | Ý nghĩa |
| :-: | :-- |
| 100512 | Xuất CSV |
| 100513 | Đặt lịch ngoài khung giờ |
| 100514 | IDS: nhiều lần đăng nhập sai (Level 8) |
| 100515 | IPS khóa MAC / chặn DLP / cooldown / quá giới hạn đặt lịch (Level 11) |
| 100516 | Cảnh báo IoMT |
| 100517 | Admin chạm PHI (Level 10) |
| 100518 | Vi phạm RBAC (Level 8) |
| 100519 | Tạo/sửa/xoá bệnh án |
| 100520 / 100521 | Suricata: HTTP probe / SYN burst |
| 100522 | DNS Tunneling (Level 12) |
| 100523 | ICMP Ping Flood |

## 7. Ba kịch bản demo và checklist

1. **Zero Trust / phân đoạn mạng** (từ Client Branch): `curl http://10.20.10.50/health` trả 200 và đăng nhập `doctor` được; `ping 10.10.10.100` timeout; pfSense Firewall Log có dòng Block `10.30.10.100 → 10.10.10.100`.
2. **IDS**: `nmap -sS -p 1-1000 10.20.10.50` cho SID 1001002 (Rule 100521); `curl http://10.20.10.50/demo/ids-probe` cho Rule 100520; `ping -f -c 200 10.20.10.50` cho Rule 100523. Lưu ý: nếu firewall chặn ICMP thì Suricata sau firewall không thấy.
3. **DLP**: `python3 scripts/dns-lab.py --resolver 10.20.10.50` cho Rule 100522; Doctor xuất CSV 3 lần thì lần 3 bị 429; sai mật khẩu 5 lần từ Branch thì cảnh báo rồi khóa thiết bị, máy khác vẫn đăng nhập được.

**Checklist trước buổi bảo vệ:** `/health` 200; IDS/IPS MAC (401 rồi 429, không lộ MAC); OTP bệnh nhân; Admin bị 403 ở `/api/patients`; Doctor CRUD; Nurse chỉ đọc; đặt lịch pending → confirmed/cancelled; cooldown 429 và retention; DLP/DNS Tunneling; VPN + firewall + HTTPS (`scripts/deploy-domain-https.sh --lab-https`). Minh chứng nên chụp: VMware Virtual Network Editor, `Status > IPsec` Established, `Status > OpenVPN` có `bs.quan`, log `certificate revoked` của `bs.nam`, firewall rules và log, Suricata alert, Wazuh Dashboard Rule 100520–100523, giao diện từng vai trò, và dòng `PASS` của `test-app.py`.

## 8. HTTPS và tên miền thật

```bash
# Cần chạy install-ubuntu.sh trước. Máy nhiều card mạng: sudo HICP_SERVER_IP=<ip> bash ...
sudo bash scripts/deploy-domain-https.sh --lab-https                       # HTTPS nội bộ (cert tự ký, nginx reverse proxy)
sudo bash scripts/deploy-domain-https.sh --cloudflare-domain <ten-mien> [TUNNEL_TOKEN]   # Cloudflare Tunnel
```

Khi đứng sau proxy, đặt `TRUST_LOCAL_PROXY=1`. nginx truyền `X-Client-MAC`, `X-Forwarded-For` tới app (xem `deploy/nginx-https.conf`).

## 9. Vấn đề đã biết và hướng cải tiến (kết quả kiểm tra 18/11/2026)

**Bảo mật**
- **IPS theo MAC có thể bị qua mặt**: MAC lấy từ header `X-Client-MAC` do client tự gửi. Thử 10 lần đăng nhập sai với 10 MAC giả, không lần nào bị khóa. Cần chỉ tin header này khi đến từ proxy/gateway đáng tin, và luôn khóa song song theo IP.
- Mật khẩu mặc định, `HICP_IOMT_KEY`, `HICP_MFA_SECRET` nằm cứng trong mã: cần bắt buộc đặt lại khi triển khai thật.

**Triển khai VMware**
- Luật Suricata, `deploy/nginx-*.conf` (bản mẫu) và dữ liệu hiển thị trong app vẫn ghi cứng dải mạng lab `10.x`: sang mạng khác phải sửa theo.
- Lịch sử chỉnh sửa cho Admin xem được nội dung chẩn đoán cũ/mới, trái với quy định Admin không được xem bệnh án: cần che giá trị lâm sàng.
- Server chạy múi giờ UTC nên nhận lịch khám đã qua giờ: đặt `timedatectl set-timezone Asia/Ho_Chi_Minh`.

**Chạy trên cloud**
- Phiên đăng nhập, bộ đếm IDS/IPS, OTP, danh sách MAC bị khóa nằm trong RAM: không chạy được nhiều instance, mất khi khởi động lại. Cần Redis hoặc DB dùng chung.
- SQLite và `audit.jsonl` trên đĩa cục bộ: cần Postgres (đã có `deploy/schema_postgres_mysql.sql`) và đẩy audit ra stdout.
- Chưa có Dockerfile; chạy cổng 80 cần quyền đặc biệt (container nên dùng 8080); `/health` đã sẵn sàng làm healthcheck, TLS để load balancer đảm nhận.
