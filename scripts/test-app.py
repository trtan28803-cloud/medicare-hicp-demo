#!/usr/bin/env python3

import base64
import http.client
import json
import os
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import date, timedelta
from email import message_from_bytes, policy
from pathlib import Path

# Ngày đặt lịch luôn là "ngày mai" để không phụ thuộc thời điểm chạy test
BOOK_DATE = (date.today() + timedelta(days=1)).isoformat()

# Console Windows hoặc locale không phải UTF-8 sẽ lỗi khi in tiếng Việt
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

root = Path(__file__).resolve().parents[1]

# ignore_cleanup_errors chỉ có từ Python 3.10 (cần trên Windows khi file CSDL còn bị giữ)
CLEANUP = {"ignore_cleanup_errors": True} if sys.version_info >= (3, 10) else {}

with tempfile.TemporaryDirectory(**CLEANUP) as tmp:
    data_dir = Path(tmp)
    password = "TestPassword123!"

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]

    # Đặt cooldown = 2 giây trong bài test tự động để kiểm chứng cả chặn 429 lẫn lưu liên tiếp sau khi hết cooldown
    env = dict(
        os.environ,
        HICP_HOST="127.0.0.1",
        HICP_PORT=str(port),
        HICP_DATA_DIR=tmp,
        TRUST_LOCAL_PROXY="0",
        HICP_SAVE_COOLDOWN_SECONDS="2",
        HICP_IPS_BASE_BLOCK="2",
        HICP_IPS_IP_THRESHOLD="20",
        HICP_PASS_ADMIN=password,
        HICP_PASS_DOCTOR=password,
        HICP_PASS_NURSE=password,
        HICP_PASS_PATIENT=password,
        HICP_MAIL_OUTBOX=str(data_dir / "outbox"),
        HICP_OTP_RESEND_SECONDS="60",
        HICP_PHI_KEY_FILE="",
    )

    def outbox():
        """Các thư app đã 'gửi' (ghi ra file khi kiểm thử), cũ trước mới sau: (người nhận, tiêu đề, nội dung)."""
        files = sorted((data_dir / "outbox").glob("*.eml"))
        mails = [message_from_bytes(f.read_bytes(), policy=policy.default) for f in files]
        return [(str(m["To"]), str(m["Subject"]), m.get_content()) for m in mails]

    def request(path, method="GET", body=None, cookie=None, csrf=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        hdr = headers.copy() if headers else {}
        if cookie:
            hdr["Cookie"] = cookie
        if csrf:
            hdr["X-CSRF-Token"] = csrf
        payload = json.dumps(body) if body is not None else None
        if payload is not None:
            hdr["Content-Type"] = "application/json"
        c.request(method, path, payload, hdr)
        r = c.getresponse()
        raw = r.read()
        status = r.status
        out = dict(r.getheaders())
        c.close()
        result = json.loads(raw) if out.get("Content-Type", "").startswith("application/json") else raw
        return status, result, out

    def start_server():
        p = subprocess.Popen(
            [sys.executable, str(root / "app.py")],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            try:
                if request("/health")[0] == 200:
                    return p
            except OSError:
                pass
            time.sleep(0.04)
        p.terminate()
        raise AssertionError("Server failed to start")

    def login(username, pw=None):
        use_pw = pw if pw is not None else password
        status, result, hdr = request("/api/login", "POST", {"username": username, "password": use_pw})
        assert status == 200, f"Login failed for {username}: {status} {result}"
        cookie = hdr["Set-Cookie"].split(";")[0]
        assert "HttpOnly" in hdr["Set-Cookie"] and "SameSite=Strict" in hdr["Set-Cookie"]
        status, me, _ = request("/api/me", cookie=cookie)
        assert status == 200 and me["username"] == username
        return cookie, me["csrf"], me

    process = None
    try:
        process = start_server()

        # 1. Kiểm tra Static Files & Chống Path Traversal
        assert request("/")[0] == 200
        assert request("/style.css")[0] == 200
        assert request("/app.js")[0] == 200
        # Giao diện chỉ được nạp tài nguyên cùng máy chủ, vì CSP chặn script viết trong HTML và nguồn bên ngoài
        page = request("/")[1].decode("utf-8")
        assert "<script>" not in page and "https://" not in page
        for asset in re.findall(r'(?:href|src)="(/[^"]+)"', page):
            assert request(asset)[0] == 200, asset
        font = request("/fonts/be-vietnam-pro-vietnamese-400.woff2")
        assert font[0] == 200 and font[2]["Content-Type"] == "font/woff2"
        assert request("/../../app.py")[0] == 404
        assert request("/api/patients")[0] == 401
        assert request("/api/appointments")[0] == 401

        # 2. Kiểm tra Vai trò ADMIN HỆ THỐNG (Quản lý tài khoản kèm Khoa, xem log, CẤM xem/sửa/xóa bệnh án)
        admin_cookie, admin_csrf, admin_me = login("admin")
        assert admin_me["role"] == "admin"
        assert request("/api/patients", cookie=admin_cookie)[0] == 403
        assert request("/api/patients", "POST", {"id": "DEMO-099", "full_name": "Test", "birth_year": 1990, "diagnosis": "Test"}, admin_cookie, admin_csrf)[0] == 403
        assert request("/api/patients/DEMO-001", "PUT", {"diagnosis": "Admin hack", "note": "hack"}, admin_cookie, admin_csrf)[0] == 403
        assert request("/api/patients/DEMO-001", "DELETE", {}, admin_cookie, admin_csrf)[0] == 403
        assert request("/api/export", cookie=admin_cookie)[0] == 403
        assert request("/api/system/status", cookie=admin_cookie)[0] == 200
        st, new_u, _ = request(
            "/api/users",
            "POST",
            {"username": "nurse_branch", "role": "nurse", "full_name": "ĐD. Chi Nhánh", "department": "Tim mạch", "password": "NurseBranch@2026!"},
            admin_cookie,
            admin_csrf,
        )
        assert st == 201 and new_u["department"] == "Tim mạch"
        assert request("/api/users/nurse_branch", "PUT", {"role": "doctor", "department": "Nội tiết"}, admin_cookie, admin_csrf)[0] == 200
        assert request("/api/users/nurse_branch", "DELETE", {}, admin_cookie, admin_csrf)[0] == 200

        # 3. Kiểm tra Tính năng QUÊN MẬT KHẨU BỆNH NHÂN QUA SỐ ĐIỆN THOẠI + OTP
        # Tài khoản không phải bệnh nhân (ví dụ doctor) không được dùng luồng tự đổi mật khẩu qua SĐT
        assert request("/api/forgot-password/request-otp", "POST", {"username": "doctor", "phone": "0901000001"})[0] == 400
        # Nhập sai SĐT của bệnh nhân -> Bị từ chối 400
        assert request("/api/forgot-password/request-otp", "POST", {"username": "patient", "phone": "0999999999"})[0] == 400
        # Nhập đúng SĐT của bệnh nhân DEMO-001 (0901000001) -> Nhận OTP thành công
        # Chưa có Gmail -> không cấp mã
        assert request("/api/forgot-password/request-otp", "POST", {"username": "patient", "phone": "0901000001"})[0] == 400
        assert request("/api/users/patient", "PUT", {"email": "khong-hop-le"}, admin_cookie, admin_csrf)[0] == 400
        assert request("/api/users/patient", "PUT", {"email": "benhnhan.test@gmail.com"}, admin_cookie, admin_csrf)[0] == 200
        st_otp, otp_res, _ = request("/api/forgot-password/request-otp", "POST", {"username": "patient", "phone": "0901000001"})
        assert st_otp == 200, otp_res
        mail_to, _, mail_body = outbox()[-1]
        assert mail_to == "benhnhan.test@gmail.com"
        otp_code = re.search(r"\b\d{6}\b", mail_body).group()
        # Mã chỉ đi qua email, không bao giờ trả về trình duyệt
        assert "otp_code" not in otp_res and otp_code not in json.dumps(otp_res)
        # Xin mã liên tiếp bị giãn cách
        assert request("/api/forgot-password/request-otp", "POST", {"username": "patient", "phone": "0901000001"})[0] == 429
        new_pat_pw = "NewPatient@2026!"
        st_rst, rst_res, _ = request(
            "/api/forgot-password/reset",
            "POST",
            {"username": "patient", "phone": "0901000001", "otp": otp_code, "new_password": new_pat_pw},
        )
        assert st_rst == 200
        # Đăng nhập bằng mật khẩu mới vừa đổi qua SĐT
        pat_cookie, pat_csrf, pat_me = login("patient", pw=new_pat_pw)
        assert pat_me["role"] == "patient"

        # 4. Kiểm tra Vai trò BỆNH NHÂN (PATIENT) & Danh bạ Khoa/Bác sĩ
        st_docs, docs_data, _ = request("/api/doctors", cookie=pat_cookie)
        assert st_docs == 200 and len(docs_data["doctors"]) >= 4
        # Bệnh nhân chỉ thấy đúng 1 hồ sơ của chính mình (DEMO-001) và có trường attending_doctor
        st, pat_records, _ = request("/api/patients", cookie=pat_cookie)
        assert st == 200 and len(pat_records) == 1 and pat_records[0]["id"] == "DEMO-001"
        assert pat_records[0]["attending_doctor"] == "BS.CKI Trần Minh Quân"
        # Bệnh nhân tự sửa được thông tin cá nhân của mình (/api/profile)
        st, prof_res, _ = request(
            "/api/profile",
            "PUT",
            {"full_name": "Nguyễn An (Đã cập nhật SĐT)", "birth_year": 1985, "phone": "0988777666", "address": "Quận 1, TP.HCM"},
            pat_cookie,
            pat_csrf,
        )
        assert st == 200 and prof_res["phone"] == "0988777666"
        # Bệnh nhân không được sửa bệnh án hoặc xem lịch sử chỉnh sửa
        assert request("/api/profile", "PUT", {"full_name": "An", "birth_year": 1985, "diagnosis": "Tự sửa bệnh án"}, pat_cookie, pat_csrf)[0] == 403
        assert request("/api/patients/DEMO-001", "PUT", {"diagnosis": "Tự sửa", "note": "Tự sửa"}, pat_cookie, pat_csrf)[0] == 403
        assert request("/api/patients/DEMO-001", "DELETE", {}, pat_cookie, pat_csrf)[0] == 403
        assert request("/api/revisions", cookie=pat_cookie)[0] == 403

        # 5. Kiểm tra ĐẶT LỊCH KHÁM TRỰC TUYẾN & QUY TRÌNH XÁC NHẬN / BÁO HUỶ LỊCH HẸN CỦA BÁC SĨ
        # Đặt ngoài khung giờ (06:30 và 16:15) -> Bị từ chối 400 Bad Request
        assert request(
            "/api/appointments",
            "POST",
            {"appointment_date": BOOK_DATE, "appointment_time": "06:30", "branch": "HQ", "department": "Tim mạch", "reason": "Khám sớm"},
            pat_cookie,
            pat_csrf,
        )[0] == 400
        assert request(
            "/api/appointments",
            "POST",
            {"appointment_date": BOOK_DATE, "appointment_time": "16:15", "branch": "HQ", "department": "Tim mạch", "reason": "Khám chiều muộn"},
            pat_cookie,
            pat_csrf,
        )[0] == 400
        # Đặt lịch trong quá khứ hoặc sớm hơn 30 phút so với thời điểm hiện tại -> Bị từ chối 400 Bad Request
        assert request(
            "/api/appointments",
            "POST",
            {"appointment_date": "2020-01-01", "appointment_time": "09:00", "branch": "HQ", "department": "Nội tổng quát", "reason": "Lịch quá khứ / dưới 30 phút"},
            pat_cookie,
            pat_csrf,
        )[0] == 400
        # Chọn bác sĩ không thuộc khoa đã chọn -> Bị từ chối 400 Bad Request
        assert request(
            "/api/appointments",
            "POST",
            {"appointment_date": BOOK_DATE, "appointment_time": "08:30", "branch": "HQ", "department": "Tim mạch", "doctor_username": "doctor", "reason": "Sai khoa"},
            pat_cookie,
            pat_csrf,
        )[0] == 400
        # Đặt lịch hợp lệ (chọn Khoa Nội tổng quát, để trống bác sĩ) -> Trạng thái ban đầu là 'pending' ("Đang chờ xác nhận")
        st, appt_ok, _ = request(
            "/api/appointments",
            "POST",
            {"appointment_date": BOOK_DATE, "appointment_time": "08:30", "branch": "HQ", "department": "Nội tổng quát", "doctor_username": "", "reason": "Tái khám huyết áp định kỳ"},
            pat_cookie,
            pat_csrf,
        )
        assert st == 201 and appt_ok["status"] == "pending" and appt_ok["appointment_time"] == "08:30"
        new_appt_id = appt_ok["id"]
        # Cố tình đặt lịch thứ 2 trong cùng ngày BOOK_DATE -> Bị chặn 429 Too Many Requests
        assert request(
            "/api/appointments",
            "POST",
            {"appointment_date": BOOK_DATE, "appointment_time": "14:00", "branch": "Branch", "department": "Nội tổng quát", "reason": "Đặt lần 2 trong ngày"},
            pat_cookie,
            pat_csrf,
        )[0] == 429

        # 6. Kiểm tra Vai trò Y TÁ (NURSE): CHỈ TÌM KIẾM & XEM BỆNH ÁN + CHỈ XEM LỊCH TRÌNH BÁC SĨ
        nurse_cookie, nurse_csrf, nurse_me = login("nurse")
        assert nurse_me["department"] == "Nội tổng quát"
        # Y tá xem được danh sách bệnh án và lịch trình bác sĩ
        assert request("/api/patients", cookie=nurse_cookie)[0] == 200
        assert request("/api/appointments", cookie=nurse_cookie)[0] == 200
        # Y tá TUYỆT ĐỐI KHÔNG được Thêm, Sửa, Xóa bệnh án (403 Forbidden)
        assert request(
            "/api/patients",
            "POST",
            {"id": "DEMO-101", "full_name": "Test Nurse", "birth_year": 1991, "site": "Branch", "diagnosis": "Test"},
            nurse_cookie,
            nurse_csrf,
        )[0] == 403
        assert request(
            "/api/patients/DEMO-001",
            "PUT",
            {"diagnosis": "Y tá cố sửa", "note": "Bị chặn"},
            nurse_cookie,
            nurse_csrf,
        )[0] == 403
        assert request("/api/patients/DEMO-001", "DELETE", {}, nurse_cookie, nurse_csrf)[0] == 403
        # Y tá TUYỆT ĐỐI KHÔNG được xác nhận hoặc báo huỷ lịch trình của bác sĩ (403 Forbidden)
        assert request(f"/api/appointments/{new_appt_id}/status", "PUT", {"status": "confirmed"}, nurse_cookie, nurse_csrf)[0] == 403

        # 7. Kiểm tra Vai trò BÁC SĨ (DOCTOR): Xác nhận lịch hẹn, Báo huỷ lịch hẹn, và Toàn quyền Hồ sơ bệnh án
        doc_cookie, doc_csrf, doc_me = login("doctor")
        # Dữ liệu đầu vào sai kiểu/sai định dạng phải trả 400, không làm sập handler
        assert request("/api/login", "POST", [1, 2])[0] == 400
        assert request("/api/patients", "POST", {"id": "DEMO-998", "full_name": "X", "birth_year": "abc", "site": "HQ", "diagnosis": "d"}, doc_cookie, doc_csrf)[0] == 400
        assert request("/api/appointments/abc/status", "PUT", {"status": "confirmed"}, doc_cookie, doc_csrf)[0] in (400, 404)
        assert request("/api/patients", "POST", {"id": "DEMO-997", "full_name": "A" * 500, "birth_year": 1990, "site": "HQ", "diagnosis": "d"}, doc_cookie, doc_csrf)[0] == 400
        assert doc_me["department"] == "Nội tổng quát"

        # Bác sĩ xác nhận lịch hẹn đang chờ (`new_appt_id`) -> Trạng thái chuyển thành 'confirmed' và gán tên bác sĩ xác nhận
        st_conf, conf_res, _ = request(
            f"/api/appointments/{new_appt_id}/status",
            "PUT",
            {"status": "confirmed"},
            doc_cookie,
            doc_csrf,
        )
        assert st_conf == 200 and conf_res["status"] == "confirmed" and conf_res["doctor_username"] == "doctor"

        # Bác sĩ báo huỷ lịch hẹn -> Trạng thái chuyển thành 'cancelled' ("Lịch đã huỷ"), vẫn tồn tại trong danh sách lịch trình
        st_canc, canc_res, _ = request(
            f"/api/appointments/{new_appt_id}/status",
            "PUT",
            {"status": "cancelled"},
            doc_cookie,
            doc_csrf,
        )
        assert st_canc == 200 and canc_res["status"] == "cancelled"

        # Bệnh nhân nhận email khi lịch được xác nhận / huỷ (gửi ở luồng phụ), thư không chứa lý do khám
        for _ in range(100):
            status_mails = [m for m in outbox() if "Lịch khám ngày" in m[1]]
            if len(status_mails) >= 2:
                break
            time.sleep(0.05)
        assert len(status_mails) == 2 and all(m[0] == "benhnhan.test@gmail.com" for m in status_mails)
        assert not any("huyết áp" in m[2] for m in status_mails)

        # Thông báo tái khám & thông báo chung: phân quyền, kiểm tra dữ liệu, nội dung thư
        followup = {"recipient": "patient", "kind": "followup", "followup_date": BOOK_DATE, "followup_time": "09:00", "message": "Mang theo sổ khám."}
        assert request("/api/notifications", "POST", followup, nurse_cookie, nurse_csrf)[0] == 403
        assert request("/api/notifications", "POST", followup, pat_cookie, pat_csrf)[0] == 403
        assert request("/api/notifications", "POST", followup, doc_cookie)[0] == 403  # thiếu CSRF
        assert request("/api/notifications", "POST", dict(followup, followup_date="2020-01-01"), doc_cookie, doc_csrf)[0] == 400
        assert request("/api/notifications", "POST", dict(followup, followup_date="abc"), doc_cookie, doc_csrf)[0] == 400
        broadcast = {"recipient": "all_patients", "kind": "general", "subject": "Lịch nghỉ\r\nBcc: x@evil.test", "message": "Bệnh viện nghỉ lễ."}
        assert request("/api/notifications", "POST", broadcast, doc_cookie, doc_csrf)[0] == 403
        st, sent_res, _ = request("/api/notifications", "POST", followup, doc_cookie, doc_csrf)
        assert st == 200 and sent_res["sent"] == 1, sent_res
        assert outbox()[-1][0] == "benhnhan.test@gmail.com" and "09:00" in outbox()[-1][2] and "Mang theo sổ khám." in outbox()[-1][2]
        st, sent_res, _ = request("/api/notifications", "POST", broadcast, admin_cookie, admin_csrf)
        assert st == 200 and sent_res["sent"] == 1, sent_res
        assert "\n" not in outbox()[-1][1].strip() and outbox()[-1][0] == "benhnhan.test@gmail.com"
        st, recips, _ = request("/api/recipients", cookie=doc_cookie)
        assert st == 200 and "benhnhan.test" not in json.dumps(recips)
        assert request("/api/recipients", cookie=nurse_cookie)[0] == 403

        # Đổi Gmail nhận OTP phải xác nhận mật khẩu hiện tại
        takeover = {"full_name": "Nguyễn An", "birth_year": 1985, "phone": "0988777666", "email": "ke.la@gmail.com"}
        assert request("/api/profile", "PUT", takeover, pat_cookie, pat_csrf)[0] == 403
        assert request("/api/profile", "PUT", dict(takeover, current_password=new_pat_pw), pat_cookie, pat_csrf)[0] == 200

        # Đủ 36 hồ sơ mẫu, mã không trùng
        sample_ids = [p["id"] for p in request("/api/patients", cookie=doc_cookie)[1]]
        assert sample_ids == [f"DEMO-{i:03d}" for i in range(1, 37)], sample_ids

        # Bác sĩ tạo mới hồ sơ DEMO-101 (có attending_doctor)
        st, create_res, _ = request(
            "/api/patients",
            "POST",
            {
                "id": "DEMO-101",
                "full_name": "Lê Hoàng Nam (giả lập)",
                "birth_year": 1991,
                "site": "Branch",
                "attending_doctor": "BS.CKI Trần Minh Quân",
                "diagnosis": "Theo dõi sốt siêu vi (giả lập)",
                "treatment_plan": "Hạ sốt, bù nước",
                "note": "Bác sĩ khám và lập bệnh án.",
            },
            doc_cookie,
            doc_csrf,
        )
        assert st == 201 and create_res["attending_doctor"] == "BS.CKI Trần Minh Quân"

        # Nếu Bác sĩ gửi yêu cầu lưu tiếp ngay lập tức (< Cooldown) -> Bị chặn 429 Too Many Requests!
        st_cool, cool_err, _ = request(
            "/api/patients/DEMO-001",
            "PUT",
            {"diagnosis": "Sửa liên tục", "note": "Chưa đủ thời gian chờ"},
            doc_cookie,
            doc_csrf,
        )
        assert st_cool == 429

        # Đợi hết 2.1s cooldown (trong môi trường test), Bác sĩ cập nhật hồ sơ DEMO-001 và kiểm chứng Diff
        time.sleep(2.1)
        st, upd_res, _ = request(
            "/api/patients/DEMO-001",
            "PUT",
            {
                "attending_doctor": "BS.CKI Trần Minh Quân",
                "diagnosis": "Tăng huyết áp độ 2 - Đã điều chỉnh thuốc (giả lập)",
                "note": "Bác sĩ cập nhật phác đồ.",
            },
            doc_cookie,
            doc_csrf,
        )
        assert st == 200 and "diagnosis" in upd_res["revision"]["changed_fields"]

        # Đợi hết 2.1s cooldown, Bác sĩ xóa DEMO-101 -> Thành công 200 OK
        time.sleep(2.1)
        assert request("/api/patients/DEMO-101", "DELETE", {}, doc_cookie, doc_csrf)[0] == 200

        # Mã hoá bệnh án: trong file CSDL chỉ có bản mã, API vẫn trả bản rõ cho người có quyền
        db_file = Path(tmp) / "ehr.db"
        with sqlite3.connect(db_file) as conn:
            for table, column in (
                ("medical_records", "diagnosis"), ("medical_records", "treatment_plan"), ("medical_records", "care_note"),
                ("record_revisions", "old_values_json"), ("record_revisions", "new_values_json"), ("record_revisions", "diff_summary"),
                ("appointments", "reason"), ("appointments", "patient_name"),
                ("medical_records", "full_name"), ("medical_records", "phone"), ("medical_records", "address"), ("medical_records", "birth_year"),
                ("users", "full_name"), ("users", "birth_year"),
            ):
                values = [r[0] for r in conn.execute(f"SELECT {column} FROM {table}")]
                assert any(values) and all(v in (None, "") or str(v).startswith("enc:v1:") for v in values), f"Plaintext in {table}.{column}"
            for column in ("phone", "address", "email"):
                assert all(v == "" or v.startswith("enc:v1:") for (v,) in conn.execute(f"SELECT {column} FROM users")), column
        raw_db = db_file.read_bytes()
        for secret_text in ("Amlodipin", "Tái khám huyết áp định kỳ", "Đã điều chỉnh thuốc", "Hạ sốt, bù nước",
                            "Nguyễn An", "Trần Bình", "0988777666", "0901000002", "benhnhan.test@gmail.com"):
            assert secret_text.encode("utf-8") not in raw_db, f"Plaintext left in database file: {secret_text}"
        assert "Đã điều chỉnh thuốc".encode("utf-8") in request("/api/export", cookie=doc_cookie)[1]

        assert not (data_dir / "users.json").exists(), "users.json must not keep plaintext user data"

        # 8. Kiểm tra Chính sách Lưu trữ Lịch sử Chỉnh sửa 15 ngày / 2 lần gần nhất (Retention Policy)
        now_ts = time.time()
        with sqlite3.connect(db_file) as conn:
            conn.execute("DELETE FROM record_revisions WHERE record_id = 'DEMO-005'")
            for i in range(5):
                ep = now_ts - (i + 1) * 2 * 86400
                conn.execute(
                    "INSERT INTO record_revisions (record_id, user_id, username, role, source_ip, action, changed_fields, old_values_json, new_values_json, diff_summary, edited_at, edited_epoch) VALUES ('DEMO-005', 2, 'doctor', 'doctor', '10.10.10.100', 'UPDATE', '[\"diagnosis\"]', '{\"diagnosis\":\"old\"}', '{\"diagnosis\":\"new\"}', 'diff', '2026-10-15T00:00:00Z', ?)",
                    (ep,),
                )
            conn.commit()
        assert request("/api/revisions", cookie=doc_cookie)[0] == 403
        assert request("/api/revisions", cookie=nurse_cookie)[0] == 403
        st, revs_5, _ = request("/api/patients/DEMO-005/revisions", cookie=admin_cookie)
        assert st == 200 and len(revs_5) == 5, f"Expected all 5 revisions within 15 days to be kept, got {len(revs_5)}"

        st, all_revs, _ = request("/api/revisions", cookie=admin_cookie)
        assert st == 200 and all_revs
        assert not any(k in r for r in all_revs for k in ("old_values", "new_values", "old_values_json", "new_values_json", "diff_summary"))
        leaked = json.dumps(all_revs, ensure_ascii=False)
        assert not any(s in leaked for s in ("Đã điều chỉnh thuốc", "Hạ sốt", "Tăng huyết áp", "enc:v1:"))
        assert request("/api/patients/DEMO-005/revisions", cookie=admin_cookie)[1][0]["changed_fields"] == ["diagnosis"]

        # Admin đổi mật khẩu người khác: có nhật ký riêng và thư báo cho chủ tài khoản
        before = len(outbox())
        assert request("/api/users/patient", "PUT", {"password": new_pat_pw + "x"}, admin_cookie, admin_csrf)[0] == 200
        for _ in range(100):
            if len(outbox()) > before:
                break
            time.sleep(0.05)
        assert "quản trị viên thay đổi" in outbox()[-1][1]

        with sqlite3.connect(db_file) as conn:
            conn.execute("DELETE FROM record_revisions WHERE record_id = 'DEMO-006'")
            for days_ago in (20, 25, 30, 35):
                ep = now_ts - days_ago * 86400
                conn.execute(
                    "INSERT INTO record_revisions (record_id, user_id, username, role, source_ip, action, changed_fields, old_values_json, new_values_json, diff_summary, edited_at, edited_epoch) VALUES ('DEMO-006', 2, 'doctor', 'doctor', '10.10.10.100', 'UPDATE', '[\"diagnosis\"]', '{\"diagnosis\":\"old\"}', '{\"diagnosis\":\"new\"}', 'diff', '2026-09-20T00:00:00Z', ?)",
                    (ep,),
                )
            conn.commit()
        st, revs_old, _ = request("/api/patients/DEMO-006/revisions", cookie=admin_cookie)
        assert st == 200 and len(revs_old) == 2, f"Expected only 2 most recent revisions kept when >15 days old, got {len(revs_old)}"

        # 8B. IDS/IPS: khoá theo (IP + tài khoản) và theo IP; header do client tự đặt không có tác dụng
        def bad_login(username, n, **extra):
            headers = {"X-Client-MAC": f"AA:BB:CC:DD:EE:{n:02X}", "X-Forwarded-For": f"9.9.9.{n}",
                       "X-Real-IP": f"8.8.8.{n}", "CF-Connecting-IP": f"7.7.7.{n}"}
            return request("/api/login", "POST", {"username": username, "password": extra.get("pw", f"Wrong_{n}")}, headers=headers)

        st, res, _ = bad_login("doctor", 1)
        assert st == 401 and not res.get("ids_warning") and res["error"] == "Sai tên đăng nhập hoặc mật khẩu."
        for i in range(2, 5):
            st, res, _ = bad_login("doctor", i)
            assert st == 401 and res.get("ids_warning") is True, (i, res)
        st, res, _ = bad_login("doctor", 5)
        assert st == 429 and res["ips_blocked"] and res["strike_count"] == 1, res
        first_block = res["block_duration"]
        # Đổi header hay gửi đúng mật khẩu vẫn bị chặn
        assert bad_login("doctor", 6, pw=password)[0] == 429
        # Chỉ cặp (IP, doctor) bị khoá, tài khoản khác cùng IP vẫn vào được
        login("nurse")

        time.sleep(2.2)
        for i in range(1, 5):
            assert bad_login("doctor", i)[0] == 401
        st, res, _ = bad_login("doctor", 5)
        assert st == 429 and res["strike_count"] == 2 and res["block_duration"] == first_block * 2, res

        # Dò nhiều tài khoản từ một IP: đủ 20 lần sai thì khoá cả IP, kể cả đăng nhập thành công xen giữa
        for i in range(30):
            st = bad_login(f"user{i}", i)[0]
            if st == 429:
                break
        assert st == 429, "IP-wide block never triggered"
        assert request("/api/login", "POST", {"username": "nurse", "password": password})[0] == 429
        st_bl, bl_list, _ = request("/api/login-blocks", cookie=admin_cookie)
        assert st_bl == 200 and {b["block_key"] for b in bl_list} >= {"127.0.0.1", "127.0.0.1|doctor"}
        assert request("/api/login-blocks", cookie=doc_cookie)[0] == 403

        # 9. Kiểm tra Chống giả mạo IP, IDS Probe, IoMT Gateway & Wazuh JSONL Audit Integrity
        assert request("/api/me", cookie=doc_cookie, headers={"X-Real-IP": "8.8.8.8"})[1]["source_ip"] == "127.0.0.1"
        assert request("/demo/ids-probe")[0] == 200
        assert request("/api/iomt/telemetry", "POST", {"device_id": "ICU-01", "patient_id": "DEMO-001", "heart_rate": 80, "spo2": 98}, headers={"X-Medical-Device-Key": "WRONG-KEY"})[0] == 403

        lines = [json.loads(x) for x in (data_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
        events_logged = {x["event"] for x in lines}
        for expected_ev in (
            "admin_phi_access_blocked",
            "rbac_medical_record_violation",
            "record_save_cooldown_blocked",
            "ids_bruteforce_warning",
            "ips_temp_blocked",
            "ips_ip_blocked",
            "account_sensitive_change",
            "login_throttled",
            "password_reset_otp_sent",
            "password_reset_success",
            "appointment_booked",
            "appointment_confirmed",
            "appointment_cancelled",
            "appointment_rejected_time_window",
            "appointment_rejected_daily_limit",
            "update_record",
            "delete_record",
            "iomt_alert",
        ):
            assert expected_ev in events_logged, f"Missing expected SIEM audit event: {expected_ev}"
        assert not any(password in json.dumps(x) for x in lines), "Password leaked into audit.jsonl!"

        # 10. Khởi động lại vẫn đọc được dữ liệu (gồm dòng bản rõ vừa chèn được mã hoá bổ sung); sai khoá thì từ chối chạy
        process.terminate()
        process.wait(timeout=5)
        process = start_server()
        with sqlite3.connect(db_file) as conn:
            conn.execute("DELETE FROM login_blocks")
        process.terminate()
        process.wait(timeout=5)
        process = start_server()
        doc_cookie, _, _ = login("doctor")
        st, records, _ = request("/api/patients", cookie=doc_cookie)
        assert st == 200 and records[0]["diagnosis"] == "Tăng huyết áp độ 2 - Đã điều chỉnh thuốc (giả lập)"
        with sqlite3.connect(db_file) as conn:
            assert not conn.execute("SELECT 1 FROM record_revisions WHERE diff_summary NOT LIKE 'enc:v1:%'").fetchone()
        process.terminate()
        process.wait(timeout=5)
        process = None
        key_file = data_dir / "phi.key"
        key_file.write_text(base64.b64encode(os.urandom(32)).decode(), encoding="ascii")
        assert subprocess.run([sys.executable, str(root / "app.py")], env=env, capture_output=True, timeout=20).returncode != 0
        key_file.unlink()
        assert subprocess.run([sys.executable, str(root / "app.py")], env=env, capture_output=True, timeout=20).returncode != 0
        assert not key_file.exists(), "Server must not create a new key over existing encrypted data"

        print("PASS: All MediCare requirements (RBAC, Email OTP, Notifications, PHI Encryption, Appointments, IDS/IPS, Audit/Wazuh JSONL) verified successfully!")
    finally:
        if process:
            process.terminate()
            process.wait(timeout=5)
