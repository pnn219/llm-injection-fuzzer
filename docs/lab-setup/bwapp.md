# bWAPP

```bash
docker run -d -p 8083:80 raesene/bwapp
```

Mở `http://localhost:8083/install.php`, chạy install. Login `bee` / `bug`. Vào trang chọn bug → **SQL Injection (GET/Search)**, đặt **security level** = low (0) hoặc high (2) tùy ca (cookie `security_level`).

| Mã ca | Security level | Yêu cầu HTTP | Tham số | Kỹ thuật dự kiến |
|---|---|---|---|---|
| TC-28 | 0 (low) | `GET /sqli_1.php?title=iron&action=search` | `title` | Error-based |
| TC-31 | 2 (high) | `GET /sqli_1.php?title=iron&action=search` (cùng request) | `title` | N/A (ca âm) |
