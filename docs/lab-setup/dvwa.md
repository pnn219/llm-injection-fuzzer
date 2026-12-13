# DVWA (Damn Vulnerable Web Application)

```bash
docker run -d -p 8081:80 --name dvwa vulnerables/web-dvwa
```

Mở `http://localhost:8081/`, login `admin` / `password`, bấm **Create / Reset Database**. Security level đặt qua trang **DVWA Security** (ghi vào cookie `security=low|medium|high|impossible`).

| Mã ca | Module | Security | Yêu cầu HTTP | Tham số | Kỹ thuật dự kiến |
|---|---|---|---|---|---|
| TC-21 | SQL Injection | `security=low` | `GET /vulnerabilities/sqli/?id=1&Submit=Submit` | `id` | Error-based |
| TC-22 | SQL Injection | `security=medium` | `POST /vulnerabilities/sqli/` (`id=1&Submit=Submit`) | `id` | Boolean-based |
| TC-23 | SQL Injection (second-order) | `security=high` | `POST /vulnerabilities/sqli/session-input.php` (`id=1&Submit=Submit`), bằng chứng đọc lại tại `/vulnerabilities/sqli/` | `id` | Second-order |
| TC-29 | SQL Injection | `security=impossible` | `GET /vulnerabilities/sqli/?id=1&Submit=Submit` | `id` | N/A (ca âm) |
| TC-30 | SQL Injection (Blind) | `security=impossible` | `GET /vulnerabilities/sqli_blind/?id=1&Submit=Submit` | `id` | N/A (ca âm) |
