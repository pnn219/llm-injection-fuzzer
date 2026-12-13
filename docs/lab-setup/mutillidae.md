# OWASP Mutillidae II

Ba container riêng (image chính thức `webpwnized/mutillidae`), không chỉ 1 compose đơn:

```bash
docker run -d --name mutil-www  -p 8088:80 webpwnized/mutillidae:www
docker run -d --name mutil-ldap webpwnized/mutillidae:ldap     # không expose port ra ngoài
docker run -d --name mutil-db   webpwnized/mutillidae:database # không expose port ra ngoài
```

Mở `http://localhost:8088/`.

| Mã ca | Security Level | Yêu cầu HTTP | Tham số | Kỹ thuật dự kiến |
|---|---|---|---|---|
| TC-27 | Mặc định (database alias mặc định/cố định — **không cần** toggle Security Level riêng) | `GET /index.php?page=login.php` + `POST` cùng path (`username=...&password=...&login-php-submit-button=Login`) | `username` và `password` (2 lượt) | Auth-bypass |
| TC-32 | **Security Level 5 — "Secure"** (đổi qua menu trên giao diện Mutillidae trước khi test) | `GET /index.php?page=login.php` + `POST` cùng path (cùng form data, kèm cookie `PHPSESSID`) | `username` và `password` (2 lượt) | N/A (ca âm — đã vá) |
