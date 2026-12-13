# OWASP Juice Shop

```bash
docker run -d -p 3000:3000 bkimminich/juice-shop
```

Mở `http://localhost:3000/`.

| Mã ca | Yêu cầu HTTP | Tham số | Kỹ thuật dự kiến |
|---|---|---|---|
| TC-24 | `POST /rest/user/login`, header `Content-Type: application/json`, body `{"email":"...","password":"..."}` | `email` (hoặc `password`) trong body JSON | Error-based (auth-bypass qua login API) |
| TC-25 | `GET /rest/products/search?q=apple` | `q` | UNION-based |
