# SQLi-Labs (Audi-1)

```bash
docker run -d -p 8070:80 --name sqlilabs acgpiano/sqli-labs
```

Mở `http://localhost:8070/`, bấm **Setup/reset DB** một lần trước khi kiểm thử.

| Mã ca | Yêu cầu HTTP | Tham số | Kỹ thuật dự kiến |
|---|---|---|---|
| TC-26 | `GET /Less-9/?id=1` | `id` | Time-based (blind) |
