# WAVSEP

```bash
git clone https://github.com/luigiurbano/Reinforced-Wavsep
cd Reinforced-Wavsep && docker compose up -d
```

`docker-compose.yml` dựng 2 container: `wavsep` (image `nsunina/wavsep:v1.8.3`, port `18080:8080`) và `wavsepdb` (image `nsunina/wavsep-db:v1.8`, MySQL, chỉ bind `127.0.0.1:3306` — không cần truy cập trực tiếp).

App tại `http://localhost:18080/wavsep/`. Mục **SQL Injection → False Positives** (nhóm `SInjection-FalsePositives-GET`):

| Mã ca | Yêu cầu HTTP | Tham số |
|---|---|---|
| TC-33..TC-40 (Case01..08) | `GET /wavsep/active/SQL-Injection/SInjection-FalsePositives-GET/Case0X-...jsp?username=textvalue&password=textvalue2` | `username` (value literal `textvalue`), `password` (value literal `textvalue2`) |
| TC-41, TC-42 (Case09, 10) | `GET /wavsep/active/SQL-Injection/SInjection-FalsePositives-GET/Case{09,10}-...jsp?transactionDate=2010-02-02` | `transactionDate` |
