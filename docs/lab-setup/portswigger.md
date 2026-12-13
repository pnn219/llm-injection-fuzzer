# PortSwigger Web Security Academy

Lab **online**, không tự dựng được — cần tài khoản PortSwigger (free), truy cập https://portswigger.net/web-security/sql-injection (danh mục chủ đề SQL injection, có cả nhóm UNION attacks, Blind, Examining the database). Mỗi lần "Access the lab" sinh một instance **ephemeral** (domain `*.web-security-academy.net` đổi mỗi lần cấp lại instance) — domain cụ thể không tái dùng được, chỉ dùng để minh chứng cấu trúc request; vị trí chèn (tham số) thì cố định theo thiết kế lab. Tìm đúng lab theo **tên kịch bản** ở bảng dưới trong danh mục.

## 18 lab (TC-01..18)

| Mã ca | Kịch bản | Kỹ thuật dự kiến |
|---|---|---|
| TC-01 | Retrieval of hidden data in WHERE clause | Boolean-based |
| TC-02 | Login bypass | Auth-bypass |
| TC-03 | Database version on Oracle | UNION-based |
| TC-04 | Database version on MySQL and MSSQL | UNION-based |
| TC-05 | Listing database contents on non-Oracle databases | UNION-based |
| TC-06 | Listing database contents on Oracle | UNION-based |
| TC-07 | Determining the number of columns | UNION-based |
| TC-08 | Finding a column containing text | UNION-based |
| TC-09 | Retrieving data from other tables | UNION-based |
| TC-10 | Retrieving multiple values in a single column | UNION-based |
| TC-11 | Blind SQL Injection with conditional responses | Boolean-based |
| TC-12 | Blind SQL Injection with conditional errors | Boolean-based |
| TC-13 | Visible error-based SQL Injection | Error-based |
| TC-14 | Blind SQL Injection with time delays | Time-based |
| TC-15 | Time delays and information retrieval | Time-based |
| TC-16 | OOB interaction | OOB |
| TC-17 | OOB data exfiltration | OOB |
| TC-18 | Filter bypass via XML encoding | UNION-based hoặc Error-based |

## Request/tham số thật từng ca

`<lab-instance-host>` = domain ephemeral của instance bạn vừa mở (khác mỗi lần "Access the lab").

| Mã ca | Method + Path | Tham số chèn (vị trí) | Request/cookie |
|---|---|---|---|
| TC-01 | `GET /filter?category=Gifts` | `category` (query string) | không cần cookie |
| TC-02 | `POST /login` | `username` (POST body) | `Cookie: session=...`; body `csrf=...&username=admin&password=x` |
| TC-03..TC-10 | `GET /filter?category=Gifts` | `category` (query string) | không cần cookie |
| TC-11..TC-17 | `GET /` | `TrackingId` (**HTTP Cookie header**, không phải query string/body) | `Cookie: TrackingId=...; session=...` |
| TC-18 | `POST /product/stock` | `productId` (**trong node XML của body**, không phải query/form thường) | `Cookie: session=...`; body `<?xml version="1.0" encoding="UTF-8"?><stockCheck><productId>1</productId><storeId>1</storeId></stockCheck>` |
