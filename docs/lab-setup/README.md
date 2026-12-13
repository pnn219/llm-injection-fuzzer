# Dựng môi trường kiểm thử

Danh sách 9 môi trường đã dùng để benchmark công cụ (xem bảng tra case ↔ môi trường trong `evaluation/`).

| # | Môi trường | Tài liệu |
|---|---|---|
| 1 | PortSwigger Web Security Academy | [portswigger.md](portswigger.md) |
| 2 | PostgreSQL (lab tự dựng — stacked/inline) | [postgresql-custom.md](postgresql-custom.md) |
| 3 | DVWA | [dvwa.md](dvwa.md) |
| 4 | OWASP Juice Shop | [juice-shop.md](juice-shop.md) |
| 5 | SQLi-Labs (Audi-1) | [sqli-labs.md](sqli-labs.md) |
| 6 | OWASP Mutillidae II | [mutillidae.md](mutillidae.md) |
| 7 | bWAPP | [bwapp.md](bwapp.md) |
| 8 | WAVSEP | [wavsep.md](wavsep.md) |
| 9 | OWASP Benchmark | [owasp-benchmark.md](owasp-benchmark.md) |

## Môi trường tham chiếu

> Version đã dùng khi chạy benchmark — xác nhận lại nếu cần tái lập đúng điều kiện.

| Thành phần | Version |
|---|---|
| Burp Suite / Montoya API | 2025.5 |
| JDK | 17 |
| sqlmap (so sánh) | 1.10.8#stable |
| Ubuntu | 24.04.2 LTS (Noble Numbat) |
| Kali Linux | Rolling, 2026.3 |
| Docker | 28.5.2+dfsg4 |
| Docker Compose | 2.40.3-3 |

## Yêu cầu chung

- Cần Docker + Docker Compose (xem lệnh dựng cụ thể trong từng file ở bảng trên).
- Chạy **từng lab một** (up → kiểm thử → down) thay vì bật đồng thời cả 9 — tránh xung đột cổng và tốn RAM (WAVSEP + OWASP Benchmark là ứng dụng Java, build/khởi động khá nặng, ~1–2GB RAM mỗi cái).
- Cổng mặc định dùng khi benchmark (đổi nếu trùng cổng đang dùng máy khác):

  | Lab | Cổng (đã dùng khi chạy benchmark thật) |
  |---|---|
  | PostgreSQL custom (stacked/inline) | 8090 |
  | SQLi-Labs | 8070 |
  | bWAPP | 8083 |
  | Mutillidae | 8088 |
  | DVWA | 8081 |
  | OWASP Juice Shop | 3000 |
  | WAVSEP | 18080 |
  | OWASP Benchmark | 8443 (map vào cổng HTTP 8080 bên trong container `tomcat:9-jdk11` — dùng `http://`, không phải `https://`) |
  | PortSwigger Web Security Academy | online, không tự dựng |

- Trỏ Burp Proxy (hoặc gửi trực tiếp yêu cầu qua Burp Repeater/extension) tới `http://localhost:<port>/...` của từng lab cục bộ; riêng PortSwigger dùng URL instance do Academy cấp, đổi mỗi lần mở lab mới.
- Không cần mạng Docker chung giữa các lab — mỗi lab độc lập, chỉ cần máy kiểm thử (chạy Burp) truy cập được tới cổng tương ứng.
