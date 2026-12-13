# LLM Injection Fuzzer

**Burp Suite extension dò lỗ hổng SQL Injection: LLM sinh payload thích nghi, bộ kiểm chứng xác nhận độc lập.**

LLM đọc phản hồi của mục tiêu và tự điều chỉnh payload qua từng lượt thử. Kết luận có lỗ hổng hay không luôn do oracle quyết định dựa trên bằng chứng thu được, không dựa trên nhận định của LLM. Có cơ chế giới hạn tài nguyên, kiểm soát an toàn, và bộ nhớ học kinh nghiệm xuyên các lần quét.

## Kỹ thuật SQLi hỗ trợ

| Kỹ thuật | Cách xác nhận |
|---|---|
| Boolean-based blind | So sánh cặp phản hồi đúng/sai |
| Error-based | Nhận diện thông báo lỗi đặc trưng của DBMS |
| Time-based blind | Đo độ trễ phản hồi |
| UNION-based | Ghép thêm câu lệnh SELECT, đọc dữ liệu trả về |
| Stacked query | Thực thi câu lệnh thứ hai sau dấu `;` |
| Inline query | Subquery phản xạ giá trị ra output |
| Out-of-Band | Tương tác qua Burp Collaborator |
| Auth-bypass | Vượt qua xác thực đăng nhập |

## Yêu cầu

| Thành phần | Phiên bản |
|---|---|
| JDK | 17 |
| Burp Suite | Montoya API 2025.5 |
| LLM | API key của Anthropic, Gemini, hoặc dịch vụ tương thích OpenAI API |

## Cài đặt

1. Tải `release/llm-injection-fuzzer-1.0.0-all.jar` (đã đóng gói sẵn thư viện phụ thuộc, không cần biên dịch lại).
2. Mở Burp Suite, vào tab Extensions, Installed, bấm Add.
3. Extension type chọn Java, trỏ tới file JAR vừa tải, bấm Next.
4. Nạp thành công thì tab LLM Injection Fuzzer xuất hiện, gồm 3 tab con: Tasks, Memory, Settings.

Muốn tự build từ mã nguồn: `./gradlew shadowJar`, file JAR nằm ở `build/libs/`.

## Sử dụng

Cấu hình LLM provider ở tab Settings, chuột phải một request rồi chọn Scan with LLM Injection Fuzzer để tạo task, theo dõi tiến trình ở Task progress, đọc kết quả ở Findings.

Hướng dẫn đầy đủ từng bước, giải thích các tùy chọn và giới hạn tài nguyên mặc định: [`docs/usage-guide.md`](docs/usage-guide.md).

## Cấu trúc repo

| Thư mục | Nội dung |
|---|---|
| `src/` | Mã nguồn Java |
| `release/` | File JAR build sẵn |
| `docs/` | Hướng dẫn sử dụng, hướng dẫn dựng môi trường kiểm thử |
| `evaluation/` | Số liệu thực nghiệm: 48 ca kiểm thử, 5 cấu hình |

## Môi trường kiểm thử

9 môi trường đã dùng để benchmark, kèm cách dựng và request thật từng ca: [`docs/lab-setup/`](docs/lab-setup/README.md).

## Số liệu thực nghiệm

Kết quả benchmark đầy đủ, theo từng cấu hình LLM và sqlmap đối chứng: [`evaluation/`](evaluation/README.md).
