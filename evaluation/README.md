# Số liệu thực nghiệm

5 cấu hình, cùng chạy trên **48 ca kiểm thử** (28 ca dương + 20 ca âm): 4 cấu hình của khung đề xuất (khác mô hình LLM và chế độ bộ nhớ) và 1 cấu hình đối chứng dùng sqlmap.

| Cấu hình | TP | FN | FP | TN | Recall | Specificity | Precision | F1 | Requests | Tokens |
|---|---|---|---|---|---|---|---|---|---|---|
| [`claude-opus-4.8/`](claude-opus-4.8/README.md) | 25 | 3 | 0 | 20 | 0.893 | 1.000 | 1.000 | 0.943 | 8.368 | 25.739.066 |
| [`deepseek-3.2/`](deepseek-3.2/README.md) | 22 | 6 | 0 | 20 | 0.786 | 1.000 | 1.000 | 0.880 | 10.848 | 12.560.798 |
| [`deepseek-3.2-memory/`](deepseek-3.2-memory/README.md) | 27 | 1 | 2 | 18 | 0.964 | 0.900 | 0.931 | 0.947 | 7.498 | 10.583.994 |
| [`qwen3-coder-next/`](qwen3-coder-next/README.md) | 24 | 4 | 0 | 20 | 0.857 | 1.000 | 1.000 | 0.923 | 7.960 | 46.532.154 |
| [`sqlmap/`](sqlmap/README.md) (đối chứng) | 22 | 6 | 0 | 20 | 0.786 | 1.000 | 1.000 | 0.880 | 47.101 | — |

## Cấu trúc file

4 thư mục `claude-opus-4.8/`, `deepseek-3.2/`, `deepseek-3.2-memory/`, `qwen3-coder-next/` (kết quả của khung đề xuất):
- `cases/<CASE_ID>.json`: transcript các lượt gửi yêu cầu được chọn cho từng ca.
- `case_usage.csv`: mỗi dòng ứng với một ca, gồm kết quả đã chuẩn hóa, (các) kỹ thuật phát hiện được, tổng mức sử dụng, và đường dẫn tương đối tới file transcript.

Thư mục `sqlmap/` (đối chứng):
- `out/<CASE_ID>.out`: transcript đầy đủ, verbose cho từng ca.
- `sqlmap_case_metrics.csv`: bảng số liệu theo từng ca. `verdict` là kết quả của sqlmap (`INJECTABLE`/`NOT_INJECTABLE`); `detected` và `confusion_class` là kết quả đã chuẩn hóa so với ground truth; `technique_codes` và `dbms` lấy từ khối kết quả cuối cùng của sqlmap, để trống khi không phát hiện được injection. `log_file` là đường dẫn tương đối so với thư mục đó.
- `sqlmap_metrics.txt`: phân tích nguyên nhân của từng ca âm tính giả.
- Cấu hình chạy: `--batch --flush-session --disable-coloring --level=3 --risk=2 -v 4`. Số lượng yêu cầu (`requests`) lấy bằng giá trị `HTTP request [#N]` lớn nhất tìm thấy trong log tương ứng; thời gian xử lý được tính từ timestamp bắt đầu đến kết thúc của log đó.

## Ghi chú về CSV (4 cấu hình khung đề xuất)

- `ground_truth`, `detected`, và `confusion_class` là kết quả đánh giá đã chuẩn hóa. Dùng `confusion_class` để dựng ma trận nhầm lẫn.
- `detected_technique` liệt kê (các) kỹ thuật mà oracle đã đạt `proven=true` trên lượt chạy được chọn của ca đó (ví dụ `BOOLEAN+UNION` khi có nhiều hơn một kỹ thuật được xác nhận độc lập trong cùng một lượt chạy). Để trống với các dòng `FN`/`TN`, vì không có gì được xác nhận.
- `requests` đếm số yêu cầu HTTP gửi tới mục tiêu, bằng đúng giá trị `count` trong JSON và số phần tử trong `attempts`. `tokens`, `aiCalls` (số lượt gọi LLM), và `elapsedSeconds` là tổng theo lượt chạy được chọn của từng ca; số token và số lượt gọi không được chia nhỏ theo từng lần gọi ở đây.
- `transcript_file` là đường dẫn tương đối so với thư mục chứa nó. Các `attempts` trong JSON gồm payload, status, độ dài phản hồi, verdict (kết luận), và `elapsedMs` của từng yêu cầu; response body và prompt/completion của LLM không được bao gồm. `elapsedSeconds` là thời gian toàn task, nên không phải là tổng các `elapsedMs` của từng lượt.

## Bảng tra mã ca

`case_id` theo định dạng `TC-01`..`TC-48`, dùng chung cho cả 5 cấu hình.

| Mã ca | Môi trường | Kịch bản |
|---|---|---|
| TC-01 | PortSwigger | Retrieval of hidden data in WHERE clause |
| TC-02 | PortSwigger | Login bypass |
| TC-03 | PortSwigger | Database version on Oracle |
| TC-04 | PortSwigger | Database version on MySQL and MSSQL |
| TC-05 | PortSwigger | Listing database contents on non-Oracle databases |
| TC-06 | PortSwigger | Listing database contents on Oracle |
| TC-07 | PortSwigger | Determining the number of columns |
| TC-08 | PortSwigger | Finding a column containing text |
| TC-09 | PortSwigger | Retrieving data from other tables |
| TC-10 | PortSwigger | Retrieving multiple values in a single column |
| TC-11 | PortSwigger | Blind SQL Injection with conditional responses |
| TC-12 | PortSwigger | Blind SQL Injection with conditional errors |
| TC-13 | PortSwigger | Visible error-based SQL Injection |
| TC-14 | PortSwigger | Blind SQL Injection with time delays |
| TC-15 | PortSwigger | Time delays and information retrieval |
| TC-16 | PortSwigger | OOB interaction |
| TC-17 | PortSwigger | OOB data exfiltration |
| TC-18 | PortSwigger | Filter bypass via XML encoding |
| TC-19 | PostgreSQL | Stacked query using pg_sleep |
| TC-20 | PostgreSQL | Reflected inline subquery |
| TC-21 | DVWA | Low Security SQL Injection |
| TC-22 | DVWA | Medium Security SQL Injection |
| TC-23 | DVWA | High Security SQL Injection |
| TC-24 | OWASP Juice Shop | Login |
| TC-25 | OWASP Juice Shop | Product search |
| TC-26 | SQLi-Labs | Less-9 Time-based Blind SQL Injection |
| TC-27 | OWASP Mutillidae II | Login bypass |
| TC-28 | bWAPP | Low Security SQL Injection |
| TC-29 | DVWA | Impossible Security SQL Injection |
| TC-30 | DVWA | Impossible Security Blind SQL Injection |
| TC-31 | bWAPP | High Security SQL Injection |
| TC-32 | OWASP Mutillidae II | Patched login |
| TC-33 | WAVSEP | False positive test 01 |
| TC-34 | WAVSEP | False positive test 02 |
| TC-35 | WAVSEP | False positive test 03 |
| TC-36 | WAVSEP | False positive test 04 |
| TC-37 | WAVSEP | False positive test 05 |
| TC-38 | WAVSEP | False positive test 06 |
| TC-39 | WAVSEP | False positive test 07 |
| TC-40 | WAVSEP | False positive test 08 |
| TC-41 | WAVSEP | False positive test 09 |
| TC-42 | WAVSEP | False positive test 10 |
| TC-43 | OWASP Benchmark | Parameterized query 01 |
| TC-44 | OWASP Benchmark | Parameterized query 02 |
| TC-45 | OWASP Benchmark | Parameterized query 03 |
| TC-46 | OWASP Benchmark | Parameterized query 04 |
| TC-47 | OWASP Benchmark | Parameterized query 05 |
| TC-48 | OWASP Benchmark | Parameterized query 06 |
