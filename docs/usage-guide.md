# Hướng dẫn sử dụng

Luồng dùng thực tế: cấu hình LLM provider + giới hạn tài nguyên tại tab Settings (một lần) → tạo task (hộp thoại New Task: chọn tham số + prompt + gợi ý DBMS + bộ lọc kỹ thuật + chế độ chạy + ngân sách + yêu cầu đăng nhập nếu cần) → theo dõi tab Task progress (dòng thời gian theo từng pha xử lý) và Findings (kết luận do oracle xác nhận, tách biệt với nhận định của LLM) → Pause task/Resume/Finish/Re-run khi cần → xuất báo cáo (HTML, JSON, CSV).

## 1. Cấu hình LLM provider

Thực hiện tại tab **Settings**, trước khi tạo tác vụ đầu tiên:

- **Nhà cung cấp & mô hình LLM**: chọn Anthropic API, Gemini API, hoặc một dịch vụ tương thích API OpenAI; nhập thông tin kết nối (endpoint/API key tương ứng).
- **Giới hạn tài nguyên & an toàn**:

  | Tham số | Giá trị mặc định |
  |---|---|
  | Số yêu cầu HTTP | Tối đa 1.000 / lần quét |
  | Tổng lượng token | Tối đa 2.000.000 |
  | Thời gian kiểm thử | Tối đa 40 phút |
  | Số vòng lặp tác vụ | Tối đa 50 vòng |
  | Số bước không tiến triển | Dừng sau 20 bước không ghi nhận tiến triển |
  | Số bước thích nghi tại ADAPT | Tối đa 10 bước / kỹ thuật |
  | Số vòng xác nhận tại CONFIRM | Tối đa 5 vòng |
  | Số luồng song song tại PROBE | Tối đa 8 luồng |
  | Token đầu ra mỗi lần gọi LLM | Tối đa 8.192 token |
  | Tốc độ gửi yêu cầu HTTP | Mặc định không giới hạn |

  Các giới hạn này do bộ điều phối quản lý độc lập với LLM: khi hết ngân sách, tác vụ dừng các phép thử tương ứng dù LLM muốn tiếp tục.

- **Bộ nhớ** (nhóm "Memory"), hai công tắc độc lập:
  - **Enable memory READ**: bật để tác vụ truy hồi kinh nghiệm đã tích lũy từ các lần quét trước (quét "warm"); tắt thì quét "cold", không dùng lại kinh nghiệm cũ.
  - **Enable memory WRITE**: bật để ghi lại kinh nghiệm (finding + kỹ thuật + ngữ cảnh) sau mỗi tác vụ, phục vụ các lần quét sau — nên bật kể cả khi READ đang tắt, để tích lũy dần dữ liệu.

Các thiết lập được giữ cố định trong suốt một phiên kiểm thử; đổi mô hình LLM hoặc bật/tắt memory coi như chuyển sang một cấu hình thực nghiệm khác.

## 2. Tạo task quét

- Chuột phải một yêu cầu HTTP trong Burp (Proxy/Repeater/...) → **Scan with LLM Injection Fuzzer**, hoặc bấm **New task** trên tab Tasks của tiện ích.
- Hộp thoại khởi tạo tác vụ xác định trước:
  - **Tham số** cần kiểm thử (param trên query string/body/cookie/header).
  - **Prompt** mô tả ngữ cảnh và mục tiêu kiểm thử cho LLM.
  - **Gợi ý DBMS** (tùy chọn) — nếu biết trước hệ quản trị CSDL, giúp thu hẹp phạm vi payload.
  - **Bộ lọc kỹ thuật** — chọn một/vài kỹ thuật cụ thể, hoặc để mặc định dùng cả 8 kỹ thuật (tự động nhận diện DBMS và kỹ thuật phù hợp).
  - **Chế độ thực thi**:
    - **Autonomous**: các pha chạy liên tục theo quy trình đã thiết lập, không cần can thiệp.
    - **Interactive**: được xem, chỉnh sửa hoặc từ chối payload trước khi gửi ở pha ADAPT và CONFIRM (không thay đổi tiêu chí xác nhận của bộ kiểm chứng).
  - **Phiên đăng nhập** (nếu mục tiêu cần xác thực) — chọn **"Use request cookies (no re-login)"** (mặc định, dùng nguyên cookie của request gốc) hoặc **"Auto re-login when session drops"** rồi chọn request đăng nhập từ lịch sử Proxy (có thể set trước bằng cách chuột phải request đăng nhập → **Set as login request (LLM Injection Fuzzer)**, request đó sẽ tự lên đầu danh sách chọn).
  - **Ngân sách** riêng cho tác vụ (có thể khác giá trị mặc định ở Settings).
- Bấm **Start task** để bắt đầu.

## 3. Đọc kết quả

- **Task progress**: timeline theo từng pha xử lý — hiển thị hoạt động của LLM, yêu cầu HTTP đã gửi/nhận và kết quả bộ kiểm chứng theo thời gian thực. Có thể **Pause task** (và **Resume** để chạy tiếp), **Finish** (dừng sớm, giữ lại kết quả đã xác nhận), hoặc **Re-run** (chuột phải request gốc → Scan with LLM Injection Fuzzer để chạy lại).
- **Findings**: danh sách lỗ hổng đã được bộ kiểm chứng xác nhận bằng bằng chứng thu thập từ ứng dụng mục tiêu — cột Verdict/Oracle tách biệt với nhận định của LLM, tránh nhầm "LLM cho rằng có" với "đã chứng minh có bằng chứng". **View detail** để xem kỹ thuật, DBMS, vị trí chèn, payload và bằng chứng cụ thể (baseline, phản hồi kích hoạt, phản hồi tái hiện, phản hồi đối chứng).
- Khi tác vụ kết thúc, phần tổng hợp hiển thị: số lượng phát hiện, số yêu cầu HTTP, lượng token tiêu thụ, thời gian thực thi và nguyên nhân kết thúc tác vụ (hết ngân sách, hoàn tất pha REPORT, dừng bởi người dùng...).

## 4. Export báo cáo

- Xuất báo cáo ở 3 định dạng: **HTML** (xem nhanh, bảng phát hiện sắp theo mức độ nghiêm trọng Critical → High → Medium → Low → Info), **JSON** và **CSV** (phục vụ đối chiếu/phân tích thêm).
- 3 phạm vi export: **Export report** (1 tác vụ, mọi finding + kết luận), **Export finding** (chỉ 1 finding cụ thể), **Export all** (gộp toàn bộ tác vụ, ở tab Tasks) hoặc **Export memory** (toàn bộ bộ nhớ đã tích lũy, ở tab Memory).
