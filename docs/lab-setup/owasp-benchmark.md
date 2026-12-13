# OWASP Benchmark

Thực tế benchmark triển khai bằng cách build file WAR của BenchmarkJava rồi deploy lên container Tomcat thường, **không** dùng script `./runBenchmark.sh` mặc định của project:

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkJava
cd BenchmarkJava && mvn clean package   # tạo target/benchmark.war

docker run -d --name owasp-bm -p 8443:8080 tomcat:9-jdk11
docker cp target/benchmark.war owasp-bm:/usr/local/tomcat/webapps/benchmark.war
docker restart owasp-bm
```

⚠️ Container map port ngoài **8443 → cổng container 8080** (cổng HTTP mặc định của Tomcat, không phải cổng TLS `8443` nội bộ) — truy cập bằng `http://localhost:8443/benchmark/`, không phải `https://`.

6 ca đã dùng (lọc từ `expectedresults-1.2.csv`: `category=sqli` và `real_vulnerability=false` — truy vấn tham số hóa thật, không có lỗ hổng):

| Mã ca | BenchmarkTest ID | Yêu cầu HTTP |
|---|---|---|
| TC-43 | BenchmarkTest00430 | `GET` + `POST` tới `/benchmark/sqli-0X/BenchmarkTest00430` (`BenchmarkTest00430=foo`) |
| TC-44 | BenchmarkTest00432 | tương tự, path/test id `00432` |
| TC-45 | BenchmarkTest00436 | tương tự, path/test id `00436` |
| TC-46 | BenchmarkTest00437 | tương tự, path/test id `00437` |
| TC-47 | BenchmarkTest01301 | tương tự, path/test id `01301` |
| TC-48 | BenchmarkTest01303 | tương tự, path/test id `01303` |

Tham số gửi trùng tên với `BenchmarkTestNNNNN` (vd `BenchmarkTest00430=foo`).
