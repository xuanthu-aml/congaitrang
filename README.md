# EASM Knowledge Graph (`congaitrang`)

Kho lưu trữ mã nguồn và tài liệu cho đề tài **"Nghiên cứu và xây dựng hệ thống bản đồ hóa bề mặt tấn công tự động từ dữ liệu OSINT sử dụng Biểu đồ tri thức"**.

## Cấu trúc thư mục

- `CDKN/` — Mã nguồn hệ thống EASM Knowledge Graph viết bằng C++17 (`libcurl` + `nlohmann/json`).
- `Đề cương đồ án Trang_tham khảo.docx` — Đề cương chi tiết và định hướng xây dựng hệ thống.
- `Góp ý đề cương Trang.docx` — Góp ý của GVHD về Ontology, luật rủi ro đồ thị và thực nghiệm.
- `Báo cáo v.2.docx` — Bản dự thảo báo cáo chuyên đề.

---

## Những gì đã sửa và nâng cấp (so với bản `CDKN.zip` gốc)

### 1. Sửa lỗi build, tài liệu và script chạy
- **`CDKN/Makefile`**: Sửa lỗi biên dịch do bản gốc gom `danh_gia_lab`, `so_sanh`, `rut_gon` vào rule `tools/%.cpp` trong khi 3 file này nằm trong `scripts/`. Tách riêng rule `TOOLS` (`tools/*.cpp`) và `SCRIPTS` (`scripts/*.cpp`), đồng thời hỗ trợ `CPPFLAGS`/`LDFLAGS` để build linh hoạt trên nhiều môi trường.
- **`CDKN/README.md`**: Cập nhật đúng đường dẫn (`CDKN/` thay cho `demomap/`), sửa tên lệnh cũ (`chay_tung_bo.sh`, `danh_gia_lab.py`) sang đúng file hiện có (`scripts/kichban.sh`, `./danh_gia_lab`, `./do_truy_van`, `./rut_gon`) và bổ sung hướng dẫn nạp Neo4j (`cypher-shell`).
- **`CDKN/scripts/kichban.sh`**: Chỉ mở trình duyệt khi biến `VIEWER` hợp lệ và có cài sẵn; chỉ dừng chờ nhấn Enter khi chạy trên terminal tương tác (hỗ trợ chạy tự động/headless với `NO_PAUSE=1 VIEWER=""`).
- **`CDKN/src/main.cpp`**: Bổ sung cờ `--help` / `-h` in hướng dẫn sử dụng và cờ `--online-ports`.

### 2. Nâng cấp thu thập OSINT thụ động & Ontology
- **Tra cổng/dịch vụ và CVE thụ động (`--online-ports`)** trong `CDKN/src/collect/passive_harvester.hpp` và `CDKN/src/collect/leak_harvester.hpp`:
  - Tích hợp **Shodan InternetDB** (`https://internetdb.shodan.io/<ip>`), hoàn toàn thụ động, miễn phí và **không cần API key**.
  - Tự động ánh xạ các cổng phổ biến (SSH, RDP, MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch, HTTP/HTTPS, ...) thành node `PortService` và lưu danh sách CVE (nếu có) vào `banner_hint`.
- **Tự động phát hiện Wildcard DNS** trong `enrich_dns` (`--online-dns`):
  - Thử phân giải 2 nhãn ngẫu nhiên không tồn tại qua Google DoH để tự động điền `wildcard_ips`, giúp cơ chế lọc nhiễu Wildcard DNS hoạt động cả khi quét mục tiêu thực tế thay vì chỉ đọc từ file JSON.
- **Theo chuỗi CNAME nhiều bước** trong `enrich_dns`:
  - Ghi nhận thêm đích CNAME cuối cùng trong chuỗi phản hồi DNS để không bỏ sót trường hợp Subdomain Takeover qua CNAME dây chuyền.
- **Trích xuất chứng chỉ TLS từ `crt.sh`**:
  - Tận dụng luôn `issuer_name` và `not_after` từ kết quả JSON sẵn có của `crt.sh` (không tốn thêm HTTP request), giữ chứng chỉ mới nhất cho mỗi host để sinh node `Certificate` và cạnh `ISSUED_FOR`.
- **Kích hoạt quan hệ `DEPENDS_ON` và dọn code thừa** trong `CDKN/src/core/entity_resolver.hpp` và `CDKN/src/builder/ingest_assets.hpp`:
  - Xóa nhánh code chết trong `detect_dangling_cname`.
  - Tạo cạnh `DEPENDS_ON` (trước đây mới khai báo trong enum) khi CNAME trỏ tới host khác trong phạm vi hoặc tới nhà cung cấp cloud bên thứ 3 (VD: `shop.lab.example --[DEPENDS_ON]--> herokuapp.com [EXTERNAL_CLOUD]`).

### 3. Cải thiện xuất Neo4j Cypher & báo cáo HTML tương tác
- **Neo4j Cypher (`CDKN/src/graph/knowledge_graph.hpp`)**:
  - Xuất sẵn `CREATE INDEX ... IF NOT EXISTS` cho các nhãn thực thể chính (`Organization`, `ApexDomain`, `Subdomain`, `IPAddress`, `IPBlock_ASN`, `PortService`, `RiskFinding`).
  - Bảo toàn đầy đủ thuộc tính `source`, `reasons` và `extra_props` (có kiểm tra tên thuộc tính hợp lệ).
  - Đính kèm 4 câu truy vấn Cypher phân tích mẫu ở cuối file (Subdomain Takeover, Shadow IT, Shared Hosting vs. CDN/WAF, chuỗi phơi lộ dịch vụ → IP → Subdomain).
- **Báo cáo HTML tương tác (`CDKN/src/report/html_report.hpp`)**:
  - Thêm khối KPI tóm tắt nhanh (tổng Nodes/Edges, số Subdomain, tài sản HIGH/CRITICAL, Shadow IT / CNAME treo).
  - Tự động tắt `physics` sau khi đồ thị ổn định để tránh giật/tốn CPU, kèm nút **Physics: Bật/Tắt** trên thanh công cụ.
  - Nâng cấp mục **Snapshot Diff Summary** hiển thị chi tiết danh sách nút thêm mới, nút bị xóa và thay đổi điểm rủi ro, có thể bấm trực tiếp để focus tới nút trên đồ thị.

---

## Kết quả kiểm thử đã chạy

- **Biên dịch (`make clean && make`)**: biên dịch thành công cả 6 binary (`easm`, `do_truy_van`, `tien_ich`, `danh_gia_lab`, `so_sanh`, `rut_gon`) không có cảnh báo `-Wall`.
- **Kịch bản 1 (`NO_PAUSE=1 VIEWER="" bash scripts/kichban.sh 1`)**:
  - `sample`: 11 nodes, 10 edges.
  - `kichban_ruiro`: 30 nodes, 35 edges.
  - `kichban_T1`: 31 nodes, 38 edges (tạo đúng cạnh `DEPENDS_ON` tới `herokuapp.com`, Snapshot Diff phát hiện đúng nút thêm/xóa và đổi điểm rủi ro).
  - Rút gọn báo cáo (`./rut_gon`): 31 → 21 nodes, 38 → 24 edges.
- **Đánh giá độ chính xác trên bộ lab (`./danh_gia_lab`, 104 subdomains)**:
  - Shadow IT: Precision `100.0%`, Recall `100.0%`, FPR `0.0%`.
  - CNAME treo: Precision `71.4%`, Recall `76.9%`, FPR `4.4%`.
  - Lộ môi trường dev/quản trị: Precision `100.0%`, Recall `80.0%`, FPR `0.0%`.
- **Đo tốc độ truy vấn (`./do_truy_van`)**: truy vết 3 tầng từ node nhiều liên kết nhất trung bình `~4.6 µs`.
- **Kiểm thử online trên `vulnweb.com` (`--online-ct --online-dns --online-ports`)**: phân giải DNS/ASN thành công và Shodan InternetDB trả về dịch vụ mở thụ động kèm CVE (`80/tcp (http)` — `CVEs: CVE-2014-4078`).

---

## Hướng dẫn cài đặt và chạy nhanh (Ubuntu / Kali Linux)

```bash
sudo apt update
sudo apt install -y build-essential g++ libcurl4-openssl-dev nlohmann-json3-dev

cd CDKN
make clean && make
./easm --help

# Chạy 3 kịch bản thực nghiệm (kết quả lưu vào ketqua/ và ketqua/tong_hop.csv)
bash scripts/kichban.sh 1        # Kịch bản 1: Dữ liệu mẫu offline (sample, kichban_ruiro, kichban_T1 + Snapshot Diff)
bash scripts/kichban.sh 2        # Kịch bản 2: Acunetix (vulnweb.com online: CT, DNS, InternetDB, Wayback)
bash scripts/kichban.sh 3        # Kịch bản 3: Thực tế (pinterest, shopify, spotify + map gộp chung_3_cong_ty)
bash scripts/kichban.sh          # Chạy cả 3 kịch bản một lượt
# Mẹo: thêm NO_PAUSE=1 VIEWER="" để chạy tự động không mở trình duyệt/không dừng chờ Enter;
#      hoặc ONLINE="--online-dns --online-ports" nếu crt.sh/Wayback bị chậm.

# Chạy lẻ thu thập thụ động online (ví dụ trên vulnweb.com)
./easm --input data/target_vulnweb.json --online-ct --online-dns --online-ports

# Đánh giá lab, đo hiệu năng truy vấn và rút gọn map
./danh_gia_lab
./do_truy_van easm_knowledge_graph.json
./rut_gon ketqua/kichban_T1/easm_report.html
```

### Cấu hình 3 API key tùy chọn (`--online-emails`, `--online-leaks`, `--online-code`)

Hệ thống tự động nạp file `CDKN/.env` khi chạy (không ghi đè biến môi trường đã `export`). Các nguồn `--online-ct`, `--online-dns`, `--online-ports` và `--online-docs` hoạt động **không cần API key**. Nếu muốn dùng thêm 3 nguồn còn lại:

```bash
cd CDKN
cp .env.example .env
# Điền key cá nhân vào .env (không commit file .env lên Git)
```

- `HUNTER_API_KEY` (`--online-emails`, có gói free): https://hunter.io/api-keys
- `HIBP_API_KEY` (`--online-leaks`, trả phí + chỉ domain đã xác minh): https://haveibeenpwned.com/API/Key
- `GITHUB_TOKEN` (`--online-code`, miễn phí): https://github.com/settings/tokens

---

## Gợi ý nội dung đưa vào mục "Hướng phát triển" trong báo cáo

- Kết nối trực tiếp tới Neo4j/Memgraph theo thời gian thực và đóng gói triển khai bằng Docker Compose (hiện đã hỗ trợ xuất file `.cypher` kèm chỉ mục và truy vấn mẫu).
- Xây dựng RESTful API và giao diện Web Dashboard quản lý nhiều phiên quét (hiện sử dụng báo cáo HTML tương tác độc lập).
- Bổ sung giám sát thời gian thực qua Certstream, mở rộng thêm nguồn AlienVault OTX / Censys và áp dụng GNN / MITRE ATT&CK / EPSS để suy luận chuỗi tấn công.
