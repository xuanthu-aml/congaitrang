# EASM Knowledge Graph

Chạy mọi lệnh ở thư mục gốc `CDKN/`:

```bash
make
./easm --help

# Chạy 3 kịch bản thực nghiệm (từ thư mục CDKN/)
bash scripts/kichban.sh 1        # Kịch bản 1: Dữ liệu mẫu offline (sample, kichban_ruiro, kichban_T1 + Snapshot Diff)
bash scripts/kichban.sh 2        # Kịch bản 2: Acunetix (vulnweb.com online: CT, DNS, InternetDB, Wayback)
bash scripts/kichban.sh 3        # Kịch bản 3: Dữ liệu thực tế (pinterest, shopify, spotify + map gộp 3 công ty)
bash scripts/kichban.sh          # Chạy liên tiếp cả 3 kịch bản (thêm NO_PAUSE=1 VIEWER="" nếu chạy tự động)

# Chạy lẻ, đánh giá lab, đo truy vấn và rút gọn map
./easm --input data/kichban_ruiro.json
./easm --input data/target_vulnweb.json --online-ct --online-dns --online-ports
./danh_gia_lab
./do_truy_van easm_knowledge_graph.json
./rut_gon easm_report.html
```

Nạp đồ thị vào Neo4j (nếu cài Neo4j):

```bash
cypher-shell < easm_knowledge_graph.cypher
```

### Cấu hình API key (tùy chọn)

Các cờ `--online-ct`, `--online-dns`, `--online-ports` (Shodan InternetDB) và `--online-docs` chạy **miễn phí, không cần API key**. Riêng 3 nguồn sau cần điền key cá nhân (sao chép `.env.example` thành `.env`, hoặc `export` biến môi trường):

```bash
cp .env.example .env
# Điền HUNTER_API_KEY / HIBP_API_KEY / GITHUB_TOKEN vào .env (file .env đã được gitignore)
```

| Cờ dòng lệnh | Biến môi trường | Nơi lấy key |
|---|---|---|
| `--online-emails` | `HUNTER_API_KEY` | https://hunter.io/api-keys (có gói miễn phí) |
| `--online-leaks` | `HIBP_API_KEY` | https://haveibeenpwned.com/API/Key (trả phí, chỉ domain đã xác minh) |
| `--online-code` | `GITHUB_TOKEN` | https://github.com/settings/tokens (miễn phí, quyền đọc public) |

| Thư mục | Module |
|---|---|
| `src/core` | Kiểu dữ liệu (ontology), tiện ích, chuẩn hóa thực thể |
| `src/collect` | Thu thập OSINT thụ động (crt.sh, DoH DNS, Cymru ASN, Shodan InternetDB, Wayback, Hunter, HIBP, GitHub) |
| `src/builder` | Dựng đồ thị tri thức và quan hệ phụ thuộc |
| `src/graph` | Cấu trúc đồ thị, xuất JSON và Cypher (kèm index + truy vấn mẫu) |
| `src/risk` | Phân tích và lan truyền rủi ro đa tầng |
| `src/snapshot` | Lưu snapshot và so sánh thay đổi (Snapshot Diffing) |
| `src/report` | Báo cáo HTML tương tác (`vis-network`) |
| `tools` | Đo thời gian truy vấn (`do_truy_van`), tiện ích gộp/CSV (`tien_ich`) |
| `scripts` | Kịch bản thực nghiệm (`kichban.sh`), đánh giá lab (`danh_gia_lab`), đối chiếu (`so_sanh`), rút gọn map (`rut_gon`) |
| `data` | File dữ liệu đầu vào |
