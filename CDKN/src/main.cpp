// main.cpp - Điều phối: trinh sát -> dựng bản đồ -> chấm rủi ro -> xuất kết quả
#include <filesystem>
#include <fstream>
#include <iostream>

#include <curl/curl.h>

#include "builder/graph_builder.hpp"
#include "collect/passive_harvester.hpp"
#include "report/html_report.hpp"
#include "snapshot/snapshot_manager.hpp"

int main(int argc, char* argv[]) {
    std::string input_json = "data/sample_osint_passive.json";
    std::string prev_snapshot = "snapshot_prev.json";
    std::string curr_snapshot = "snapshot_curr.json";
    OnlineOptions opt;
    bool explicit_prev = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--input" && i + 1 < argc) input_json = argv[++i];
        else if (arg == "--prev-snapshot" && i + 1 < argc) { prev_snapshot = argv[++i]; explicit_prev = true; }
        else if (arg == "--snapshot" && i + 1 < argc) curr_snapshot = argv[++i];
        else if (arg == "--online-ct") opt.ct = true;
        else if (arg == "--online-docs") opt.docs = true;
        else if (arg == "--online-emails") opt.emails = true;
        else if (arg == "--online-leaks") opt.leaks = true;
        else if (arg == "--online-code") opt.code = true;
        else if (arg == "--online-dns") opt.dns = true;
        else if (arg == "--online-ports") opt.ports = true;
        else if (arg == "--show-emails") opt.show_emails = true;
        else if (arg == "--help" || arg == "-h") {
            std::cout << "Cách dùng: ./easm [--input file.json] [--prev-snapshot file] [--snapshot file]\n"
                      << "  --online-ct     Thu thập subdomain & TLS cert từ crt.sh\n"
                      << "  --online-dns    Phân giải DNS (DoH), tự phát hiện wildcard DNS và tra ASN\n"
                      << "  --online-ports  Tra cổng/dịch vụ thụ động qua Shodan InternetDB (không cần API key)\n"
                      << "  --online-docs   Thu thập tài liệu công khai từ Wayback Machine\n"
                      << "  --online-emails Thu thập email qua Hunter (cần HUNTER_API_KEY)\n"
                      << "  --online-leaks  Tra rò rỉ qua HIBP (cần HIBP_API_KEY)\n"
                      << "  --online-code   Tìm mã công khai qua GitHub (cần GITHUB_TOKEN)\n"
                      << "  --show-emails   Hiển thị đầy đủ địa chỉ email thay vì che\n";
            return 0;
        }
        else {
            std::cerr << "[ERROR] Tham số sai hoặc thiếu giá trị: " << arg << "\n";
            return 1;
        }
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);
    try {
        auto targets = PassiveOsintHarvester::load_from_json_file(input_json);
        if (targets.empty()) throw std::runtime_error("Không có target hợp lệ trong " + input_json);
        EasmGraphEngine engine;
        engine.ingest_targets(targets, opt);
        engine.analyze_graph_risks();

        std::ofstream kg_json("easm_knowledge_graph.json");
        kg_json << engine.graph().to_json().dump(2);
        engine.graph().export_cypher("easm_knowledge_graph.cypher");

        // Không chỉ định --prev-snapshot: so với kết quả của lần chạy trước
        if (!explicit_prev && std::filesystem::exists(curr_snapshot)) {
            std::filesystem::copy_file(curr_snapshot, prev_snapshot,
                                       std::filesystem::copy_options::overwrite_existing);
        }
        SnapshotManager::save_snapshot(curr_snapshot, engine.graph());
        json diff = SnapshotManager::compute_diff(prev_snapshot, curr_snapshot);
        if (Utils::source_failures() > 0) {
            diff["note"] = "Một số nguồn online bị lỗi: kết quả chưa đầy đủ, thay đổi có thể không chính xác.";
            std::cerr << "[WARN] " << diff["note"].get<std::string>() << "\n";
        }
        std::ofstream diff_out("snapshot_diff.json");
        diff_out << diff.dump(2);

        InteractiveReportGenerator::generate_html("easm_report.html", engine.graph(), diff);

        std::cout << "[OK] Nodes: " << engine.graph().nodes.size()
                  << ", Edges: " << engine.graph().edges.size() << "\n"
                  << "[OK] Exported: easm_knowledge_graph.json, easm_knowledge_graph.cypher, "
                  << curr_snapshot << ", snapshot_diff.json, easm_report.html\n";
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] " << ex.what() << "\n";
        curl_global_cleanup();
        return 1;
    }

    curl_global_cleanup();
    return 0;
}
