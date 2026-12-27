// so_sanh.cpp - Độ bao phủ so với công cụ khác. Đọc thamchieu/<tên>.txt và ketqua/<tên>/
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>

#include <nlohmann/json.hpp>

using json = nlohmann::json;
namespace fs = std::filesystem;

int main() {
    try {
        if (!fs::is_directory("thamchieu")) throw std::runtime_error("Chưa có thư mục thamchieu/");
        std::set<fs::path> files;
        for (const auto& f : fs::directory_iterator("thamchieu"))
            if (f.path().extension() == ".txt") files.insert(f.path());

        std::printf("muc_tieu,he_thong,tham_chieu,trung,bao_phu_so_voi_tham_chieu,chi_he_thong_co\n");
        for (const auto& file : files) {
            const std::string name = file.stem().string();
            std::ifstream graph_file("ketqua/" + name + "/easm_knowledge_graph.json");
            std::ifstream target_file("data/target_" + name + ".json");
            if (!graph_file || !target_file) continue;
            const std::string apex = json::parse(target_file).at("targets").at(0).at("apex_domain");
            std::set<std::string> ours, ref;
            const json graph = json::parse(graph_file);
            for (const auto& n : graph.at("nodes"))
                if (n.at("type") == "Subdomain") ours.insert(n.at("label").get<std::string>());

            std::ifstream in(file);
            std::string line;
            const std::string suffix = "." + apex;
            while (in >> line) {
                for (auto& c : line) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                while (!line.empty() && line.back() == '.') line.pop_back();
                if (line.size() > suffix.size() && line.find('*') == std::string::npos &&
                    line.compare(line.size() - suffix.size(), suffix.size(), suffix) == 0)
                    ref.insert(line);
            }
            size_t both = 0;
            for (const auto& h : ref) both += ours.count(h);
            char ratio[16] = "n/a";
            if (!ref.empty()) std::snprintf(ratio, sizeof ratio, "%.1f%%", 100.0 * both / ref.size());
            std::printf("%s,%zu,%zu,%zu,%s,%zu\n", name.c_str(), ours.size(), ref.size(), both, ratio, ours.size() - both);
        }
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] " << ex.what() << "\n";
        return 1;
    }
    return 0;
}
