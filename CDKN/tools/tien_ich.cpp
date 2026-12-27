// tien_ich.cpp - Hai việc phụ cho scripts/kichban.sh
//   ./tien_ich gop <file_ra> <file_target>...     gộp nhiều file target thành một
//   ./tien_ich dong <thời điểm> <tên> <giây>      in một dòng cho ketqua/tong_hop.csv
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>

#include <nlohmann/json.hpp>

using json = nlohmann::json;

static std::string read_file(const std::string& path) {
    std::ifstream in(path);
    if (!in) throw std::runtime_error("Không mở được " + path);
    std::stringstream s;
    s << in.rdbuf();
    return s.str();
}

int main(int argc, char* argv[]) {
    try {
        const std::string cmd = argc > 1 ? argv[1] : "";
        if (cmd == "gop" && argc > 3) {
            json out;
            out["targets"] = json::array();
            for (int i = 3; i < argc; ++i) {
                const json input = json::parse(read_file(argv[i]));
                for (const auto& t : input.at("targets")) out["targets"].push_back(t);
            }
            std::ofstream file(argv[2]);
            if (!(file << out)) throw std::runtime_error(std::string("Không ghi được ") + argv[2]);
        } else if (cmd == "dong" && argc == 5) {
            const json graph = json::parse(read_file("easm_knowledge_graph.json"));
            std::map<std::string, int> count;
            int risky = 0;   // tài sản từ mức MEDIUM trở lên
            for (const auto& n : graph.at("nodes")) {
                const std::string type = n.at("type");
                ++count[type];
                if (n.at("risk_score").get<int>() >= 25 && type != "RiskFinding") ++risky;
            }
            const bool warn = read_file("ketqua/log.txt").find("[WARN]") != std::string::npos;
            std::cout << argv[2] << ',' << argv[3] << ',' << argv[4] << ',' << graph.at("nodes").size() << ','
                      << graph.at("edges").size() << ',' << count["Subdomain"] << ',' << count["IPAddress"] << ','
                      << count["Document"] << ',' << risky << ',' << (warn ? "co" : "khong") << '\n';
        } else {
            throw std::runtime_error("Cách dùng: ./tien_ich gop <ra> <vào>... | ./tien_ich dong <thời điểm> <tên> <giây>");
        }
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] " << ex.what() << "\n";
        return 1;
    }
    return 0;
}
