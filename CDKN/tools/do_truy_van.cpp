// do_truy_van.cpp - Đo thời gian truy vấn trên đồ thị đã xuất (easm_knowledge_graph.json)
// Build: g++ -std=c++17 -O2 do_truy_van.cpp -o do_truy_van
// Chạy:  ./do_truy_van [file_do_thi.json]
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <nlohmann/json.hpp>

using json = nlohmann::json;
using Clock = std::chrono::steady_clock;

struct Node { std::string id, label, type, level; };

static std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// Chạy truy vấn 10 lô x 200 lần, in thời gian trung bình và lô chậm nhất (micro giây)
template <class F>
static void measure(const char* name, F query) {
    volatile size_t result = 0;   // không cho trình biên dịch bỏ qua truy vấn
    double total = 0, worst = 0;
    for (int batch = 0; batch < 10; ++batch) {
        const auto start = Clock::now();
        for (int i = 0; i < 200; ++i) result = query();
        const double avg = std::chrono::duration<double, std::micro>(Clock::now() - start).count() / 200;
        total += avg;
        worst = std::max(worst, avg);
    }
    std::printf("%-4zu %12.3f %12.3f   %s\n", static_cast<size_t>(result), total / 10, worst, name);
}

int main(int argc, char* argv[]) {
    const std::string path = argc > 1 ? argv[1] : "easm_knowledge_graph.json";
    try {
        std::ifstream in(path);
        if (!in) throw std::runtime_error("Không mở được " + path);

        auto start = Clock::now();
        const json root = json::parse(in);
        std::vector<Node> nodes;
        std::unordered_map<std::string, size_t> index;
        for (const auto& n : root.at("nodes")) {
            index[n.at("id")] = nodes.size();
            nodes.push_back({n.at("id"), lower(n.at("label")), n.at("type"), n.at("risk_level")});
        }
        std::vector<std::vector<size_t>> adj(nodes.size());
        std::vector<std::pair<size_t, size_t>> edges;
        for (const auto& e : root.at("edges")) {
            const auto from = index.find(e.at("from")), to = index.find(e.at("to"));
            if (from == index.end() || to == index.end()) continue;
            adj[from->second].push_back(to->second);
            adj[to->second].push_back(from->second);
            edges.emplace_back(from->second, to->second);
        }
        if (nodes.empty()) throw std::runtime_error("Đồ thị rỗng");
        const double load_ms = std::chrono::duration<double, std::milli>(Clock::now() - start).count();

        size_t hub = 0;
        for (size_t i = 1; i < nodes.size(); ++i)
            if (adj[i].size() > adj[hub].size()) hub = i;

        std::printf("Đồ thị: %zu node, %zu cạnh. Thời gian nạp: %.2f ms\n", nodes.size(), edges.size(), load_ms);
        std::printf("Node nhiều liên kết nhất: %s\n\n", nodes[hub].label.c_str());
        std::printf("KQ   TB (us)      Chậm nhất    Truy vấn\n");

        const std::string key = nodes[hub].label;
        measure("Tìm thực thể theo tên", [&] {
            size_t count = 0;
            for (const auto& n : nodes) count += n.label.find(key) != std::string::npos;
            return count;
        });
        measure("Lọc tài sản rủi ro HIGH/CRITICAL", [&] {
            std::vector<size_t> out;
            for (size_t i = 0; i < nodes.size(); ++i)
                if (nodes[i].level == "HIGH" || nodes[i].level == "CRITICAL") out.push_back(i);
            return out.size();
        });
        measure("Liên kết trực tiếp của node lớn nhất", [&] {
            const std::vector<size_t> out = adj[hub];
            return out.size();
        });
        measure("Truy vết 3 tầng từ node lớn nhất", [&] {
            std::unordered_set<size_t> seen{hub};
            std::vector<size_t> layer{hub};
            for (int depth = 0; depth < 3 && !layer.empty(); ++depth) {
                std::vector<size_t> next;
                for (size_t u : layer)
                    for (size_t v : adj[u])
                        if (seen.insert(v).second) next.push_back(v);
                layer.swap(next);
            }
            return seen.size();
        });
        measure("Tìm IP được nhiều node trỏ tới", [&] {
            std::unordered_map<size_t, int> count;
            for (const auto& e : edges)
                if (nodes[e.second].type == "IPAddress") ++count[e.second];
            size_t shared = 0;
            for (const auto& c : count) shared += c.second > 1;
            return shared;
        });
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] " << ex.what() << "\n";
        return 1;
    }
    return 0;
}
