// danh_gia_lab.cpp - Sinh dữ liệu mô phỏng có đáp án, chạy ./easm rồi tính precision, recall, FPR
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <string>

#include <nlohmann/json.hpp>

using json = nlohmann::json;
using Set = std::set<std::string>;
namespace fs = std::filesystem;

int main() {
    const std::string apex = "lab.example";
    const std::string SHADOW = "Shadow IT", CNAME = "CNAME treo", DEV = "Lo moi truong dev/quan tri";
    json subs = json::array(), inventory = json::array(), records = json::array();
    std::map<std::string, Set> truth;
    std::mt19937 rng(2026);

    auto add = [&](const std::string& name, const std::string& type, const std::string& value, bool listed = true) {
        const std::string host = name + "." + apex;
        subs.push_back(host);
        records.push_back({{"fqdn", host}, {"type", type}, {"value", value}});
        if (listed) inventory.push_back(host);
        else truth[SHADOW].insert(host);
        return host;
    };
    auto ip = [&] { return "198.51.100." + std::to_string(rng() % 250 + 1); };
    auto num = [](int i) { return std::to_string(i); };

    for (int i = 0; i < 60; ++i) add("app" + num(i), "A", ip());                 // tài sản bình thường
    for (int i = 0; i < 15; ++i) add("crm" + num(i), "A", ip(), false);          // ngoài danh mục
    for (int i = 0; i < 10; ++i)                                                 // CNAME treo, dịch vụ có trong mẫu
        truth[CNAME].insert(add("promo" + num(i), "CNAME", "gone" + num(i) + ".herokuapp.com"));
    for (int i = 0; i < 3; ++i)                                                  // dịch vụ KHÔNG có trong mẫu (ca khó)
        truth[CNAME].insert(add("help" + num(i), "CNAME", "gone" + num(i) + ".helpdesk.example"));
    for (int i = 0; i < 4; ++i)                                                  // còn hoạt động, thiếu bản ghi A (ca bẫy)
        add("blog" + num(i), "CNAME", "alive" + num(i) + ".github.io");
    for (const char* label : {"dev", "staging", "test", "uat", "admin", "vpn", "jenkins01", "gitlab"})
        truth[DEV].insert(add(label, "A", ip()));
    for (const char* label : {"develop", "sandbox"})                             // ngoài bộ từ khóa (ca khó)
        truth[DEV].insert(add(label, "A", ip()));
    for (const char* label : {"devices", "contest"}) add(label, "A", ip());      // chứa dev/test (ca bẫy)

    try {
        if (!fs::exists("easm")) throw std::runtime_error("Chưa có ./easm, hãy chạy: make");
        const std::string exe = fs::absolute("easm").string();
        const fs::path tmp = fs::temp_directory_path() / ("easm_lab_" + std::to_string(std::random_device{}()));
        fs::create_directories(tmp);
        const json target = {{"organization", "Lab"}, {"apex_domain", apex}, {"inventory", inventory},
                             {"discovered_subdomains", subs}, {"dns_records", records}};
        json input;
        input["targets"] = json::array({target});
        std::ofstream(tmp / "lab.json") << input;
        const std::string cmd = "cd '" + tmp.string() + "' && '" + exe + "' --input lab.json > /dev/null";
        if (std::system(cmd.c_str()) != 0) throw std::runtime_error("Chạy easm bị lỗi");
        std::ifstream in(tmp / "easm_knowledge_graph.json");
        const json graph = json::parse(in);
        fs::remove_all(tmp);

        std::map<std::string, Set> found;
        for (const auto& n : graph.at("nodes")) {
            if (n.at("type") != "Subdomain") continue;
            const std::string label = n.at("label");
            if (n.at("extra_props").value("managed_in_inventory", "") == "false") found[SHADOW].insert(label);
            if (n.at("is_dangling_cname").get<bool>()) found[CNAME].insert(label);
            for (const auto& r : n.at("reasons"))
                if (r.get<std::string>().find("Non-production") != std::string::npos) found[DEV].insert(label);
        }

        std::printf("Tong so subdomain: %zu\n", subs.size());
        std::printf("bai_toan,thuc_te,phat_hien,dung,bao_nham,bo_sot,dung_khong_canh_bao,precision,recall,fpr\n");
        for (const auto& key : {SHADOW, CNAME, DEV}) {
            const Set& real = truth[key];
            const Set& got = found[key];
            size_t tp = 0;
            for (const auto& h : got) tp += real.count(h);
            const size_t fp = got.size() - tp, fn = real.size() - tp, tn = subs.size() - real.size() - fp;
            auto pct = [](size_t a, size_t b) { return b ? 100.0 * a / b : 0.0; };
            std::printf("%s,%zu,%zu,%zu,%zu,%zu,%zu,%.1f%%,%.1f%%,%.1f%%\n", key.c_str(), real.size(), got.size(),
                        tp, fp, fn, tn, pct(tp, got.size()), pct(tp, real.size()), pct(fp, fp + tn));
        }
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] " << ex.what() << "\n";
        return 1;
    }
    return 0;
}
