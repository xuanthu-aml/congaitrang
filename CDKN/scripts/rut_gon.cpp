// rut_gon.cpp - Tạo bản map nhẹ hơn. Dùng: ./rut_gon bao_cao.html  ->  bao_cao_gon.html
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>

#include <nlohmann/json.hpp>

using json = nlohmann::json;

// Tìm đoạn JSON của dòng "const <name> = ...;"
static std::pair<size_t, size_t> locate(const std::string& html, const std::string& name) {
    const std::string key = "\nconst " + name + " = ";
    const size_t at = html.find(key);
    if (at == std::string::npos) throw std::runtime_error("File này không phải báo cáo EASM");
    const size_t start = at + key.size(), end = html.rfind(';', html.find('\n', start));
    return {start, end - start};
}

static void write(std::string& html, const std::string& name, const json& value) {
    std::string text;
    for (char c : value.dump()) {
        if (c == '<') text += "\\u003c";
        else text += c;
    }
    const auto [pos, len] = locate(html, name);
    html.replace(pos, len, text);
}

static void replace_once(std::string& html, const std::string& from, const std::string& to) {
    const size_t at = html.find(from);
    if (at != std::string::npos) html.replace(at, from.size(), to);
}

int main(int argc, char* argv[]) {
    try {
        if (argc != 2) throw std::runtime_error("Cách dùng: ./rut_gon bao_cao.html");
        std::ifstream in(argv[1]);
        if (!in) throw std::runtime_error(std::string("Không mở được ") + argv[1]);
        std::stringstream buffer;
        buffer << in.rdbuf();
        std::string html = buffer.str();

        auto read = [&](const char* name) {
            const auto [pos, len] = locate(html, name);
            return json::parse(html.substr(pos, len));
        };
        const json nodes = read("rawNodes"), edges = read("rawEdges");
        const std::set<std::string> hidden = {"DNSRecord", "CloudOrCDNProvider", "Document", "Certificate"};
        json kept = json::array(), links = json::array();
        std::set<std::string> ids;
        for (const auto& n : nodes)
            if (!hidden.count(n.at("group"))) { kept.push_back(n); ids.insert(n.at("id").get<std::string>()); }
        for (auto e : edges)
            if (ids.count(e.at("from")) && ids.count(e.at("to"))) { e["label"] = ""; links.push_back(e); }

        write(html, "rawNodes", kept);
        write(html, "rawEdges", links);
        // dàn node nhanh và không vẽ lại liên tục
        replace_once(html, "stabilization: { iterations: 120 },", "stabilization: { iterations: 60 },");
        replace_once(html, "function applyFilters()",
                     "network.once('stabilizationIterationsDone', () => network.setOptions({ physics: false }));\nfunction applyFilters()");
        replace_once(html, "physics: {", "layout: { improvedLayout: false },\n  physics: {");

        std::filesystem::path out(argv[1]);
        out.replace_filename(out.stem().string() + "_gon.html");
        std::ofstream(out) << html;
        std::cout << "Node: " << nodes.size() << " -> " << kept.size() << ", cạnh: " << edges.size()
                  << " -> " << links.size() << ". Đã tạo " << out.string() << "\n";
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] " << ex.what() << "\n";
        return 1;
    }
    return 0;
}
