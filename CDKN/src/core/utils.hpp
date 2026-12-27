// Hàm tiện ích: chuỗi, tên miền, URL, chấm điểm tài liệu
#pragma once

#include "core/types.hpp"

class Utils {
public:
    static bool ends_with(const std::string& s, const std::string& suf) {
        return s.size() >= suf.size() && s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
    }

    // true nếu host là apex hoặc nằm dưới apex
    static bool in_scope(const std::string& host, const std::string& apex) {
        return host == apex || ends_with(host, "." + apex);
    }

    static std::vector<std::string> tokens(const std::string& s) {
        std::vector<std::string> out;
        std::string cur;
        for (unsigned char c : s) {
            if (std::isalnum(c)) cur += static_cast<char>(std::tolower(c));
            else if (!cur.empty()) { out.push_back(cur); cur.clear(); }
        }
        if (!cur.empty()) out.push_back(cur);
        return out;
    }

    // Nhãn dev/admin... chỉ xét phần bên trái apex, khớp nguyên từ
    static bool sensitive_host(const std::string& host, const std::string& apex) {
        if (host == apex || !in_scope(host, apex)) return false;
        static const std::vector<std::string> keys = {"dev", "staging", "stg", "uat", "test", "qa",
            "admin", "portal", "vpn", "jenkins", "gitlab", "kibana", "grafana"};
        for (auto w : tokens(host.substr(0, host.size() - apex.size()))) {
            while (!w.empty() && std::isdigit(static_cast<unsigned char>(w.back()))) w.pop_back();  // dev01 -> dev
            if (std::find(keys.begin(), keys.end(), w) != keys.end()) return true;
        }
        return false;
    }

    static bool is_document_name(const std::string& name) {
        static const std::regex ext(R"(\.(pdf|docx?|xlsx?|pptx?|csv|sql|env|bak|zip)$)", std::regex::icase);
        return std::regex_search(name, ext);
    }

    // Chuẩn hóa URL: bỏ scheme, cổng mặc định, query (có thể chứa token); giữ tên tệp nằm trong query
    static std::pair<std::string, std::string> normalize_document(const std::string& url) {
        std::string path = url.substr(0, url.find_first_of("?#"));
        auto scheme = path.find("://");
        if (scheme != std::string::npos) path = path.substr(scheme + 3);
        auto slash = path.find('/');
        std::string host = to_lower_trim(path.substr(0, slash));
        host = host.substr(0, host.find(':'));
        path = host + (slash == std::string::npos ? "" : path.substr(slash));
        std::string name = path.substr(path.find_last_of('/') + 1);
        auto q = url.find('?');
        if (!is_document_name(name) && q != std::string::npos) {
            std::stringstream ss(url.substr(q + 1));
            std::string part;
            while (std::getline(ss, part, '&')) {
                std::string value = part.substr(part.find('=') + 1);
                if (is_document_name(value)) {
                    name = value.substr(value.find_last_of('/') + 1);
                    path += "#" + name;
                    break;
                }
            }
        }
        return {path, name};
    }

    static int document_score(const std::string& filename) {
        std::string name = to_lower_trim(filename);
        for (const char* e : {".sql", ".env", ".bak"})
            if (ends_with(name, e)) return 55;
        std::string joined = "-";
        for (const auto& w : tokens(name)) joined += w + "-";
        for (const char* k : {"confidential", "internal", "noi-bo", "noibo", "password", "passwords",
                              "backup", "salary", "bang-luong", "config"})
            if (joined.find("-" + std::string(k) + "-") != std::string::npos) return 50;
        return ends_with(name, ".zip") ? 30 : 5;
    }

    // html_url của GitHub chứa mã commit; thay bằng HEAD để ID ổn định giữa các lần quét
    static std::string stable_code_url(const std::string& url) {
        static const std::regex sha(R"(/blob/[0-9a-f]{40}/)");
        return std::regex_replace(url, sha, "/blob/HEAD/");
    }

    // Số nguồn online bị lỗi trong lần chạy này
    static int& source_failures() {
        static int n = 0;
        return n;
    }

    static std::string now_iso() {
        auto now = std::chrono::system_clock::now();
        std::time_t t = std::chrono::system_clock::to_time_t(now);
        std::tm tm_buf{};
#ifdef _WIN32
        localtime_s(&tm_buf, &t);
#else
        localtime_r(&t, &tm_buf);
#endif
        std::ostringstream oss;
        oss << std::put_time(&tm_buf, "%Y-%m-%dT%H:%M:%S");
        return oss.str();
    }

    static std::string to_lower_trim(std::string s) {
        auto not_space = [](unsigned char c) { return !std::isspace(c); };
        s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
        s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        while (!s.empty() && s.back() == '.') {
            s.pop_back();
        }
        return s;
    }

    static bool is_valid_hostname(const std::string& host) {
        if (host.empty() || host.size() > 253 || host.find('*') != std::string::npos) {
            return false;
        }
        static const std::regex pattern(
            R"(^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{2,59})$)");
        return std::regex_match(host, pattern);
    }

    static bool is_valid_ip_literal(const std::string& ip) {
        static const std::regex ipv4(
            R"(^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$)");
        if (std::regex_match(ip, ipv4)) return true;
        return (ip.find(':') != std::string::npos && ip.size() >= 2 && ip.size() <= 45);
    }

    static std::string risk_level_from_score(int score) {
        if (score >= 75) return "CRITICAL";
        if (score >= 50) return "HIGH";
        if (score >= 25) return "MEDIUM";
        return "LOW";
    }
};
