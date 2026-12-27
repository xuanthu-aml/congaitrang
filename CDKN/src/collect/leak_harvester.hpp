// Thu thập: Wayback, Hunter, HIBP, GitHub (chỉ lấy metadata)
#pragma once

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <set>
#include <thread>

#include <curl/curl.h>

#include "core/entity_resolver.hpp"

struct OnlineOptions {
    bool ct = false;
    bool docs = false;
    bool emails = false;
    bool leaks = false;
    bool code = false;
    bool dns = false;
    bool ports = false;
    bool show_emails = false;  // mặc định che email trong kết quả
};

class LeakHarvester {
private:
    static size_t write_cb(char* data, size_t size, size_t n, void* out) {
        static_cast<std::string*>(out)->append(data, size * n);
        return size * n;
    }

    static std::string env(const char* name) {
        const char* v = std::getenv(name);
        return v ? v : "";
    }

    static std::string url_encode(const std::string& s) {
        std::ostringstream o;
        o << std::uppercase << std::hex << std::setfill('0');
        for (unsigned char c : s) {
            if (std::isalnum(c) || c == '-' || c == '.' || c == '_') o << c;
            else o << '%' << std::setw(2) << static_cast<int>(c);
        }
        return o.str();
    }

    // Trả về chuỗi rỗng nếu lỗi; in cảnh báo để không nhầm "lỗi" với "không có rò rỉ"
    static std::string http_get(const std::string& source, const std::string& url,
                                const std::vector<std::string>& extra = {}, long timeout = 30L) {
        std::string body;
        CURL* curl = curl_easy_init();
        if (!curl) return body;
        curl_slist* headers = nullptr;
        for (const auto& h : extra) headers = curl_slist_append(headers, h.c_str());
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "EASM-KG-Passive-Research/1.0");
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &body);
        CURLcode rc = curl_easy_perform(curl);
        long status = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        // HIBP trả 404 khi không có tài khoản nào bị lộ: đó không phải lỗi
        if (rc == CURLE_OK && status == 404 && source == "HIBP") return "";
        if (rc != CURLE_OK || status != 200) {
            ++Utils::source_failures();
            std::cerr << "[WARN] " << source << ": HTTP " << status << " (" << curl_easy_strerror(rc) << ")\n";
            return "";
        }
        return body;
    }

public:
    // Tài liệu đã được Wayback Machine lưu trữ
    static std::vector<std::string> fetch_wayback_documents(const std::string& domain) {
        std::vector<std::string> out;
        std::string filter = "original:(?i).*\\.(pdf|docx?|xlsx?|pptx?|csv|sql|env|bak|zip)(\\?.*)?";
        const std::string url = "https://web.archive.org/cdx/search/cdx?url=" + url_encode(domain) +
            "&matchType=domain&output=json&fl=original&collapse=urlkey&limit=500&filter=" + url_encode(filter);
        // Wayback hay chậm hoặc lỗi tạm thời: chờ tối đa 120 giây, thử tối đa 3 lần
        std::string body;
        const int failures_before = Utils::source_failures();
        for (int attempt = 1; attempt <= 3 && body.empty(); ++attempt) {
            if (attempt > 1) std::this_thread::sleep_for(std::chrono::seconds(10));
            body = http_get("Wayback", url, {}, 120L);
        }
        // thử lại thành công thì không tính là nguồn bị lỗi
        if (!body.empty()) Utils::source_failures() = failures_before;
        if (body.empty()) return out;
        try {
            json rows = json::parse(body);
            if (rows.size() > 500) std::cerr << "[WARN] Wayback: chạm giới hạn 500, danh sách chưa đầy đủ\n";
            for (size_t i = 1; i < rows.size(); ++i) out.push_back(rows[i].at(0).get<std::string>());  // dòng 0 là header
        } catch (const std::exception& e) { std::cerr << "[WARN] Wayback: " << e.what() << "\n"; }
        return out;
    }

    // Email công khai, cần biến môi trường HUNTER_API_KEY
    static std::vector<std::string> fetch_hunter_emails(const std::string& domain) {
        std::vector<std::string> out;
        std::string key = env("HUNTER_API_KEY");
        if (key.empty()) { ++Utils::source_failures(); std::cerr << "[WARN] Thiếu HUNTER_API_KEY (export hoặc đặt trong .env)\n"; return out; }
        std::string body = http_get("Hunter",
            "https://api.hunter.io/v2/domain-search?domain=" + url_encode(domain) + "&limit=10",
            {"X-API-KEY: " + key});
        if (body.empty()) return out;
        try {
            json result = json::parse(body);
            for (const auto& e : result.at("data").at("emails"))
                out.push_back(e.at("value").get<std::string>());
        } catch (const std::exception& e) { std::cerr << "[WARN] Hunter: " << e.what() << "\n"; }
        return out;
    }

    // HIBP: chỉ trả kết quả cho domain bạn đã xác minh quyền sở hữu. Cần HIBP_API_KEY.
    // Kết quả: alias -> danh sách tên vụ rò rỉ
    static std::map<std::string, std::vector<std::string>> fetch_hibp_domain(const std::string& domain) {
        std::map<std::string, std::vector<std::string>> out;
        std::string key = env("HIBP_API_KEY");
        if (key.empty()) { ++Utils::source_failures(); std::cerr << "[WARN] Thiếu HIBP_API_KEY (export hoặc đặt trong .env)\n"; return out; }
        std::string body = http_get("HIBP",
            "https://haveibeenpwned.com/api/v3/breacheddomain/" + url_encode(domain),
            {"hibp-api-key: " + key});
        if (body.empty()) return out;
        try {
            json result = json::parse(body);
            for (auto& [alias, names] : result.items())
                out[alias + "@" + domain] = names.get<std::vector<std::string>>();
        } catch (const std::exception& e) { std::cerr << "[WARN] HIBP: " << e.what() << "\n"; }
        return out;
    }

    // GitHub code công khai nhắc tới domain cạnh từ khóa nhạy cảm. Cần GITHUB_TOKEN.
    // Chỉ lấy đường dẫn, không lấy nội dung. Kết quả cần xác minh thủ công.
    static std::vector<std::pair<std::string, std::string>> fetch_github_code(const std::string& domain) {
        std::vector<std::pair<std::string, std::string>> out;  // (url, keyword)
        std::string token = env("GITHUB_TOKEN");
        if (token.empty()) { ++Utils::source_failures(); std::cerr << "[WARN] Thiếu GITHUB_TOKEN (export hoặc đặt trong .env)\n"; return out; }
        for (const std::string kw : {"password", "api_key", "secret"}) {
            std::string body = http_get("GitHub",
                "https://api.github.com/search/code?per_page=20&q=" + url_encode("\"" + domain + "\" " + kw),
                {"Authorization: Bearer " + token, "Accept: application/vnd.github+json"});
            if (body.empty()) continue;
            try {
                json result = json::parse(body);
                for (const auto& it : result.at("items"))
                    out.emplace_back(it.at("html_url").get<std::string>(), kw);
            } catch (const std::exception& e) { std::cerr << "[WARN] GitHub: " << e.what() << "\n"; }
        }
        return out;
    }

    // Đọc dữ liệu offline từ một target trong file JSON
    static void load_from_json(const json& t, PassiveTargetInput& item) {
        auto list = [&t](const char* key) { return t.value(key, json::array()); };
        for (const auto& e : list("emails"))
            item.emails.push_back({e.value("address", ""), e.value("source", "osint_file")});
        for (const auto& d : list("documents"))
            item.documents.push_back({d.value("url", ""), d.value("source", "osint_file")});
        for (const auto& b : list("breaches"))
            item.breaches.push_back({b.value("email", ""), b.value("breach", ""), b.value("source", "osint_file")});
        for (const auto& c : list("code_exposures"))
            item.code_hits.push_back({c.value("url", ""), c.value("keyword", ""), c.value("source", "osint_file")});
    }

    static std::string mask_email(const std::string& email) {
        auto at = email.find('@');
        if (at == std::string::npos || at == 0) return "***";
        return email.substr(0, 1) + "***" + email.substr(at);
    }

    // FNV-1a: ID ổn định giữa các lần chạy để so sánh snapshot
    static std::string stable_hash(const std::string& s) {
        std::uint32_t h = 2166136261u;
        for (unsigned char c : s) { h ^= c; h *= 16777619u; }
        std::ostringstream o;
        o << std::hex << h;
        return o.str();
    }
};
