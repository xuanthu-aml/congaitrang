// Thu thập: crt.sh, DNS, ASN và đọc file JSON đầu vào
#pragma once

#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>

#include <curl/curl.h>

#include "core/entity_resolver.hpp"
#include "collect/leak_harvester.hpp"

class PassiveOsintHarvester {
private:
    static size_t write_cb(void* contents, size_t size, size_t nmemb, std::string* out) {
        size_t total = size * nmemb;
        out->append(static_cast<char*>(contents), total);
        return total;
    }

    static std::string passive_http_get(const std::string& url, const char* source = "crt.sh",
                                        bool allow_404 = false) {
        std::string resp;
        CURL* curl = curl_easy_init();
        if (!curl) return resp;
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 60L);  // crt.sh thường phản hồi chậm
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "EASM-KG-Passive-Research/1.0");
        struct curl_slist* headers = nullptr;
        headers = curl_slist_append(headers, "Accept: application/json");
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        CURLcode rc = curl_easy_perform(curl);
        long status = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        if (rc == CURLE_OK && status == 404 && allow_404) {
            resp.clear();
        } else if (rc != CURLE_OK || status != 200) {
            std::cerr << "[WARN] " << source << ": HTTP " << status << " (" << curl_easy_strerror(rc) << ")\n";
            resp.clear();
        }
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        return resp;
    }

    static std::string guess_service_name(int port) {
        switch (port) {
            case 21: return "ftp";
            case 22: return "ssh";
            case 23: return "telnet";
            case 25: return "smtp";
            case 53: return "dns";
            case 80: return "http";
            case 110: return "pop3";
            case 143: return "imap";
            case 443: return "https";
            case 445: return "smb";
            case 3306: return "mysql";
            case 3389: return "rdp";
            case 5432: return "postgresql";
            case 6379: return "redis";
            case 8080: return "http-proxy";
            case 8443: return "https-alt";
            case 9200: return "elasticsearch";
            case 27017: return "mongodb";
            default: return "tcp-" + std::to_string(port);
        }
    }

    // DNS-over-HTTPS qua resolver công cộng; trả null nếu lỗi
    static json doh(const std::string& name, const char* type) {
        std::string body = passive_http_get("https://dns.google/resolve?name=" + name + "&type=" + type, "DNS");
        json r = body.empty() ? json() : json::parse(body, nullptr, false);
        int status = r.is_object() ? r.value("Status", -1) : -1;
        if (status != 0 && status != 3) { ++Utils::source_failures(); return json(); }  // 3 = NXDOMAIN
        return r;
    }

    // Bản ghi TXT đầu tiên, tách theo dấu '|' (định dạng của Team Cymru)
    static std::vector<std::string> cymru(const std::string& name) {
        std::vector<std::string> out;
        json r = doh(name, "TXT");
        if (!r.is_object() || !r.contains("Answer")) return out;
        std::string txt = r["Answer"][0].value("data", "");
        txt.erase(std::remove(txt.begin(), txt.end(), '"'), txt.end());
        std::stringstream ss(txt);
        std::string part;
        while (std::getline(ss, part, '|')) out.push_back(Utils::to_lower_trim(part));
        return out;
    }

public:
    // Tra CNAME/A cho các tên đã biết, tự phát hiện wildcard DNS, rồi tra ASN và dải mạng cho từng IPv4
    static void enrich_dns(PassiveTargetInput& t) {
        // Thử 2 nhãn ngẫu nhiên không tồn tại qua DoH để phát hiện baseline Wildcard DNS
        auto probe_ips = [&](const std::string& probe) {
            std::set<std::string> res;
            json r = doh(probe, "A");
            if (!r.is_object() || !r.contains("Answer")) return res;
            for (const auto& a : r["Answer"]) {
                if (a.value("type", 0) == 1) {
                    std::string ip = EntityResolver::normalize_ip(a.value("data", ""));
                    if (!ip.empty()) res.insert(ip);
                }
            }
            return res;
        };
        auto wc1 = probe_ips("easm-wc-probe-1." + t.apex_domain);
        if (!wc1.empty()) {
            auto wc2 = probe_ips("easm-wc-probe-2." + t.apex_domain);
            for (const auto& ip : wc1) {
                if (wc2.count(ip) && std::find(t.wildcard_ips.begin(), t.wildcard_ips.end(), ip) == t.wildcard_ips.end()) {
                    t.wildcard_ips.push_back(ip);
                }
            }
        }

        std::set<std::string> names(t.discovered_subdomains.begin(), t.discovered_subdomains.end());
        for (const auto& r : t.dns_records) names.insert(r.fqdn);
        names.insert(t.apex_domain);
        const size_t limit = 200;
        if (names.size() > limit) std::cerr << "[WARN] DNS: chỉ tra " << limit << "/" << names.size() << " tên\n";

        std::set<std::string> ips;
        size_t done = 0;
        for (const auto& name : names) {
            if (!Utils::in_scope(name, t.apex_domain)) continue;
            if (done++ >= limit) break;
            json r = doh(name, "A");
            if (!r.is_object() || !r.contains("Answer")) continue;
            const bool nxdomain = r.value("Status", 0) == 3;
            std::string first_cname, last_cname;
            for (const auto& a : r["Answer"]) {
                int type = a.value("type", 0);
                std::string owner = Utils::to_lower_trim(a.value("name", ""));
                std::string value = Utils::to_lower_trim(a.value("data", ""));
                if (type == 5) {
                    if (owner == name) {
                        first_cname = value;
                        t.dns_records.push_back({name, "CNAME", value, "online_dns", 0.9, nxdomain});
                    }
                    last_cname = value;
                } else if (type == 1 && !EntityResolver::normalize_ip(value).empty()) {
                    t.dns_records.push_back({name, "A", value, "online_dns", 0.9, false});
                    ips.insert(value);
                }
            }
            // Ghi nhận đích cuối nếu có chuỗi CNAME nhiều bước
            if (!last_cname.empty() && last_cname != first_cname) {
                t.dns_records.push_back({name, "CNAME", last_cname, "online_dns", 0.85, nxdomain});
            }
        }

        for (const auto& ip : ips) {
            if (t.ip_to_asn.count(ip)) continue;
            std::stringstream ss(ip);
            std::string octet, reversed;
            while (std::getline(ss, octet, '.')) reversed = octet + "." + reversed;
            auto origin = cymru(reversed + "origin.asn.cymru.com");
            if (origin.size() < 2 || origin[0].empty()) continue;
            std::string asn = origin[0].substr(0, origin[0].find(' '));
            auto info = cymru("AS" + asn + ".asn.cymru.com");
            t.ip_to_asn[ip] = "AS" + asn + (info.size() >= 5 ? " " + info[4] : "");
            t.ip_to_cidr[ip] = origin[1];
        }
    }

    // Tra cổng/dịch vụ và CVE thụ động qua Shodan InternetDB (miễn phí, không cần API key)
    static void enrich_internetdb(PassiveTargetInput& t) {
        std::set<std::string> ips;
        std::set<std::string> wc(t.wildcard_ips.begin(), t.wildcard_ips.end());
        for (const auto& rec : t.dns_records) {
            if (rec.record_type != "A") continue;
            std::string ip = EntityResolver::normalize_ip(rec.value);
            if (!ip.empty() && ip.find(':') == std::string::npos && !wc.count(ip)) ips.insert(ip);
        }
        // shortcut: giới hạn 50 IP mỗi lần chạy, tăng hoặc chạy song song nếu quét hạ tầng lớn
        const size_t limit = 50;
        if (ips.size() > limit) std::cerr << "[WARN] InternetDB: chỉ tra " << limit << "/" << ips.size() << " IP\n";
        size_t done = 0;
        for (const auto& ip : ips) {
            if (done++ >= limit) break;
            std::string body = passive_http_get("https://internetdb.shodan.io/" + ip, "InternetDB", true);
            if (body.empty()) continue;
            json r = json::parse(body, nullptr, false);
            if (!r.is_object() || !r.contains("ports") || !r["ports"].is_array()) continue;
            std::string banner;
            if (r.contains("vulns") && r["vulns"].is_array() && !r["vulns"].empty()) {
                banner = "CVEs: ";
                size_t n = 0;
                for (const auto& v : r["vulns"]) {
                    if (!v.is_string()) continue;
                    if (n > 0) banner += ", ";
                    banner += v.get<std::string>();
                    if (++n >= 5) break;
                }
            }
            for (const auto& p : r["ports"]) {
                if (!p.is_number_integer()) continue;
                int port = p.get<int>();
                if (port <= 0) continue;
                t.passive_services.push_back({ip, port, "tcp", guess_service_name(port), banner, "shodan_internetdb"});
            }
        }
    }

    static std::vector<std::string> fetch_crtsh_subdomains(const std::string& apex_domain,
                                                           std::vector<PassiveCertInfo>* out_certs = nullptr) {
        std::set<std::string> found;
        std::map<std::string, PassiveCertInfo> latest_certs;  // giữ 1 cert mới nhất/host để tránh rác đồ thị
        std::string url = "https://crt.sh/?q=%25." + apex_domain + "&output=json";
        std::string body = passive_http_get(url);
        if (body.empty()) body = passive_http_get(url);  // thử lại một lần
        if (body.empty()) { ++Utils::source_failures(); return {}; }

        try {
            json arr = json::parse(body);
            if (arr.is_array()) {
                for (const auto& item : arr) {
                    if (item.contains("name_value") && item["name_value"].is_string()) {
                        std::string issuer = item.value("issuer_name", "CT-Log");
                        std::string not_after = item.value("not_after", "");
                        std::stringstream ss(item["name_value"].get<std::string>());
                        std::string line;
                        while (std::getline(ss, line, '\n')) {
                            std::string norm = EntityResolver::normalize_domain(line);
                            if (!norm.empty() &&
                                (norm == apex_domain || (norm.size() > apex_domain.size() + 1 &&
                                 norm.substr(norm.size() - apex_domain.size() - 1) == "." + apex_domain))) {
                                found.insert(norm);
                                if (out_certs) {
                                    auto it = latest_certs.find(norm);
                                    if (it == latest_certs.end() || not_after > it->second.not_after) {
                                        latest_certs[norm] = {norm, issuer, not_after, "crt.sh"};
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } catch (const std::exception& e) {
            std::cerr << "[WARN] crt.sh: " << e.what() << "\n";
            ++Utils::source_failures();
        }
        if (out_certs) {
            for (const auto& [host, cert] : latest_certs) out_certs->push_back(cert);
        }
        return std::vector<std::string>(found.begin(), found.end());
    }

    static std::vector<PassiveTargetInput> load_from_json_file(const std::string& path) {
        std::ifstream ifs(path);
        if (!ifs.is_open()) {
            throw std::runtime_error("Cannot open passive OSINT input file: " + path);
        }
        json root = json::parse(ifs);
        std::vector<PassiveTargetInput> targets;

        for (const auto& t : root.at("targets")) {
            PassiveTargetInput item;
            item.organization = t.value("organization", "Unknown Org");
            item.apex_domain = EntityResolver::normalize_domain(t.value("apex_domain", ""));
            item.managed_in_inventory = t.value("managed_in_inventory", true);

            if (t.contains("inventory") && t["inventory"].is_array()) {
                item.has_inventory = true;
                for (const auto& s : t["inventory"]) {
                    std::string name = EntityResolver::normalize_domain(s.get<std::string>());
                    if (!name.empty()) item.inventory.insert(name);
                }
            }
            if (t.contains("wildcard_ips") && t["wildcard_ips"].is_array()) {
                for (const auto& w : t["wildcard_ips"]) {
                    std::string ip = EntityResolver::normalize_ip(w.get<std::string>());
                    if (!ip.empty()) item.wildcard_ips.push_back(ip);
                }
            }
            if (t.contains("discovered_subdomains") && t["discovered_subdomains"].is_array()) {
                for (const auto& s : t["discovered_subdomains"]) {
                    std::string sub = EntityResolver::normalize_domain(s.get<std::string>());
                    if (!sub.empty()) item.discovered_subdomains.push_back(sub);
                }
            }
            if (t.contains("dns_records") && t["dns_records"].is_array()) {
                for (const auto& r : t["dns_records"]) {
                    PassiveDNSRecord rec;
                    rec.fqdn = EntityResolver::normalize_domain(r.value("fqdn", ""));
                    rec.record_type = r.value("type", "A");
                    for (auto& ch : rec.record_type) ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
                    rec.value = Utils::to_lower_trim(r.value("value", ""));
                    rec.source = r.value("source", "passive_dns");
                    rec.confidence = r.value("confidence", 0.85);
                    rec.dangling_hint = r.value("dangling_hint", false);
                    if (!rec.fqdn.empty() && !rec.value.empty()) {
                        item.dns_records.push_back(rec);
                    }
                }
            }
            if (t.contains("ip_to_asn") && t["ip_to_asn"].is_object()) {
                for (auto& [k, v] : t["ip_to_asn"].items()) {
                    std::string ip = EntityResolver::normalize_ip(k);
                    if (!ip.empty() && v.is_string()) item.ip_to_asn[ip] = v.get<std::string>();
                }
            }
            if (t.contains("ip_to_cidr") && t["ip_to_cidr"].is_object()) {
                for (auto& [k, v] : t["ip_to_cidr"].items()) {
                    std::string ip = EntityResolver::normalize_ip(k);
                    if (!ip.empty() && v.is_string()) item.ip_to_cidr[ip] = v.get<std::string>();
                }
            }
            if (t.contains("ip_to_provider_type") && t["ip_to_provider_type"].is_object()) {
                for (auto& [k, v] : t["ip_to_provider_type"].items()) {
                    std::string ip = EntityResolver::normalize_ip(k);
                    if (!ip.empty() && v.is_string()) item.ip_to_provider_type[ip] = v.get<std::string>();
                }
            }
            if (t.contains("passive_services") && t["passive_services"].is_array()) {
                for (const auto& sv : t["passive_services"]) {
                    PassiveServiceInfo sinfo;
                    sinfo.ip = EntityResolver::normalize_ip(sv.value("ip", ""));
                    sinfo.port = sv.value("port", 0);
                    sinfo.protocol = sv.value("protocol", "tcp");
                    sinfo.service_name = sv.value("service", "unknown");
                    sinfo.banner_hint = sv.value("banner_hint", "");
                    sinfo.source = sv.value("source", "shodan_passive");
                    if (!sinfo.ip.empty() && sinfo.port > 0) {
                        item.passive_services.push_back(sinfo);
                    }
                }
            }
            if (t.contains("certificates") && t["certificates"].is_array()) {
                for (const auto& cert : t["certificates"]) {
                    PassiveCertInfo cinfo;
                    cinfo.cn_or_san = EntityResolver::normalize_domain(cert.value("subject", ""));
                    cinfo.issuer = cert.value("issuer", "CT-Log");
                    cinfo.not_after = cert.value("not_after", "");
                    cinfo.source = cert.value("source", "ct_log");
                    if (!cinfo.cn_or_san.empty()) {
                        item.certificates.push_back(cinfo);
                    }
                }
            }

            LeakHarvester::load_from_json(t, item);

            if (!item.apex_domain.empty()) {
                targets.push_back(std::move(item));
            } else {
                std::cerr << "[WARN] Bỏ qua target có apex_domain không hợp lệ: " << item.organization << "\n";
            }
        }
        return targets;
    }
};
