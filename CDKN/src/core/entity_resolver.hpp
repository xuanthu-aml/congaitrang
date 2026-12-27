// Chuẩn hóa thực thể, phát hiện CNAME treo, phân loại nhà cung cấp
#pragma once

#include "core/utils.hpp"

class EntityResolver {
public:
    static std::string normalize_domain(const std::string& raw) {
        std::string h = Utils::to_lower_trim(raw);
        if (h.rfind("*.", 0) == 0) {
            h = h.substr(2);
        }
        return Utils::is_valid_hostname(h) ? h : "";
    }

    static std::string normalize_ip(const std::string& raw) {
        std::string ip = Utils::to_lower_trim(raw);
        return Utils::is_valid_ip_literal(ip) ? ip : "";
    }

    static std::string external_cname_provider(const std::string& cname_target) {
        std::string t = Utils::to_lower_trim(cname_target);
        static const std::vector<std::string> dangling_patterns = {
            ".s3.amazonaws.com", ".s3-website.", ".github.io",
            ".herokuapp.com", ".azurewebsites.net", ".cloudapp.azure.com",
            ".pantheonsite.io", ".ghost.io", ".zendesk.com",
            ".myshopify.com", ".surge.sh", ".bitbucket.io",
            ".firebaseapp.com", ".web.app", ".pages.dev"
        };
        for (const auto& pat : dangling_patterns) {
            bool hit = pat.back() == '.' ? t.find(pat) != std::string::npos : Utils::ends_with(t, pat);
            if (hit) {
                std::string name = pat.front() == '.' ? pat.substr(1) : pat;
                if (!name.empty() && name.back() == '.') name.pop_back();
                return name;
            }
        }
        return "";
    }

    static bool detect_dangling_cname(const std::string& cname_target,
                                       bool has_resolved_a_record,
                                       bool explicit_dangling_hint,
                                       double& out_confidence) {
        bool matched_provider = !external_cname_provider(cname_target).empty();

        if (!matched_provider && !explicit_dangling_hint) {
            out_confidence = 0.0;
            return false;
        }

        if (explicit_dangling_hint && !has_resolved_a_record) {
            out_confidence = 0.90;
            return true;
        }
        if (matched_provider && !has_resolved_a_record) {
            out_confidence = 0.80;
            return true;
        }
        if (explicit_dangling_hint) {
            out_confidence = 0.70;
            return true;
        }
        out_confidence = 0.0;
        return false;
    }

    static std::string classify_provider(const std::string& asn_or_provider,
                                         const std::string& explicit_type) {
        std::string up_type = explicit_type;
        std::transform(up_type.begin(), up_type.end(), up_type.begin(), ::toupper);
        if (up_type == "CDN_WAF" || up_type == "CLOUD_HOSTING" || up_type == "SHARED_HOSTING") {
            return up_type;
        }

        std::string s = Utils::to_lower_trim(asn_or_provider);
        if (s.empty() || s == "asn-unmapped") return "UNKNOWN";
        std::vector<std::string> words = Utils::tokens(s);
        auto has = [&words](std::initializer_list<const char*> list) {
            for (const auto& w : words)
                for (const char* tok : list)
                    if (w == tok) return true;
            return false;
        };
        // so khớp cả từ để "lawson" không bị nhận là AWS
        if (has({"cloudflare", "cloudflarenet", "akamai", "fastly", "cloudfront", "imperva", "incapsula", "sucuri"}))
            return "CDN_WAF";
        if (has({"amazon", "aws", "microsoft", "azure", "google", "gcp", "digitalocean", "linode", "oracle"}))
            return "CLOUD_HOSTING";

        return "SHARED_HOSTING";
    }
};
