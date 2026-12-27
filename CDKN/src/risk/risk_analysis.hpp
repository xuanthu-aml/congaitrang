// Chấm điểm và lan truyền rủi ro
#pragma once

#include "builder/graph_builder.hpp"

inline int EasmGraphEngine::sensitive_port_weight(int port, const std::string& service_name) {
    std::string s = Utils::to_lower_trim(service_name);
    if (port == 22 || port == 23 || port == 3389 || port == 445 ||
        port == 3306 || port == 5432 || port == 27017 || port == 6379 || port == 9200) {
        return 22;
    }
    if (port == 8080 || port == 8443 || s.find("jenkins") != std::string::npos ||
        s.find("admin") != std::string::npos || s.find("rdp") != std::string::npos ||
        s.find("ssh") != std::string::npos) {
        return 16;
    }
    return 5;
}

// Chấm điểm email, tài liệu, mã lộ và cộng một phần lên tài sản sở hữu
inline void EasmGraphEngine::score_leaks(std::map<std::string, int>& scores,
                 std::map<std::string, std::vector<std::string>>& reasons) {
    std::map<std::string, int> breach_count;
    for (const auto& e : kg.edges)
        if (e.relation == RelationType::APPEARS_IN_BREACH) ++breach_count[e.from];

    std::map<std::string, int> inherited;  // lấy mức cao nhất, tránh cộng dồn theo số lượng
    auto inherit = [&](const std::string& owner, int points) {
        inherited[owner] = std::max(inherited[owner], points);
    };

    for (const auto& [id, count] : breach_count) {
        scores[id] = std::min(35 + 10 * count, 80);
        reasons[id].push_back("Xuất hiện trong " + std::to_string(count) + " vụ rò rỉ dữ liệu");
    }

    for (const auto& e : kg.edges) {
        if (e.relation == RelationType::BELONGS_TO && breach_count.count(e.from)) {
            inherit(e.to, 20);
        } else if (e.relation == RelationType::PUBLISHES_DOCUMENT) {
            int s = Utils::document_score(kg.nodes.at(e.to).label);
            scores[e.to] = s;
            if (s >= 50) {
                reasons[e.to] = {"Tên hoặc loại tệp cho thấy tài liệu có thể nhạy cảm"};
                inherit(e.from, 15);
            }
        } else if (e.relation == RelationType::MENTIONED_IN_CODE) {
            scores[e.to] = 40;
            reasons[e.to] = {"Mã công khai nhắc tới domain cạnh từ khóa nhạy cảm (cần xác minh)"};
            inherit(e.from, 10);
        }
    }

    for (const auto& [owner, points] : inherited) {
        scores[owner] += points;
        reasons[owner].push_back("Kế thừa rủi ro từ dữ liệu bị phơi lộ");
    }
}

inline void EasmGraphEngine::analyze_graph_risks() {
    std::map<std::string, int> base_scores;
    std::map<std::string, std::vector<std::string>> node_reasons;

    for (const auto& [id, node] : kg.nodes) {
        if (node.type == EntityType::PortService) {
            int port = node.extra_props.count("port") ? std::stoi(node.extra_props.at("port")) : 0;
            std::string svc = node.extra_props.count("service") ? node.extra_props.at("service") : "";
            int w = sensitive_port_weight(port, svc);
            if (w >= 16) {
                base_scores[id] += w;
                node_reasons[id].push_back("Exposed sensitive/management service (" + node.label + ")");
            }
        } else if (node.type == EntityType::IPAddress) {
            size_t shared = node.extra_props.count("shared_fqdn_count")
                                ? static_cast<size_t>(std::stoi(node.extra_props.at("shared_fqdn_count")))
                                : 1;
            if (node.provider_type == "CDN_WAF") {
                node_reasons[id].push_back("Shared edge IP behind CDN/WAF (normal multi-tenant edge)");
            } else if (node.provider_type == "SHARED_HOSTING" && shared >= 3) {
                base_scores[id] += 18;
                node_reasons[id].push_back("Co-located on shared hosting with " + std::to_string(shared) + " hostnames");
            }
        }
    }

    for (const auto& edge : kg.edges) {
        // cổng 8080/8443 trên biên CDN là bình thường, không tính
        if (edge.relation == RelationType::RUNS_SERVICE && base_scores[edge.to] > 0 &&
            kg.nodes.at(edge.from).provider_type != "CDN_WAF") {
            int propagated = static_cast<int>(std::round(base_scores[edge.to] * 0.6));
            base_scores[edge.from] += propagated;
            node_reasons[edge.from].push_back("Inherits service exposure from " + edge.to);
        }
    }

    for (auto& [id, node] : kg.nodes) {
        if (node.type != EntityType::Subdomain && node.type != EntityType::ApexDomain) continue;

        if (node.is_dangling_cname) {
            int add = static_cast<int>(std::round(35 * node.confidence));
            base_scores[id] += add;
            std::string target = node.extra_props.count("dangling_cname_target")
                                     ? node.extra_props.at("dangling_cname_target")
                                     : "external service";
            node_reasons[id].push_back("Potential Subdomain Takeover: CNAME points to " + target);
        }

        bool managed = node.extra_props.count("managed_in_inventory")
                           ? (node.extra_props.at("managed_in_inventory") == "true")
                           : true;
        bool env_or_admin = node.extra_props.count("apex") &&
                            Utils::sensitive_host(node.label, node.extra_props.at("apex"));

        if (!managed) {
            base_scores[id] += 20;
            node_reasons[id].push_back("Unmonitored / Shadow IT asset outside primary inventory");
        }
        if (env_or_admin) {
            base_scores[id] += 18;
            node_reasons[id].push_back("Non-production or management/admin label exposed in OSINT");
        }

        // lấy IP rủi ro nhất, không cộng dồn theo số IP
        int worst = 0;
        std::string worst_ip;
        bool direct = false;
        for (const auto& edge : kg.edges) {
            if (edge.from != id || edge.relation != RelationType::RESOLVES_TO) continue;
            if (base_scores[edge.to] > worst) { worst = base_scores[edge.to]; worst_ip = edge.to; }
            const std::string prov = kg.nodes.at(edge.to).provider_type;
            if (prov != "CDN_WAF" && prov != "UNKNOWN") direct = true;
        }
        if (worst > 0) {
            base_scores[id] += static_cast<int>(std::round(worst * 0.45));
            node_reasons[id].push_back("Transitive risk from resolved IP " + worst_ip);
        }
        if (env_or_admin && direct) {
            base_scores[id] += 10;
            node_reasons[id].push_back("Sensitive/dev hostname not masked behind CDN/WAF");
        }

        // trừ nhiễu wildcard sau khi đã cộng đủ điểm
        if (node.is_wildcard) {
            base_scores[id] = std::max(0, base_scores[id] - 10);
            node_reasons[id].push_back("Wildcard DNS detected; score adjusted for noise control");
        }
    }

    score_leaks(base_scores, node_reasons);

    std::vector<GraphNode> findings_to_add;
    std::vector<std::tuple<std::string, std::string, double>> finding_edges;

    for (auto& [id, node] : kg.nodes) {
        int final_score = std::clamp(base_scores[id], 0, 100);
        node.risk_score = final_score;
        node.risk_level = Utils::risk_level_from_score(final_score);
        for (const auto& r : node_reasons[id]) {
            if (std::find(node.reasons.begin(), node.reasons.end(), r) == node.reasons.end()) {
                node.reasons.push_back(r);
            }
        }

        if (final_score >= 50 && (node.type == EntityType::Subdomain ||
                                 node.type == EntityType::ApexDomain ||
                                 node.type == EntityType::IPAddress ||
                                 node.type == EntityType::PortService ||
                                 node.type == EntityType::Email ||
                                 node.type == EntityType::Document)) {
            GraphNode finding;
            finding.id = "finding:" + id;
            finding.type = EntityType::RiskFinding;
            finding.label = "[" + node.risk_level + " " + std::to_string(final_score) + "] " + node.label;
            finding.first_seen = ts;
            finding.last_seen = ts;
            finding.source = "graph_risk_engine";
            finding.risk_score = final_score;
            finding.risk_level = node.risk_level;
            finding.confidence = node.confidence;
            finding.reasons = node.reasons;
            findings_to_add.push_back(std::move(finding));
            finding_edges.emplace_back(id, "finding:" + id, node.confidence);
        }
    }

    for (const auto& f : findings_to_add) {
        kg.upsert_node(f);
    }
    for (const auto& [src, dst, conf] : finding_edges) {
        kg.upsert_edge(src, dst, RelationType::EXPOSES_RISK, "graph_risk_engine", ts, conf);
    }
}
