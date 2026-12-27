// Đồ thị tri thức: thêm/gộp node, xuất JSON và Cypher
#pragma once

#include <fstream>
#include <mutex>
#include <set>
#include "graph/model.hpp"

class KnowledgeGraph {
public:
    std::map<std::string, GraphNode> nodes;
    std::vector<GraphEdge> edges;
    std::set<std::string> edge_keys;
    std::mutex mtx;

    void upsert_node(const GraphNode& node) {
        std::lock_guard<std::mutex> lock(mtx);
        auto it = nodes.find(node.id);
        if (it == nodes.end()) {
            nodes[node.id] = node;
        } else {
            GraphNode& existing = it->second;
            existing.last_seen = node.last_seen;
            if (!node.source.empty() && existing.source.find(node.source) == std::string::npos) {
                existing.source += "," + node.source;
            }
            existing.is_wildcard = existing.is_wildcard || node.is_wildcard;
            existing.is_dangling_cname = existing.is_dangling_cname || node.is_dangling_cname;
            if (node.provider_type != "NONE") {
                existing.provider_type = node.provider_type;
            }
            existing.confidence = std::max(existing.confidence, node.confidence);
            for (const auto& [k, v] : node.extra_props) {
                existing.extra_props[k] = v;
            }
        }
    }

    void upsert_edge(const std::string& from, const std::string& to, RelationType rel,
                     const std::string& source, const std::string& ts, double confidence = 0.85,
                     const std::map<std::string, std::string>& props = {}) {
        std::lock_guard<std::mutex> lock(mtx);
        std::string key = from + "->" + relation_type_to_string(rel) + "->" + to;
        if (edge_keys.insert(key).second) {
            GraphEdge e;
            e.id = "e_" + std::to_string(edges.size() + 1);
            e.from = from;
            e.to = to;
            e.relation = rel;
            e.first_seen = ts;
            e.last_seen = ts;
            e.source = source;
            e.confidence = confidence;
            e.props = props;
            edges.push_back(e);
        } else {
            for (auto& e : edges) {
                if (e.from == from && e.to == to &&
                    relation_type_to_string(e.relation) == relation_type_to_string(rel)) {
                    e.last_seen = ts;
                    e.confidence = std::max(e.confidence, confidence);
                    break;
                }
            }
        }
    }

    json to_json() const {
        json n_arr = json::array();
        for (const auto& [id, n] : nodes) {
            n_arr.push_back(n.to_json());
        }
        json e_arr = json::array();
        for (const auto& e : edges) {
            e_arr.push_back(e.to_json());
        }
        return {{"nodes", n_arr}, {"edges", e_arr}};
    }

    void export_cypher(const std::string& filepath) const {
        std::ofstream out(filepath);
        if (!out.is_open()) return;
        out << "// EASM Knowledge Graph Cypher Export (Neo4j 5+)\n";
        for (const char* lbl : {"Organization", "ApexDomain", "Subdomain", "IPAddress", "IPBlock_ASN", "PortService", "RiskFinding"}) {
            out << "CREATE INDEX idx_" << lbl << "_id IF NOT EXISTS FOR (n:" << lbl << ") ON (n.id);\n";
        }
        out << "\n";
        for (const auto& [id, n] : nodes) {
            std::string label = entity_type_to_string(n.type);
            out << "MERGE (n:" << label << " {id: " << json(n.id).dump() << "})\n"
                << "SET n.label = " << json(n.label).dump()
                << ", n.source = " << json(n.source).dump()
                << ", n.risk_score = " << n.risk_score
                << ", n.risk_level = " << json(n.risk_level).dump()
                << ", n.is_wildcard = " << (n.is_wildcard ? "true" : "false")
                << ", n.is_dangling_cname = " << (n.is_dangling_cname ? "true" : "false")
                << ", n.provider_type = " << json(n.provider_type).dump()
                << ", n.confidence = " << n.confidence
                << ", n.reasons = " << json(n.reasons).dump()
                << ", n.last_seen = " << json(n.last_seen).dump();
            for (const auto& [k, v] : n.extra_props) {
                bool safe_key = !k.empty() && std::isalpha(static_cast<unsigned char>(k[0]));
                for (unsigned char c : k) safe_key = safe_key && (std::isalnum(c) || c == '_');
                if (safe_key) out << ", n." << k << " = " << json(v).dump();
            }
            out << ";\n";
        }
        for (const auto& e : edges) {
            out << "MATCH (a {id: " << json(e.from).dump() << "}), (b {id: " << json(e.to).dump() << "})\n"
                << "MERGE (a)-[r:" << relation_type_to_string(e.relation) << "]->(b)\n"
                << "SET r.source = " << json(e.source).dump()
                << ", r.confidence = " << e.confidence
                << ", r.last_seen = " << json(e.last_seen).dump() << ";\n";
        }
        out << "\n// Truy vấn phân tích mẫu trên Neo4j:\n"
            << "// 1) Subdomain Takeover (Dangling CNAME + phụ thuộc bên thứ 3):\n"
            << "//    MATCH (s:Subdomain {is_dangling_cname: true})-[r:DEPENDS_ON|HAS_DNS_RECORD]->(t) RETURN s, r, t;\n"
            << "// 2) Shadow IT ngoài danh mục quản lý:\n"
            << "//    MATCH (s:Subdomain {managed_in_inventory: 'false'}) RETURN s.label, s.risk_score ORDER BY s.risk_score DESC;\n"
            << "// 3) Rủi ro dùng chung hạ tầng (Shared Hosting, bỏ qua CDN/WAF):\n"
            << "//    MATCH (s:Subdomain)-[:RESOLVES_TO]->(ip:IPAddress {provider_type: 'SHARED_HOSTING'}) RETURN ip.label, collect(s.label) AS hosts;\n"
            << "// 4) Chuỗi phơi lộ dịch vụ nhạy cảm -> IP -> Subdomain:\n"
            << "//    MATCH p=(s:Subdomain)-[:RESOLVES_TO]->(ip:IPAddress)-[:RUNS_SERVICE]->(sv:PortService) WHERE sv.risk_score >= 16 RETURN p;\n";
    }
};
