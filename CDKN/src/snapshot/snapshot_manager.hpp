// Lưu snapshot và so sánh thay đổi
#pragma once

#include <fstream>
#include <set>
#include "graph/knowledge_graph.hpp"

class SnapshotManager {
public:
    static void save_snapshot(const std::string& snapshot_path, const KnowledgeGraph& kg) {
        json snap;
        snap["timestamp"] = Utils::now_iso();
        snap["graph"] = kg.to_json();
        std::ofstream ofs(snapshot_path);
        ofs << snap.dump(2);
    }

    static json compute_diff(const std::string& old_path, const std::string& new_path) {
        std::ifstream f_old(old_path), f_new(new_path);
        json diff = {
            {"added_nodes", json::array()},
            {"removed_nodes", json::array()},
            {"risk_changes", json::array()},
            {"relationship_changes", json::array()}
        };
        if (!f_old.is_open() || !f_new.is_open()) {
            diff["note"] = "Missing previous or current snapshot for comparison.";
            return diff;
        }

        json j_old = json::parse(f_old);
        json j_new = json::parse(f_new);

        std::map<std::string, json> old_nodes, new_nodes;
        for (const auto& n : j_old["graph"]["nodes"]) old_nodes[n["id"].get<std::string>()] = n;
        for (const auto& n : j_new["graph"]["nodes"]) new_nodes[n["id"].get<std::string>()] = n;

        for (const auto& [id, n] : new_nodes) {
            if (!old_nodes.count(id)) {
                diff["added_nodes"].push_back({{"id", id}, {"type", n["type"]}, {"label", n["label"]}});
            } else {
                const auto& prev = old_nodes[id];
                if (prev.value("risk_level", "LOW") != n.value("risk_level", "LOW") ||
                    prev.value("risk_score", 0) != n.value("risk_score", 0)) {
                    diff["risk_changes"].push_back({
                        {"id", id},
                        {"label", n["label"]},
                        {"old_score", prev.value("risk_score", 0)},
                        {"new_score", n.value("risk_score", 0)},
                        {"old_level", prev.value("risk_level", "LOW")},
                        {"new_level", n.value("risk_level", "LOW")}
                    });
                }
            }
        }

        for (const auto& [id, n] : old_nodes) {
            if (!new_nodes.count(id)) {
                diff["removed_nodes"].push_back({{"id", id}, {"type", n["type"]}, {"label", n["label"]}});
            }
        }

        std::set<std::string> old_edges, new_edges;
        for (const auto& e : j_old["graph"]["edges"]) {
            old_edges.insert(e["from"].get<std::string>() + "->" + e["relation"].get<std::string>() + "->" + e["to"].get<std::string>());
        }
        for (const auto& e : j_new["graph"]["edges"]) {
            std::string ek = e["from"].get<std::string>() + "->" + e["relation"].get<std::string>() + "->" + e["to"].get<std::string>();
            new_edges.insert(ek);
            if (!old_edges.count(ek)) {
                diff["relationship_changes"].push_back({{"change", "ADDED"}, {"edge", ek}});
            }
        }
        for (const auto& ek : old_edges) {
            if (!new_edges.count(ek)) {
                diff["relationship_changes"].push_back({{"change", "REMOVED"}, {"edge", ek}});
            }
        }

        return diff;
    }
};
