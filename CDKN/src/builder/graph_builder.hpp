// Khai báo bộ dựng đồ thị (phần cài đặt nằm ở các file include cuối)
#pragma once

#include <map>
#include <set>
#include "collect/passive_harvester.hpp"
#include "graph/knowledge_graph.hpp"

class EasmGraphEngine {
private:
    KnowledgeGraph kg;
    std::string ts;

    static int sensitive_port_weight(int port, const std::string& service_name);

public:
    EasmGraphEngine() : ts(Utils::now_iso()) {}

    KnowledgeGraph& graph() { return kg; }
    const KnowledgeGraph& graph() const { return kg; }

    void ingest_targets(const std::vector<PassiveTargetInput>& input, const OnlineOptions& opt);

private:
    void add_node(const std::string& id, EntityType type, const std::string& label,
                  const std::string& source, double confidence,
                  const std::map<std::string, std::string>& props = {}) {
        GraphNode n;
        n.id = id;
        n.type = type;
        n.label = label;
        n.first_seen = n.last_seen = ts;
        n.source = source;
        n.confidence = confidence;
        n.extra_props = props;
        kg.upsert_node(n);
    }

    void ingest_leaks(const PassiveTargetInput& t, const std::string& apex_id, const OnlineOptions& opt);

    // Chấm điểm email, tài liệu, mã lộ và cộng một phần lên tài sản sở hữu
    void score_leaks(std::map<std::string, int>& scores,
                     std::map<std::string, std::vector<std::string>>& reasons);

public:
    void analyze_graph_risks();
};

#include "builder/ingest_assets.hpp"
#include "builder/ingest_leaks.hpp"
#include "risk/risk_analysis.hpp"
