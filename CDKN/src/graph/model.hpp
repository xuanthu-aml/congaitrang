// Node và cạnh của đồ thị
#pragma once

#include <tuple>
#include "core/utils.hpp"

struct GraphNode {
    std::string id;
    EntityType type;
    std::string label;
    std::string first_seen;
    std::string last_seen;
    std::string source;
    bool is_wildcard = false;
    bool is_dangling_cname = false;
    std::string provider_type = "NONE";
    int risk_score = 0;
    std::string risk_level = "LOW";
    double confidence = 1.0;
    std::vector<std::string> reasons;
    std::map<std::string, std::string> extra_props;

    json to_json() const {
        json j = {
            {"id", id},
            {"type", entity_type_to_string(type)},
            {"label", label},
            {"first_seen", first_seen},
            {"last_seen", last_seen},
            {"source", source},
            {"is_wildcard", is_wildcard},
            {"is_dangling_cname", is_dangling_cname},
            {"provider_type", provider_type},
            {"risk_score", risk_score},
            {"risk_level", risk_level},
            {"confidence", std::round(confidence * 100.0) / 100.0},
            {"reasons", reasons},
            {"extra_props", extra_props}
        };
        return j;
    }
};

struct GraphEdge {
    std::string id;
    std::string from;
    std::string to;
    RelationType relation;
    std::string first_seen;
    std::string last_seen;
    std::string source;
    double confidence = 1.0;
    std::map<std::string, std::string> props;

    json to_json() const {
        return {
            {"id", id},
            {"from", from},
            {"to", to},
            {"relation", relation_type_to_string(relation)},
            {"first_seen", first_seen},
            {"last_seen", last_seen},
            {"source", source},
            {"confidence", std::round(confidence * 100.0) / 100.0},
            {"props", props}
        };
    }
};
