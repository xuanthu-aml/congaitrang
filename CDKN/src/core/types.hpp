// Kiểu dữ liệu: thực thể, quan hệ, dữ liệu đầu vào (ontology)
#pragma once

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <ctime>
#include <iomanip>
#include <map>
#include <set>
#include <regex>
#include <initializer_list>
#include <utility>
#include <sstream>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

enum class EntityType {
    Organization,
    ApexDomain,
    Subdomain,
    DNSRecord,
    IPAddress,
    IPBlock_ASN,
    CloudOrCDNProvider,
    PortService,
    Certificate,
    RiskFinding,
    Email,
    Document,
    Breach,
    CodeExposure
};

enum class RelationType {
    BELONGS_TO,
    SUBDOMAIN_OF,
    HAS_DNS_RECORD,
    RESOLVES_TO,
    LOCATED_IN_ASN,
    HOSTED_ON_OR_CDN,
    RUNS_SERVICE,
    ISSUED_FOR,
    EXPOSES_RISK,
    DEPENDS_ON,
    APPEARS_IN_BREACH,
    PUBLISHES_DOCUMENT,
    MENTIONED_IN_CODE
};

inline std::string entity_type_to_string(EntityType t) {
    switch (t) {
        case EntityType::Organization: return "Organization";
        case EntityType::ApexDomain: return "ApexDomain";
        case EntityType::Subdomain: return "Subdomain";
        case EntityType::DNSRecord: return "DNSRecord";
        case EntityType::IPAddress: return "IPAddress";
        case EntityType::IPBlock_ASN: return "IPBlock_ASN";
        case EntityType::CloudOrCDNProvider: return "CloudOrCDNProvider";
        case EntityType::PortService: return "PortService";
        case EntityType::Certificate: return "Certificate";
        case EntityType::RiskFinding: return "RiskFinding";
        case EntityType::Email: return "Email";
        case EntityType::Document: return "Document";
        case EntityType::Breach: return "Breach";
        case EntityType::CodeExposure: return "CodeExposure";
    }
    return "Unknown";
}

inline std::string relation_type_to_string(RelationType r) {
    switch (r) {
        case RelationType::BELONGS_TO: return "BELONGS_TO";
        case RelationType::SUBDOMAIN_OF: return "SUBDOMAIN_OF";
        case RelationType::HAS_DNS_RECORD: return "HAS_DNS_RECORD";
        case RelationType::RESOLVES_TO: return "RESOLVES_TO";
        case RelationType::LOCATED_IN_ASN: return "LOCATED_IN_ASN";
        case RelationType::HOSTED_ON_OR_CDN: return "HOSTED_ON_OR_CDN";
        case RelationType::RUNS_SERVICE: return "RUNS_SERVICE";
        case RelationType::ISSUED_FOR: return "ISSUED_FOR";
        case RelationType::EXPOSES_RISK: return "EXPOSES_RISK";
        case RelationType::DEPENDS_ON: return "DEPENDS_ON";
        case RelationType::APPEARS_IN_BREACH: return "APPEARS_IN_BREACH";
        case RelationType::PUBLISHES_DOCUMENT: return "PUBLISHES_DOCUMENT";
        case RelationType::MENTIONED_IN_CODE: return "MENTIONED_IN_CODE";
    }
    return "RELATED_TO";
}

struct PassiveDNSRecord {
    std::string fqdn;
    std::string record_type;
    std::string value;
    std::string source;
    double confidence = 0.8;
    bool dangling_hint = false;
};

struct PassiveServiceInfo {
    std::string ip;
    int port = 0;
    std::string protocol = "tcp";
    std::string service_name;
    std::string banner_hint;
    std::string source;
};

struct PassiveCertInfo {
    std::string cn_or_san;
    std::string issuer;
    std::string not_after;
    std::string source;
};

struct PassiveEmail { std::string address, source; };
struct PassiveDocument { std::string url, source; };
struct PassiveBreach { std::string email, breach, source; };
struct PassiveCodeHit { std::string url, keyword, source; };

struct PassiveTargetInput {
    std::string organization;
    std::string apex_domain;
    bool managed_in_inventory = true;
    bool has_inventory = false;          // có khai danh sách "inventory" hay không
    std::set<std::string> inventory;     // tên miền phụ đã được quản lý
    std::vector<std::string> wildcard_ips;
    std::vector<std::string> discovered_subdomains;
    std::vector<PassiveDNSRecord> dns_records;
    std::map<std::string, std::string> ip_to_asn;
    std::map<std::string, std::string> ip_to_cidr;
    std::map<std::string, std::string> ip_to_provider_type;
    std::vector<PassiveServiceInfo> passive_services;
    std::vector<PassiveCertInfo> certificates;
    std::vector<PassiveEmail> emails;
    std::vector<PassiveDocument> documents;
    std::vector<PassiveBreach> breaches;
    std::vector<PassiveCodeHit> code_hits;
};
