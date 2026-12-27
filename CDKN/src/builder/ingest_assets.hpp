// Dựng node/cạnh cho domain, DNS, IP, ASN, dịch vụ, chứng chỉ
#pragma once

#include "builder/graph_builder.hpp"

inline void EasmGraphEngine::ingest_targets(const std::vector<PassiveTargetInput>& input, const OnlineOptions& opt) {
    // Thu thập online trước, để dữ liệu mới cũng được tính khi đếm IP dùng chung
    auto targets = input;
    for (auto& t : targets) {
        if (opt.ct) {
            auto found = PassiveOsintHarvester::fetch_crtsh_subdomains(t.apex_domain, &t.certificates);
            t.discovered_subdomains.insert(t.discovered_subdomains.end(), found.begin(), found.end());
        }
        if (opt.dns) PassiveOsintHarvester::enrich_dns(t);
        if (opt.ports) PassiveOsintHarvester::enrich_internetdb(t);
    }

    std::map<std::string, std::set<std::string>> ip_shared_hosts;
    std::set<std::string> wildcard_ip_set;

    for (const auto& t : targets) {
        for (const auto& wip : t.wildcard_ips) {
            wildcard_ip_set.insert(wip);
        }
        for (const auto& rec : t.dns_records) {
            if (rec.record_type == "A" || rec.record_type == "AAAA") {
                std::string ip = EntityResolver::normalize_ip(rec.value);
                if (!ip.empty()) {
                    ip_shared_hosts[ip].insert(rec.fqdn);
                }
            }
        }
    }

    for (const auto& t : targets) {
        std::string org_id = "org:" + Utils::to_lower_trim(t.organization);
        GraphNode org_node;
        org_node.id = org_id;
        org_node.type = EntityType::Organization;
        org_node.label = t.organization;
        org_node.first_seen = ts;
        org_node.last_seen = ts;
        org_node.source = "inventory_osint";
        kg.upsert_node(org_node);

        std::string apex_id = "domain:" + t.apex_domain;
        GraphNode apex_node;
        apex_node.id = apex_id;
        apex_node.type = EntityType::ApexDomain;
        apex_node.label = t.apex_domain;
        apex_node.first_seen = ts;
        apex_node.last_seen = ts;
        apex_node.source = "target_seed";
        apex_node.extra_props["managed_in_inventory"] = t.managed_in_inventory ? "true" : "false";
        kg.upsert_node(apex_node);
        kg.upsert_edge(apex_id, org_id, RelationType::BELONGS_TO, "target_seed", ts, 1.0);

        std::set<std::string> all_subs(t.discovered_subdomains.begin(), t.discovered_subdomains.end());
        for (const auto& rec : t.dns_records) {
            if (rec.fqdn != t.apex_domain) {
                all_subs.insert(rec.fqdn);
            }
        }

        std::map<std::string, std::vector<std::string>> fqdn_to_ips;
        std::map<std::string, std::vector<PassiveDNSRecord>> fqdn_to_records;
        for (const auto& rec : t.dns_records) {
            fqdn_to_records[rec.fqdn].push_back(rec);
            if (rec.record_type == "A" || rec.record_type == "AAAA") {
                std::string ip = EntityResolver::normalize_ip(rec.value);
                if (!ip.empty()) {
                    fqdn_to_ips[rec.fqdn].push_back(ip);
                }
            }
        }

        all_subs.insert(t.apex_domain);  // để bản ghi MX/TXT/CNAME của apex không bị mất
        const std::set<std::string> own_wildcards(t.wildcard_ips.begin(), t.wildcard_ips.end());

        for (const auto& sub : all_subs) {
            if (!Utils::in_scope(sub, t.apex_domain)) continue;
            const bool is_apex = sub == t.apex_domain;
            std::string sub_id = (is_apex ? "domain:" : "sub:") + sub;
            GraphNode sub_node;
            sub_node.id = sub_id;
            sub_node.type = EntityType::Subdomain;
            sub_node.label = sub;
            sub_node.first_seen = ts;
            sub_node.last_seen = ts;
            sub_node.source = "passive_osint";
            const bool managed = t.managed_in_inventory && (is_apex || !t.has_inventory || t.inventory.count(sub));
            sub_node.extra_props["managed_in_inventory"] = managed ? "true" : "false";

            bool is_wild = false;
            for (const auto& ip : fqdn_to_ips[sub]) {
                if (!is_apex && own_wildcards.count(ip)) {
                    is_wild = true;
                    break;
                }
            }
            sub_node.is_wildcard = is_wild;
            if (is_wild) {
                sub_node.confidence = 0.45;
                sub_node.reasons.push_back("Matches wildcard DNS baseline (lower confidence)");
            }

            bool dangling = false;
            double dangling_conf = 0.0;
            std::string dangling_target;
            for (const auto& rec : fqdn_to_records[sub]) {
                std::string rec_id = "dns:" + rec.fqdn + ":" + rec.record_type + ":" + rec.value;
                GraphNode rnode;
                rnode.id = rec_id;
                rnode.type = EntityType::DNSRecord;
                rnode.label = rec.record_type + " -> " + rec.value;
                rnode.first_seen = ts;
                rnode.last_seen = ts;
                rnode.source = rec.source;
                rnode.confidence = rec.confidence;
                rnode.extra_props["record_type"] = rec.record_type;
                rnode.extra_props["value"] = rec.value;

                if (rec.record_type == "CNAME") {
                    std::string cname_dst = Utils::to_lower_trim(rec.value);
                    // đích CNAME có IP cũng coi là đang phân giải
                    bool has_a = !fqdn_to_ips[sub].empty() ||
                                 fqdn_to_ips.count(cname_dst) > 0;
                    double c = 0.0;
                    if (EntityResolver::detect_dangling_cname(rec.value, has_a, rec.dangling_hint, c)) {
                        dangling = true;
                        dangling_conf = std::max(dangling_conf, c);
                        dangling_target = rec.value;
                        rnode.is_dangling_cname = true;
                        rnode.confidence = c;
                    }
                    // Biểu diễn quan hệ phụ thuộc (DEPENDS_ON) tới host nội bộ hoặc nhà cung cấp cloud bên thứ 3
                    if (cname_dst != sub && all_subs.count(cname_dst)) {
                        std::string dst_id = (cname_dst == t.apex_domain ? "domain:" : "sub:") + cname_dst;
                        kg.upsert_edge(sub_id, dst_id, RelationType::DEPENDS_ON, rec.source, ts, rec.confidence);
                    } else {
                        std::string ext = EntityResolver::external_cname_provider(cname_dst);
                        if (!ext.empty()) {
                            std::string ext_id = "prov:EXTERNAL_CLOUD:" + ext;
                            GraphNode ext_node;
                            ext_node.id = ext_id;
                            ext_node.type = EntityType::CloudOrCDNProvider;
                            ext_node.label = ext + " [EXTERNAL_CLOUD]";
                            ext_node.first_seen = ext_node.last_seen = ts;
                            ext_node.source = rec.source;
                            ext_node.provider_type = "CLOUD_HOSTING";
                            kg.upsert_node(ext_node);
                            kg.upsert_edge(sub_id, ext_id, RelationType::DEPENDS_ON, rec.source, ts, rec.confidence,
                                           {{"cname_target", cname_dst}});
                        }
                    }
                }
                kg.upsert_node(rnode);
                kg.upsert_edge(sub_id, rec_id, RelationType::HAS_DNS_RECORD, rec.source, ts, rec.confidence);
            }

            if (dangling) {
                sub_node.is_dangling_cname = true;
                sub_node.confidence = dangling_conf;  // độ tin cậy của cảnh báo CNAME treo
                sub_node.extra_props["dangling_cname_target"] = dangling_target;
            }

            if (is_apex) {
                if (dangling) {
                    auto& apex = kg.nodes.at(apex_id);
                    apex.is_dangling_cname = true;
                    apex.confidence = dangling_conf;
                    apex.extra_props["dangling_cname_target"] = dangling_target;
                }
                continue;
            }
            sub_node.extra_props["apex"] = t.apex_domain;
            kg.upsert_node(sub_node);
            kg.upsert_edge(sub_id, apex_id, RelationType::SUBDOMAIN_OF, "passive_osint", ts, 0.95);
        }

        for (const auto& [fqdn, ips] : fqdn_to_ips) {
            if (!Utils::in_scope(fqdn, t.apex_domain)) continue;
            std::string host_node_id = (fqdn == t.apex_domain) ? ("domain:" + fqdn) : ("sub:" + fqdn);
            for (const auto& ip : ips) {
                std::string ip_id = "ip:" + ip;
                GraphNode ip_node;
                ip_node.id = ip_id;
                ip_node.type = EntityType::IPAddress;
                ip_node.label = ip;
                ip_node.first_seen = ts;
                ip_node.last_seen = ts;
                ip_node.source = "passive_dns";
                ip_node.is_wildcard = wildcard_ip_set.count(ip) > 0;

                std::string asn_str = t.ip_to_asn.count(ip) ? t.ip_to_asn.at(ip) : "ASN-UNMAPPED";
                std::string raw_prov_type = t.ip_to_provider_type.count(ip) ? t.ip_to_provider_type.at(ip) : "";
                std::string prov_type = EntityResolver::classify_provider(asn_str, raw_prov_type);
                ip_node.provider_type = prov_type;

                size_t shared_count = ip_shared_hosts[ip].size();
                ip_node.extra_props["shared_fqdn_count"] = std::to_string(shared_count);
                if (t.ip_to_cidr.count(ip)) {
                    ip_node.extra_props["cidr"] = t.ip_to_cidr.at(ip);
                }
                kg.upsert_node(ip_node);
                kg.upsert_edge(host_node_id, ip_id, RelationType::RESOLVES_TO, "passive_dns", ts, 0.9);

                std::string asn_id = "asn:" + asn_str;
                GraphNode asn_node;
                asn_node.id = asn_id;
                asn_node.type = EntityType::IPBlock_ASN;
                asn_node.label = asn_str;
                asn_node.first_seen = ts;
                asn_node.last_seen = ts;
                asn_node.source = "bgp_asn_passive";
                asn_node.provider_type = prov_type;
                kg.upsert_node(asn_node);
                kg.upsert_edge(ip_id, asn_id, RelationType::LOCATED_IN_ASN, "bgp_asn_passive", ts, 0.9);

                std::string prov_id = "prov:" + prov_type + ":" + asn_str;
                GraphNode prov_node;
                prov_node.id = prov_id;
                prov_node.type = EntityType::CloudOrCDNProvider;
                prov_node.label = asn_str + " [" + prov_type + "]";
                prov_node.first_seen = ts;
                prov_node.last_seen = ts;
                prov_node.source = "infra_classification";
                prov_node.provider_type = prov_type;
                kg.upsert_node(prov_node);
                kg.upsert_edge(ip_id, prov_id, RelationType::HOSTED_ON_OR_CDN, "infra_classification", ts, 0.85,
                               {{"provider_type", prov_type}});
            }
        }

        for (const auto& sv : t.passive_services) {
            std::string ip_id = "ip:" + sv.ip;
            if (kg.nodes.find(ip_id) == kg.nodes.end()) {
                GraphNode ip_node;
                ip_node.id = ip_id;
                ip_node.type = EntityType::IPAddress;
                ip_node.label = sv.ip;
                ip_node.first_seen = ts;
                ip_node.last_seen = ts;
                ip_node.source = sv.source;
                kg.upsert_node(ip_node);
            }
            std::string svc_id = "svc:" + sv.ip + ":" + std::to_string(sv.port) + "/" + sv.protocol;
            GraphNode svc_node;
            svc_node.id = svc_id;
            svc_node.type = EntityType::PortService;
            svc_node.label = std::to_string(sv.port) + "/" + sv.protocol + " (" + sv.service_name + ")";
            svc_node.first_seen = ts;
            svc_node.last_seen = ts;
            svc_node.source = sv.source;
            svc_node.extra_props["port"] = std::to_string(sv.port);
            svc_node.extra_props["service"] = sv.service_name;
            if (!sv.banner_hint.empty()) {
                svc_node.extra_props["banner_hint"] = sv.banner_hint;
            }
            kg.upsert_node(svc_node);
            kg.upsert_edge(ip_id, svc_id, RelationType::RUNS_SERVICE, sv.source, ts, 0.85);
        }

        for (const auto& cert : t.certificates) {
            std::string cert_id = "cert:" + cert.cn_or_san + ":" + cert.issuer;
            GraphNode cert_node;
            cert_node.id = cert_id;
            cert_node.type = EntityType::Certificate;
            cert_node.label = "TLS: " + cert.cn_or_san;
            cert_node.first_seen = ts;
            cert_node.last_seen = ts;
            cert_node.source = cert.source;
            cert_node.extra_props["issuer"] = cert.issuer;
            if (!cert.not_after.empty()) {
                cert_node.extra_props["not_after"] = cert.not_after;
            }
            kg.upsert_node(cert_node);

            std::string target_id = (cert.cn_or_san == t.apex_domain)
                                       ? ("domain:" + cert.cn_or_san)
                                       : ("sub:" + cert.cn_or_san);
            if (kg.nodes.find(target_id) != kg.nodes.end()) {
                kg.upsert_edge(cert_id, target_id, RelationType::ISSUED_FOR, cert.source, ts, 0.9);
            }
        }

        ingest_leaks(t, apex_id, opt);
    }
}
