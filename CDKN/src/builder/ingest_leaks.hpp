// Dựng node/cạnh cho email, tài liệu, rò rỉ, mã lộ
#pragma once

#include "builder/graph_builder.hpp"

inline void EasmGraphEngine::ingest_leaks(const PassiveTargetInput& t, const std::string& apex_id, const OnlineOptions& opt) {
    auto emails = t.emails;
    auto documents = t.documents;
    auto breaches = t.breaches;
    auto code_hits = t.code_hits;
    const std::string& domain = t.apex_domain;

    if (opt.emails)
        for (const auto& e : LeakHarvester::fetch_hunter_emails(domain)) emails.push_back({e, "hunter"});
    if (opt.docs)
        for (const auto& u : LeakHarvester::fetch_wayback_documents(domain)) documents.push_back({u, "wayback"});
    if (opt.leaks)
        for (const auto& [mail, names] : LeakHarvester::fetch_hibp_domain(domain))
            for (const auto& name : names) breaches.push_back({mail, name, "hibp"});
    if (opt.code)
        for (const auto& [url, kw] : LeakHarvester::fetch_github_code(domain))
            code_hits.push_back({url, kw, "github_search"});

    auto add_email = [&](const std::string& raw, const std::string& source) -> std::string {
        std::string mail = Utils::to_lower_trim(raw);
        auto at = mail.find('@');
        // chỉ nhận email thuộc domain mục tiêu
        if (at == std::string::npos || !Utils::in_scope(mail.substr(at + 1), domain)) return "";
        std::string shown = opt.show_emails ? mail : LeakHarvester::mask_email(mail);
        std::string id = "email:" + LeakHarvester::stable_hash(mail);
        add_node(id, EntityType::Email, shown, source, 0.85);
        kg.upsert_edge(id, apex_id, RelationType::BELONGS_TO, source, ts, 0.85);
        return id;
    };

    for (const auto& e : emails) add_email(e.address, e.source);

    for (const auto& b : breaches) {
        std::string email_id = add_email(b.email, b.source);
        if (email_id.empty() || b.breach.empty()) continue;
        std::string breach_id = "breach:" + Utils::to_lower_trim(b.breach);
        add_node(breach_id, EntityType::Breach, b.breach, b.source, 0.9);
        kg.upsert_edge(email_id, breach_id, RelationType::APPEARS_IN_BREACH, b.source, ts, 0.9);
    }

    for (const auto& d : documents) {
        if (d.url.empty()) continue;
        const auto [path, name] = Utils::normalize_document(d.url);
        std::string id = "doc:" + path;
        add_node(id, EntityType::Document, name, d.source, 0.8, {{"url", path}});

        // Gắn vào subdomain chứa tài liệu nếu đã có trên đồ thị, nếu không gắn vào apex
        std::string host = EntityResolver::normalize_domain(path.substr(0, path.find_first_of("/#")));
        if (!Utils::in_scope(host, domain)) host = domain;
        std::string owner = kg.nodes.count("sub:" + host) ? "sub:" + host : apex_id;
        kg.upsert_edge(owner, id, RelationType::PUBLISHES_DOCUMENT, d.source, ts, 0.8);
    }

    std::map<std::string, std::set<std::string>> code_keywords;
    std::map<std::string, std::string> code_source;
    for (const auto& c : code_hits) {
        if (c.url.empty()) continue;
        std::string url = Utils::stable_code_url(c.url);
        code_keywords[url].insert(c.keyword);
        code_source[url] = c.source;
    }
    for (const auto& [url, words] : code_keywords) {
        std::string joined;
        for (const auto& w : words) joined += (joined.empty() ? "" : ", ") + w;
        std::string id = "code:" + url;
        add_node(id, EntityType::CodeExposure, url.substr(url.find_last_of('/') + 1),
                 code_source[url], 0.5, {{"url", url}, {"keyword", joined}});
        kg.upsert_edge(apex_id, id, RelationType::MENTIONED_IN_CODE, code_source[url], ts, 0.5);
    }
}
