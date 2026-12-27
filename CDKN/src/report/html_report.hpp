// Xuất báo cáo HTML tương tác
#pragma once

#include <fstream>
#include "graph/knowledge_graph.hpp"

class InteractiveReportGenerator {
private:
    static std::string color_for_type(EntityType t) {
        switch (t) {
            case EntityType::Organization: return "#38bdf8";
            case EntityType::ApexDomain: return "#facc15";
            case EntityType::Subdomain: return "#60a5fa";
            case EntityType::DNSRecord: return "#a78bfa";
            case EntityType::IPAddress: return "#34d399";
            case EntityType::IPBlock_ASN: return "#f59e0b";
            case EntityType::CloudOrCDNProvider: return "#2dd4bf";
            case EntityType::PortService: return "#fb923c";
            case EntityType::Certificate: return "#c084fc";
            case EntityType::RiskFinding: return "#ef4444";
            case EntityType::Email: return "#f472b6";
            case EntityType::Document: return "#e2e8f0";
            case EntityType::Breach: return "#be123c";
            case EntityType::CodeExposure: return "#a3e635";
        }
        return "#94a3b8";
    }

    static std::string shape_for_type(EntityType t) {
        switch (t) {
            case EntityType::Email: return "triangle";
            case EntityType::Document: return "square";
            case EntityType::Breach: return "star";
            case EntityType::CodeExposure: return "diamond";
            default: return "dot";
        }
    }

    // Chặn chuỗi "</script>" từ dữ liệu OSINT thoát ra khỏi thẻ script
    static std::string safe_dump(const json& j) {
        std::string s = j.dump(-1, ' ', false, json::error_handler_t::replace);
        for (size_t p = 0; (p = s.find('<', p)) != std::string::npos; p += 6) s.replace(p, 1, "\\u003c");
        return s;
    }

public:
    static void generate_html(const std::string& out_path, const KnowledgeGraph& kg, const json& diff_json) {
        json vis_nodes = json::array();
        json vis_edges = json::array();

        for (const auto& [id, n] : kg.nodes) {
            int size = 16;
            if (n.type == EntityType::Organization) size = 30;
            else if (n.type == EntityType::ApexDomain) size = 24;
            else if (n.type == EntityType::RiskFinding) size = 22;
            else if (n.type == EntityType::IPBlock_ASN || n.type == EntityType::CloudOrCDNProvider) size = 20;

            vis_nodes.push_back({
                {"id", n.id},
                {"label", n.label},
                {"group", entity_type_to_string(n.type)},
                {"color", color_for_type(n.type)},
                {"shape", shape_for_type(n.type)},
                {"size", size},
                {"risk_level", n.risk_level},
                {"risk_score", n.risk_score},
                {"is_wildcard", n.is_wildcard},
                {"is_dangling_cname", n.is_dangling_cname},
                {"provider_type", n.provider_type},
                {"confidence", n.confidence},
                {"source", n.source},
                {"reasons", n.reasons},
                {"extra_props", n.extra_props}
            });
        }

        for (const auto& e : kg.edges) {
            vis_edges.push_back({
                {"id", e.id},
                {"from", e.from},
                {"to", e.to},
                {"label", relation_type_to_string(e.relation)},
                {"arrows", "to"},
                {"confidence", e.confidence},
                {"source", e.source}
            });
        }

        std::ofstream ofs(out_path);
        ofs << R"HTML(<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8" />
<title>EASM Knowledge Graph Report</title>
<script src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
<style>
  body { margin:0; font-family: Arial, sans-serif; background:#0b1120; color:#e2e8f0; display:grid; grid-template-columns: minmax(0,1fr) 360px; grid-template-rows:100vh; height:100vh; overflow:hidden; }
  #graph-panel { position:relative; min-height:0; overflow:hidden; border-right:1px solid #1e293b; }
  #toolbar { position:absolute; top:12px; left:12px; z-index:10; background:rgba(15,23,42,0.92); padding:10px 12px; border-radius:8px; border:1px solid #334155; display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  select, input, button { background:#1e293b; color:#f8fafc; border:1px solid #475569; border-radius:4px; padding:5px 8px; font-size:12px; }
  button { cursor:pointer; }
  button:hover { background:#334155; }
  .kpi-grid { display:grid; grid-template-columns:repeat(2,1fr); gap:6px; margin-bottom:10px; }
  .kpi { background:#1e293b; border:1px solid #334155; border-radius:6px; padding:7px 9px; font-size:11px; color:#94a3b8; }
  .kpi strong { display:block; font-size:16px; color:#f8fafc; }
  .diff-link { color:#38bdf8; cursor:pointer; text-decoration:underline; }
  #network { position:absolute; inset:0; }
  #side-panel { min-height:0; padding:16px; overflow-y:auto; background:#0f172a; }
  h2 { font-size:16px; color:#38bdf8; margin:0 0 10px 0; }
  h3 { font-size:13px; color:#94a3b8; margin:14px 0 6px 0; text-transform:uppercase; }
  .card { background:#1e293b; border:1px solid #334155; border-radius:6px; padding:10px; margin-bottom:10px; font-size:12px; }
  .badge { display:inline-block; padding:2px 6px; border-radius:4px; font-weight:bold; font-size:11px; }
  .CRITICAL { background:#991b1b; color:#fecaca; }
  .HIGH { background:#9a3412; color:#fed7aa; }
  .MEDIUM { background:#854d0e; color:#fef08a; }
  .LOW { background:#166534; color:#bbf7d0; }
  ul { margin:4px 0 0 16px; padding:0; }
  #assets { width:100%; border-collapse:collapse; }
  #assets td, #assets th { text-align:left; padding:4px; border-bottom:1px solid #334155; word-break:break-all; }
  #assets tr[data-id] { cursor:pointer; }
</style>
</head>
<body>
<div id="graph-panel">
  <div id="toolbar">
    <input id="searchBox" type="text" placeholder="Tìm thực thể (domain, IP, ASN...)" />
    <select id="typeFilter">
      <option value="ALL">Tất cả loại thực thể</option>
      <option value="Organization">Organization</option>
      <option value="ApexDomain">ApexDomain</option>
      <option value="Subdomain">Subdomain</option>
      <option value="DNSRecord">DNSRecord</option>
      <option value="IPAddress">IPAddress</option>
      <option value="IPBlock_ASN">IPBlock_ASN</option>
      <option value="CloudOrCDNProvider">CloudOrCDNProvider</option>
      <option value="PortService">PortService</option>
      <option value="Certificate">Certificate</option>
      <option value="RiskFinding">RiskFinding</option>
      <option value="Email">Email</option>
      <option value="Document">Document</option>
      <option value="Breach">Breach</option>
      <option value="CodeExposure">CodeExposure</option>
      <option value="LEAKS">Chỉ lớp rò rỉ dữ liệu</option>
    </select>
    <select id="riskFilter">
      <option value="ALL">Mọi mức rủi ro</option>
      <option value="CRITICAL">CRITICAL</option>
      <option value="HIGH">HIGH</option>
      <option value="MEDIUM">MEDIUM</option>
      <option value="LOW">LOW</option>
    </select>
    <button id="togglePhysics" type="button">Physics: Tắt sau ổn định</button>
    <span style="font-size:12px">▲ Email &nbsp; ■ Tài liệu &nbsp; ★ Vụ rò rỉ &nbsp; ◆ Mã lộ</span>
  </div>
  <div id="network"></div>
</div>
<div id="side-panel">
  <h2>EASM Knowledge Graph Inspector</h2>
  <div id="kpiBox" class="kpi-grid"></div>
  <div id="inspector" class="card">Chọn một nút trên đồ thị để xem thuộc tính ngữ nghĩa, lý do suy luận rủi ro và đường đi liên kết.</div>
  <h3>Snapshot Diff Summary</h3>
  <div id="diffBox" class="card"></div>
  <h3>Kiểm kê tài sản</h3>
  <div class="card"><table id="assets"></table></div>
</div>
<script>
const rawNodes = )HTML" << safe_dump(vis_nodes) << R"HTML(;
const rawEdges = )HTML" << safe_dump(vis_edges) << R"HTML(;
const diffData = )HTML" << safe_dump(diff_json) << R"HTML(;

const nodesDS = new vis.DataSet(rawNodes);
const edgesDS = new vis.DataSet(rawEdges);
const network = new vis.Network(document.getElementById('network'), { nodes: nodesDS, edges: edgesDS }, {
  physics: { stabilization: { iterations: 120 }, barnesHut: { gravitationalConstant: -26000, springLength: 150 } },
  edges: { font: { size: 10, color: '#94a3b8', strokeWidth: 0 }, smooth: { type: 'continuous' } },
  nodes: { font: { color: '#f8fafc', size: 12 } }
});

let physicsOn = true;
const physBtn = document.getElementById('togglePhysics');
network.once('stabilizationIterationsDone', () => {
  physicsOn = false;
  network.setOptions({ physics: false });
  physBtn.textContent = 'Physics: Tắt';
});
physBtn.addEventListener('click', () => {
  physicsOn = !physicsOn;
  network.setOptions({ physics: physicsOn });
  physBtn.textContent = physicsOn ? 'Physics: Bật' : 'Physics: Tắt';
});

function focusNode(id) {
  if (!rawNodes.some(n => n.id === id)) return;
  network.selectNodes([id]);
  network.focus(id, { scale: 1.2, animation: true });
  showNode(id);
  document.getElementById('side-panel').scrollTop = 0;
}

const subCount = rawNodes.filter(n => n.group === 'Subdomain').length;
const shadowCount = rawNodes.filter(n => (n.extra_props || {}).managed_in_inventory === 'false').length;
const highCount = rawNodes.filter(n => (n.risk_level === 'HIGH' || n.risk_level === 'CRITICAL') && n.group !== 'RiskFinding').length;
const danglingCount = rawNodes.filter(n => n.is_dangling_cname && n.group !== 'DNSRecord').length;
document.getElementById('kpiBox').innerHTML = `
  <div class="kpi"><strong>${rawNodes.length} / ${rawEdges.length}</strong>Nodes / Edges</div>
  <div class="kpi"><strong>${subCount}</strong>Subdomains</div>
  <div class="kpi"><strong>${highCount}</strong>Tài sản HIGH/CRIT</div>
  <div class="kpi"><strong>${shadowCount} / ${danglingCount}</strong>Shadow IT / CNAME treo</div>
`;

function applyFilters() {
  const q = document.getElementById('searchBox').value.toLowerCase().trim();
  const t = document.getElementById('typeFilter').value;
  const r = document.getElementById('riskFilter').value;
  const updates = rawNodes.map(n => {
    const matchQ = !q || n.label.toLowerCase().includes(q) || n.id.toLowerCase().includes(q);
    const leakGroups = ['ApexDomain', 'Subdomain', 'Email', 'Document', 'Breach', 'CodeExposure', 'RiskFinding'];
    const matchT = (t === 'ALL') || (n.group === t) || (t === 'LEAKS' && leakGroups.includes(n.group));
    const matchR = (r === 'ALL') || (n.risk_level === r);
    return { id: n.id, hidden: !(matchQ && matchT && matchR) };
  });
  nodesDS.update(updates);
}
document.getElementById('searchBox').addEventListener('input', applyFilters);
document.getElementById('typeFilter').addEventListener('change', applyFilters);
document.getElementById('riskFilter').addEventListener('change', applyFilters);

const esc = v => String(v).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);

function showNode(id) {
  const n = rawNodes.find(x => x.id === id);
  if (!n) return;
  const connectedEdges = rawEdges.filter(e => e.from === id || e.to === id);
  const paths = connectedEdges.map(e => `${e.from} --[${e.label}]--> ${e.to}`);
  let reasonsHtml = (n.reasons && n.reasons.length)
    ? `<ul>${n.reasons.map(x => `<li>${esc(x)}</li>`).join('')}</ul>`
    : '<div>Không có cảnh báo đặc biệt.</div>';
  document.getElementById('inspector').innerHTML = `
    <div><strong>ID:</strong> ${esc(n.id)}</div>
    <div><strong>Type:</strong> ${n.group} | <strong>Confidence:</strong> ${n.confidence}</div>
    <div><strong>Risk:</strong> <span class="badge ${n.risk_level}">${n.risk_level} (${n.risk_score})</span></div>
    <div><strong>Provider Type:</strong> ${n.provider_type} | <strong>Wildcard:</strong> ${n.is_wildcard} | <strong>Dangling CNAME:</strong> ${n.is_dangling_cname}</div>
    <div><strong>Source:</strong> ${esc(n.source)}</div>
    ${Object.entries(n.extra_props || {}).map(([k, v]) => `<div><strong>${esc(k)}:</strong> ${esc(v)}</div>`).join('')}
    <h3>Risk Reasoning</h3>${reasonsHtml}
    <h3>Connected Relations (${paths.length})</h3>
    <ul>${paths.map(p => `<li>${esc(p)}</li>`).join('')}</ul>
  `;
}
network.on('click', p => { if (p.nodes.length) showNode(p.nodes[0]); });

const assetTypes = ['ApexDomain', 'Subdomain', 'IPAddress', 'PortService', 'Email', 'Document', 'CodeExposure'];
const assets = rawNodes.filter(n => assetTypes.includes(n.group)).sort((a, b) => b.risk_score - a.risk_score);
const table = document.getElementById('assets');
table.innerHTML = '<tr><th>Tài sản</th><th>Loại</th><th>Rủi ro</th></tr>' + assets.map(n => `
  <tr data-id="${esc(n.id)}"><td>${esc(n.label)}${(n.extra_props || {}).managed_in_inventory === 'false' ? ' <span class="badge HIGH">Shadow IT</span>' : ''}</td>
  <td>${n.group}</td><td><span class="badge ${n.risk_level}">${n.risk_score}</span></td></tr>`).join('');
table.addEventListener('click', e => {
  const row = e.target.closest('tr[data-id]');
  if (row) focusNode(row.dataset.id);
});

const renderList = (items, fmt) => {
  if (!items || !items.length) return '';
  const shown = items.slice(0, 15).map(fmt).join('');
  const more = items.length > 15 ? `<li>... (+${items.length - 15} mục khác)</li>` : '';
  return `<ul>${shown}${more}</ul>`;
};
const added = diffData.added_nodes || [];
const removed = diffData.removed_nodes || [];
const rchanges = diffData.risk_changes || [];
const diffEl = document.getElementById('diffBox');
diffEl.innerHTML = `
  ${diffData.note ? `<div>⚠ ${esc(diffData.note)}</div>` : ''}
  <div><strong>Added Nodes:</strong> ${added.length}</div>
  ${renderList(added, n => `<li><span class="diff-link" data-id="${esc(n.id)}">[${esc(n.type)}] ${esc(n.label)}</span></li>`)}
  <div><strong>Removed Nodes:</strong> ${removed.length}</div>
  ${renderList(removed, n => `<li>[${esc(n.type)}] ${esc(n.label)}</li>`)}
  <div><strong>Risk Score/Level Changes:</strong> ${rchanges.length}</div>
  ${renderList(rchanges, c => `<li><span class="diff-link" data-id="${esc(c.id)}">${esc(c.label)}</span>: ${c.old_score} (${esc(c.old_level)}) → ${c.new_score} (${esc(c.new_level)})</li>`)}
  <div><strong>Relation Changes:</strong> ${(diffData.relationship_changes || []).length}</div>
`;
diffEl.addEventListener('click', e => {
  const el = e.target.closest('[data-id]');
  if (el) focusNode(el.dataset.id);
});
</script>
</body>
</html>
)HTML";
    }
};
