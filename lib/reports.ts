import type { ApiScanRecord } from "../db";

const AUTHORIZED_USE_NOTICE =
  "Authorized use only. SENTINELSCOPE must be used only on devices and networks that the operator owns or has explicit permission to assess. Obtain approval from the network owner before scanning. Do not use the application to access, disrupt, or test third-party systems without authorization.";

const SCOPE_AND_LIMITATIONS = [
  "Intended only for networks and systems that the user owns or has explicit permission to assess.",
  "Private LAN scanning executes locally through the user's authorized Windows LAN Agent.",
  "Focuses on selected TCP services and a defined set of common configuration and HTTP security-header checks.",
  "An open port or detected service is not automatically a vulnerability; findings must be interpreted in context.",
  "SENTINELSCOPE does not exploit vulnerabilities, bypass access controls, or make unauthorized changes to target systems.",
];

function escapeHtml(val: unknown): string {
  return String(val ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function generateJsonReport(scan: ApiScanRecord): string {
  return JSON.stringify(
    {
      report_metadata: {
        application: "SENTINELSCOPE",
        version: "2.0.0",
        report_schema: "1.0",
        generated_at_utc: new Date().toISOString(),
        platform: "Netlify Cloud + Windows LAN Agent",
      },
      authorized_use_notice: AUTHORIZED_USE_NOTICE,
      scope_and_limitations: SCOPE_AND_LIMITATIONS,
      assessment: scan,
    },
    null,
    2
  );
}

export function generateHtmlReport(scan: ApiScanRecord): string {
  const generatedAt = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";
  const summary = scan.summary;
  const counts = summary.severity_counts || {};

  const deviceRows = scan.devices.map((dev) => {
    const portsHtml =
      (dev.ports || [])
        .map(
          (p) =>
            `<code>${p.port}/${escapeHtml(p.protocol)}</code> (${escapeHtml(p.service)}${
              p.version ? ` - ${escapeHtml(p.version)}` : ""
            })`
        )
        .join(", ") || '<span class="muted">No open ports detected in selected profile</span>';

    const sc = dev.port_state_counts || {};
    const stateSummary = `<div class='muted' style='font-size:11px;margin-top:4px;'>States: ${
      sc.open ?? (dev.ports || []).length
    } open / ${sc.closed ?? 0} closed / ${sc.filtered ?? 0} filtered</div>`;

    const identityParts = [`<code>${escapeHtml(dev.ip)}</code>`];
    if (dev.hostname) identityParts.push(`<div>${escapeHtml(dev.hostname)}</div>`);
    if (dev.os_guess) identityParts.push(`<div class='muted' style='font-size:11px;'>OS: ${escapeHtml(dev.os_guess)}</div>`);

    let macCell = `<code>${escapeHtml(dev.mac || "—")}</code>`;
    if (dev.vendor) macCell += `<div class='muted' style='font-size:11px;'>${escapeHtml(dev.vendor)}</div>`;

    return (
      `<tr>` +
      `<td>${identityParts.join("")}</td>` +
      `<td>${macCell}</td>` +
      `<td>${escapeHtml(dev.status)}<div class='muted' style='font-size:11px;'>via ${escapeHtml(dev.discovery_method)}</div></td>` +
      `<td><strong>${dev.host_risk_score}/100</strong><div class='muted' style='font-size:11px;'>${escapeHtml(dev.host_posture)}</div></td>` +
      `<td>${portsHtml}${stateSummary}</td>` +
      `</tr>`
    );
  });

  const devicesTableBody = deviceRows.length
    ? deviceRows.join("\n")
    : '<tr><td colspan="5" class="muted">No reachable devices recorded.</td></tr>';

  const findingCards = scan.findings.map((f) => {
    const portLabel = f.port ? `:${f.port}/${escapeHtml(f.protocol)}` : "";
    const sevCls = escapeHtml(f.severity.toLowerCase());
    return `
      <article class="finding-card finding-${sevCls}">
        <div class="finding-head">
          <div>
            <span class="badge badge-${sevCls}">${escapeHtml(f.severity.toUpperCase())}</span>
            <span class="rule-id">${escapeHtml(f.rule_id)}</span>
            <span class="category-tag">${escapeHtml(f.category)}</span>
          </div>
          <div class="target-ref"><code>${escapeHtml(f.host_ip)}${portLabel}</code> (${escapeHtml(f.service)})</div>
        </div>
        <h3>${escapeHtml(f.title)}</h3>
        <p class="desc">${escapeHtml(f.description)}</p>
        <div class="detail-grid">
          <div class="detail-box">
            <strong>Supporting Evidence</strong>
            <pre>${escapeHtml(f.evidence)}</pre>
          </div>
          <div class="detail-box">
            <strong>Recommended Remediation</strong>
            <p>${escapeHtml(f.remediation)}</p>
          </div>
        </div>
        <p class="context-note"><strong>Context:</strong> ${escapeHtml(f.context_note)}</p>
      </article>
    `;
  });

  const findingsSection = findingCards.length
    ? findingCards.join("\n")
    : '<p class="muted">No security findings were recorded for this assessment.</p>';

  const limitationsItems = SCOPE_AND_LIMITATIONS.map((item) => `<li>${escapeHtml(item)}</li>`).join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SENTINELSCOPE Assessment Report — ${escapeHtml(scan.target)}</title>
  <style>
    :root {
      --bg: #f4f7fa;
      --card: #ffffff;
      --border: #e1e7ef;
      --text: #0f1b2d;
      --muted: #5b6b80;
      --accent: #0f766e;
      --critical: #d92d20;
      --high: #c2410c;
      --medium: #b7791f;
      --low: #1d6fd6;
      --informational: #5b6b80;
    }
    * { box-sizing: border-box; }
    body { margin: 0; padding: 32px 20px; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }
    .container { max-width: 1080px; margin: 0 auto; }
    header { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 22px 26px; margin-bottom: 18px; }
    .brand { font-size: 12px; letter-spacing: 1.5px; color: var(--accent); font-weight: 700; text-transform: uppercase; }
    h1 { margin: 6px 0 10px; font-size: 24px; }
    .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; font-size: 13px; color: var(--muted); }
    .notice { background: #e3f5f5; border: 1px solid #cceeee; border-left: 4px solid var(--accent); padding: 12px 16px; border-radius: 8px; margin-bottom: 20px; font-size: 13px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 14px; margin-bottom: 24px; }
    .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .kpi .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.6px; }
    .kpi .value { font-size: 24px; font-weight: 700; margin-top: 4px; }
    section { margin-bottom: 28px; }
    h2 { font-size: 17px; border-bottom: 1px solid var(--border); padding-bottom: 8px; margin-bottom: 14px; }
    table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; font-size: 13px; }
    th, td { padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
    th { background: #edf1f6; color: var(--muted); font-weight: 600; text-transform: uppercase; font-size: 11px; letter-spacing: 0.5px; }
    code, pre { font-family: Consolas, "Cascadia Code", monospace; font-size: 12px; }
    pre { margin: 6px 0 0; white-space: pre-wrap; word-break: break-word; background: #f4f7fa; padding: 10px; border-radius: 6px; border: 1px solid var(--border); }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #fff; }
    .badge-critical { background: var(--critical); }
    .badge-high { background: var(--high); }
    .badge-medium { background: var(--medium); }
    .badge-low { background: var(--low); }
    .badge-informational { background: var(--informational); }
    .finding-card { background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--border); border-radius: 12px; padding: 16px 18px; margin-bottom: 14px; }
    .finding-critical { border-left-color: var(--critical); }
    .finding-high { border-left-color: var(--high); }
    .finding-medium { border-left-color: var(--medium); }
    .finding-low { border-left-color: var(--low); }
    .finding-informational { border-left-color: var(--informational); }
    .finding-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 8px; }
    .rule-id, .category-tag { font-size: 12px; color: var(--muted); margin-left: 8px; }
    .target-ref { font-size: 13px; color: var(--accent); }
    .finding-card h3 { margin: 4px 0 8px; font-size: 16px; }
    .desc { margin: 0 0 12px; color: #334155; font-size: 14px; }
    .detail-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
    .detail-box { background: #f4f7fa; border: 1px solid var(--border); border-radius: 8px; padding: 12px; font-size: 13px; }
    .detail-box p { margin: 6px 0 0; }
    .context-note { margin: 10px 0 0; font-size: 12px; color: var(--muted); }
    .muted { color: var(--muted); }
    ul.limits { color: var(--muted); font-size: 13px; padding-left: 20px; }
    @media print { body { background: #ffffff; padding: 0; } }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">SENTINELSCOPE — Network Security Assessment Report</div>
      <h1>Target: ${escapeHtml(scan.target)}</h1>
      <div class="meta-grid">
        <div><strong>Scan ID:</strong> <code>${escapeHtml(scan.scan_id)}</code></div>
        <div><strong>Profile:</strong> ${escapeHtml(scan.profile)}</div>
        <div><strong>Engine:</strong> ${escapeHtml(scan.engine)}</div>
        <div><strong>Status:</strong> ${escapeHtml(scan.status)}</div>
        <div><strong>Duration:</strong> ${scan.duration_seconds !== null && scan.duration_seconds !== undefined ? `${scan.duration_seconds}s` : "—"}</div>
        <div><strong>Authorized Owner:</strong> ${escapeHtml(scan.authorized_owner || "Confirmed by Operator")}</div>
        <div><strong>Generated:</strong> ${generatedAt}</div>
      </div>
    </header>
    <div class="notice"><strong>Authorized-Use &amp; Ethical Notice:</strong> ${escapeHtml(AUTHORIZED_USE_NOTICE)}</div>
    <div class="kpi-grid">
      <div class="kpi"><div class="label">Reachable Devices</div><div class="value">${summary.devices_reachable} / ${summary.devices_scanned}</div></div>
      <div class="kpi"><div class="label">Open TCP Ports</div><div class="value">${summary.open_ports_total}</div></div>
      <div class="kpi"><div class="label">Total Findings</div><div class="value">${summary.findings_total}</div></div>
      <div class="kpi"><div class="label">Risk Score</div><div class="value">${summary.risk_score} / 100</div></div>
      <div class="kpi"><div class="label">Exposure Posture</div><div class="value" style="font-size:17px; padding-top:4px;">${escapeHtml(summary.posture_rating)}</div></div>
    </div>
    <section>
      <h2>Severity Breakdown</h2>
      <table>
        <thead><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Informational</th></tr></thead>
        <tbody><tr>
          <td><strong>${counts.critical ?? 0}</strong></td>
          <td><strong>${counts.high ?? 0}</strong></td>
          <td><strong>${counts.medium ?? 0}</strong></td>
          <td><strong>${counts.low ?? 0}</strong></td>
          <td><strong>${counts.informational ?? 0}</strong></td>
        </tr></tbody>
      </table>
    </section>
    <section>
      <h2>Discovered Devices &amp; Open Ports</h2>
      <table>
        <thead><tr><th>Host / OS</th><th>MAC / Vendor</th><th>Status</th><th>Host Risk</th><th>Open TCP Services</th></tr></thead>
        <tbody>${devicesTableBody}</tbody>
      </table>
    </section>
    <section>
      <h2>Evidence-Based Security Findings &amp; Remediation</h2>
      ${findingsSection}
    </section>
    <section>
      <h2>Scope and Limitations</h2>
      <ul class="limits">${limitationsItems}</ul>
    </section>
  </div>
</body>
</html>`;
}
