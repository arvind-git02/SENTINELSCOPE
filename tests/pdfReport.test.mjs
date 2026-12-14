import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import zlib from "node:zlib";
import { createRequire } from "node:module";
import esbuild from "esbuild";

const built = esbuild.buildSync({
  entryPoints: [path.resolve("lib/pdfReport.ts")],
  bundle: true,
  platform: "node",
  format: "cjs",
  write: false,
});

const mod = { exports: {} };
const require = createRequire(import.meta.url);
vm.runInNewContext(built.outputFiles[0].text, {
  module: mod,
  exports: mod.exports,
  require,
  Buffer,
});

const { generatePdfReport } = mod.exports;

function extractDecompressedText(pdfBytes) {
  const raw = Buffer.from(pdfBytes).toString("latin1");
  const streams = [];
  let idx = 0;
  while (true) {
    const startMarker = raw.indexOf("stream\n", idx);
    if (startMarker === -1) break;
    const dataStart = startMarker + "stream\n".length;
    const endMarker = raw.indexOf("\nendstream", dataStart);
    if (endMarker === -1) break;
    const compBuf = Buffer.from(raw.slice(dataStart, endMarker), "latin1");
    streams.push(zlib.inflateSync(compBuf).toString("latin1"));
    idx = endMarker + "\nendstream".length;
  }
  return streams;
}

test("generatePdfReport creates valid multi-page PDF with long wrapped text and all required sections", () => {
  const longUnbrokenToken = "A".repeat(140) + "_END";
  const findings = Array.from({ length: 14 }, (_, i) => ({
    finding_id: `FND-${String(i + 1).padStart(4, "0")}`,
    rule_id: i % 2 === 0 ? "SVC-SMB-01" : "HTTP-HDR-CSP",
    title: `Long Security Finding Title #${i + 1} Covering Detailed Configuration Exposure`,
    severity: i === 0 ? "critical" : i < 4 ? "high" : "medium",
    category: i % 2 === 0 ? "Service Exposure" : "Web Security",
    host_ip: "192.168.10.25",
    port: i % 2 === 0 ? 445 : 443,
    protocol: "tcp",
    service: i % 2 === 0 ? "microsoft-ds" : "https",
    description:
      "Detailed security description explaining why this service configuration increases exposure across internal segments.",
    evidence: `Observed long evidence trace ${longUnbrokenToken} on host interface 192.168.10.25 with multiple attributes.`,
    remediation:
      "Apply Windows Defender Firewall inbound scope restrictions and enable strict TLS/HTTP security response headers.",
    context_note: "Verified during authorized internal audit.",
  }));

  const scan = {
    scan_id: "scan-20261214-test-pdf",
    target: "192.168.10.0/24",
    profile: "standard",
    status: "completed",
    created_at: "2026-12-14T05:00:00Z",
    completed_at: "2026-12-14T05:01:12Z",
    duration_seconds: 72.1,
    engine: "agent-python",
    authorization_confirmed: true,
    authorized_owner: "Test Security Team",
    agent_id: "agt-test01",
    created_by: "admin",
    progress: 100,
    current_stage: "Completed",
    error: null,
    summary: {
      devices_scanned: 254,
      devices_reachable: 2,
      open_ports_total: 4,
      findings_total: findings.length,
      severity_counts: { critical: 1, high: 3, medium: 10, low: 0, informational: 0 },
      risk_score: 85,
      posture_rating: "Critical Risk",
    },
    activity_log: [],
    check_matrix: [],
    devices: [
      {
        ip: "192.168.10.25",
        hostname: "app-srv.local",
        mac: "00:50:56:AA:BB:CC",
        vendor: "VMware",
        os_guess: "Windows Server",
        status: "reachable",
        discovery_method: "tcp-probe",
        latency_ms: 1.4,
        host_risk_score: 85,
        host_posture: "Critical Risk",
        port_state_counts: { open: 2, closed: 46, filtered: 0 },
        ports: [
          { port: 443, protocol: "tcp", state: "open", service: "https", product: "nginx", version: "1.24", banner: "HTTP/1.1 200 OK", tls_info: {}, http_info: {}, extra: {} },
          { port: 445, protocol: "tcp", state: "open", service: "microsoft-ds", product: "SMB", version: "", banner: "", tls_info: {}, http_info: {}, extra: {} },
        ],
      },
    ],
    findings,
  };

  const pdfBytes = generatePdfReport(scan);
  assert.ok(ArrayBuffer.isView(pdfBytes));
  assert.ok(pdfBytes.byteLength > 1000);

  const rawText = Buffer.from(pdfBytes).toString("latin1");
  assert.ok(rawText.startsWith("%PDF-1.4"), "Missing PDF header");
  assert.ok(rawText.includes("%%EOF"), "Missing PDF EOF");

  const pages = extractDecompressedText(pdfBytes);
  assert.ok(pages.length >= 2, `Expected multi-page PDF, got ${pages.length} page(s)`);

  const joined = pages.join("\n");
  for (const expected of [
    "192.168.10.0/24",
    "2026-12-14 05:01:12 UTC",
    "85 / 100",
    "CRITICAL",
    "192.168.10.25",
    "443/tcp",
    "445/tcp",
    "SVC-SMB-01",
    "Recommended Fix:",
    "Scope and Limitations",
    "_END",
    `Page 1 of ${pages.length}`,
    `Page ${pages.length} of ${pages.length}`,
  ]) {
    assert.ok(joined.includes(expected), `Missing expected PDF text: ${expected}`);
  }

  // Write optional scratch copy when debugging visually if directory exists
  const scratchDir = path.resolve(
    "C:/Users/selvi/.gemini/antigravity/brain/1293368f-774a-4ff4-baa8-b2b914cf5033/scratch"
  );
  if (fs.existsSync(scratchDir)) {
    fs.writeFileSync(path.join(scratchDir, "sample_export_test.pdf"), pdfBytes);
  }
});
