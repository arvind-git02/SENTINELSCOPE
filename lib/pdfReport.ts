import zlib from "node:zlib";
import type { ApiScanRecord } from "../db";

const AUTHORIZED_USE_NOTICE =
  "Authorized use only. SENTINELSCOPE must be used only on devices and networks that the operator owns or has explicit permission to assess. Obtain approval from the network owner before scanning. Do not use the application to access, disrupt, or test third-party systems without authorization.";

const SCOPE_AND_LIMITATIONS = [
  "Intended only for networks and systems that the user owns or has explicit permission to assess.",
  "Private LAN scanning executes locally through the user's authorized LAN Agent.",
  "Focuses on selected TCP services and a defined set of common configuration and HTTP security-header checks.",
  "An open port or detected service is not automatically a vulnerability; findings must be interpreted in context.",
  "SENTINELSCOPE does not exploit vulnerabilities, bypass access controls, or make unauthorized changes to target systems.",
];

const PAGE_W = 595.28;
const PAGE_H = 841.89;
const MARGIN_X = 44;
const TOP_Y = 796;
const BOTTOM_Y = 52;
const CONTENT_W = PAGE_W - MARGIN_X * 2;

type FontKey = "F1" | "F2" | "F3";
type RgbColor = [number, number, number];

const COLORS = {
  text: [15 / 255, 27 / 255, 45 / 255] as RgbColor,
  text2: [51 / 255, 65 / 255, 85 / 255] as RgbColor,
  muted: [91 / 255, 107 / 255, 128 / 255] as RgbColor,
  accent: [15 / 255, 118 / 255, 110 / 255] as RgbColor,
  accentSoft: [227 / 255, 245 / 255, 245 / 255] as RgbColor,
  bg: [244 / 255, 247 / 255, 250 / 255] as RgbColor,
  border: [201 / 255, 211 / 255, 224 / 255] as RgbColor,
  white: [1, 1, 1] as RgbColor,
  critical: [217 / 255, 45 / 255, 32 / 255] as RgbColor,
  high: [194 / 255, 65 / 255, 12 / 255] as RgbColor,
  medium: [183 / 255, 121 / 255, 31 / 255] as RgbColor,
  low: [29 / 255, 111 / 255, 214 / 255] as RgbColor,
  informational: [91 / 255, 107 / 255, 128 / 255] as RgbColor,
};

function severityColor(sev: string): RgbColor {
  const k = (sev || "").toLowerCase();
  if (k === "critical") return COLORS.critical;
  if (k === "high") return COLORS.high;
  if (k === "medium") return COLORS.medium;
  if (k === "low") return COLORS.low;
  return COLORS.informational;
}

function sanitizeAscii(input: unknown): string {
  return String(input ?? "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .replace(/[\u2014\u2013]/g, "-")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201C\u201D]/g, '"')
    .replace(/\u2022/g, "*")
    .replace(/\u00B7/g, "|")
    .replace(/\u2192/g, "->")
    .replace(/[^\x09\x0A\x20-\x7E]/g, "?");
}

function escapePdfStr(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

function wrapLines(rawText: unknown, maxChars: number): string[] {
  const clean = sanitizeAscii(rawText);
  if (!clean.trim()) return ["—".replace("—", "-")];
  const out: string[] = [];
  const paragraphs = clean.split("\n");
  for (const para of paragraphs) {
    const trimmed = para.replace(/\t/g, "  ").trimEnd();
    if (!trimmed) {
      out.push("");
      continue;
    }
    const words = trimmed.split(/\s+/);
    let line = "";
    for (const word of words) {
      if (word.length > maxChars) {
        if (line) {
          out.push(line);
          line = "";
        }
        for (let i = 0; i < word.length; i += maxChars) {
          out.push(word.slice(i, i + maxChars));
        }
        continue;
      }
      const candidate = line ? `${line} ${word}` : word;
      if (candidate.length <= maxChars) {
        line = candidate;
      } else {
        out.push(line);
        line = word;
      }
    }
    if (line) out.push(line);
  }
  return out.length ? out : ["-"];
}

function maxCharsForWidth(widthPt: number, fontSize: number, mono = false): number {
  const avgFactor = mono ? 0.61 : 0.52;
  return Math.max(16, Math.floor(widthPt / (fontSize * avgFactor)));
}

class PdfDocBuilder {
  private pages: string[][] = [];
  private current: string[] = [];
  private y = TOP_Y;

  constructor() {
    this.startPage();
  }

  get cursorY(): number {
    return this.y;
  }

  startPage(): void {
    this.current = [];
    this.pages.push(this.current);
    this.y = TOP_Y;
  }

  ensureSpace(neededHeight: number): void {
    if (this.y - neededHeight < BOTTOM_Y) {
      this.startPage();
    }
  }

  advance(delta: number): void {
    this.y -= delta;
  }

  drawRect(
    x: number,
    yBottom: number,
    w: number,
    h: number,
    fill?: RgbColor,
    stroke?: RgbColor,
    lineWidth = 0.75
  ): void {
    const ops: string[] = ["q"];
    if (fill) {
      ops.push(`${fill[0].toFixed(3)} ${fill[1].toFixed(3)} ${fill[2].toFixed(3)} rg`);
    }
    if (stroke) {
      ops.push(`${lineWidth.toFixed(2)} w`);
      ops.push(`${stroke[0].toFixed(3)} ${stroke[1].toFixed(3)} ${stroke[2].toFixed(3)} RG`);
    }
    ops.push(`${x.toFixed(2)} ${yBottom.toFixed(2)} ${w.toFixed(2)} ${h.toFixed(2)} re`);
    if (fill && stroke) ops.push("B");
    else if (fill) ops.push("f");
    else ops.push("S");
    ops.push("Q");
    this.current.push(ops.join("\n"));
  }

  drawLine(x1: number, y1: number, x2: number, y2: number, stroke: RgbColor, lineWidth = 0.75): void {
    this.current.push(
      `q ${lineWidth.toFixed(2)} w ${stroke[0].toFixed(3)} ${stroke[1].toFixed(3)} ${stroke[2].toFixed(3)} RG ` +
        `${x1.toFixed(2)} ${y1.toFixed(2)} m ${x2.toFixed(2)} ${y2.toFixed(2)} l S Q`
    );
  }

  drawTextLine(text: string, x: number, y: number, font: FontKey, size: number, color: RgbColor): void {
    const safe = escapePdfStr(sanitizeAscii(text));
    this.current.push(
      `BT /${font} ${size.toFixed(1)} Tf ${color[0].toFixed(3)} ${color[1].toFixed(3)} ${color[2].toFixed(3)} rg ` +
        `1 0 0 1 ${x.toFixed(2)} ${y.toFixed(2)} Tm (${safe}) Tj ET`
    );
  }

  drawWrappedBlock(
    text: unknown,
    x: number,
    width: number,
    font: FontKey,
    size: number,
    lineHeight: number,
    color: RgbColor
  ): void {
    const lines = wrapLines(text, maxCharsForWidth(width, size, font === "F3"));
    for (const line of lines) {
      this.ensureSpace(lineHeight + 2);
      if (line) {
        this.drawTextLine(line, x, this.y, font, size, color);
      }
      this.y -= lineHeight;
    }
  }

  drawSectionHeading(title: string): void {
    this.ensureSpace(34);
    this.y -= 6;
    this.drawTextLine(title, MARGIN_X, this.y, "F2", 12.5, COLORS.text);
    this.y -= 6;
    this.drawLine(MARGIN_X, this.y, PAGE_W - MARGIN_X, this.y, COLORS.accent, 1.2);
    this.y -= 14;
  }

  build(footerTitle: string): Uint8Array {
    const total = this.pages.length;
    for (let i = 0; i < total; i++) {
      const pageOps = this.pages[i];
      pageOps.push(
        `q 0.6 w ${COLORS.border[0].toFixed(3)} ${COLORS.border[1].toFixed(3)} ${COLORS.border[2].toFixed(3)} RG ` +
          `${MARGIN_X} 34 m ${PAGE_W - MARGIN_X} 34 l S Q`
      );
      const leftSafe = escapePdfStr(sanitizeAscii(footerTitle).slice(0, 86));
      pageOps.push(
        `BT /F1 8.0 Tf ${COLORS.muted[0].toFixed(3)} ${COLORS.muted[1].toFixed(3)} ${COLORS.muted[2].toFixed(3)} rg ` +
          `1 0 0 1 ${MARGIN_X} 22 Tm (${leftSafe}) Tj ET`
      );
      const rightTxt = escapePdfStr(`Page ${i + 1} of ${total}`);
      pageOps.push(
        `BT /F1 8.0 Tf ${COLORS.muted[0].toFixed(3)} ${COLORS.muted[1].toFixed(3)} ${COLORS.muted[2].toFixed(3)} rg ` +
          `1 0 0 1 ${PAGE_W - MARGIN_X - 52} 22 Tm (${rightTxt}) Tj ET`
      );
    }

    // Object ID layout:
    // 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: F3 Courier
    // Then pairs per page: pageObj (6 + 2*i), contentObj (7 + 2*i)
    const objs: Array<{ id: number; body: Buffer }> = [];
    const pageObjIds: number[] = [];

    for (let i = 0; i < total; i++) {
      const pageId = 6 + i * 2;
      const contentId = 7 + i * 2;
      pageObjIds.push(pageId);

      const streamRaw = Buffer.from(this.pages[i].join("\n"), "latin1");
      const compressed = zlib.deflateSync(streamRaw);
      const contentHeader = Buffer.from(
        `<< /Length ${compressed.length} /Filter /FlateDecode >>\nstream\n`,
        "latin1"
      );
      const contentFooter = Buffer.from(`\nendstream`, "latin1");
      objs.push({
        id: contentId,
        body: Buffer.concat([contentHeader, compressed, contentFooter]),
      });

      const pageDict =
        `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${PAGE_W.toFixed(2)} ${PAGE_H.toFixed(2)}] ` +
        `/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${contentId} 0 R >>`;
      objs.push({ id: pageId, body: Buffer.from(pageDict, "latin1") });
    }

    const catalogObj = {
      id: 1,
      body: Buffer.from(`<< /Type /Catalog /Pages 2 0 R >>`, "latin1"),
    };
    const pagesObj = {
      id: 2,
      body: Buffer.from(
        `<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${total} >>`,
        "latin1"
      ),
    };
    const f1Obj = {
      id: 3,
      body: Buffer.from(`<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>`, "latin1"),
    };
    const f2Obj = {
      id: 4,
      body: Buffer.from(`<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>`, "latin1"),
    };
    const f3Obj = {
      id: 5,
      body: Buffer.from(`<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>`, "latin1"),
    };

    const allObjs = [catalogObj, pagesObj, f1Obj, f2Obj, f3Obj, ...objs].sort((a, b) => a.id - b.id);
    const chunks: Buffer[] = [Buffer.from("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n", "binary")];
    let offset = chunks[0].length;
    const offsets: number[] = new Array(allObjs.length + 1).fill(0);

    for (const obj of allObjs) {
      offsets[obj.id] = offset;
      const head = Buffer.from(`${obj.id} 0 obj\n`, "latin1");
      const tail = Buffer.from(`\nendobj\n`, "latin1");
      chunks.push(head, obj.body, tail);
      offset += head.length + obj.body.length + tail.length;
    }

    const xrefStart = offset;
    const xrefLines: string[] = [`xref`, `0 ${allObjs.length + 1}`, `0000000000 65535 f `];
    for (let id = 1; id <= allObjs.length; id++) {
      xrefLines.push(`${String(offsets[id]).padStart(10, "0")} 00000 n `);
    }
    const trailer =
      `${xrefLines.join("\n")}\n` +
      `trailer\n<< /Size ${allObjs.length + 1} /Root 1 0 R >>\n` +
      `startxref\n${xrefStart}\n%%EOF\n`;
    chunks.push(Buffer.from(trailer, "latin1"));

    return new Uint8Array(Buffer.concat(chunks));
  }
}

function formatDateUtc(iso: string | null | undefined): string {
  if (!iso) return "N/A";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return sanitizeAscii(iso);
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function generatePdfReport(scan: ApiScanRecord): Uint8Array {
  const doc = new PdfDocBuilder();
  const summary = scan.summary || {
    devices_scanned: 0,
    devices_reachable: 0,
    open_ports_total: 0,
    findings_total: 0,
    severity_counts: {},
    risk_score: 0,
    posture_rating: "Minimal Exposure",
  };
  const counts = summary.severity_counts || {};

  // Header Banner
  const bannerH = 92;
  doc.drawRect(MARGIN_X, doc.cursorY - bannerH, CONTENT_W, bannerH, COLORS.text);
  doc.drawTextLine("SENTINELSCOPE  |  NETWORK SECURITY ASSESSMENT REPORT", MARGIN_X + 16, doc.cursorY - 22, "F2", 9.0, COLORS.accentSoft);
  const titleLines = wrapLines(`Target: ${scan.target}`, 50);
  doc.drawTextLine(titleLines[0], MARGIN_X + 16, doc.cursorY - 43, "F2", 16.0, COLORS.white);

  const dateStr = formatDateUtc(scan.completed_at || scan.created_at);
  const durStr = scan.duration_seconds !== null && scan.duration_seconds !== undefined ? `${scan.duration_seconds}s` : "N/A";
  doc.drawTextLine(
    `Scan ID: ${scan.scan_id}   |   Date: ${dateStr}`,
    MARGIN_X + 16,
    doc.cursorY - 62,
    "F1",
    8.5,
    COLORS.accentSoft
  );
  doc.drawTextLine(
    `Profile: ${scan.profile}   |   Engine: ${scan.engine}   |   Status: ${scan.status.toUpperCase()}   |   Duration: ${durStr}`,
    MARGIN_X + 16,
    doc.cursorY - 76,
    "F1",
    8.5,
    COLORS.accentSoft
  );
  doc.advance(bannerH + 14);

  // Authorized Notice Callout
  const noticeLines = wrapLines(`Authorized-Use Notice: ${AUTHORIZED_USE_NOTICE}`, maxCharsForWidth(CONTENT_W - 22, 8.5));
  const noticeH = noticeLines.length * 12 + 14;
  doc.ensureSpace(noticeH);
  doc.drawRect(MARGIN_X, doc.cursorY - noticeH, CONTENT_W, noticeH, COLORS.accentSoft, COLORS.border);
  doc.drawRect(MARGIN_X, doc.cursorY - noticeH, 3.5, noticeH, COLORS.accent);
  let ny = doc.cursorY - 15;
  for (const nl of noticeLines) {
    doc.drawTextLine(nl, MARGIN_X + 12, ny, "F1", 8.5, COLORS.text);
    ny -= 12;
  }
  doc.advance(noticeH + 14);

  // KPI + Severity Summary
  doc.drawSectionHeading("Executive Summary & Risk Posture");
  const cardGap = 8;
  const cardW = (CONTENT_W - cardGap * 3) / 4;
  const cardH = 48;
  doc.ensureSpace(cardH + 10);
  const kpis = [
    { label: "RISK SCORE", val: `${summary.risk_score ?? 0} / 100`, sub: summary.posture_rating || "Minimal Exposure" },
    { label: "REACHABLE HOSTS", val: `${summary.devices_reachable ?? 0} / ${summary.devices_scanned ?? 0}`, sub: "In-scope targets" },
    { label: "OPEN TCP PORTS", val: `${summary.open_ports_total ?? 0}`, sub: "Across reachable hosts" },
    { label: "TOTAL FINDINGS", val: `${summary.findings_total ?? 0}`, sub: `Owner: ${scan.authorized_owner || "Confirmed"}` },
  ];
  kpis.forEach((k, idx) => {
    const kx = MARGIN_X + idx * (cardW + cardGap);
    doc.drawRect(kx, doc.cursorY - cardH, cardW, cardH, COLORS.bg, COLORS.border);
    doc.drawTextLine(k.label, kx + 9, doc.cursorY - 13, "F2", 7.2, COLORS.muted);
    doc.drawTextLine(k.val, kx + 9, doc.cursorY - 29, "F2", 12.5, idx === 0 ? COLORS.accent : COLORS.text);
    doc.drawTextLine(k.sub.slice(0, 22), kx + 9, doc.cursorY - 41, "F1", 7.5, COLORS.muted);
  });
  doc.advance(cardH + 12);

  // Severity Summary Strip
  const sevList: Array<{ key: string; label: string; color: RgbColor }> = [
    { key: "critical", label: "CRITICAL", color: COLORS.critical },
    { key: "high", label: "HIGH", color: COLORS.high },
    { key: "medium", label: "MEDIUM", color: COLORS.medium },
    { key: "low", label: "LOW", color: COLORS.low },
    { key: "informational", label: "INFO", color: COLORS.informational },
  ];
  const sevW = (CONTENT_W - 4 * 6) / 5;
  const sevH = 34;
  doc.ensureSpace(sevH + 12);
  sevList.forEach((s, idx) => {
    const sx = MARGIN_X + idx * (sevW + 6);
    doc.drawRect(sx, doc.cursorY - sevH, sevW, sevH, COLORS.white, COLORS.border);
    doc.drawRect(sx, doc.cursorY - 3.5, sevW, 3.5, s.color);
    doc.drawTextLine(s.label, sx + 8, doc.cursorY - 15, "F2", 7.5, s.color);
    doc.drawTextLine(String(counts[s.key] ?? 0), sx + 8, doc.cursorY - 28, "F2", 11.5, COLORS.text);
  });
  doc.advance(sevH + 16);

  // Discovered Devices & Open Ports
  doc.drawSectionHeading(`Discovered Devices & Open Ports (${scan.devices.length})`);
  if (!scan.devices.length) {
    doc.drawWrappedBlock("No reachable devices were recorded for this assessment.", MARGIN_X, CONTENT_W, "F1", 9.5, 13, COLORS.muted);
    doc.advance(6);
  } else {
    for (const dev of scan.devices) {
      const headerLine = `${dev.ip}${dev.hostname ? ` (${dev.hostname})` : ""}  |  Risk: ${dev.host_risk_score}/100 (${dev.host_posture})`;
      const metaLine =
        `Status: ${dev.status} via ${dev.discovery_method || "probe"}` +
        `${dev.latency_ms !== null && dev.latency_ms !== undefined ? ` (${dev.latency_ms}ms)` : ""}` +
        `${dev.mac ? `  |  MAC: ${dev.mac}` : ""}` +
        `${dev.vendor ? ` (${dev.vendor})` : ""}` +
        `${dev.os_guess ? `  |  OS: ${dev.os_guess}` : ""}`;
      const sc = dev.port_state_counts || {};
      const stateLine = `Port states: ${sc.open ?? (dev.ports || []).length} open / ${sc.closed ?? 0} closed / ${sc.filtered ?? 0} filtered`;

      doc.ensureSpace(48);
      doc.drawLine(MARGIN_X, doc.cursorY + 3, PAGE_W - MARGIN_X, doc.cursorY + 3, COLORS.border, 0.7);
      doc.drawWrappedBlock(headerLine, MARGIN_X + 4, CONTENT_W - 8, "F2", 9.8, 13, COLORS.text);
      doc.drawWrappedBlock(metaLine, MARGIN_X + 4, CONTENT_W - 8, "F1", 8.5, 11.5, COLORS.muted);
      doc.drawWrappedBlock(stateLine, MARGIN_X + 4, CONTENT_W - 8, "F1", 8.3, 11.5, COLORS.text2);

      const ports = dev.ports || [];
      if (!ports.length) {
        doc.drawWrappedBlock("Open Ports: None detected in selected profile.", MARGIN_X + 10, CONTENT_W - 14, "F1", 8.5, 11.5, COLORS.muted);
      } else {
        for (const p of ports) {
          const ver = [p.product, p.version].filter(Boolean).join(" ").trim();
          const portLine = `- ${p.port}/${p.protocol} (${p.service || "unknown"})${ver ? ` [${ver}]` : ""}${p.banner ? ` :: ${p.banner.slice(0, 120)}` : ""}`;
          doc.drawWrappedBlock(portLine, MARGIN_X + 10, CONTENT_W - 14, "F3", 8.1, 11, COLORS.text);
        }
      }
      doc.advance(8);
    }
  }

  // Findings & Fixes
  doc.drawSectionHeading(`Security Findings & Recommended Fixes (${scan.findings.length})`);
  if (!scan.findings.length) {
    doc.drawWrappedBlock("No security findings were recorded for this assessment.", MARGIN_X, CONTENT_W, "F1", 9.5, 13, COLORS.muted);
    doc.advance(6);
  } else {
    scan.findings.forEach((f, idx) => {
      const sevCol = severityColor(f.severity);
      const portRef = f.port ? `:${f.port}/${f.protocol}` : "";
      const tagLine = `[${(f.severity || "info").toUpperCase()}]  ${f.rule_id}  |  ${f.category}  |  Target: ${f.host_ip}${portRef} (${f.service})`;

      doc.ensureSpace(72);
      doc.drawLine(MARGIN_X, doc.cursorY + 3, PAGE_W - MARGIN_X, doc.cursorY + 3, COLORS.border, 0.8);
      doc.drawRect(MARGIN_X, doc.cursorY - 14, 3.5, 14, sevCol);
      doc.drawWrappedBlock(`${idx + 1}. ${f.title}`, MARGIN_X + 9, CONTENT_W - 12, "F2", 10.0, 13, COLORS.text);
      doc.drawWrappedBlock(tagLine, MARGIN_X + 9, CONTENT_W - 12, "F2", 8.1, 11, sevCol);

      if (f.description) {
        doc.drawWrappedBlock(f.description, MARGIN_X + 9, CONTENT_W - 12, "F1", 8.7, 12, COLORS.text2);
      }
      if (f.evidence) {
        doc.drawWrappedBlock(`Evidence: ${f.evidence}`, MARGIN_X + 9, CONTENT_W - 12, "F3", 8.0, 11, COLORS.text);
      }
      if (f.remediation) {
        doc.drawWrappedBlock(`Recommended Fix: ${f.remediation}`, MARGIN_X + 9, CONTENT_W - 12, "F1", 8.7, 12, COLORS.accent);
      }
      if (f.context_note) {
        doc.drawWrappedBlock(`Context: ${f.context_note}`, MARGIN_X + 9, CONTENT_W - 12, "F1", 8.1, 11, COLORS.muted);
      }
      doc.advance(8);
    });
  }

  // Scope & Limitations
  doc.drawSectionHeading("Scope and Limitations");
  for (const item of SCOPE_AND_LIMITATIONS) {
    doc.drawWrappedBlock(`* ${item}`, MARGIN_X + 4, CONTENT_W - 8, "F1", 8.8, 12.5, COLORS.text2);
  }

  return doc.build(`SENTINELSCOPE Audit Report  |  ${scan.target}  |  ${scan.scan_id}`);
}
