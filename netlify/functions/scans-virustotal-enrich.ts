import type { Config, Context } from "@netlify/functions";
import { getScan, getSetting, saveScan } from "../../db";
import { requireSession } from "../../lib/auth";
import { errorResponse, jsonResponse } from "../../lib/http";
import { assessRisk } from "../../lib/risk";
import { extractPublicIocsFromScan, lookupThreatIntel } from "../../lib/threatIntel";

export default async function handler(req: Request, context: Context): Promise<Response> {
  if (req.method !== "POST") {
    return errorResponse("Method not allowed.", 405);
  }
  const auth = await requireSession(req);
  if (auth.error) return auth.error;

  const scanId = decodeURIComponent(String(context.params.scanId || "")).trim();
  const rec = await getScan(scanId);
  if (!rec) return errorResponse("Assessment not found.", 404);
  if (["running", "queued", "cancelling"].includes(rec.status)) {
    return errorResponse("Wait until the assessment finishes before running Threat Intel enrichment.", 409);
  }

  const iocs = extractPublicIocsFromScan(rec);
  if (!iocs.length) {
    return jsonResponse({
      iocs_checked: 0,
      results: [],
      scan: rec,
      message: "No public domains or external URLs were observed in this scan.",
    });
  }

  const vtKey = (await getSetting("virustotal_api_key", "")) || (process.env.VIRUSTOTAL_API_KEY || "").trim();
  const existingKeys = new Set(rec.findings.map((f) => `${f.rule_id}|${f.evidence}`));
  const results: Array<Record<string, unknown>> = [];
  let addedAny = false;

  for (const item of iocs) {
    try {
      const vtRes = await lookupThreatIntel(item.indicator, vtKey, item.indicator_type);
      results.push({ ...vtRes, source: item.source });
      if (vtRes.verdict === "malicious" || vtRes.verdict === "suspicious") {
        const isMal = vtRes.verdict === "malicious";
        const ruleId = isMal ? "VT-THREAT-MALICIOUS" : "VT-THREAT-SUSPICIOUS";
        const ev =
          `Observed indicator '${vtRes.indicator}' (${vtRes.indicator_type}) from ${item.source}: ` +
          `${vtRes.malicious} malicious, ${vtRes.suspicious} suspicious out of ${vtRes.total_engines} engines.`;
        if (!existingKeys.has(`${ruleId}|${ev}`)) {
          const idx = rec.findings.length + 1;
          const [hostIp, portStr] = item.source.split(":", 2);
          rec.findings.push({
            finding_id: `FND-${String(idx).padStart(4, "0")}`,
            rule_id: ruleId,
            title: `VirusTotal Flagged External Indicator (${vtRes.indicator})`,
            severity: isMal ? "critical" : "high",
            category: "Threat Intelligence",
            host_ip: hostIp || rec.target,
            port: portStr && /^\d+$/.test(portStr) ? Number(portStr) : null,
            protocol: "tcp",
            service: "virustotal",
            description: `Threat intelligence flagged external indicator '${vtRes.indicator}' observed during service analysis.`,
            evidence: ev,
            remediation:
              "Investigate why this host references the flagged domain/URL, block malicious destinations at DNS/firewall, and inspect host processes.",
            context_note:
              "Threat intelligence detections reflect external vendor verdicts; verify whether the reference is authorized or compromised.",
          });
          existingKeys.add(`${ruleId}|${ev}`);
          addedAny = true;
        }
      }
    } catch (err) {
      results.push({
        indicator: item.indicator,
        error: err instanceof Error ? err.message : "Lookup error",
        source: item.source,
      });
    }
  }

  if (addedAny) {
    const assessed = assessRisk(rec.summary.devices_scanned, rec.devices, rec.findings);
    rec.findings = assessed.findings;
    rec.devices = assessed.devices;
    rec.summary = assessed.summary;
    await saveScan(rec);
  }

  return jsonResponse({ iocs_checked: iocs.length, results, scan: rec });
}

export const config: Config = {
  path: "/api/scans/:scanId/virustotal-enrich",
};
