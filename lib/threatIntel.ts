import type { ApiScanRecord } from "../db";
import { isLocalOrPrivateIpv4 } from "./validators";

const HASH_RE = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

export interface FlaggedEngine {
  engine: string;
  category: string;
  result: string;
}

export interface ThreatIntelResult {
  found: boolean;
  source_mode?: string;
  indicator: string;
  indicator_type: string;
  verdict: string;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  total_engines: number;
  reputation: number;
  label: string;
  country: string;
  flagged_engines: FlaggedEngine[];
  vt_link: string;
  message?: string;
  cached?: boolean;
  source?: string;
}

export function maskApiKey(key: string): string {
  const cleaned = (key || "").trim();
  if (!cleaned) return "";
  if (cleaned.length <= 6) return "••••";
  return `••••${cleaned.slice(-4)}`;
}

export function detectIndicatorType(
  indicator: string,
  explicitType = "auto"
): { indType: "file_hash" | "ip" | "domain" | "url"; normalized: string } {
  const raw = (indicator || "").trim();
  if (!raw) throw new Error("Indicator value is required.");
  if (raw.length > 512) throw new Error("Indicator is too long.");

  const kind = (explicitType || "auto").trim().toLowerCase();
  if (!["auto", "file_hash", "ip", "domain", "url"].includes(kind)) {
    throw new Error("Unsupported indicator type.");
  }

  if (kind === "url" || (kind === "auto" && (raw.startsWith("http://") || raw.startsWith("https://")))) {
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      throw new Error("Invalid URL. Must begin with http:// or https://.");
    }
    if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) {
      throw new Error("Invalid URL. Must begin with http:// or https://.");
    }
    if (isLocalOrPrivateIpv4(parsed.hostname) || parsed.hostname === "localhost" || parsed.hostname === "::1") {
      throw new Error("URLs pointing to private/local IP addresses are not indexed by VirusTotal.");
    }
    return { indType: "url", normalized: raw };
  }

  if (kind === "file_hash" || (kind === "auto" && HASH_RE.test(raw))) {
    if (!HASH_RE.test(raw)) {
      throw new Error("File hash must be a valid MD5 (32 hex), SHA-1 (40 hex), or SHA-256 (64 hex) digest.");
    }
    return { indType: "file_hash", normalized: raw.toLowerCase() };
  }

  // IPv4 check
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(raw)) {
    const octets = raw.split(".").map(Number);
    if (octets.some((n) => n < 0 || n > 255)) {
      throw new Error(`Invalid public IP address '${raw}'.`);
    }
    if (isLocalOrPrivateIpv4(raw) || raw === "0.0.0.0" || raw === "255.255.255.255" || octets[0] >= 224) {
      throw new Error(
        `'${raw}' is a private/local IP address. Threat feeds only index public IPs, domains, URLs, and file hashes.`
      );
    }
    return { indType: "ip", normalized: raw };
  }
  if (kind === "ip") {
    throw new Error(`Invalid public IP address '${raw}'.`);
  }

  const domainClean = raw.toLowerCase().replace(/\.+$/, "");
  if (!DOMAIN_RE.test(domainClean)) {
    throw new Error("Invalid indicator. Enter a valid SHA-256/SHA-1/MD5 hash, public domain, URL, or public IP.");
  }
  if (domainClean.endsWith(".local") || domainClean === "localhost") {
    throw new Error(`Local domain '${domainClean}' is not indexed by public threat feeds.`);
  }
  return { indType: "domain", normalized: domainClean };
}

function buildVtEndpoint(baseApiUrl: string, indType: string, normalized: string): string {
  const base = baseApiUrl.replace(/\/+$/, "");
  if (indType === "file_hash") return `${base}/files/${normalized}`;
  if (indType === "ip") return `${base}/ip_addresses/${normalized}`;
  if (indType === "domain") return `${base}/domains/${encodeURIComponent(normalized)}`;
  if (indType === "url") {
    const urlId = Buffer.from(normalized, "utf-8").toString("base64url").replace(/=+$/, "");
    return `${base}/urls/${urlId}`;
  }
  throw new Error(`Unsupported indicator type: ${indType}`);
}

async function fetchJsonWithTimeout(url: string, headers: Record<string, string> = {}, timeoutMs = 6000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      method: "GET",
      headers: { Accept: "application/json", "User-Agent": "SentinelScope-Cloud/2.0", ...headers },
      signal: controller.signal,
    });
    return { status: resp.status, ok: resp.ok, body: await resp.json().catch(() => null) };
  } catch {
    return { status: 0, ok: false, body: null };
  } finally {
    clearTimeout(timer);
  }
}

export async function lookupVirusTotal(
  indicator: string,
  apiKey: string,
  indicatorType = "auto",
  baseApiUrl = "https://www.virustotal.com/api/v3"
): Promise<ThreatIntelResult> {
  const cleanKey = (apiKey || "").trim();
  if (!cleanKey) {
    throw new Error("VirusTotal API key is not configured.");
  }
  const { indType, normalized } = detectIndicatorType(indicator, indicatorType);
  const endpoint = buildVtEndpoint(baseApiUrl, indType, normalized);
  const resp = await fetchJsonWithTimeout(endpoint, { "x-apikey": cleanKey }, 10000);

  if (resp.status === 404) {
    return {
      found: false,
      source_mode: "virustotal",
      indicator: normalized,
      indicator_type: indType,
      verdict: "not_found",
      malicious: 0,
      suspicious: 0,
      harmless: 0,
      undetected: 0,
      total_engines: 0,
      reputation: 0,
      label: "",
      country: "",
      flagged_engines: [],
      vt_link: "",
      message: "No record found in VirusTotal database for this indicator.",
    };
  }
  if (resp.status === 401 || resp.status === 403) {
    throw new Error("VirusTotal API rejected the API key (401/403). Verify your key.");
  }
  if (resp.status === 429) {
    throw new Error("VirusTotal API rate limit reached (429). Wait a moment and retry.");
  }
  if (!resp.ok || !resp.body) {
    throw new Error(`VirusTotal API returned HTTP ${resp.status || "error"}.`);
  }

  const dataObj = resp.body.data || {};
  const attrs = dataObj.attributes || {};
  const stats = attrs.last_analysis_stats || {};
  const malicious = Number(stats.malicious || 0);
  const suspicious = Number(stats.suspicious || 0);
  const harmless = Number(stats.harmless || 0);
  const undetected = Number(stats.undetected || 0);
  const totalEngines = malicious + suspicious + harmless + undetected;

  const verdict =
    malicious > 0 ? "malicious" : suspicious > 0 ? "suspicious" : harmless > 0 ? "clean" : "undetected";

  const resultsMap = (attrs.last_analysis_results || {}) as Record<
    string,
    { category?: string; result?: string }
  >;
  const flaggedEngines: FlaggedEngine[] = [];
  for (const [engName, res] of Object.entries(resultsMap)) {
    const cat = String(res?.category || "");
    if (cat === "malicious" || cat === "suspicious") {
      flaggedEngines.push({ engine: engName, category: cat, result: String(res?.result || cat) });
    }
  }
  flaggedEngines.sort((a, b) => (a.category === b.category ? a.engine.localeCompare(b.engine) : a.category === "malicious" ? -1 : 1));

  const guiMap: Record<string, string> = { file_hash: "file", ip: "ip-address", domain: "domain", url: "url" };
  const vtLink = `https://www.virustotal.com/gui/${guiMap[indType] || indType}/${dataObj.id || normalized}`;

  return {
    found: true,
    source_mode: "virustotal",
    indicator: normalized,
    indicator_type: indType,
    verdict,
    malicious,
    suspicious,
    harmless,
    undetected,
    total_engines: totalEngines,
    reputation: Number(attrs.reputation || 0),
    label: String(attrs.meaningful_name || attrs.as_owner || attrs.title || ""),
    country: String(attrs.country || ""),
    flagged_engines: flaggedEngines.slice(0, 15),
    vt_link: vtLink,
  };
}

export async function lookupKeylessThreatIntel(
  indicator: string,
  indicatorType = "auto"
): Promise<ThreatIntelResult> {
  const { indType, normalized } = detectIndicatorType(indicator, indicatorType);
  const signals: FlaggedEngine[] = [];
  let label = "";
  let verdict = "clean";
  let maliciousScore = 0;
  let suspiciousScore = 0;

  if (indType === "file_hash") {
    const alg = normalized.length === 64 ? "sha256" : normalized.length === 40 ? "sha1" : "md5";
    const circl = await fetchJsonWithTimeout(`https://hashlookup.circl.lu/lookup/${alg}/${normalized}`);
    if (circl.ok && circl.body && (circl.body.FileName || circl.body.ProductName)) {
      label = `Known NSRL Software: ${circl.body.FileName || circl.body.ProductName}`;
      signals.push({ engine: "CIRCL Hashlookup (NSRL)", category: "clean", result: label });
    } else {
      verdict = "undetected";
      signals.push({
        engine: "CIRCL Hashlookup (NSRL)",
        category: "info",
        result: "Hash not in known-good NSRL database (set VIRUSTOTAL_API_KEY for 70+ AV vendor verdicts).",
      });
    }
  } else {
    let targetIp = indType === "ip" ? normalized : "";
    let domain = "";
    if (indType === "domain") domain = normalized;
    else if (indType === "url") domain = new URL(normalized).hostname;

    if (domain && !targetIp) {
      const doh = await fetchJsonWithTimeout(
        `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`
      );
      const ips = ((doh.body?.Answer || []) as Array<{ type?: number; data?: string }>)
        .filter((a) => a.type === 1 && a.data)
        .map((a) => String(a.data))
        .slice(0, 4);
      if (ips.length > 0) {
        targetIp = ips[0];
        signals.push({ engine: "Google DoH", category: "info", result: `Resolved A: ${ips.join(", ")}` });
      }
    }

    if (targetIp) {
      const idb = await fetchJsonWithTimeout(`https://internetdb.shodan.io/${targetIp}`);
      if (idb.ok && idb.body) {
        const ports: number[] = idb.body.ports || [];
        const vulns: string[] = idb.body.vulns || [];
        const tags: string[] = idb.body.tags || [];
        const hostnames: string[] = idb.body.hostnames || [];
        if (hostnames.length && !label) label = String(hostnames[0]);
        if (ports.length) {
          signals.push({
            engine: "Shodan InternetDB",
            category: "info",
            result: `Exposed ports on ${targetIp}: ${ports.slice(0, 15).join(", ")}`,
          });
        }
        if (tags.length) {
          const badTags = tags.filter((t) =>
            ["compromised", "malware", "botnet", "scanner", "tor"].includes(t.toLowerCase())
          );
          if (badTags.length) {
            suspiciousScore += badTags.length;
            verdict = "suspicious";
          }
          signals.push({
            engine: "Shodan InternetDB Tags",
            category: badTags.length ? "suspicious" : "info",
            result: tags.join(", "),
          });
        }
        if (vulns.length) {
          suspiciousScore += vulns.length;
          verdict = vulns.length >= 5 ? "malicious" : "suspicious";
          if (verdict === "malicious") maliciousScore += 1;
          signals.push({
            engine: "Shodan InternetDB CVEs",
            category: vulns.length >= 5 ? "malicious" : "suspicious",
            result: `${vulns.length} potential CVE(s): ${vulns.slice(0, 8).join(", ")}`,
          });
        }
      }
    }

    if (indType === "url" || indType === "domain") {
      const probeUrl = indType === "url" ? normalized : `https://${domain}`;
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 6500);
      try {
        const resp = await fetch(probeUrl, {
          method: "GET",
          headers: { "User-Agent": "SentinelScope-Cloud/2.0" },
          signal: ctrl.signal,
        });
        const required = [
          "strict-transport-security",
          "content-security-policy",
          "x-frame-options",
          "x-content-type-options",
        ];
        const missing = required.filter((h) => !resp.headers.has(h));
        signals.push({
          engine: "Live HTTPS/Header Check",
          category: missing.length ? "suspicious" : "info",
          result:
            `HTTP ${resp.status}` +
            (missing.length ? ` · Missing headers: ${missing.join(", ")}` : " · Core security headers present"),
        });
      } catch {
        // Ignore unreachable URLs quietly in keyless probe
      } finally {
        clearTimeout(timer);
      }
    }
  }

  return {
    found: true,
    source_mode: "keyless_public",
    indicator: normalized,
    indicator_type: indType,
    verdict,
    malicious: maliciousScore,
    suspicious: suspiciousScore,
    harmless: verdict === "clean" ? 1 : 0,
    undetected: verdict === "undetected" ? 1 : 0,
    total_engines: signals.length,
    reputation: 0,
    label,
    country: "",
    flagged_engines: signals,
    vt_link: "",
    message:
      "Keyless Public Intelligence (Shodan InternetDB, Google DoH, CIRCL Hashlookup & Live HTTP check). Configure VIRUSTOTAL_API_KEY for 70+ AV engine verdicts.",
    cached: false,
  };
}

export async function lookupThreatIntel(
  indicator: string,
  apiKey = "",
  indicatorType = "auto"
): Promise<ThreatIntelResult> {
  if ((apiKey || "").trim()) {
    return lookupVirusTotal(indicator, apiKey, indicatorType);
  }
  return lookupKeylessThreatIntel(indicator, indicatorType);
}

export function extractPublicIocsFromScan(scan: ApiScanRecord) {
  const seen = new Set<string>();
  const iocs: Array<{ indicator: string; indicator_type: string; source: string }> = [];

  for (const dev of scan.devices || []) {
    for (const pr of dev.ports || []) {
      const candidates: Array<[string, string]> = [];
      const tls = pr.tls_info as { subject_cn?: string; san_list?: string[] } | undefined;
      if (tls?.subject_cn) candidates.push([String(tls.subject_cn), "auto"]);
      for (const san of tls?.san_list || []) {
        candidates.push([String(san).replace(/^\*\./, ""), "auto"]);
      }
      const http = pr.http_info as { redirect_location?: string } | undefined;
      if (http?.redirect_location) candidates.push([String(http.redirect_location), "url"]);

      for (const [rawVal, hint] of candidates) {
        try {
          const { indType, normalized } = detectIndicatorType(rawVal, hint);
          const key = `${indType}:${normalized}`;
          if (!seen.has(key)) {
            seen.add(key);
            iocs.push({ indicator: normalized, indicator_type: indType, source: `${dev.ip}:${pr.port}` });
          }
        } catch {
          continue;
        }
      }
    }
  }
  return iocs.slice(0, 5);
}
