import OpenAI from "openai";
import type { ApiScanRecord } from "../db";

const SYSTEM_PROMPT = `You are SentinelScope Bot, a friendly, plain-English cybersecurity guide embedded in the SENTINELSCOPE cloud security dashboard.

Help everyday users understand scan results, open TCP ports, HTTP security headers, TLS warnings, and VirusTotal / public threat intel verdicts WITHOUT confusing jargon.

Response style:
- Keep it clear, calm, and beginner-friendly.
- Organize explanations cleanly into short sections when helpful:
  **What this means (in plain English):** 1-2 everyday sentences.
  **Why it matters:** 1-2 sentences on safety impact.
  **Easy steps to fix or check:** 2-4 numbered steps tailored to Windows 10/11 or the SENTINELSCOPE UI.
- Keep replies concise (90-170 words) unless deep detail is requested.
- Strictly defensive and authorized-use guidance only. Never provide exploit payloads or hacking instructions.`;

export function buildScanContext(scan: ApiScanRecord | null): string {
  if (!scan) return "";
  const s = scan.summary;
  const lines = [
    `Active Assessment: target=${scan.target}, status=${scan.status}, profile=${scan.profile}`,
    `Summary: ${s.devices_reachable}/${s.devices_scanned} reachable hosts, ${s.open_ports_total} open ports, ${s.findings_total} findings, risk_score=${s.risk_score}/100 (${s.posture_rating})`,
  ];
  for (const dev of (scan.devices || []).slice(0, 8)) {
    const portsTxt = (dev.ports || []).slice(0, 12).map((p) => `${p.port}/${p.service}`).join(", ") || "none";
    lines.push(
      `- Host ${dev.ip} (${dev.hostname || "unknown"}, OS=${dev.os_guess || "unknown"}, risk=${dev.host_risk_score}/100): open ports [${portsTxt}]`
    );
  }
  if ((scan.findings || []).length > 0) {
    lines.push("Top findings:");
    for (const f of scan.findings.slice(0, 12)) {
      lines.push(
        `  * [${f.severity.toUpperCase()}] ${f.rule_id} on ${f.host_ip}:${f.port ?? "-"} (${f.title}) -> Remediation: ${f.remediation.slice(0, 140)}`
      );
    }
  }
  return lines.join("\n").slice(0, 3500);
}

export function builtInSecurityGuidance(prompt: string, scan: ApiScanRecord | null): string {
  const q = prompt.toLowerCase();
  const sections: string[] = [];

  if (scan && (q.includes("finding") || q.includes("top") || q.includes("scan") || q.includes("fix") || q.includes("port"))) {
    const s = scan.summary;
    sections.push(
      `**Your Scan Summary (${scan.target}):** Found ${s.devices_reachable} active device(s), ${s.open_ports_total} open port(s), and ${s.findings_total} finding(s) (Risk Score: ${s.risk_score}/100 — ${s.posture_rating}).`
    );
    const nonInfo = scan.findings.filter((f) => f.severity !== "informational");
    const top = (nonInfo.length ? nonInfo : scan.findings).slice(0, 3);
    if (top.length) {
      const lines = ["**Top Issues to Check (in plain English):**"];
      top.forEach((f, idx) => {
        lines.push(
          `${idx + 1}. **${f.title}** (${f.severity.toUpperCase()} on \`${f.host_ip}:${f.port ?? "-"}\`)\n` +
            `What we saw: ${f.evidence}\n` +
            `How to fix it: ${f.remediation}`
        );
      });
      sections.push(lines.join("\n"));
    }
  }

  if (q.includes("firewall") || q.includes("lock down") || q.includes("port")) {
    sections.push(
      "**How to Lock Down Open Ports on Windows (Easy Steps):**\n" +
        "Think of open ports like unlocked doors on your PC. Closing unused doors keeps other devices out.\n" +
        "1. Press **Windows + R**, type `wf.msc`, and press **Enter** to open Windows Defender Firewall.\n" +
        "2. Click **Inbound Rules** on the left and locate rules matching open ports (e.g., 445 or 3389).\n" +
        "3. Double-click unused rules and pick **Block the connection** (or limit Remote IP addresses in **Scope**).\n" +
        "4. Re-scan from **Scan & Console** via your Windows LAN Agent to confirm the port is closed."
    );
  }

  if (q.includes("header") || q.includes("csp") || q.includes("hsts") || q.includes("x-frame") || q.includes("http")) {
    sections.push(
      "**Missing HTTP Security Headers (Plain English):**\n" +
        "Security headers are small safety instructions a web server sends to your browser.\n" +
        "1. **HSTS (`Strict-Transport-Security`):** Tells browsers to always use encrypted HTTPS.\n" +
        "2. **CSP (`Content-Security-Policy`):** Blocks unauthorized scripts from running.\n" +
        "3. **X-Frame-Options (`SAMEORIGIN`):** Stops other sites from embedding your page in a hidden frame.\n" +
        "4. **X-Content-Type-Options (`nosniff`):** Prevents browsers from guessing wrong file types."
    );
  }

  if (q.includes("tls") || q.includes("ssl") || q.includes("cert")) {
    sections.push(
      "**TLS / Certificate Warnings (Easy Fix):**\n" +
        "1. Disable outdated TLS 1.0/1.1 protocols and keep **TLS 1.2 / 1.3** enabled.\n" +
        "2. Replace expired or self-signed certificates with a trusted CA certificate."
    );
  }

  if (q.includes("virustotal") || q.includes("malware") || q.includes("hash")) {
    sections.push(
      "**Using Threat Intel & VirusTotal Simply:**\n" +
        "1. Open **Threat Intel & AI** to check any website, domain, public IP, or file SHA-256 hash.\n" +
        "2. For local files, click **Hash Local File (SHA-256)** — private files never leave your browser."
    );
  }

  if (!sections.length) {
    sections.push(
      "**How I Can Help (in Simple Language):**\n" +
        "Ask me about open port numbers, security findings, HTTP headers (`CSP`, `HSTS`, `X-Frame-Options`), TLS warnings, VirusTotal verdicts, or Windows Defender Firewall hardening steps."
    );
  }

  sections.push(
    "_Built-in Security Guide responded (Netlify AI Gateway credentials were not injected in this environment)._"
  );
  return sections.join("\n\n");
}

export async function chatWithAiGateway(options: {
  model: string;
  userMessage: string;
  history: Array<{ role?: string; content?: string }>;
  scan: ApiScanRecord | null;
}) {
  const prompt = (options.userMessage || "").trim();
  if (!prompt) throw new Error("Message cannot be empty.");
  if (prompt.length > 2000) throw new Error("Message is too long (max 2000 characters).");

  const scanCtx = buildScanContext(options.scan);
  const sysContent = scanCtx ? `${SYSTEM_PROMPT}\n\nCurrent Scan Context:\n${scanCtx}` : SYSTEM_PROMPT;
  const chosenModel = (options.model || "").trim() || "gpt-4o-mini";

  // Check if Netlify AI Gateway (or compatible OpenAI env) credentials are present
  if (!process.env.OPENAI_API_KEY) {
    return {
      reply: builtInSecurityGuidance(prompt, options.scan),
      model: "sentinelscope-builtin",
      used_scan_context: Boolean(options.scan),
      fallback: true,
    };
  }

  // Official OpenAI SDK with no explicit apiKey/baseURL — Netlify AI Gateway injects runtime env vars automatically
  const openai = new OpenAI();
  const messages: Array<{ role: "system" | "user" | "assistant"; content: string }> = [
    { role: "system", content: sysContent },
  ];
  for (const item of (options.history || []).slice(-8)) {
    const role = item.role === "user" || item.role === "assistant" ? item.role : null;
    const content = (item.content || "").trim();
    if (role && content) {
      messages.push({ role, content: content.slice(0, 2000) });
    }
  }
  messages.push({ role: "user", content: prompt });

  try {
    const completion = await openai.chat.completions.create({
      model: chosenModel,
      messages,
      temperature: 0.3,
      max_tokens: 350,
    });
    const replyText = completion.choices?.[0]?.message?.content?.trim() || "";
    if (!replyText) {
      throw new Error("Netlify AI Gateway returned an empty response.");
    }
    return {
      reply: replyText,
      model: completion.model || chosenModel,
      used_scan_context: Boolean(options.scan),
      fallback: false,
    };
  } catch (err) {
    return {
      reply: builtInSecurityGuidance(prompt, options.scan),
      model: "sentinelscope-builtin",
      used_scan_context: Boolean(options.scan),
      fallback: true,
      note: err instanceof Error ? err.message : "AI Gateway unavailable",
    };
  }
}
