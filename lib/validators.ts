const MAX_CIDR_HOSTS = 256;
const MAX_CUSTOM_PORTS = 1000;
const FORBIDDEN_CHARS_RE = /[;&|`$<>()\\'"]|\s/;
const HOSTNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{1,63})*$/;

export const PORT_PROFILES: Record<string, number[]> = {
  quick: [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443],
  standard: [
    20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587, 636, 993, 995,
    1433, 1521, 1723, 2049, 2121, 2375, 2376, 3000, 3306, 3389, 5000, 5432, 5672, 5900, 5985, 5986,
    6379, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 11211, 27017,
  ],
  comprehensive: [
    20, 21, 22, 23, 25, 43, 53, 69, 79, 80, 81, 88, 102, 110, 111, 113, 119, 135, 139, 143,
    161, 179, 199, 389, 427, 443, 444, 445, 465, 500, 512, 513, 514, 515, 543, 544, 548, 554,
    587, 631, 636, 873, 902, 990, 993, 995, 1025, 1080, 1194, 1433, 1434, 1521, 1720, 1723,
    1883, 2049, 2121, 2181, 2375, 2376, 2483, 2484, 3000, 3128, 3268, 3306, 3389, 3690, 4000,
    4443, 4567, 4848, 5000, 5001, 5060, 5432, 5555, 5601, 5672, 5800, 5900, 5984, 5985, 5986,
    6000, 6379, 6443, 7001, 7077, 7474, 8000, 8008, 8009, 8080, 8081, 8088, 8090, 8181, 8443,
    8888, 9000, 9042, 9090, 9092, 9100, 9200, 9300, 9443, 10000, 11211, 15672, 27017, 27018, 50000,
  ],
  extended: [
    7, 9, 13, 17, 19, 20, 21, 22, 23, 25, 26, 37, 42, 43, 49, 53, 70, 79, 80, 81, 82, 83, 84, 85,
    88, 90, 99, 102, 106, 109, 110, 111, 113, 119, 135, 139, 143, 144, 161, 179, 199, 254, 255,
    280, 311, 389, 427, 443, 444, 445, 464, 465, 497, 500, 512, 513, 514, 515, 520, 543, 544,
    548, 554, 587, 593, 623, 625, 631, 636, 646, 648, 666, 783, 800, 808, 843, 873, 902, 912,
    989, 990, 992, 993, 995, 1000, 1024, 1025, 1026, 1027, 1028, 1029, 1080, 1099, 1110, 1194,
    1214, 1234, 1311, 1337, 1352, 1433, 1434, 1494, 1521, 1524, 1604, 1720, 1723, 1755, 1801,
    1812, 1883, 1900, 2000, 2001, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 2100, 2121, 2181,
    2222, 2375, 2376, 2379, 2380, 2401, 2483, 2484, 2601, 2717, 2869, 3000, 3001, 3128, 3260,
    3268, 3269, 3306, 3333, 3389, 3535, 3690, 3800, 4000, 4045, 4125, 4200, 4369, 4443, 4444,
    4500, 4567, 4662, 4848, 4899, 5000, 5001, 5003, 5009, 5050, 5051, 5060, 5061, 5101, 5190,
    5222, 5353, 5357, 5432, 5500, 5555, 5601, 5631, 5666, 5672, 5800, 5900, 5901, 5984, 5985,
    5986, 6000, 6001, 6129, 6379, 6443, 6543, 6646, 6667, 7000, 7001, 7002, 7070, 7077, 7474,
    7777, 8000, 8001, 8008, 8009, 8010, 8020, 8080, 8081, 8082, 8088, 8090, 8118, 8181, 8200,
    8333, 8400, 8443, 8500, 8834, 8883, 8888, 9000, 9001, 9042, 9080, 9090, 9091, 9092, 9100,
    9200, 9300, 9418, 9443, 9999, 10000, 10250, 11211, 15672, 27017, 27018, 28017, 50000,
  ],
};

export class ValidationError extends Error {}

export interface ValidatedTarget {
  raw_input: string;
  normalized: string;
  hosts: string[];
  target_type: "single" | "cidr" | "range" | "hostname";
}

function parseIpv4(raw: string): number | null {
  const parts = raw.split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    num = (num << 8) | n;
  }
  return num >>> 0;
}

function intToIpv4(val: number): string {
  return [(val >>> 24) & 255, (val >>> 16) & 255, (val >>> 8) & 255, val & 255].join(".");
}

export function isLocalOrPrivateIpv4(ipStr: string): boolean {
  const val = parseIpv4(ipStr);
  if (val === null) return false;
  const b0 = (val >>> 24) & 255;
  const b1 = (val >>> 16) & 255;
  if (val === 0 || val === 0xffffffff) return false;
  if (b0 >= 224 && b0 <= 239) return false; // multicast
  if (b0 === 127) return true; // 127.0.0.0/8 loopback
  if (b0 === 10) return true; // 10.0.0.0/8
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return true; // 172.16.0.0/12
  if (b0 === 192 && b1 === 168) return true; // 192.168.0.0/16
  if (b0 === 169 && b1 === 254) return true; // link-local
  if (b0 === 100 && b1 >= 64 && b1 <= 127) return true; // CGNAT 100.64.0.0/10
  return false;
}

function ensureAuthorizedIp(ipStr: string): void {
  const val = parseIpv4(ipStr);
  if (val === null) throw new ValidationError(`Invalid IPv4 address '${ipStr}'.`);
  const b0 = (val >>> 24) & 255;
  if (val === 0 || val === 0xffffffff || (b0 >= 224 && b0 <= 239)) {
    throw new ValidationError(`IP address '${ipStr}' is reserved or broadcast and cannot be scanned.`);
  }
  if (!isLocalOrPrivateIpv4(ipStr)) {
    throw new ValidationError(
      `Target IP '${ipStr}' is a public address. SENTINELSCOPE restricts scans to authorized local/private/loopback networks.`
    );
  }
}

export function validateAuthorization(confirmed: unknown, owner: string): [boolean, string] {
  if (confirmed !== true) {
    throw new ValidationError("You must confirm device/network ownership or explicit authorization before scanning.");
  }
  const cleanOwner = (owner || "").trim().slice(0, 120);
  if (/[<>]/.test(cleanOwner)) {
    throw new ValidationError("Authorized owner reference contains invalid characters.");
  }
  return [true, cleanOwner];
}

export function validateTarget(rawTarget: string): ValidatedTarget {
  if (typeof rawTarget !== "string") throw new ValidationError("Target must be a string.");
  const cleaned = rawTarget.trim();
  if (!cleaned) throw new ValidationError("Target network or host is required.");
  if (cleaned.length > 128) throw new ValidationError("Target specification is too long.");
  if (FORBIDDEN_CHARS_RE.test(cleaned)) {
    throw new ValidationError("Target contains invalid or disallowed characters.");
  }

  // 1. CIDR notation
  if (cleaned.includes("/")) {
    const [ipPart, maskPart] = cleaned.split("/");
    const ipVal = parseIpv4(ipPart || "");
    if (ipVal === null || !/^\d{1,2}$/.test(maskPart || "")) {
      throw new ValidationError(`Invalid IPv4 CIDR target '${cleaned}'.`);
    }
    const prefix = Number(maskPart);
    if (prefix < 0 || prefix > 32) {
      throw new ValidationError(`Invalid CIDR prefix '/${prefix}'.`);
    }
    const numAddresses = 2 ** (32 - prefix);
    if (numAddresses > MAX_CIDR_HOSTS) {
      throw new ValidationError(
        `Network '${cleaned}' contains ${numAddresses} addresses, exceeding the safe local audit limit of ${MAX_CIDR_HOSTS} hosts (/24 or smaller).`
      );
    }
    const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
    const netAddr = (ipVal & mask) >>> 0;
    const bcastAddr = (netAddr | (~mask >>> 0)) >>> 0;

    const hosts: string[] = [];
    if (prefix === 32) {
      hosts.push(intToIpv4(netAddr));
    } else if (prefix === 31) {
      hosts.push(intToIpv4(netAddr), intToIpv4(bcastAddr));
    } else {
      for (let v = netAddr + 1; v < bcastAddr; v++) {
        hosts.push(intToIpv4(v >>> 0));
      }
    }
    hosts.forEach(ensureAuthorizedIp);
    return {
      raw_input: rawTarget,
      normalized: `${intToIpv4(netAddr)}/${prefix}`,
      hosts,
      target_type: "cidr",
    };
  }

  // 2. Range notation
  if (cleaned.includes("-")) {
    const [startRaw, endRaw] = cleaned.split("-", 2);
    const startVal = parseIpv4(startRaw || "");
    if (startVal !== null) {
      let endVal: number | null = null;
      if ((endRaw || "").includes(".")) {
        endVal = parseIpv4(endRaw || "");
      } else if (/^\d{1,3}$/.test(endRaw || "")) {
        const octet = Number(endRaw);
        if (octet >= 0 && octet <= 255) {
          const prefixParts = startRaw.split(".").slice(0, 3).join(".");
          endVal = parseIpv4(`${prefixParts}.${octet}`);
        }
      }
      if (endVal === null) {
        throw new ValidationError(`Invalid IPv4 range '${cleaned}'.`);
      }
      if (endVal < startVal) {
        throw new ValidationError("IP range end address must be greater than or equal to start address.");
      }
      const count = endVal - startVal + 1;
      if (count > MAX_CIDR_HOSTS) {
        throw new ValidationError(`IP range contains ${count} hosts, exceeding the limit of ${MAX_CIDR_HOSTS}.`);
      }
      const hosts: string[] = [];
      for (let v = startVal; v <= endVal; v++) {
        const ipStr = intToIpv4(v >>> 0);
        ensureAuthorizedIp(ipStr);
        hosts.push(ipStr);
      }
      return {
        raw_input: rawTarget,
        normalized: `${startRaw}-${intToIpv4(endVal)}`,
        hosts,
        target_type: "range",
      };
    }
  }

  // 3. Single IPv4
  if (parseIpv4(cleaned) !== null) {
    ensureAuthorizedIp(cleaned);
    return { raw_input: rawTarget, normalized: cleaned, hosts: [cleaned], target_type: "single" };
  }

  // 4. Local hostname (resolved later on the LAN agent)
  if (!HOSTNAME_RE.test(cleaned) || cleaned.length > 253) {
    throw new ValidationError(`Invalid IPv4 address or hostname '${cleaned}'.`);
  }
  return { raw_input: rawTarget, normalized: cleaned, hosts: [cleaned], target_type: "hostname" };
}

export function validatePorts(profile: string, customPorts = ""): number[] {
  const cleanProfile = (profile || "quick").trim().toLowerCase();
  if (cleanProfile in PORT_PROFILES) {
    return [...PORT_PROFILES[cleanProfile]];
  }
  if (cleanProfile !== "custom") {
    throw new ValidationError(`Unsupported scan profile '${profile}'.`);
  }
  const raw = (customPorts || "").trim();
  if (!raw) throw new ValidationError("Enter at least one port or range for the custom profile.");

  const selected = new Set<number>();
  for (const part of raw.split(",")) {
    const token = part.trim();
    if (!token) continue;
    if (token.includes("-")) {
      const pieces = token.split("-");
      if (pieces.length !== 2 || !/^\d+$/.test(pieces[0]) || !/^\d+$/.test(pieces[1])) {
        throw new ValidationError(`Invalid port range '${token}'.`);
      }
      const a = Number(pieces[0]);
      const b = Number(pieces[1]);
      if (a < 1 || b > 65535 || a > b) {
        throw new ValidationError(`Invalid port range '${token}' (ports must be 1-65535).`);
      }
      if (b - a + 1 > MAX_CUSTOM_PORTS) {
        throw new ValidationError(`Custom port range '${token}' exceeds ${MAX_CUSTOM_PORTS} ports.`);
      }
      for (let p = a; p <= b; p++) selected.add(p);
    } else {
      if (!/^\d+$/.test(token)) throw new ValidationError(`Invalid port '${token}'.`);
      const p = Number(token);
      if (p < 1 || p > 65535) throw new ValidationError(`Port '${p}' out of range (1-65535).`);
      selected.add(p);
    }
    if (selected.size > MAX_CUSTOM_PORTS) {
      throw new ValidationError(`Too many custom ports (max ${MAX_CUSTOM_PORTS}).`);
    }
  }
  if (selected.size === 0) throw new ValidationError("No valid TCP ports were specified.");
  return Array.from(selected).sort((x, y) => x - y);
}
