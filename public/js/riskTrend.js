(function (globalScope) {
  "use strict";

  function makeSeriesKey(target, profile) {
    return `${String(target || "").trim()}::${String(profile || "").trim().toLowerCase()}`;
  }

  function parseTimestampMs(scan) {
    const raw = scan && (scan.completed_at || scan.created_at);
    const ms = raw ? Date.parse(raw) : NaN;
    return Number.isNaN(ms) ? 0 : ms;
  }

  /**
   * Group completed, non-demo scans by exact (target, profile) pair,
   * ordered chronologically ascending for time-series plotting.
   */
  function groupCompletedTrendSeries(scans) {
    const map = new Map();
    for (const s of Array.isArray(scans) ? scans : []) {
      if (!s || s.is_demo) continue;
      if (s.status !== "completed") continue;
      if (!s.summary || typeof s.summary.risk_score !== "number") continue;
      const target = String(s.target || "").trim();
      const profile = String(s.profile || "").trim().toLowerCase();
      if (!target || !profile) continue;

      const key = makeSeriesKey(target, profile);
      if (!map.has(key)) {
        map.set(key, {
          key,
          target,
          profile,
          points: [],
        });
      }
      map.get(key).points.push({
        scan_id: s.scan_id,
        target,
        profile,
        timestamp: s.completed_at || s.created_at || "",
        timestamp_ms: parseTimestampMs(s),
        risk_score: Math.max(0, Math.min(100, Number(s.summary.risk_score))),
        findings_total: Number(s.summary.findings_total || 0),
        posture_rating: String(s.summary.posture_rating || ""),
      });
    }

    const groups = Array.from(map.values());
    for (const grp of groups) {
      grp.points.sort((a, b) => a.timestamp_ms - b.timestamp_ms);
    }
    groups.sort((a, b) => {
      if (b.points.length !== a.points.length) return b.points.length - a.points.length;
      const aLast = a.points[a.points.length - 1]?.timestamp_ms || 0;
      const bLast = b.points[b.points.length - 1]?.timestamp_ms || 0;
      return bLast - aLast;
    });
    return groups;
  }

  function selectTrendPoints(scans, target, profile) {
    const key = makeSeriesKey(target, profile);
    const groups = groupCompletedTrendSeries(scans);
    const found = groups.find((g) => g.key === key);
    return found ? found.points : [];
  }

  function computeTrendDelta(points) {
    if (!Array.isArray(points) || points.length < 2) return null;
    return points[points.length - 1].risk_score - points[0].risk_score;
  }

  const exported = {
    makeSeriesKey,
    groupCompletedTrendSeries,
    selectTrendPoints,
    computeTrendDelta,
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  } else {
    globalScope.SentinelRiskTrend = exported;
  }
})(typeof window !== "undefined" ? window : globalThis);
