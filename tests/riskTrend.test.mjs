import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";

const src = fs.readFileSync(path.resolve("public/js/riskTrend.js"), "utf8");
const sandbox = { window: {} };
sandbox.window = sandbox;
vm.runInNewContext(src, sandbox);

const {
  groupCompletedTrendSeries,
  selectTrendPoints,
  computeTrendDelta,
} = sandbox.SentinelRiskTrend;

test("groupCompletedTrendSeries matches only completed non-demo scans with same target and profile", () => {
  const scans = [
    {
      scan_id: "s1",
      target: "127.0.0.1",
      profile: "quick",
      status: "completed",
      created_at: "2026-12-10T10:00:00Z",
      completed_at: "2026-12-10T10:01:00Z",
      summary: { risk_score: 30, findings_total: 2, posture_rating: "Elevated Risk" },
    },
    {
      scan_id: "s2",
      target: "127.0.0.1",
      profile: "standard",
      status: "completed",
      created_at: "2026-12-11T10:00:00Z",
      completed_at: "2026-12-11T10:01:00Z",
      summary: { risk_score: 45, findings_total: 3, posture_rating: "Elevated Risk" },
    },
    {
      scan_id: "s3",
      target: "127.0.0.1",
      profile: "quick",
      status: "cancelled",
      created_at: "2026-12-12T10:00:00Z",
      completed_at: "2026-12-12T10:01:00Z",
      summary: { risk_score: 0, findings_total: 0 },
    },
    {
      scan_id: "s4",
      target: "127.0.0.1",
      profile: "quick",
      status: "completed",
      created_at: "2026-12-13T10:00:00Z",
      completed_at: "2026-12-13T10:01:00Z",
      summary: { risk_score: 15, findings_total: 1, posture_rating: "Elevated Risk" },
    },
    {
      scan_id: "demo",
      is_demo: true,
      target: "127.0.0.1",
      profile: "quick",
      status: "completed",
      created_at: "2026-12-14T10:00:00Z",
      summary: { risk_score: 99, findings_total: 9 },
    },
  ];

  const quickPoints = selectTrendPoints(scans, "127.0.0.1", "quick");
  assert.equal(quickPoints.length, 2);
  assert.deepEqual(
    JSON.parse(JSON.stringify(quickPoints.map((p) => [p.scan_id, p.risk_score]))),
    [
      ["s1", 30],
      ["s4", 15],
    ]
  );
  assert.equal(computeTrendDelta(quickPoints), -15);

  const stdPoints = selectTrendPoints(scans, "127.0.0.1", "standard");
  assert.equal(stdPoints.length, 1);
  assert.equal(computeTrendDelta(stdPoints), null);

  const groups = groupCompletedTrendSeries(scans);
  assert.equal(groups.length, 2);
});

test("groupCompletedTrendSeries sorts points chronologically ascending and handles empty scans", () => {
  assert.equal(groupCompletedTrendSeries([]).length, 0);
  const outOfOrder = [
    {
      scan_id: "later",
      target: "10.0.0.0/24",
      profile: "quick",
      status: "completed",
      completed_at: "2026-12-14T12:00:00Z",
      summary: { risk_score: 40, findings_total: 4 },
    },
    {
      scan_id: "earlier",
      target: "10.0.0.0/24",
      profile: "quick",
      status: "completed",
      completed_at: "2026-12-13T12:00:00Z",
      summary: { risk_score: 12, findings_total: 1 },
    },
  ];
  const pts = selectTrendPoints(outOfOrder, "10.0.0.0/24", "quick");
  assert.equal(pts.length, 2);
  assert.equal(pts[0].scan_id, "earlier");
  assert.equal(pts[1].scan_id, "later");
  assert.equal(computeTrendDelta(pts), 28);
});
