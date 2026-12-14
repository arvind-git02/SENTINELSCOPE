import type { Config } from "@netlify/functions";
import { processDueSchedules } from "../../lib/schedules";

export default async function handler(): Promise<Response> {
  const results = await processDueSchedules(new Date());
  return new Response(
    JSON.stringify({
      ok: true,
      processed: results.length,
      results,
      ran_at_utc: new Date().toISOString(),
    }),
    {
      status: 200,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    }
  );
}

export const config: Config = {
  schedule: "*/15 * * * *",
};
