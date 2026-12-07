// Bun's built-in fetch under the client benchmark's contract:
//   client <warm|concurrent|download|cold> <url> <h1|h2|h3> <ca.pem|-> <n> <c>
// one JSON line out. Bun's fetch speaks HTTP/1.1 only, so h2 and h3 exit 3 (N/A).
import { readFileSync } from "node:fs";

const [scenario, url, proto, ca, nText, cText] = process.argv.slice(2);
const n = Number(nText);
const c = Number(cText);
if (proto !== "h1") process.exit(3);

const tls = ca === "-" ? undefined : { ca: [readFileSync(ca, "utf8")] };
const cpuMicros = () => {
  const usage = process.cpuUsage();
  return usage.user + usage.system;
};
const nowMicros = () => Number(process.hrtime.bigint() / 1000n);

// `keepalive: false` makes a cold request open its own connection.
async function fetchOnce(keepalive = true) {
  const response = await fetch(url, { tls, keepalive });
  if (!response.ok) throw new Error(`status ${response.status}`);
  let bytes = 0;
  for await (const chunk of response.body) bytes += chunk.length;
  return bytes;
}

const result = { samples_us: [], elapsed_us: 0, cpu_us: 0, requests: n, bytes: 0, errors: 0 };
async function measure(times, keepalive) {
  for (let i = 0; i < times; i++) {
    const began = nowMicros();
    try { const bytes = await fetchOnce(keepalive); result.bytes += bytes; } catch { result.errors++; }
    result.samples_us.push(nowMicros() - began);
  }
}
if (scenario === "warm" || scenario === "download") {
  for (let i = 0; i < (scenario === "download" ? 1 : 100); i++) await fetchOnce().catch(() => {});
  const cpu = cpuMicros(), start = nowMicros();
  await measure(n, true);
  result.elapsed_us = nowMicros() - start;
  result.cpu_us = cpuMicros() - cpu;
} else if (scenario === "concurrent") {
  await Promise.all(Array.from({ length: c }, async () => {
    for (let i = 0; i < 4; i++) await fetchOnce().catch(() => {});
  }));
  let next = 0;
  const cpu = cpuMicros(), start = nowMicros();
  await Promise.all(Array.from({ length: c }, async () => {
    while (next++ < n) {
      try { const bytes = await fetchOnce(); result.bytes += bytes; } catch { result.errors++; }
    }
  }));
  result.elapsed_us = nowMicros() - start;
  result.cpu_us = cpuMicros() - cpu;
} else if (scenario === "cold") {
  for (let i = 0; i < 3; i++) await fetchOnce(false).catch(() => {});
  const cpu = cpuMicros(), start = nowMicros();
  await measure(n, false);
  result.elapsed_us = nowMicros() - start;
  result.cpu_us = cpuMicros() - cpu;
} else {
  process.exit(2);
}
process.stdout.write(JSON.stringify(result) + "\n");
