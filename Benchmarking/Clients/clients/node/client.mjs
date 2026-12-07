// undici — the client behind Node's global fetch — under the client benchmark's contract:
//   client <warm|concurrent|download|cold> <url> <h1|h2|h3> <ca.pem|-> <n> <c>
// one JSON line out. `fetch` with an undici Agent: HTTP/1.1, or HTTP/2 through `allowH2`; no HTTP/3.
import { readFileSync } from "node:fs";
import { Agent, fetch } from "undici";

const [scenario, url, proto, ca, nText, cText] = process.argv.slice(2);
const n = Number(nText);
const c = Number(cText);
if (proto === "h3") process.exit(3);

const cpuMicros = () => {
  const usage = process.cpuUsage();
  return usage.user + usage.system;
};
const nowMicros = () => Number(process.hrtime.bigint() / 1000n);
const agent = () =>
  new Agent({
    allowH2: proto === "h2",
    connections: 128,
    connect: ca === "-" ? {} : { ca: readFileSync(ca) },
  });

// `result.bytes += await …` would read the total before the await and lose concurrent updates.
async function fetchOnce(dispatcher) {
  const response = await fetch(url, { dispatcher });
  if (!response.ok) throw new Error(`status ${response.status}`);
  let bytes = 0;
  for await (const chunk of response.body) bytes += chunk.length;
  return bytes;
}

const result = { samples_us: [], elapsed_us: 0, cpu_us: 0, requests: n, bytes: 0, errors: 0 };
if (scenario === "warm" || scenario === "download") {
  const dispatcher = agent();
  for (let i = 0; i < (scenario === "download" ? 1 : 100); i++) await fetchOnce(dispatcher).catch(() => {});
  const cpu = cpuMicros(), start = nowMicros();
  for (let i = 0; i < n; i++) {
    const began = nowMicros();
    try { const bytes = await fetchOnce(dispatcher); result.bytes += bytes; } catch { result.errors++; }
    result.samples_us.push(nowMicros() - began);
  }
  result.elapsed_us = nowMicros() - start;
  result.cpu_us = cpuMicros() - cpu;
  await dispatcher.close();
} else if (scenario === "concurrent") {
  const dispatcher = agent();
  await Promise.all(
    Array.from({ length: c }, async () => {
      for (let i = 0; i < 4; i++) await fetchOnce(dispatcher).catch(() => {});
    }),
  );
  let next = 0;
  const cpu = cpuMicros(), start = nowMicros();
  await Promise.all(
    Array.from({ length: c }, async () => {
      while (next++ < n) {
        try { const bytes = await fetchOnce(dispatcher); result.bytes += bytes; } catch { result.errors++; }
      }
    }),
  );
  result.elapsed_us = nowMicros() - start;
  result.cpu_us = cpuMicros() - cpu;
  await dispatcher.close();
} else if (scenario === "cold") {
  for (let i = 0; i < 3; i++) {
    const dispatcher = agent();
    await fetchOnce(dispatcher).catch(() => {});
    await dispatcher.close();
  }
  const cpu = cpuMicros(), start = nowMicros();
  for (let i = 0; i < n; i++) {
    const began = nowMicros();
    const dispatcher = agent();
    try { const bytes = await fetchOnce(dispatcher); result.bytes += bytes; } catch { result.errors++; }
    await dispatcher.close();
    result.samples_us.push(nowMicros() - began);
  }
  result.elapsed_us = nowMicros() - start;
  result.cpu_us = cpuMicros() - cpu;
} else {
  process.exit(2);
}
process.stdout.write(JSON.stringify(result) + "\n");
