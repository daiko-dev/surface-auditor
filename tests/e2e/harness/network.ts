import { lookup } from "node:dns/promises";
import type { NetworkCapabilities } from "./types.ts";

export async function detectNetworkCapabilities(): Promise<NetworkCapabilities> {
  const details: string[] = [];
  let dnsAvailable = false;
  let httpsAvailable = false;
  let exampleComIps: string[] = [];

  try {
    const results = await Promise.race([
      lookup("example.com", { all: true }),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error("DNS lookup timeout")), 4000)
      ),
    ]);
    exampleComIps = results.map((entry) => entry.address);
    dnsAvailable = exampleComIps.length > 0;
    details.push(`dns(example.com)=${exampleComIps.join(",")}`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    details.push(`dns(example.com)=FAILED(${message})`);
  }

  if (dnsAvailable) {
    try {
      const response = await fetch("https://example.com", {
        method: "HEAD",
        signal: AbortSignal.timeout(4000),
      });
      httpsAvailable = response.status >= 100 && response.status < 600;
      details.push(`https(example.com)=HTTP_${response.status}`);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      details.push(`https(example.com)=FAILED(${message})`);
    }
  } else {
    details.push("https(example.com)=SKIPPED(no_dns)");
  }

  return {
    dnsAvailable,
    httpsAvailable,
    exampleComIps,
    details,
  };
}
