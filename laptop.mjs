// Run the server on your own computer behind a free Cloudflare tunnel:  npm run laptop
// Starts `cloudflared`, waits for its public https address, points the Telnyx webhook at it,
// then starts the server. Put the printed address in the app's Settings as the Server URL.
import { spawn } from "node:child_process";

try { process.loadEnvFile?.(); } catch { /* no .env: use real environment variables */ }
const port = process.env.PORT || "8080";

const tunnel = spawn("cloudflared", ["tunnel", "--no-autoupdate", "--url", `http://localhost:${port}`],
  { stdio: ["ignore", "pipe", "pipe"] });
tunnel.on("error", () => {
  console.error("cloudflared not found. Install it first (Mac: brew install cloudflared)."); process.exit(1);
});
tunnel.on("exit", (code) => { console.error(`cloudflared stopped (code ${code}).`); process.exit(1); });
process.on("SIGINT", () => { tunnel.kill(); process.exit(0); });

let started = false;
const timer = setTimeout(() => { if (!started) { console.error("No tunnel address after 60s."); tunnel.kill(); process.exit(1); } }, 60_000);
const watch = (buf) => {
  const m = !started && String(buf).match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/);
  if (!m) return;
  started = true; clearTimeout(timer);
  Object.assign(process.env, { PUBLIC_URL: m[0], HOST: "127.0.0.1", TRUST_PROXY: "1" });
  console.log(`\n  Server URL for the app:  ${m[0]}\n`);
  import("./server.js");
};
tunnel.stdout.on("data", watch);
tunnel.stderr.on("data", watch);
