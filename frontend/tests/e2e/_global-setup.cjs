/**
 * Playwright global setup — boots the mock platform server in a child
 * process and exposes a teardown hook to kill it.
 *
 * Mock platform listens on 127.0.0.1:${MOCK_PLATFORM_PORT|9090} and the
 * Next dev server reads PLATFORM_URL=http://127.0.0.1:9090 (set in the
 * playwright.config webServer.env).
 */

const { spawn } = require("node:child_process");
const path = require("node:path");
const http = require("node:http");

const PORT = Number(process.env.MOCK_PLATFORM_PORT || 9090);
const SCRIPT = path.join(__dirname, "_mock-platform.cjs");

function waitFor(url, { timeoutMs = 10_000 } = {}) {
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    const tick = () => {
      const req = http.get(url, (res) => {
        res.resume();
        if (res.statusCode && res.statusCode < 500) return resolve();
        if (Date.now() > deadline) return reject(new Error("timeout"));
        setTimeout(tick, 100);
      });
      req.on("error", () => {
        if (Date.now() > deadline) return reject(new Error("timeout"));
        setTimeout(tick, 100);
      });
    };
    tick();
  });
}

module.exports = async () => {
  const child = spawn(process.execPath, [SCRIPT], {
    env: { ...process.env, MOCK_PLATFORM_PORT: String(PORT) },
    stdio: "inherit",
    detached: true,
  });
  // Hand the pid back via env so global-teardown can kill it.
  process.env.__MOCK_PLATFORM_PID = String(child.pid);
  await waitFor(`http://127.0.0.1:${PORT}/api/findings`);
};
