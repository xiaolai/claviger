import { spawn } from "node:child_process";
import { once } from "node:events";

export async function firefoxDriver(profile, capabilities = {}) {
  const browser = spawn(process.env.CLAVIGER_FIREFOX_BIN || "firefox", [
    "--headless", "--no-remote", "--profile", profile, "--remote-debugging-port", "0",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  let socket;
  async function close() {
    socket?.close();
    if (browser.exitCode == null && browser.signalCode == null && browser.pid) {
      const stopped = once(browser, "exit");
      browser.kill("SIGTERM");
      await stopped;
    }
  }
  try {
    const endpoint = Promise.withResolvers();
    browser.once("error", endpoint.reject);
    browser.once("exit", () => endpoint.reject(Error("Firefox exited before BiDi opened")));
    let stderr = "";
    browser.stderr.on("data", (chunk) => {
      stderr = (stderr + chunk).slice(-4096);
      const match = stderr.match(/WebDriver BiDi listening on (ws:\/\/127\.0\.0\.1:\d+)/);
      if (match) endpoint.resolve(match[1] + "/session");
    });
    const startup = setTimeout(() => endpoint.reject(Error("Firefox BiDi startup timed out")), 15_000);
    try { socket = new WebSocket(await endpoint.promise); }
    finally { clearTimeout(startup); }
    await new Promise((resolve, reject) => {
      socket.addEventListener("open", resolve, { once: true });
      socket.addEventListener("error", reject, { once: true });
    });
    let nextId = 0;
    function send(method, params) {
      const id = ++nextId;
      return new Promise((resolve, reject) => {
        const timeout = setTimeout(() => {
          socket.removeEventListener("message", receive);
          reject(Error(`${method}: timed out`));
        }, 10_000);
        function receive(event) {
          const message = JSON.parse(event.data);
          if (message.id !== id) return;
          clearTimeout(timeout);
          socket.removeEventListener("message", receive);
          if (message.type === "error") reject(Error(`${method}: ${message.error}`));
          else resolve(message.result);
        }
        socket.addEventListener("message", receive);
        socket.send(JSON.stringify({ id, method, params }));
      });
    }
    const session = await send("session.new", { capabilities: { alwaysMatch: capabilities } });
    return { session, send, close };
  } catch (error) {
    await close();
    throw error;
  }
}
