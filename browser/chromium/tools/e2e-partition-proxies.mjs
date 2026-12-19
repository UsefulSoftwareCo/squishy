// CHROME=/path/to/packaged/browser node browser/chromium/tools/e2e-partition-proxies.mjs
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { chromium } from "playwright";

assert.ok(process.env.CHROME, "set CHROME to the patched browser");
const [first, second, missing, duplicate, invalid] = Array.from({ length: 5 }, () => randomUUID());
const partition = (id) => createHash("sha256").update(id).digest("hex").slice(0, 12).toUpperCase();
const servers = [];
let browser;
try {
  const routes = [];
  for (const name of ["direct", "first", "second"]) {
    const server = createServer((req, res) => {
      if (req.url?.endsWith("/probe")) routes.push(name);
      res.end(name);
    });
    servers.push(server);
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
  }
  const [direct, a, b] = servers.map((s) => s.address().port);
  const table = [
    partition(first) + ":" + a,
    partition(second) + ":" + b,
    partition(duplicate) + ":" + a,
    partition(duplicate) + ":" + b,
    partition(invalid) + ":65536",
  ];
  const linux = process.platform === "linux";
  browser = await chromium.launchPersistentContext("", {
    executablePath: process.env.CHROME,
    chromiumSandbox: true,
    headless: !linux,
    args: [
      ...(linux ? ["--ozone-platform=headless", "--disable-gpu"] : []),
      "--squishy-no-sidecar",
      "--executor-disable-agent-server",
      "--executor-partition-proxies=" + table.join(","),
    ],
  });
  browser.setDefaultTimeout(10000);
  const sessionId = randomUUID();
  const cdp = await browser.browser().newBrowserCDPSession();
  if (!linux)
    await cdp.send("Executor.upsertSession", { session: { sessionId, status: "working" } });
  const open = async (contextId) => {
    const url = "about:blank#" + contextId;
    const pending = browser.waitForEvent("page", (page) => page.url() === url);
    if (linux) {
      const isShell = (page) => page.url().startsWith("squishy-shell://app/");
      const shell = browser.pages().find(isShell) ?? (await browser.waitForEvent("page", isShell));
      await shell.evaluate((args) => window.__malleableShell.invoke("tabs.create", args), {
        url,
        contextId,
        active: false,
      });
    } else {
      await cdp.send("Executor.createTab", { sessionId, contextId, url });
    }
    return pending;
  };
  const url = "http://127.0.0.1:" + direct + "/probe";
  const one = await open(first);
  const two = await open(second);
  await one.goto(url);
  for (const id of [missing, duplicate, invalid]) {
    const page = await open(id);
    await assert.rejects(page.goto(url), /ERR_PROXY_CONNECTION_FAILED|ERR_CONNECTION_REFUSED/);
    await page.close();
  }
  await two.goto(url);
  assert.deepEqual(routes, ["first", "second"]);

  const origin = "https://storage.test";
  for (const page of [one, two]) {
    await page.route(origin + "/", (route) =>
      route.fulfill({ contentType: "text/html", body: "<title>Test</title>" }),
    );
    await page.goto(origin);
  }
  const db = await one.evaluateHandle(
    () =>
      new Promise((resolve, reject) => {
        const request = indexedDB.open("fixture", 1);
        request.onupgradeneeded = () =>
          request.result.createObjectStore("records").put("value", "key");
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      }),
  );
  const client = await browser.newCDPSession(one);
  const checkpoint = (args = {}) =>
    client.send("Storage.checkpointExecutorBucket", {
      contextId: first,
      origin,
      ...args,
    });
  for (const args of [{ contextId: second }, { origin: "http://storage.test" }]) {
    await assert.rejects(checkpoint(args), /Invalid partition/);
  }
  await assert.rejects(checkpoint(), /Bucket is busy/);
  assert.equal(
    await db.evaluate((connection) => {
      const store = connection.transaction("records").objectStore("records");
      return store.name;
    }),
    "records",
  );
  await db.evaluate((connection) => connection.close());
  await db.dispose();
  const snapshot = await checkpoint();
  assert.equal(snapshot.populated, true);
  assert.equal(snapshot.identifier, "https_storage.test_0");
  assert.match(snapshot.checkpointId, /^[0-9a-f-]{36}$/);
  assert.notEqual((await checkpoint()).checkpointId, snapshot.checkpointId);
  assert.equal((await checkpoint({ origin: "https://empty.test" })).populated, false);
  assert.deepEqual(
    await two.evaluate(async () => (await indexedDB.databases()).map((d) => d.name)),
    [],
  );
} finally {
  await browser?.close();
  for (const server of servers) server.close();
}
