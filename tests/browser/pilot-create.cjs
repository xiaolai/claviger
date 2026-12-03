const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");

const { config, fixture, launch, login, openAction, origin } = require("./upstream-explicit-fill.cjs");
const delivered = process.env.CLAVIGER_CREATE_DELIVERED === "1";
const beforeCommit = process.env.CLAVIGER_CREATE_NOT_DELIVERED === "1";
assert(!delivered || !beforeCommit);
const kind = process.env.CLAVIGER_CREATE_KIND || "login";
const website = origin + "/fixture/protected";
const typed = {
  secureNote: [2, "secure note", { notes: "Synthetic browser note\nSecond line" }],
  card: [3, "card", { cardholderName: "Synthetic Browser Card", brand: "Visa", number: "4111111111111111",
    expMonth: "12", expYear: "2031", code: "123" }],
  identity: [4, "identity", { firstName: "Synthetic Browser", lastName: "Identity", email: "typed@claviger.invalid",
    passportNumber: "fixture-browser-document" }],
};
assert(kind === "login" || Object.hasOwn(typed, kind));
const title = "Claviger browser-created " + kind + " " + Date.now();
const draft = kind !== "login" ? { name: title, ...typed[kind][2] } : {
  name: title,
  username: "fixture-create-user",
  password: "synthetic-create-value",
  website,
};
const saveLabel = "Save " + (typed[kind]?.[1] || "login");

async function workerFor(context) {
  return context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
}

async function wait(action, message, check, arg) {
  for (let attempt = 0; attempt < 100; attempt++) {
    const result = await action.inspect(check, arg);
    if (result) return result;
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error(message);
}

async function click(action, label) {
  await wait(action, "Missing control " + label, (label) => {
    const control = Array.from(document.querySelectorAll("app-pilot-create button"))
      .find((button) => button.textContent.trim() === label);
    if (!control || control.disabled || control.getAttribute("aria-disabled") === "true") return false;
    control.click();
    return true;
  }, label);
}

async function checkStatus(action, text) {
  await wait(action, "Missing status " + text, (text) =>
    document.querySelector('app-pilot-create [role="status"]')?.textContent.trim() === text, text);
}

async function fillDraft(action, values) {
  if (kind !== "login") {
    await wait(action, "Missing item type selector", (kind) => {
      const select = document.querySelector('app-pilot-create select[name="kind"]');
      if (!select) return false;
      select.value = kind;
      select.dispatchEvent(new Event("change", { bubbles: true }));
      return true;
    }, kind);
  }
  await wait(action, "Missing create form", (values) => {
    const form = document.querySelector("app-pilot-create form");
    if (!form || !Object.keys(values).every((key) => form.elements.namedItem(key))) return false;
    for (const [name, value] of Object.entries(values)) {
      const field = form.elements.namedItem(name);
      field.value = value;
      field.dispatchEvent(new Event("input", { bubbles: true }));
    }
    return true;
  }, values);
  if (kind === "identity") {
    assert(await action.inspect(() => {
      const field = document.querySelector('app-pilot-create input[name="firstName"]');
      const scroller = field?.closest(".tw-overflow-y-auto");
      const submit = document.querySelector('app-pilot-create button[type="submit"]');
      return scroller && submit && !scroller.contains(submit) &&
        scroller.scrollHeight > scroller.clientHeight && getComputedStyle(scroller).overflowY === "auto";
    }), "The long identity form must scroll independently of its save button");
  }
}

async function trace() {
  const lines = (await fs.readFile(process.env.CLAVIGER_CREATE_TRACE, "utf8")).trim();
  return lines ? lines.split("\n").map(JSON.parse) : [];
}

async function run() {
  assert(config.email.endsWith("@claviger.invalid"));
  assert(process.env.CLAVIGER_CREATE_TRACE, "Use a fixture proxy with write-fault support");
  const start = (await trace()).length;
  const profile = await fs.mkdtemp(path.join(os.tmpdir(), "claviger-browser-create."));
  let context;
  try {
    context = await launch(profile);
    let worker = await workerFor(context);
    const id = new URL(worker.url()).host;
    const popupURL = `chrome-extension://${id}/popup/index.html`;
    await (await login(context, id)).close();
    const detached = await context.newPage();
    await detached.goto(popupURL);
    const refused = await detached.evaluate(async ({ draft, origin }) => {
      const reply = await chrome.runtime.sendMessage({ command: "pilotCreateLogin", draft });
      const blocked = [];
      for (const route of ["/api/ciphers", "/api/ciphers/claviger-create-v1"]) {
        try {
          await fetch(origin + route, { method: "POST", body: "{}" });
          blocked.push(false);
        } catch {
          blocked.push(true);
        }
      }
      return { status: reply?.result, blocked };
    }, { draft: kind === "login" ? draft : { kind, name: title, fields: typed[kind][2] }, origin });
    assert.deepEqual(refused, { status: "unavailable", blocked: [true, true] });
    await detached.close();

    let web = await context.newPage();
    await web.goto(website);
    const first = await openAction(context, worker, web);
    await click(first, "New personal item");
    if (delivered && kind === "login") {
      await fillDraft(first, { ...draft, website: draft.website.replace("https:", "http:") });
      await click(first, "Save login");
      await checkStatus(first, "The item was rejected. Check the fields before trying again.");
    }
    await fillDraft(first, draft);
    const fault = delivered ? "reject-create-validation" :
      beforeCommit ? "drop-create-before-commit" : "lost-create-and-next-sync";
    const armed = await web.evaluate(async (fault) =>
      (await fetch("/fixture/fault/" + fault, { method: "POST" })).status, fault);
    assert.equal(armed, 204);
    await click(first, saveLabel);
    let result = first;
    if (delivered) {
      await checkStatus(first, "The item was rejected. Check the fields before trying again.");
      await wait(first, "The rejected form must keep its draft", (draft) => {
        const form = document.querySelector("app-pilot-create form");
        return form && Object.entries(draft).every(
          ([name, value]) => form.elements.namedItem(name)?.value === value,
        );
      }, draft);
      await click(first, saveLabel);
    } else {
      await checkStatus(first, "The previous save has not been confirmed.");
      const journal = await worker.evaluate(async ({ kind, draft }) => {
        const storage = await chrome.storage.local.get(null);
        return Object.entries(storage)
          .filter(([key]) => key.startsWith("clavigerPendingCreate:"))
          .map(([, value]) => {
            const serialized = JSON.stringify(value);
            const encrypted = kind === "login" ? value.body?.password?.startsWith("2.") :
              value.body?.item?.type === kind &&
              Object.values(value.body.item.fields).every((field) => field.startsWith("2."));
            return value?.version === 2 && /^[a-f0-9]{64}$/.test(value.fingerprint) && encrypted &&
              Object.values(draft).every((text) => !serialized.includes(JSON.stringify(text)));
          });
      }, { kind, draft });
      assert.deepEqual(journal, [true], "Only one encrypted create operation must be pending");
      await context.close();

      context = await launch(profile);
      worker = await workerFor(context);
      const unlock = await context.newPage();
      await unlock.goto(popupURL);
      await unlock.locator('input[type="password"]').first().fill(config.password);
      await unlock.getByRole("button", { name: /^unlock$/i }).click();
      await unlock.waitForURL(/#\/tabs\//);
      await unlock.close();
      web = await context.newPage();
      await web.goto(website);
      result = await openAction(context, worker, web);
      await click(result, "New personal item");
      await checkStatus(result, "The previous save has not been confirmed.");
      assert.equal(await result.inspect(() => !!document.querySelector("app-pilot-create form")), false);
      await click(result, "Check previous save");
    }
    await checkStatus(result, "Item saved.");
    await wait(result, "Saved row was not added to the vault", (title) =>
      Array.from(document.querySelectorAll('[data-testid="item-name"]')).some(
        (row) => row.textContent.trim() === title,
      ), title);
    const remaining = await worker.evaluate(async () =>
      Object.keys(await chrome.storage.local.get(null)).filter((key) => key.startsWith("clavigerPendingCreate:")).length);
    assert.equal(remaining, 0);

    const env = { ...process.env, BITWARDENCLI_APPDATA_DIR: path.join(profile, "official"),
      NODE_EXTRA_CA_CERTS: fixture.certificate, CLAVIGER_FIXTURE_PASSWORD: config.password };
    delete env.BW_SESSION;
    const bw = (...args) => {
      try {
        return execFileSync(process.env.CLAVIGER_BW_BIN || "bw", [...args, "--nointeraction"], {
          env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 30_000,
        }).trim();
      } catch {
        throw new Error("Official CLI fixture command failed: " + args.slice(0, 2).join(" "));
      }
    };
    bw("config", "server", origin);
    env.BW_SESSION = bw("login", config.email, "--passwordenv", "CLAVIGER_FIXTURE_PASSWORD", "--raw");
    const saved = JSON.parse(bw("list", "items", "--search", title)).filter((item) => item.name === title);
    assert.equal(saved.length, 1);
    if (kind === "login") {
      assert(saved[0].login.username === draft.username && saved[0].login.password === draft.password &&
        saved[0].login.uris.length === 1 && saved[0].login.uris[0].uri === draft.website &&
        saved[0].login.uris[0].match === 3, "Official CLI getter must decrypt the login and exact URI");
    } else {
      assert.equal(saved[0].type, typed[kind][0]);
      const item = kind === "secureNote" ? saved[0] : saved[0][kind];
      for (const [key, value] of Object.entries(typed[kind][2])) assert.equal(item[key], value);
    }
    const requests = (await trace()).slice(start);
    const create = requests.filter(({ method, category }) => method === "POST" &&
      (category.startsWith("fixture-create-") || category === "vault-record"));
    assert.deepEqual(create.map(({ category, status, delivered }) => [category, status, delivered]),
      delivered ? [["fixture-create-request-rejected", 422, true], ["vault-record", 200, true]] :
        beforeCommit ? [["fixture-create-unforwarded", 0, false], ["vault-record", 200, true]] :
          [["fixture-create-response-lost", 200, false]]);
    assert.equal(requests.filter(({ category }) => category === "fixture-sync-rejected").length,
      delivered || beforeCommit ? 0 : 1);
    console.log(kind !== "login"
      ? `Toolbar creation, response recovery and official CLI readback passed for ${kind}.`
      : delivered ?
      "The real toolbar retained a rejected draft and created one login after explicit resubmission. The official CLI decrypted the login and verified its exact URI." :
      beforeCommit ?
        "The real toolbar recovered an unforwarded save after restart by submitting its encrypted operation. The official CLI confirmed exactly one decrypted login." :
        "The real toolbar created one personal login. After a lost response and failed sync, browser restart recovered the save without replay. The official CLI decrypted the login and verified its exact URI.");
  } finally {
    await context?.close();
    await fs.rm(profile, { recursive: true, force: true });
  }
}

run().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
