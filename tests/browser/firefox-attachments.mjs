import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import https from "node:https";
import { fileURLToPath } from "node:url";

const pending = "Attachment change unconfirmed. Retry the saved operation.";
const section = 'section[aria-label="Attachment changes"]';

export async function qualifyFirefoxAttachments({ config, configPath, endpoint, setupToolbar, restart, waitFor }) {
  let action;
  async function openItem() {
    ({ action } = await setupToolbar("/fixture/protected"));
    await waitFor("protected attachment item", () => action(() => {
      const row = [...document.querySelectorAll('[data-testid="item-name"]')]
        .find((node) => node.textContent.trim() === "Claviger protected fixture");
      row?.click();
      return !!row;
    }));
    await prove(config.password);
    await waitFor("attachment change panel", () => action((css) => !!document.querySelector(css), section));
  }
  function prove(password) {
    return waitFor("attachment password dialog", () => action((value) => {
      const dialog = document.querySelector("vault-password-reprompt");
      const field = dialog?.querySelector('input[type="password"]');
      const button = dialog?.querySelector('button[type="submit"]');
      if (!field || !button) return false;
      field.value = value;
      field.dispatchEvent(new Event("input", { bubbles: true }));
      button.click();
      return true;
    }, password));
  }
  function status(text) {
    return waitFor(text, () => action((css, expected) =>
      document.querySelector(css + ' [role="status"]')?.textContent.trim() === expected, section, text));
  }
  function press(label) {
    return waitFor(label, () => action((css, label) => {
      const button = [...document.querySelectorAll(css + " button")].find((button) =>
        !button.disabled && button.textContent.trim() === label);
      button?.click();
      return !!button;
    }, section, label));
  }
  function choose() {
    return waitFor("native extension file control", () => action((css) => {
      const input = document.querySelector(css + ' input[type="file"]');
      if (!input) return false;
      const transfer = new DataTransfer();
      const text = "Claviger synthetic attachment preserved during conditional edit.";
      transfer.items.add(new File([text], "claviger-mobile-upload-proof.bin"));
      input.files = transfer.files;
      input.dispatchEvent(new Event("change", { bubbles: true }));
      return true;
    }, section));
  }
  const ca = await readFile(config.certificate);
  function fault(action) {
    return new Promise((resolve, reject) => {
      const request = https.request(new URL(`/fixture/fault/${action}-attachment-responses`, endpoint),
        { method: "POST", ca, timeout: 8000 }, (response) => {
          response.resume();
          if (response.statusCode === 204) resolve();
          else reject(new Error("Could not arm attachment fault."));
        });
      request.on("error", reject);
      request.on("timeout", () => request.destroy(new Error("Attachment fault control timed out.")));
      request.end();
    });
  }
  async function recover(expected) {
    const { before, after } = await restart();
    assert.notEqual(after, before);
    await openItem();
    await fault("release");
    await press("Retry attachment change");
    await prove(config.password);
    await status(expected);
    console.log("Firefox recovered an attachment receipt after restarting the browser.");
  }
  function readBack(mode) {
    const helper = new URL("../platform-matrix/attachment-official-readback.py", import.meta.url);
    execFileSync("python3", [fileURLToPath(helper), configPath, mode], { stdio: "inherit" });
  }
  await openItem();
  await choose();
  await prove("incorrect synthetic password");
  await status("The master password did not match.");
  await fault("hold");
  await choose();
  await prove(config.password);
  await status(pending);
  await recover("Attachment uploaded.");
  readBack("uploaded");
  await fault("hold");
  await press("Remove");
  await prove(config.password);
  await status(pending);
  await recover("Attachment removed.");
  readBack("removed");
}
