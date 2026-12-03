let previousDocumentId;
let firstSenderDocumentId;
const popupChallenges = new Map();
const counts = { committed: 0, history: 0, fragment: 0 };

for (const [type, event] of [
  ["committed", browser.webNavigation.onCommitted],
  ["history", browser.webNavigation.onHistoryStateUpdated],
  ["fragment", browser.webNavigation.onReferenceFragmentUpdated],
]) {
  event?.addListener(details => { if (details.frameId === 0) counts[type]++; });
}

async function inspectSender(sender) {
  firstSenderDocumentId ??= sender.documentId;
  const popups = browser.extension.getViews({ type: "popup" });
  return {
    senderIsExtension: sender.id === browser.runtime.id,
    popupURL: sender.url === browser.runtime.getURL("popup.html"),
    tabBound: sender.tab != null,
    documentBound: typeof sender.documentId === "string",
    contextEnumeration: typeof browser.runtime.getContexts === "function",
    sameAsFirstSender: sender.documentId != null && sender.documentId === firstSenderDocumentId,
    popupViews: popups.length,
    popupRuntimeReachable: typeof popups[0]?.browser?.runtime?.sendMessage === "function",
  };
}

// Ask the browser-enumerated popup to send its own document ID in a separate message.
async function attestSender(sender) {
  const [popup, ...extra] = browser.extension.getViews({ type: "popup" });
  if (!popup || extra.length || typeof sender.documentId !== "string" ||
      typeof popup.clavigerReplyPopupIdentity !== "function") {
    return { accepted: false, attestedPopup: false };
  }
  const nonce = crypto.randomUUID();
  try {
    const candidate = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("No popup identity reply")), 1000);
      popupChallenges.set(nonce, (documentId) => {
        clearTimeout(timer);
        resolve(documentId);
      });
      popup.clavigerReplyPopupIdentity(nonce);
    });
    return { accepted: candidate === sender.documentId, attestedPopup: typeof candidate === "string" };
  } catch {
    return { accepted: false, attestedPopup: false };
  } finally {
    popupChallenges.delete(nonce);
  }
}

async function inspectDocument() {
  const tabs = await browser.tabs.query({ active: true, currentWindow: true });
  if (tabs.length !== 1) throw new Error("Expected one active fixture tab");
  const [tab] = tabs;
  const frame = await browser.webNavigation.getFrame({ tabId: tab.id, frameId: 0 });
  const [injected] = await browser.scripting.executeScript({
    target: { tabId: tab.id, frameIds: [0] },
    func: () => ({ url: location.pathname + location.search + location.hash, top: self === top }),
  });

  async function probeTarget(documentId) {
    if (typeof documentId !== "string") return null;
    try {
      return await browser.tabs.sendMessage(tab.id, "probe-bound-document", { documentId });
    } catch {
      return null;
    }
  }

  const current = await probeTarget(frame.documentId);
  const previous = await probeTarget(previousDocumentId);
  const wrong = await probeTarget(crypto.randomUUID());
  const documentChanged = previousDocumentId != null && previousDocumentId !== frame.documentId;
  previousDocumentId = frame.documentId;
  const frameURL = new URL(frame.url);
  return {
    documentChanged,
    contentURL: current?.url ?? null,
    navigationAvailable: current?.navigationAvailable ?? null,
    navigationEpoch: current?.navigationEpoch ?? null,
    frameURL: frameURL.pathname + frameURL.search + frameURL.hash,
    injectionURL: injected.result.url,
    top: injected.result.top && injected.frameId === 0,
    matchingDocumentId: typeof frame.documentId === "string" && frame.documentId === injected.documentId,
    previousDocumentTarget: previous != null,
    wrongDocumentTarget: wrong != null,
    counts: { ...counts },
  };
}

browser.runtime.onMessage.addListener((message, sender, reply) => {
  if (message?.kind === "claviger-popup-identity") {
    if (sender.id === browser.runtime.id && sender.url === browser.runtime.getURL("popup.html") &&
        typeof sender.documentId === "string") {
      popupChallenges.get(message.nonce)?.(sender.documentId);
    }
    reply(true);
    return false;
  }
  if (!["sender", "connect", "attest-sender"].includes(message)) return false;
  const result = message === "sender" ? inspectSender : message === "attest-sender" ? attestSender : inspectDocument;
  result(sender).then(reply, () => reply({ error: "Fixture API rejected the call" }));
  return true;
});

let passkeyTabId;
browser.runtime.onMessage.addListener((message, sender, reply) => {
  if (message?.kind === "probe-passkey-sender") {
    reply({
      tabBound: Number.isInteger(sender.tab?.id),
      documentId: sender.documentId ?? null,
      frameId: sender.frameId ?? null,
      lifecycle: sender.documentLifecycle ?? null,
      origin: sender.origin ?? null,
      url: sender.url ?? null,
    });
    return false;
  }
  if (!["prepare-passkey", "measure-passkey"].includes(message)) return false;
  (async () => {
    if (message === "prepare-passkey") {
      const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
      passkeyTabId = tab.id;
    }
    const frame = await browser.webNavigation.getFrame({ tabId: passkeyTabId, frameId: 0 });
    if (message === "measure-passkey") {
      const sender = await browser.tabs.sendMessage(passkeyTabId, "probe-passkey-isolated", { documentId: frame.documentId });
      return {
        sender,
        browserFrame: { documentId: frame.documentId ?? null, url: frame.url, lifecycle: frame.documentLifecycle ?? null },
        documentMatches: typeof sender?.documentId === "string" && sender.documentId === frame.documentId,
      };
    }
    const results = {};
    try {
      const [direct] = await browser.scripting.executeScript({
        target: { tabId: passkeyTabId, documentIds: [frame.documentId] },
        world: "MAIN",
        func: () => {
          globalThis.clavigerFixtureDirectMainWorld = true;
          return self === top;
        },
      });
      results.directMain = direct?.result === true && direct?.documentId === frame.documentId;
    } catch (error) {
      results.directError = String(error.message);
    }
    try {
      await browser.scripting.registerContentScripts([{ id: "passkey-main-probe", world: "MAIN",
        matches: ["https://localhost/*"], js: ["passkey-page.js"], allFrames: false,
        runAt: "document_start", persistAcrossSessions: false }]);
      const listed = (await browser.scripting.getRegisteredContentScripts()).find(script => script.id === "passkey-main-probe");
      results.registered = !!listed;
      results.reportedWorld = listed?.world ?? null;
    } catch (error) {
      results.registerError = String(error.message);
    }
    try {
      results.popupWindow = (await browser.windows.create({
        type: "popup", url: browser.runtime.getURL("popup.html?fixture=passkey"),
      }))?.type === "popup";
    } catch (error) {
      results.windowError = String(error.message);
    }
    return results;
  })().then(reply, error => reply({ error: String(error.message) }));
  return true;
});
