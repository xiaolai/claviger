const send = browser.runtime.sendMessage.bind(browser.runtime);
const schedule = window.setTimeout.bind(window);
Object.defineProperty(window, "clavigerReplyPopupIdentity", {
  value(nonce) {
    if (typeof nonce !== "string") return;
    schedule(() => {
      void send({ kind: "claviger-popup-identity", nonce });
    }, 0);
  },
});
