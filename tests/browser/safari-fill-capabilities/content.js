let navigationEpoch = 0;
const navigationAvailable = typeof window.navigation?.addEventListener === "function";
window.navigation?.addEventListener("navigate", (event) => {
  if (event.isTrusted && event.destination.sameDocument) navigationEpoch++;
});

browser.runtime.onMessage.addListener((message, sender, reply) => {
  if (message === "probe-bound-document" && self === top) {
    reply({ url: location.pathname + location.search + location.hash, navigationAvailable, navigationEpoch });
  }
});

browser.runtime.onMessage.addListener((message, _sender, reply) => {
  if (message === "probe-passkey-isolated") {
    browser.runtime.sendMessage({ kind: "probe-passkey-sender" }).then(reply);
    return true;
  }
});
