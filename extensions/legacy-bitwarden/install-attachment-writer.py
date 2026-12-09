#!/usr/bin/env python3
"""Apply the attachment writer after the platform-specific browser patches."""
import sys
from pathlib import Path
from shutil import copyfile

root, target = Path(sys.argv[1]), sys.argv[2]
assets = Path(__file__).resolve().parent
browser = root / "apps/browser"
source = browser / "src"
pilot = source / "pilot"


def edit(path, old, new):
    content = path.read_text()
    if content.count(old) != 1:
        raise ValueError(f"An attachment writer anchor did not match in {path.relative_to(root)}")
    path.write_text(content.replace(old, new, 1))


for name in ("attachment-protocol.ts", "popup-attachment.ts"):
    copyfile(assets / name, pilot / name)

edit(pilot / "popup-edit.ts", 'import { actionPopupDocument } from "./popup-fill";',
     '''import { attachmentMode, popupAttachment, type AttachmentReply } from "./popup-attachment";
import { actionPopupDocument } from "./popup-fill";''')
edit(pilot / "popup-edit.ts", "  async lifecycleItems(",
     '''  async attachments(
    id: unknown, mode: unknown, password: unknown, source: unknown,
    sender: chrome.runtime.MessageSender,
  ): Promise<AttachmentReply> {
    const unavailable = { status: "unavailable" } as const;
    if (!attachmentMode(mode)) return unavailable;
    const { user, generation, serial } = this;
    const document = await actionPopupDocument(sender);
    if (!user || !generation || !document || serial !== this.serial || (mode !== "status" && this.saving)) {
      return unavailable;
    }
    const busy = mode !== "status";
    if (busy) {
      this.saving = true;
      this.pending = undefined;
    }
    const current = async () => serial === this.serial && document === await actionPopupDocument(sender) &&
      serial === this.serial;
    try {
      return await popupAttachment(this.main, user, generation, id, mode, password, source, current);
    } finally {
      if (busy) this.saving = false;
    }
  }

  async lifecycleItems(''')
runtime = source / "background/runtime.background.ts"
edit(runtime, '        "pilotBeginEdit",', '        "pilotAttachments",\n        "pilotBeginEdit",')
edit(runtime, '      case "pilotBeginEdit":', '''      case "pilotAttachments":
        return this.pilotPopupEdit.attachments(msg.cipherId, msg.mode, msg.password, msg.source, sender);
      case "pilotBeginEdit":''')
view = source / "vault/popup/components/vault/view"
edit(view / "view.component.ts", 'import type { EditReply } from "../../../../../pilot/popup-edit";',
     '''import type { AttachmentMode, AttachmentReply } from "../../../../../pilot/popup-attachment";
import type { EditReply } from "../../../../../pilot/popup-edit";''')
edit(view / "view.component.ts", "  protected draft?", (assets / "attachment-view.ts.inc").read_text() + "\n  protected draft?")
edit(view / "view.component.ts", "          this.cipher = cipher;",
     "          this.cipher = cipher;\n          void this.refreshPilotAttachments();")
edit(view / "view.component.html", "  @if (editMessage) {",
     (assets / "attachment-controls.html").read_text() + "\n  @if (editMessage) {")

transport = pilot / "read-only-transport.ts"
route_check = r'''const attachmentRoute = /^\/api\/ciphers\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\/claviger-attachments-v1$/;
const attachmentDelete = /^\/api\/ciphers\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\/claviger-attachments-v1\/[a-f0-9]{20}$/;'''
authority = "stillAuthorized" if target == "safari" else "_stillAuthorized"
verify = '''export async function sendPilotAttachment(
  url: URL, init: RequestInit, token: string, AUTHORITY: () => Promise<boolean>,
): Promise<Response> {
  const method = init.method;
  if (url.origin !== CLAVIGER_PILOT_ORIGIN || url.search || url.hash || url.username || url.password ||
      !/^[!-~]+$/.test(token) ||
      !((method === "GET" && !init.body && attachmentRoute.test(url.pathname)) ||
        (method === "POST" && init.body instanceof FormData && attachmentRoute.test(url.pathname)) ||
        (method === "DELETE" && typeof init.body === "string" && attachmentDelete.test(url.pathname)))) {
    throw new TypeError("Invalid attachment write request.");
  }
'''.replace("AUTHORITY", authority)
if target in ("firefox", "safari"):
    verify += "  await transportReady;\n"
verify += '''  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  headers.set("Authorization", "Bearer " + token);
  const request = new Request(url, { ...init, headers, credentials: "omit", redirect: "error",
    cache: "no-store", signal: AbortSignal.timeout(30_000) });
'''
verify += ('  return safariNativeAttachment(request, init.body, stillAuthorized);\n' if target == "safari"
           else '  return nativeFetch(request);\n') + '}'
if target == "safari":
    verify += '''

async function safariNativeAttachment(
  request: Request, body: RequestInit["body"], stillAuthorized: () => Promise<boolean>,
): Promise<Response> {
  const url = new URL(request.url);
  let metadata = "";
  let ciphertext = "";
  if (body instanceof FormData) {
    const raw = body.get("metadata");
    const file = body.get("data");
    if (typeof raw !== "string" || !(file instanceof Blob)) throw new TypeError("Invalid attachment multipart.");
    const bytes = new Uint8Array(await file.arrayBuffer());
    const parts: string[] = [];
    for (let offset = 0; offset < bytes.length; offset += 8192) {
      parts.push(String.fromCharCode(...bytes.subarray(offset, offset + 8192)));
    }
    metadata = raw;
    ciphertext = btoa(parts.join(""));
  } else if (typeof body === "string") {
    metadata = body;
  }
  if (!(await stillAuthorized())) throw new TypeError("The attachment session ended.");
  request.signal.throwIfAborted();
  const reply = await browser.runtime.sendNativeMessage("dev.claviger.transport", {
    type: "attachment-request-v1", origin: CLAVIGER_PILOT_ORIGIN, method: request.method,
    route: url.pathname, authorization: request.headers.get("Authorization"), metadata, ciphertext,
  });
  request.signal.throwIfAborted();
  if (!reply || reply.failed || typeof reply.bodyBase64 !== "string" || !Number.isInteger(reply.status)) {
    throw new TypeError("Claviger Safari attachment request failed.");
  }
  const bytes = Uint8Array.from(atob(reply.bodyBase64), (char) => char.charCodeAt(0));
  return new Response(reply.status === 204 ? null : bytes, { status: reply.status });
}
'''
edit(transport, "export const pilotItemID", route_check + "\n\n" + verify + "\n\nexport const pilotItemID")
edit(transport, "itemWriterPath.test(endpoint.pathname))",
     '''itemWriterPath.test(endpoint.pathname) ||
        attachmentRoute.test(endpoint.pathname) || attachmentDelete.test(endpoint.pathname))''')

if target in ("chrome", "edge", "firefox"):
    chromium = target in ("chrome", "edge")
    rules = browser / "webpack/claviger-policy.js" if chromium else transport
    scope = "[extensionId]" if chromium else "initiatorDomains"
    origin = "${escape(origin)}" if chromium else "${url}"
    action = '"allow"' if chromium else '"allow" as chrome.declarativeNetRequest.RuleActionType'
    methods = "methods" if chromium else "methods as chrome.declarativeNetRequest.RequestMethod[]"
    types = '["xmlhttprequest"]' if chromium else '["xmlhttprequest" as chrome.declarativeNetRequest.ResourceType]'
    update = "  return rules;" if chromium else "  await chrome.declarativeNetRequest.updateSessionRules("
    edit(rules, update, f'''  for (const {{ methods, suffix }} of [
    {{ methods: ["get", "post"], suffix: "" }},
    {{ methods: ["delete"], suffix: "/[a-f0-9]{{20}}" }},
  ]) {{
    rules.push({{
      id: rules.length + 1,
      priority: 2,
      action: {{ type: {action} }},
      condition: {{
        initiatorDomains: {scope},
        requestMethods: {methods},
        resourceTypes: {types},
        isUrlFilterCaseSensitive: true,
        regexFilter: `^{origin}/api/ciphers/[a-f0-9-]+/claviger-attachments-v1${{suffix}}$`,
      }},
    }});
  }}
''' + update)
