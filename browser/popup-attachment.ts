import { firstValueFrom } from "rxjs";

import { USER_KEY_ID } from "@bitwarden/common/key-management/state-definitions";
import { uuidAsString } from "@bitwarden/common/platform/abstractions/sdk/sdk.service";
import type { UserId } from "@bitwarden/common/types/guid";
import type { UserKey } from "@bitwarden/common/types/key";
import { trustedPilotSnapshot$ } from "@bitwarden/common/vault/services/key-state/ciphers.state";
// eslint-disable-next-line no-restricted-imports
import { EncString } from "@bitwarden/legacy-crypto";

import type MainBackground from "../background/main.background";

import {
  applyAttachmentChange, attachmentRecoveryScope, attachmentRevisionFiles, attachmentWritesAdvertised,
  indexedAttachmentRecovery, requestAttachmentRevision, safariAttachmentRecovery,
  type AttachmentContext, type AttachmentDraft,
} from "./attachment-protocol";
import { pilotItemID, sendPilotAttachment } from "./read-only-transport";

declare const CLAVIGER_PILOT_ORIGIN: string;

const cleartextLimit = 16 * 1024 * 1024 - 65;
const idPattern = /^[a-f0-9]{20}$/;
const recoveryStore = chrome.runtime.getURL("").startsWith("safari-web-extension://")
  ? safariAttachmentRecovery(CLAVIGER_PILOT_ORIGIN, (message) =>
      browser.runtime.sendNativeMessage("dev.claviger.transport", message))
  : indexedAttachmentRecovery;

export type AttachmentMode = "status" | "upload" | "remove" | "retry" | "discard";
export type AttachmentReply =
  | { status: "ready"; pending: boolean; files: { id: string; name: string }[] }
  | { status: "uploaded" | "removed" | "discarded" | "unavailable" | "wrong-password" | "uncertain" | "conflict" };

export function attachmentMode(mode: unknown): mode is AttachmentMode {
  return mode === "status" || mode === "upload" || mode === "remove" || mode === "retry" || mode === "discard";
}

function filenameAllowed(name: string): boolean {
  return name.trim() === name && !!name && name !== "." && name !== ".." &&
    !/[\/\\\u0000-\u001f\u007f]/u.test(name) && new TextEncoder().encode(name).length <= 255;
}

export async function popupAttachment(
  main: MainBackground, user: UserId, generation: string, item: unknown,
  mode: AttachmentMode, password: unknown, source: unknown,
  stillAuthorized: () => Promise<boolean>,
): Promise<AttachmentReply> {
  const unavailable = { status: "unavailable" } as const;
  if (typeof item !== "string" || !pilotItemID.test(item)) return unavailable;

  let scope: string | undefined;
  try {
    const snapshot = await firstValueFrom(trustedPilotSnapshot$(main.stateProvider, user));
    const cipher = snapshot?.ciphers[item];
    if (snapshot?.generation !== generation || !cipher || cipher.id !== item ||
        cipher.organizationId || cipher.archivedDate || cipher.deletedDate ||
        !cipher.edit || !cipher.viewPassword || cipher.type < 1 || cipher.type > 4 ||
        !(await stillAuthorized())) return unavailable;

    const config = await fetch(new URL("/api/config", CLAVIGER_PILOT_ORIGIN), {
      signal: AbortSignal.timeout(12_000), cache: "no-store", credentials: "omit", redirect: "error",
    });
    if (!config.ok || !attachmentWritesAdvertised(await config.json()) || !(await stillAuthorized())) {
      return unavailable;
    }
    const keyID = (await firstValueFrom(main.stateProvider.getUser(user, USER_KEY_ID).state$)) ?? null;
    const context: AttachmentContext = {
      origin: CLAVIGER_PILOT_ORIGIN, account: uuidAsString(user), item, keyID,
      cipherKey: cipher.key ?? null, cipherType: cipher.type,
    };
    scope = await attachmentRecoveryScope(context);
    const recovery = await recoveryStore.read(scope);

    if (mode !== "status" && mode !== "discard") {
      if (typeof password !== "string" || !password || password.length > 16_384) return unavailable;
      if (!(await main.masterPasswordUnlockService.proofOfDecryption(password, user))) {
        return { status: "wrong-password" };
      }
    }
    if (!(await stillAuthorized())) return unavailable;
    if (mode === "discard") {
      if (recovery) await recoveryStore.clear(scope, recovery.id);
      return { status: "discarded" };
    }

    const userKey = await firstValueFrom(main.keyService.userKey$(user));
    if (!userKey || !(await stillAuthorized())) return unavailable;
    const cryptoAdapter = {
      sealPlan: async (text: string) => (await main.encryptService.encryptString(text, userKey)).encryptedString,
      openPlan: (plan: string) => main.encryptService.decryptString(new EncString(plan), userKey),
    };
    const cipherKey = async () => context.cipherKey
      ? main.encryptService.unwrapSymmetricKey(new EncString(context.cipherKey), userKey)
      : userKey;
    const token = await main.tokenService.getAccessToken(user);
    if (!token || !(await stillAuthorized())) return unavailable;
    const send = (url: URL, init: RequestInit) => sendPilotAttachment(url, init, token, stillAuthorized);

    if (mode === "status") {
      const revision = await requestAttachmentRevision(context, send);
      const key = cipher.reprompt ? undefined : await cipherKey();
      const files: { id: string; name: string }[] = [];
      for (const [id, attachment] of attachmentRevisionFiles(revision, context)) {
        const label = cipher.reprompt ? "Protected attachment" : "Attachment";
        const name = key && typeof attachment.fileName === "string"
          ? await main.encryptService.decryptString(new EncString(attachment.fileName), key) : undefined;
        files.push({ id, name: name || `${label} ${files.length + 1}` });
      }
      return (await stillAuthorized()) ? { status: "ready", pending: !!recovery, files } : unavailable;
    }

    if ((mode === "retry" && !recovery) || (mode !== "retry" && recovery)) return unavailable;
    let draft: AttachmentDraft | undefined;
    if (mode === "upload") {
      const { name, data } = (source ?? {}) as { name?: unknown; data?: unknown };
      if (typeof name !== "string" || !filenameAllowed(name) || typeof data !== "string" ||
          data.length > Math.ceil(cleartextLimit / 3) * 4) return unavailable;
      const bytes = Uint8Array.from(atob(data), (char) => char.charCodeAt(0));
      try {
        if (bytes.length > cleartextLimit) return unavailable;
        const key = await cipherKey();
        const fileName = (await main.encryptService.encryptString(name, key)).encryptedString;
        const [fileKey, wrapped] = await main.legacyCompatKeyService.makeDataEncKey(key as UserKey);
        const sealed = await main.encryptService.encryptFileData(bytes, fileKey);
        draft = { upload: { fileName, key: wrapped.encryptedString, bytes: Uint8Array.from(sealed.buffer) } };
      } finally {
        bytes.fill(0);
      }
    } else if (mode === "remove") {
      if (typeof source !== "string" || !idPattern.test(source)) return unavailable;
      draft = { remove: source };
    }

    const receipt = await applyAttachmentChange({
      context, cryptoAdapter, stillAuthorized, send, recoveryStore,
    }, draft);
    return { status: receipt.removed ? "removed" : "uploaded" };
  } catch (error) {
    if (!(await stillAuthorized())) return unavailable;
    if ((error as { status?: number }).status === 409) return { status: "conflict" };
    return scope && await recoveryStore.read(scope).catch((): undefined => undefined)
      ? { status: "uncertain" } : unavailable;
  }
}
