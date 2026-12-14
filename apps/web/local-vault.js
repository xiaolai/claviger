/**
 * Canonical CLAVIGER_VAULT v1 AES-256-GCM envelope helpers for Claviger Web Vault.
 * Byte-for-byte compatible with Apple, Android, HarmonyOS, and Desktop/CLI clients.
 */

export const CLAVIGER_VAULT_MAGIC = "CLAVIGER_VAULT";
export const CLAVIGER_VAULT_VERSION = 1;
export const DEFAULT_ARGON2ID_KDF = Object.freeze({
  type: 1,
  iterations: 3,
  memory: 64,
  parallelism: 4,
});
export const MAX_LOCAL_VAULT_BYTES = 32 * 1024 * 1024;
export const MAX_KEYFILE_BYTES = 1024 * 1024;

export function normalizeVaultFileName(rawName) {
  const cleaned = String(rawName ?? "")
    .trim()
    .replace(/[/\\:*?"<>|\u0000-\u001F]/g, "-")
    .replace(/^\.+|\.+$/g, "")
    .trim();
  const base = cleaned || "Personal";
  return /\.claviger$/i.test(base) ? base : `${base}.claviger`;
}

export function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const bin = atob(String(b64).trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function bytesToHexLower(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function generateKeyfileBytes() {
  const bytes = new Uint8Array(64);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export function buildCanonicalAAD({ version = CLAVIGER_VAULT_VERSION, kdf, saltB64, ivB64, hasKeyfile = false }) {
  const mem = kdf.memory != null ? String(kdf.memory) : "";
  const par = kdf.parallelism != null ? String(kdf.parallelism) : "";
  const kf = hasKeyfile ? "\0kf1" : "";
  const header = `${CLAVIGER_VAULT_MAGIC}\0v${version}\0${kdf.type}:${kdf.iterations}:${mem}:${par}\0${saltB64}\0${ivB64}${kf}`;
  return new TextEncoder().encode(header);
}

export async function computeEffectiveSaltB64(rawSaltB64, keyfileBytes = null) {
  const saltBytes = base64ToBytes(rawSaltB64);
  if (saltBytes.length !== 32) {
    throw new Error("Invalid CLAVIGER_VAULT salt length.");
  }
  if (!keyfileBytes) {
    return rawSaltB64;
  }
  if (!(keyfileBytes instanceof Uint8Array) || keyfileBytes.length === 0 || keyfileBytes.length > MAX_KEYFILE_BYTES) {
    throw new Error("Keyfile is empty or exceeds maximum supported size.");
  }
  const prefix = new TextEncoder().encode("claviger-keyfile-v1\0");
  const kfInput = new Uint8Array(prefix.length + keyfileBytes.length);
  kfInput.set(prefix, 0);
  kfInput.set(keyfileBytes, prefix.length);
  const kfDigest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", kfInput));
  kfInput.fill(0);

  const mixInput = new Uint8Array(32 + 32);
  mixInput.set(saltBytes, 0);
  mixInput.set(kfDigest, 32);
  const mixed = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", mixInput));
  mixInput.fill(0);
  kfDigest.fill(0);
  return bytesToBase64(mixed);
}

export function buildEmptySyncPayload({ accountId, email, wrappedKey, securityStamp }) {
  return {
    profile: {
      id: accountId,
      email: String(email).toLowerCase(),
      key: wrappedKey,
      securityStamp,
      organizations: [],
    },
    folders: [],
    collections: [],
    ciphers: [],
    policies: [],
    localAttachments: {},
  };
}

export async function sealLocalVaultEnvelope({
  payload,
  envelopeKeyBytes,
  kdf,
  rawSaltB64,
  hasKeyfile = false,
}) {
  if (!(envelopeKeyBytes instanceof Uint8Array) || envelopeKeyBytes.length !== 32) {
    throw new Error("Invalid envelope key length.");
  }
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(iv);
  const ivB64 = bytesToBase64(iv);
  const aad = buildCanonicalAAD({
    version: CLAVIGER_VAULT_VERSION,
    kdf,
    saltB64: rawSaltB64,
    ivB64,
    hasKeyfile,
  });
  const aesKey = await globalThis.crypto.subtle.importKey(
    "raw",
    envelopeKeyBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt"],
  );
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const encrypted = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      aesKey,
      plaintext,
    ),
  );
  plaintext.fill(0);

  const envelope = {
    magic: CLAVIGER_VAULT_MAGIC,
    version: CLAVIGER_VAULT_VERSION,
    kdf,
    salt: rawSaltB64,
    iv: ivB64,
    ciphertext: bytesToBase64(encrypted),
  };
  if (hasKeyfile) {
    envelope.hasKeyfile = true;
  }
  const encoded = new TextEncoder().encode(JSON.stringify(envelope));
  if (encoded.byteLength > MAX_LOCAL_VAULT_BYTES) {
    throw new Error("Encrypted vault exceeds the 32 MiB limit.");
  }
  return encoded;
}

export async function createLocalVaultBundle({
  vaultName,
  password,
  keyfileBytes = null,
  kdf = DEFAULT_ARGON2ID_KDF,
  createKeysFn,
}) {
  if (!password) {
    throw new Error("Enter a master password.");
  }
  if (typeof createKeysFn !== "function") {
    throw new Error("Vault engine is not ready.");
  }
  const fileName = normalizeVaultFileName(vaultName);
  const rawSalt = new Uint8Array(32);
  globalThis.crypto.getRandomValues(rawSalt);
  const rawSaltB64 = bytesToBase64(rawSalt);
  const hasKeyfile = keyfileBytes != null;
  const effectiveSaltB64 = await computeEffectiveSaltB64(rawSaltB64, keyfileBytes);
  const effectiveSaltHex = bytesToHexLower(base64ToBytes(effectiveSaltB64));

  const material = JSON.parse(createKeysFn(password, effectiveSaltB64, JSON.stringify(kdf)));
  const envelopeKeyBytes = base64ToBytes(material.envelopeKey);
  if (envelopeKeyBytes.length !== 32 || !material.wrappedKey) {
    envelopeKeyBytes.fill(0);
    throw new Error("Vault engine returned invalid local vault key material.");
  }
  const accountId = globalThis.crypto.randomUUID().toLowerCase();
  const securityStamp = globalThis.crypto.randomUUID().toLowerCase();
  const email = fileName.toLowerCase();
  const payload = buildEmptySyncPayload({
    accountId,
    email,
    wrappedKey: material.wrappedKey,
    securityStamp,
  });

  const envelopeBytes = await sealLocalVaultEnvelope({
    payload,
    envelopeKeyBytes,
    kdf: material.kdf ?? kdf,
    rawSaltB64,
    hasKeyfile,
  });

  return {
    fileName,
    email,
    accountId,
    securityStamp,
    wrappedKey: material.wrappedKey,
    kdf: material.kdf ?? kdf,
    rawSaltB64,
    effectiveSaltHex,
    hasKeyfile,
    envelopeKeyBytes,
    payload,
    envelopeBytes,
  };
}

export function parseLocalVaultEnvelopeBytes(rawBytes) {
  if (!(rawBytes instanceof Uint8Array) || rawBytes.length === 0 || rawBytes.length > MAX_LOCAL_VAULT_BYTES) {
    throw new Error("Local vault file is empty or exceeds the 32 MB limit.");
  }
  let text = new TextDecoder().decode(rawBytes);
  if (text.charCodeAt(0) === 0xFEFF) text = text.slice(1);
  let parsed;
  try {
    parsed = JSON.parse(text.trim());
  } catch {
    throw new Error("Selected file is not a valid .claviger vault.");
  }
  if (!parsed || parsed.magic !== CLAVIGER_VAULT_MAGIC || parsed.version !== CLAVIGER_VAULT_VERSION) {
    throw new Error("Unsupported or unrecognized .claviger vault version.");
  }
  if (!parsed.kdf || typeof parsed.salt !== "string" || typeof parsed.iv !== "string" || typeof parsed.ciphertext !== "string") {
    throw new Error("Malformed .claviger vault envelope.");
  }
  return {
    magic: parsed.magic,
    version: parsed.version,
    kdf: parsed.kdf,
    salt: parsed.salt,
    iv: parsed.iv,
    ciphertext: parsed.ciphertext,
    hasKeyfile: parsed.hasKeyfile === true,
  };
}

export async function openLocalVaultBundle({
  rawBytes,
  fileName,
  password,
  keyfileBytes = null,
  deriveKeysFn,
}) {
  if (!password) {
    throw new Error("Enter your master password.");
  }
  if (typeof deriveKeysFn !== "function") {
    throw new Error("Vault engine is not ready.");
  }
  const env = parseLocalVaultEnvelopeBytes(rawBytes);
  if (env.hasKeyfile && !keyfileBytes) {
    throw new Error("This local vault requires its .clavigerkey file to unlock.");
  }
  const effectiveSaltB64 = await computeEffectiveSaltB64(env.salt, keyfileBytes);
  const effectiveSaltHex = bytesToHexLower(base64ToBytes(effectiveSaltB64));
  const derived = JSON.parse(deriveKeysFn(password, effectiveSaltB64, JSON.stringify(env.kdf)));
  const envelopeKeyBytes = base64ToBytes(derived.envelopeKey);
  if (envelopeKeyBytes.length !== 32) {
    envelopeKeyBytes.fill(0);
    throw new Error("Vault engine returned invalid key material.");
  }
  const iv = base64ToBytes(env.iv);
  const ciphertext = base64ToBytes(env.ciphertext);
  if (iv.length !== 12 || ciphertext.length < 16) {
    envelopeKeyBytes.fill(0);
    throw new Error("Invalid .claviger envelope parameters.");
  }
  const aad = buildCanonicalAAD({
    version: env.version,
    kdf: env.kdf,
    saltB64: env.salt,
    ivB64: env.iv,
    hasKeyfile: env.hasKeyfile,
  });
  const aesKey = await globalThis.crypto.subtle.importKey(
    "raw",
    envelopeKeyBytes,
    { name: "AES-GCM" },
    false,
    ["decrypt"],
  );
  let plaintextBytes;
  try {
    plaintextBytes = new Uint8Array(
      await globalThis.crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
        aesKey,
        ciphertext,
      ),
    );
  } catch {
    envelopeKeyBytes.fill(0);
    throw new Error("Wrong master password or corrupted local vault file.");
  }
  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(plaintextBytes));
  } catch {
    envelopeKeyBytes.fill(0);
    throw new Error("Decrypted local vault payload is invalid JSON.");
  } finally {
    plaintextBytes.fill(0);
  }
  const profile = payload?.profile;
  if (!profile || typeof profile.key !== "string" || !profile.key) {
    envelopeKeyBytes.fill(0);
    throw new Error("This local vault does not contain a wrapped Bitwarden user key.");
  }
  return {
    fileName: normalizeVaultFileName(fileName || profile.email || "Personal.claviger"),
    email: String(profile.email || fileName || "personal.claviger").toLowerCase(),
    accountId: String(profile.id || globalThis.crypto.randomUUID()),
    securityStamp: String(profile.securityStamp || ""),
    wrappedKey: profile.key,
    kdf: env.kdf,
    rawSaltB64: env.salt,
    effectiveSaltHex,
    hasKeyfile: env.hasKeyfile,
    envelopeKeyBytes,
    payload,
  };
}
