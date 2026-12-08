/**
 * Claviger PinUnlockService for HarmonyOS NEXT (API 12)
 * Supports 4-digit or 6-digit user-chosen Local PIN Unlock.
 * Derives a 256-bit wrapping key via @ohos.security.cryptoFramework PBKDF2-SHA256
 * with a 16-byte random salt, wraps the vault unlock payload with AES-256-GCM
 * (zero plaintext PIN or master password stored), and enforces a hard 5-attempt wipe.
 */
import cryptoFramework from '@ohos.security.cryptoFramework';

export type PinLength = 4 | 6;

export const PIN_MAX_ATTEMPTS = 5;
export const STORAGE_KEY_PIN_ENABLED = 'claviger_pin_unlock_enabled';
export const STORAGE_KEY_PIN_LENGTH = 'claviger_pin_unlock_length';
export const STORAGE_KEY_PIN_FAILED_ATTEMPTS = 'claviger_pin_failed_attempts';

const PBKDF2_ITERATIONS = 100000;
const PBKDF2_KEY_SIZE_BYTES = 32;
const SALT_BYTES = 16;
const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;

export interface PinUnlockPayload {
  mode: 'local' | 'server';
  vaultFilePath?: string;
  keyFilePath?: string;
  serverUrl?: string;
  email?: string;
  masterPassword: string;
}

export interface PinUnlockResult {
  payload: PinUnlockPayload | null;
  wiped: boolean;
  remainingAttempts: number;
}

interface WrappedPinBlob {
  salt: Uint8Array;
  iv: Uint8Array;
  authTag: Uint8Array;
  ciphertext: Uint8Array;
  pinLength: PinLength;
}

function encodeUtf8(text: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  return new Uint8Array(bytes);
}

function decodeUtf8(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b < 0x80) {
      out += String.fromCharCode(b);
    } else if ((b & 0xe0) === 0xc0 && i + 1 < bytes.length) {
      out += String.fromCharCode(((b & 0x1f) << 6) | (bytes[++i] & 0x3f));
    } else if ((b & 0xf0) === 0xe0 && i + 2 < bytes.length) {
      out += String.fromCharCode(((b & 0x0f) << 12) | ((bytes[++i] & 0x3f) << 6) | (bytes[++i] & 0x3f));
    }
  }
  return out;
}

function isValidNumericPin(pin: string, length: PinLength): boolean {
  if (pin.length !== length) {
    return false;
  }
  for (let i = 0; i < pin.length; i++) {
    const c = pin.charCodeAt(i);
    if (c < 48 || c > 57) {
      return false;
    }
  }
  return true;
}

class PinUnlockService {
  // Stores ONLY PBKDF2-SHA256 + AES-256-GCM wrapped ciphertext; zero plaintext PIN or password.
  private wrappedBlob: WrappedPinBlob | null = null;
  private failedAttempts: number = 0;

  public initStorageDefaults(): void {
    AppStorage.setOrCreate<boolean>(STORAGE_KEY_PIN_ENABLED, false);
    AppStorage.setOrCreate<number>(STORAGE_KEY_PIN_LENGTH, 6);
    AppStorage.setOrCreate<number>(STORAGE_KEY_PIN_FAILED_ATTEMPTS, 0);
  }

  public setPreferredPinLength(length: PinLength): void {
    // Do not overwrite the active PIN length while a PIN blob is already enrolled;
    // enrollPin() updates STORAGE_KEY_PIN_LENGTH atomically once the new PIN is confirmed.
    if (this.wrappedBlob !== null) {
      return;
    }
    AppStorage.setOrCreate<number>(STORAGE_KEY_PIN_LENGTH, length);
  }

  private async deriveAesKey(pin: string, salt: Uint8Array): Promise<cryptoFramework.SymKey> {
    const kdf = cryptoFramework.createKdf('PBKDF2|SHA256');
    const pinBytes = encodeUtf8(pin);
    try {
      const spec: cryptoFramework.PBKDF2Spec = {
        algName: 'PBKDF2',
        password: pinBytes,
        salt: salt,
        iterations: PBKDF2_ITERATIONS,
        keySize: PBKDF2_KEY_SIZE_BYTES
      };
      const derivedBlob = await kdf.generateSecret(spec);
      const symKeyGen = cryptoFramework.createSymKeyGenerator('AES256');
      try {
        return await symKeyGen.convertKey(derivedBlob);
      } finally {
        derivedBlob.data.fill(0);
      }
    } finally {
      pinBytes.fill(0);
    }
  }

  public async enrollPin(
    pin: string,
    pinLength: PinLength,
    payload: PinUnlockPayload
  ): Promise<boolean> {
    if (!isValidNumericPin(pin, pinLength)) {
      return false;
    }
    if (!payload.masterPassword || payload.masterPassword.trim().length === 0) {
      return false;
    }

    const plaintextBytes = encodeUtf8(JSON.stringify(payload));
    try {
      const rand = cryptoFramework.createRandom();
      const saltBlob = await rand.generateRandom(SALT_BYTES);
      const ivBlob = await rand.generateRandom(GCM_IV_BYTES);
      const symKey = await this.deriveAesKey(pin, saltBlob.data);

      const gcmParams: cryptoFramework.GcmParamsSpec = {
        algName: 'GcmParamsSpec',
        iv: ivBlob,
        aad: { data: new Uint8Array(0) },
        authTag: { data: new Uint8Array(GCM_TAG_BYTES) }
      };

      const cipher = cryptoFramework.createCipher('AES256|GCM|NoPadding');
      await cipher.init(cryptoFramework.CryptoMode.ENCRYPT_MODE, symKey, gcmParams);
      const encrypted = await cipher.update({ data: plaintextBytes });
      const authTagBlob = await cipher.doFinal(null);

      if (!encrypted || encrypted.data.length === 0 || !authTagBlob || authTagBlob.data.length === 0) {
        return false;
      }

      this.clearPin();
      this.wrappedBlob = {
        salt: new Uint8Array(saltBlob.data),
        iv: new Uint8Array(ivBlob.data),
        authTag: new Uint8Array(authTagBlob.data),
        ciphertext: new Uint8Array(encrypted.data),
        pinLength: pinLength
      };
      this.failedAttempts = 0;
      AppStorage.setOrCreate<boolean>(STORAGE_KEY_PIN_ENABLED, true);
      AppStorage.setOrCreate<number>(STORAGE_KEY_PIN_LENGTH, pinLength);
      AppStorage.setOrCreate<number>(STORAGE_KEY_PIN_FAILED_ATTEMPTS, 0);
      return true;
    } catch {
      this.clearPin();
      return false;
    } finally {
      plaintextBytes.fill(0);
    }
  }

  public clearPin(): void {
    if (this.wrappedBlob) {
      this.wrappedBlob.salt.fill(0);
      this.wrappedBlob.iv.fill(0);
      this.wrappedBlob.authTag.fill(0);
      this.wrappedBlob.ciphertext.fill(0);
      this.wrappedBlob = null;
    }
    this.failedAttempts = 0;
    AppStorage.setOrCreate<boolean>(STORAGE_KEY_PIN_ENABLED, false);
    AppStorage.setOrCreate<number>(STORAGE_KEY_PIN_FAILED_ATTEMPTS, 0);
  }

  public async verifyAndUnwrap(pin: string): Promise<PinUnlockResult> {
    if (!this.wrappedBlob) {
      return { payload: null, wiped: false, remainingAttempts: 0 };
    }
    if (!isValidNumericPin(pin, this.wrappedBlob.pinLength)) {
      return this.recordFailedAttempt();
    }

    try {
      const symKey = await this.deriveAesKey(pin, this.wrappedBlob.salt);
      const gcmParams: cryptoFramework.GcmParamsSpec = {
        algName: 'GcmParamsSpec',
        iv: { data: this.wrappedBlob.iv },
        aad: { data: new Uint8Array(0) },
        authTag: { data: this.wrappedBlob.authTag }
      };

      const cipher = cryptoFramework.createCipher('AES256|GCM|NoPadding');
      await cipher.init(cryptoFramework.CryptoMode.DECRYPT_MODE, symKey, gcmParams);
      const decrypted = await cipher.doFinal({ data: this.wrappedBlob.ciphertext });

      if (!decrypted || decrypted.data.length === 0) {
        return this.recordFailedAttempt();
      }

      try {
        const parsed = JSON.parse(decodeUtf8(decrypted.data)) as PinUnlockPayload;
        this.failedAttempts = 0;
        AppStorage.setOrCreate<number>(STORAGE_KEY_PIN_FAILED_ATTEMPTS, 0);
        return { payload: parsed, wiped: false, remainingAttempts: PIN_MAX_ATTEMPTS };
      } finally {
        decrypted.data.fill(0);
      }
    } catch {
      return this.recordFailedAttempt();
    }
  }

  private recordFailedAttempt(): PinUnlockResult {
    this.failedAttempts += 1;
    if (this.failedAttempts >= PIN_MAX_ATTEMPTS) {
      // Hard 5-attempt wipe: destroy wrapped blob and fall back to Master Password.
      this.clearPin();
      return { payload: null, wiped: true, remainingAttempts: 0 };
    }
    AppStorage.setOrCreate<number>(STORAGE_KEY_PIN_FAILED_ATTEMPTS, this.failedAttempts);
    return {
      payload: null,
      wiped: false,
      remainingAttempts: PIN_MAX_ATTEMPTS - this.failedAttempts
    };
  }
}

export const pinUnlockService = new PinUnlockService();
