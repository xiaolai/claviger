/**
 * Claviger BiometricAuthService for HarmonyOS NEXT (API 12)
 * Uses @ohos.userIAM.userAuth (Fingerprint / Face, ATL3) + @ohos.security.huks
 * biometric-bound AES-256-GCM key wrap/unwrap with fresh HUKS challenge & auth token.
 * Strictly fail-closed: never stores plaintext secrets or falls through on auth errors.
 */
import userAuth from '@ohos.userIAM.userAuth';
import huks from '@ohos.security.huks';
import cryptoFramework from '@ohos.security.cryptoFramework';

export const STORAGE_KEY_BIOMETRIC_ENABLED = 'claviger_biometric_huks_enabled';
export const STORAGE_KEY_BIOMETRIC_ENROLLED = 'claviger_biometric_huks_enrolled';

const HUKS_KEY_ALIAS = 'claviger_biometric_vault_key_v1';
const GCM_IV_BYTES = 12;

export interface BiometricUnlockPayload {
  mode: 'local' | 'server';
  vaultFilePath?: string;
  keyFilePath?: string;
  serverUrl?: string;
  email?: string;
  masterPassword: string;
}

interface WrappedHuksBlob {
  iv: Uint8Array;
  ciphertext: Uint8Array;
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

function generateIv12(): Uint8Array {
  const rand = cryptoFramework.createRandom();
  const blob = rand.generateRandomSync(GCM_IV_BYTES);
  if (!blob || !blob.data || blob.data.length !== GCM_IV_BYTES) {
    throw new Error('CSPRNG failed to generate 12-byte GCM IV');
  }
  return new Uint8Array(blob.data);
}

class BiometricAuthService {
  // Explicitly non-shipping debug/preview gate; always false in production.
  private readonly allowPreviewFallback: boolean = false;
  // Stores ONLY HUKS AES-256-GCM ciphertext + IV; never plaintext master password.
  private wrappedBlob: WrappedHuksBlob | null = null;

  public initStorageDefaults(): void {
    AppStorage.setOrCreate<boolean>(STORAGE_KEY_BIOMETRIC_ENABLED, false);
    AppStorage.setOrCreate<boolean>(STORAGE_KEY_BIOMETRIC_ENROLLED, false);
  }

  public isBiometricAvailable(): boolean {
    const types: userAuth.UserAuthType[] = [
      userAuth.UserAuthType.FINGERPRINT,
      userAuth.UserAuthType.FACE
    ];
    for (let i = 0; i < types.length; i++) {
      try {
        userAuth.getAvailableStatus(types[i], userAuth.AuthTrustLevel.ATL3);
        return true;
      } catch {
        // Try next biometric modality.
      }
    }
    return false;
  }

  public async enrollBiometricKey(payload: BiometricUnlockPayload): Promise<boolean> {
    if (!payload.masterPassword || payload.masterPassword.trim().length === 0) {
      return false;
    }

    const keyProperties: huks.HuksParam[] = [
      { tag: huks.HuksTag.HUKS_TAG_ALGORITHM, value: huks.HuksKeyAlg.HUKS_ALG_AES },
      { tag: huks.HuksTag.HUKS_TAG_KEY_SIZE, value: huks.HuksKeySize.HUKS_AES_KEY_SIZE_256 },
      {
        tag: huks.HuksTag.HUKS_TAG_PURPOSE,
        value: huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_ENCRYPT | huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_DECRYPT
      },
      { tag: huks.HuksTag.HUKS_TAG_BLOCK_MODE, value: huks.HuksCipherMode.HUKS_MODE_GCM },
      { tag: huks.HuksTag.HUKS_TAG_PADDING, value: huks.HuksKeyPadding.HUKS_PADDING_NONE },
      {
        tag: huks.HuksTag.HUKS_TAG_USER_AUTH_TYPE,
        value: huks.HuksUserAuthType.HUKS_USER_AUTH_TYPE_FINGERPRINT | huks.HuksUserAuthType.HUKS_USER_AUTH_TYPE_FACE
      },
      {
        tag: huks.HuksTag.HUKS_TAG_KEY_AUTH_ACCESS_TYPE,
        value: huks.HuksAuthAccessType.HUKS_AUTH_ACCESS_INVALID_NEW_BIO_ENROLL
      },
      { tag: huks.HuksTag.HUKS_TAG_CHALLENGE_TYPE, value: huks.HuksChallengeType.HUKS_CHALLENGE_TYPE_NORMAL },
      { tag: huks.HuksTag.HUKS_TAG_AUTH_STORAGE_LEVEL, value: huks.HuksAuthStorageLevel.HUKS_AUTH_STORAGE_LEVEL_CE }
    ];

    const plaintextBytes = encodeUtf8(JSON.stringify(payload));
    try {
      const iv = generateIv12();
      await huks.generateKeyItem(HUKS_KEY_ALIAS, { properties: keyProperties });
      const encryptParams: huks.HuksParam[] = [
        { tag: huks.HuksTag.HUKS_TAG_ALGORITHM, value: huks.HuksKeyAlg.HUKS_ALG_AES },
        { tag: huks.HuksTag.HUKS_TAG_KEY_SIZE, value: huks.HuksKeySize.HUKS_AES_KEY_SIZE_256 },
        { tag: huks.HuksTag.HUKS_TAG_PURPOSE, value: huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_ENCRYPT },
        { tag: huks.HuksTag.HUKS_TAG_BLOCK_MODE, value: huks.HuksCipherMode.HUKS_MODE_GCM },
        { tag: huks.HuksTag.HUKS_TAG_PADDING, value: huks.HuksKeyPadding.HUKS_PADDING_NONE },
        { tag: huks.HuksTag.HUKS_TAG_NONCE, value: iv }
      ];
      const initResult = await huks.initSession(HUKS_KEY_ALIAS, { properties: encryptParams });
      const finishResult = await huks.finishSession(initResult.handle, {
        properties: encryptParams,
        inData: plaintextBytes
      });
      if (!finishResult.outData || finishResult.outData.length === 0) {
        return false;
      }
      this.wrappedBlob = {
        iv: iv,
        ciphertext: new Uint8Array(finishResult.outData)
      };
      AppStorage.setOrCreate<boolean>(STORAGE_KEY_BIOMETRIC_ENABLED, true);
      AppStorage.setOrCreate<boolean>(STORAGE_KEY_BIOMETRIC_ENROLLED, true);
      return true;
    } catch {
      this.wrappedBlob = null;
      AppStorage.setOrCreate<boolean>(STORAGE_KEY_BIOMETRIC_ENABLED, false);
      AppStorage.setOrCreate<boolean>(STORAGE_KEY_BIOMETRIC_ENROLLED, false);
      return false;
    } finally {
      plaintextBytes.fill(0);
    }
  }

  public async clearBiometricKey(): Promise<void> {
    if (this.wrappedBlob) {
      this.wrappedBlob.iv.fill(0);
      this.wrappedBlob.ciphertext.fill(0);
      this.wrappedBlob = null;
    }
    try {
      await huks.deleteKeyItem(HUKS_KEY_ALIAS, { properties: [] });
    } catch {
      // Ignore if key was not present.
    }
    AppStorage.setOrCreate<boolean>(STORAGE_KEY_BIOMETRIC_ENABLED, false);
    AppStorage.setOrCreate<boolean>(STORAGE_KEY_BIOMETRIC_ENROLLED, false);
  }

  public async authenticateAndUnwrap(title: string = 'Unlock Claviger Vault'): Promise<BiometricUnlockPayload | null> {
    if (!this.wrappedBlob || this.allowPreviewFallback) {
      return null;
    }

    const decryptParams: huks.HuksParam[] = [
      { tag: huks.HuksTag.HUKS_TAG_ALGORITHM, value: huks.HuksKeyAlg.HUKS_ALG_AES },
      { tag: huks.HuksTag.HUKS_TAG_KEY_SIZE, value: huks.HuksKeySize.HUKS_AES_KEY_SIZE_256 },
      { tag: huks.HuksTag.HUKS_TAG_PURPOSE, value: huks.HuksKeyPurpose.HUKS_KEY_PURPOSE_DECRYPT },
      { tag: huks.HuksTag.HUKS_TAG_BLOCK_MODE, value: huks.HuksCipherMode.HUKS_MODE_GCM },
      { tag: huks.HuksTag.HUKS_TAG_PADDING, value: huks.HuksKeyPadding.HUKS_PADDING_NONE },
      { tag: huks.HuksTag.HUKS_TAG_NONCE, value: this.wrappedBlob.iv }
    ];

    let sessionHandle: number | null = null;
    try {
      const initResult = await huks.initSession(HUKS_KEY_ALIAS, { properties: decryptParams });
      sessionHandle = initResult.handle;
      const challenge = initResult.challenge;
      if (!challenge || challenge.length === 0) {
        await huks.abortSession(sessionHandle, { properties: decryptParams });
        return null;
      }

      const authParam: userAuth.AuthParam = {
        challenge: challenge,
        authType: [userAuth.UserAuthType.FINGERPRINT, userAuth.UserAuthType.FACE],
        authTrustLevel: userAuth.AuthTrustLevel.ATL3
      };
      const widgetParam: userAuth.WidgetParam = {
        title: title
      };

      const authInstance = userAuth.getUserAuthInstance(authParam, widgetParam);
      const authToken = await new Promise<Uint8Array | null>((resolve) => {
        authInstance.on('result', {
          onResult(result: userAuth.UserAuthResult) {
            if (result.result === userAuth.UserAuthResultCode.SUCCESS && result.token && result.token.length > 0) {
              resolve(result.token);
            } else {
              resolve(null);
            }
          }
        });
        authInstance.start();
      });

      if (!authToken) {
        await huks.abortSession(sessionHandle, { properties: decryptParams });
        return null;
      }

      const finishParams: huks.HuksParam[] = [
        ...decryptParams,
        { tag: huks.HuksTag.HUKS_TAG_AUTH_TOKEN, value: authToken }
      ];
      const finishResult = await huks.finishSession(sessionHandle, {
        properties: finishParams,
        inData: this.wrappedBlob.ciphertext
      });
      sessionHandle = null;

      if (!finishResult.outData || finishResult.outData.length === 0) {
        return null;
      }
      const decryptedBytes = new Uint8Array(finishResult.outData);
      try {
        const parsed = JSON.parse(decodeUtf8(decryptedBytes)) as BiometricUnlockPayload;
        return parsed;
      } finally {
        decryptedBytes.fill(0);
      }
    } catch {
      // Strictly fail-closed on any userAuth or HUKS error.
      if (sessionHandle !== null) {
        try {
          await huks.abortSession(sessionHandle, { properties: decryptParams });
        } catch {
          // Ignore abort cleanup errors.
        }
      }
      return null;
    }
  }
}

export const biometricAuthService = new BiometricAuthService();
