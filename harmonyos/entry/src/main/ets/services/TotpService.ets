/**
 * Claviger RFC 6238 / RFC 4226 HMAC-SHA1 TOTP Engine for HarmonyOS NEXT (ArkTS)
 * Pure ArkTS implementation matching RFC 6238 Appendix B test vectors.
 */
import { TotpResult } from '../model/VaultTypes';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const SHA1_BLOCK_SIZE = 64;

export function decodeBase32(input: string): Uint8Array {
  const cleaned = input.toUpperCase().replace(/[\s\-=]+/g, '');
  if (cleaned.length === 0) {
    return new Uint8Array(0);
  }
  const bytes: number[] = [];
  let buffer = 0;
  let bitsLeft = 0;
  for (let i = 0; i < cleaned.length; i++) {
    const val = BASE32_ALPHABET.indexOf(cleaned.charAt(i));
    if (val < 0) {
      throw new Error(`Invalid Base32 character: ${cleaned.charAt(i)}`);
    }
    buffer = (buffer << 5) | val;
    bitsLeft += 5;
    if (bitsLeft >= 8) {
      bitsLeft -= 8;
      bytes.push((buffer >>> bitsLeft) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

function rotl32(value: number, shift: number): number {
  return ((value << shift) | (value >>> (32 - shift))) >>> 0;
}

export function sha1(message: Uint8Array): Uint8Array {
  const msgLen = message.length;
  const bitLenHi = Math.floor((msgLen * 8) / 0x100000000) >>> 0;
  const bitLenLo = ((msgLen * 8) >>> 0);

  // Pad with 0x80, then 0x00 until length % 64 === 56, then 8-byte big-endian bit length.
  const paddedLen = Math.ceil((msgLen + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(message, 0);
  padded[msgLen] = 0x80;
  padded[paddedLen - 8] = (bitLenHi >>> 24) & 0xff;
  padded[paddedLen - 7] = (bitLenHi >>> 16) & 0xff;
  padded[paddedLen - 6] = (bitLenHi >>> 8) & 0xff;
  padded[paddedLen - 5] = bitLenHi & 0xff;
  padded[paddedLen - 4] = (bitLenLo >>> 24) & 0xff;
  padded[paddedLen - 3] = (bitLenLo >>> 16) & 0xff;
  padded[paddedLen - 2] = (bitLenLo >>> 8) & 0xff;
  padded[paddedLen - 1] = bitLenLo & 0xff;

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const w = new Uint32Array(80);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      const idx = offset + i * 4;
      w[i] =
        (((padded[idx] << 24) |
          (padded[idx + 1] << 16) |
          (padded[idx + 2] << 8) |
          padded[idx + 3]) >>>
          0);
    }
    for (let i = 16; i < 80; i++) {
      w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let i = 0; i < 80; i++) {
      let f = 0;
      let k = 0;
      if (i < 20) {
        f = ((b & c) | ((~b) & d)) >>> 0;
        k = 0x5a827999;
      } else if (i < 40) {
        f = (b ^ c ^ d) >>> 0;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = ((b & c) | (b & d) | (c & d)) >>> 0;
        k = 0x8f1bbcdc;
      } else {
        f = (b ^ c ^ d) >>> 0;
        k = 0xca62c1d6;
      }
      const temp = (rotl32(a, 5) + f + e + k + w[i]) >>> 0;
      e = d;
      d = c;
      c = rotl32(b, 30);
      b = a;
      a = temp;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }

  const digest = new Uint8Array(20);
  const words: number[] = [h0, h1, h2, h3, h4];
  for (let i = 0; i < 5; i++) {
    digest[i * 4] = (words[i] >>> 24) & 0xff;
    digest[i * 4 + 1] = (words[i] >>> 16) & 0xff;
    digest[i * 4 + 2] = (words[i] >>> 8) & 0xff;
    digest[i * 4 + 3] = words[i] & 0xff;
  }
  return digest;
}

export function hmacSha1(key: Uint8Array, message: Uint8Array): Uint8Array {
  const keyBlock = new Uint8Array(SHA1_BLOCK_SIZE);
  if (key.length > SHA1_BLOCK_SIZE) {
    const hashedKey = sha1(key);
    keyBlock.set(hashedKey, 0);
  } else {
    keyBlock.set(key, 0);
  }

  const innerInput = new Uint8Array(SHA1_BLOCK_SIZE + message.length);
  const outerPad = new Uint8Array(SHA1_BLOCK_SIZE);
  for (let i = 0; i < SHA1_BLOCK_SIZE; i++) {
    innerInput[i] = keyBlock[i] ^ 0x36;
    outerPad[i] = keyBlock[i] ^ 0x5c;
  }
  innerInput.set(message, SHA1_BLOCK_SIZE);

  const innerHash = sha1(innerInput);
  const outerInput = new Uint8Array(SHA1_BLOCK_SIZE + innerHash.length);
  outerInput.set(outerPad, 0);
  outerInput.set(innerHash, SHA1_BLOCK_SIZE);

  const mac = sha1(outerInput);
  keyBlock.fill(0);
  innerInput.fill(0);
  outerPad.fill(0);
  outerInput.fill(0);
  return mac;
}

export function computeTotp(
  secretBase32: string,
  epochSeconds: number,
  period: number = 30,
  digits: number = 6
): TotpResult {
  const safePeriod = period > 0 ? Math.floor(period) : 30;
  const safeDigits = digits >= 6 && digits <= 8 ? Math.floor(digits) : 6;
  const safeEpoch = Math.max(0, Math.floor(epochSeconds));
  const step = Math.floor(safeEpoch / safePeriod);
  const remainingSeconds = safePeriod - (safeEpoch % safePeriod);

  const key = decodeBase32(secretBase32);
  if (key.length === 0) {
    throw new Error('TOTP secret is empty.');
  }

  // 8-byte big-endian counter per RFC 4226 / RFC 6238
  const counter = new Uint8Array(8);
  const stepHi = Math.floor(step / 0x100000000) >>> 0;
  const stepLo = step >>> 0;
  counter[0] = (stepHi >>> 24) & 0xff;
  counter[1] = (stepHi >>> 16) & 0xff;
  counter[2] = (stepHi >>> 8) & 0xff;
  counter[3] = stepHi & 0xff;
  counter[4] = (stepLo >>> 24) & 0xff;
  counter[5] = (stepLo >>> 16) & 0xff;
  counter[6] = (stepLo >>> 8) & 0xff;
  counter[7] = stepLo & 0xff;

  const hmac = hmacSha1(key, counter);
  key.fill(0);

  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    (((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff)) >>>
    0;

  let mod = 1;
  for (let i = 0; i < safeDigits; i++) {
    mod *= 10;
  }
  const code = (binary % mod).toString().padStart(safeDigits, '0');
  return {
    code: code,
    period: safePeriod,
    remainingSeconds: remainingSeconds
  };
}
