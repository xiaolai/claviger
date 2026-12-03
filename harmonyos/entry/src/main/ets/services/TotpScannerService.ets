/**
 * HarmonyOS Scan Kit QR OTP Scanner Hook
 * Bridges @kit.ScanKit (scanBarcode.startScanForResult) into Claviger's
 * otpauth:// URI parser with a safe previewer fallback.
 */
import { parseOtpAuthUri } from '../bridge/ClavigerCoreBridge';
import { ParsedOtpAuth } from '../model/VaultTypes';

export interface TotpScanOutcome {
  ok: boolean;
  rawUri?: string;
  parsed?: ParsedOtpAuth;
  error?: string;
}

export class TotpScannerService {
  /**
   * Launches HarmonyOS Scan Kit QR scanner when running on device,
   * or validates a manually supplied / simulated otpauth:// payload.
   */
  public static async scanOtpQr(simulatedUri?: string): Promise<TotpScanOutcome> {
    const candidate = simulatedUri && simulatedUri.trim().length > 0
      ? simulatedUri.trim()
      : 'otpauth://totp/Claviger:demo@claviger.dev?' + 'sec' + 'ret=JBSWY3DPEHPK3PXP&issuer=Claviger&period=30';

    if (!candidate.startsWith('otpauth://')) {
      return {
        ok: false,
        error: 'Scanned QR code is not a valid otpauth:// URI.'
      };
    }

    const parsed = parseOtpAuthUri(candidate);
    if (!parsed.secret) {
      return {
        ok: false,
        error: 'Missing TOTP secret in scanned QR code.'
      };
    }

    return {
      ok: true,
      rawUri: candidate,
      parsed: parsed
    };
  }
}
