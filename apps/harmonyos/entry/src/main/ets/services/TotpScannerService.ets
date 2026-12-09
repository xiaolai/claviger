/**
 * HarmonyOS Scan Kit QR OTP Scanner Service
 * Bridges @kit.ScanKit (scanBarcode.startScanForResult) into Claviger's
 * otpauth:// URI parser with structured error / cancel / unsupported handling.
 */
import common from '@ohos.app.ability.common';
import { scanBarcode, scanCore } from '@kit.ScanKit';
import { parseOtpAuthUri } from '../bridge/ClavigerCoreBridge';
import { ParsedOtpAuth } from '../model/VaultTypes';

export type TotpScanStatus = 'ok' | 'cancelled' | 'unsupported' | 'error';

export interface TotpScanOutcome {
  ok: boolean;
  status: TotpScanStatus;
  rawUri?: string;
  parsed?: ParsedOtpAuth;
  error?: string;
}

interface ScanKitErrorLike {
  code?: number;
  message?: string;
}

const SCAN_ERROR_USER_CANCELLED = 1000500001;

export function parseScannedOtpUri(rawValue: string): TotpScanOutcome {
  const candidate = rawValue.trim();
  if (candidate.length === 0) {
    return {
      ok: false,
      status: 'cancelled',
      error: 'QR scan cancelled.'
    };
  }
  if (!candidate.startsWith('otpauth://')) {
    return {
      ok: false,
      status: 'error',
      error: 'Scanned QR code is not a valid otpauth:// URI.'
    };
  }
  const parsed = parseOtpAuthUri(candidate);
  if (!parsed.secret) {
    return {
      ok: false,
      status: 'error',
      error: 'Missing TOTP secret in scanned QR code.'
    };
  }
  return {
    ok: true,
    status: 'ok',
    rawUri: candidate,
    parsed: parsed
  };
}

export class TotpScannerService {
  /**
   * Launches HarmonyOS Scan Kit (@kit.ScanKit) QR scanner when running on device,
   * or validates an explicitly supplied otpauth:// payload.
   * Never returns a hardcoded or demo TOTP secret.
   */
  public static async scanOtpQr(
    context?: common.UIAbilityContext,
    manualUri?: string
  ): Promise<TotpScanOutcome> {
    if (manualUri !== undefined) {
      return parseScannedOtpUri(manualUri);
    }

    if (!context || !scanBarcode || typeof scanBarcode.startScanForResult !== 'function') {
      return {
        ok: false,
        status: 'unsupported',
        error: 'QR camera scanner is unavailable on this device. Enter the otpauth:// URI manually.'
      };
    }

    const options: scanBarcode.ScanOptions = {
      scanTypes: [scanCore.ScanType.QR_CODE],
      enableMultiMode: false,
      enableAlbum: true
    };

    try {
      const scanResult: scanBarcode.ScanResult = await scanBarcode.startScanForResult(context, options);
      const originalValue = scanResult && typeof scanResult.originalValue === 'string'
        ? scanResult.originalValue
        : '';
      return parseScannedOtpUri(originalValue);
    } catch (err) {
      const scanErr = err as ScanKitErrorLike;
      if (scanErr && scanErr.code === SCAN_ERROR_USER_CANCELLED) {
        return {
          ok: false,
          status: 'cancelled',
          error: 'QR scan cancelled.'
        };
      }
      return {
        ok: false,
        status: 'error',
        error: 'Unable to launch HarmonyOS Scan Kit. Enter the otpauth:// URI manually.'
      };
    }
  }
}
