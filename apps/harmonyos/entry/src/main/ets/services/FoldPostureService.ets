/**
 * Claviger FoldPostureService for HarmonyOS NEXT (Mate X / Pura X / Mate XT)
 * Observes @ohos.display fold status & crease geometry, resolves canonical
 * FoldPosture states, computes hinge-snapped split widths, and enforces
 * edge-triggered Fold-to-Lock and secret auto-masking.
 */
import display from '@ohos.display';
import { ClavigerFoldable, ClavigerLayout } from '../theme/ClavigerTokens';

export type FoldPosture = 'compactCover' | 'bookDual' | 'tabletopFlex' | 'wideTriple';

export interface CreaseRectVp {
  left: number;
  top: number;
  width: number;
  height: number;
}

export interface DualPaneSplit {
  leftWidth: number;
  gutterWidth: number;
  rightWidth: number;
}

export interface TriplePaneSplit {
  sidebarWidth: number;
  gutter1Width: number;
  listWidth: number;
  gutter2Width: number;
}

export const STORAGE_KEY_FOLD_POSTURE = 'claviger_fold_posture';
export const STORAGE_KEY_FOLD_STATUS = 'claviger_fold_status';
export const STORAGE_KEY_CREASE_RECTS = 'claviger_crease_rects';
export const STORAGE_KEY_LOCK_ON_FOLD = 'claviger_lock_on_fold';
export const STORAGE_KEY_FORCE_LOCK_SEQ = 'claviger_force_lock_seq';
export const STORAGE_KEY_MASK_SECRETS_SEQ = 'claviger_mask_secrets_seq';

// HarmonyOS @ohos.display FoldStatus numeric constants (API 12+ & Mate XT tri-fold)
export const FOLD_STATUS_UNKNOWN = 0;
export const FOLD_STATUS_EXPANDED = 1;
export const FOLD_STATUS_FOLDED = 2;
export const FOLD_STATUS_HALF_FOLDED = 3;
export const FOLD_STATUS_EXPANDED_WITH_SECOND_EXPANDED = 11;
export const FOLD_STATUS_FOLDED_WITH_SECOND_EXPANDED = 21;
export const FOLD_STATUS_HALF_FOLDED_WITH_SECOND_EXPANDED = 31;

function pxToVpSafe(px: number): number {
  try {
    return px2vp(px);
  } catch {
    return px / 3;
  }
}

export function resolveFoldPosture(
  viewportWidthVp: number,
  foldStatus: number,
  creaseRects: CreaseRectVp[]
): FoldPosture {
  if (foldStatus === FOLD_STATUS_FOLDED) {
    return 'compactCover';
  }
  if (foldStatus === FOLD_STATUS_HALF_FOLDED) {
    const first = creaseRects.length > 0 ? creaseRects[0] : null;
    if (!first || first.width >= first.height) {
      return 'tabletopFlex';
    }
    return 'bookDual';
  }
  if (
    foldStatus === FOLD_STATUS_EXPANDED_WITH_SECOND_EXPANDED ||
    creaseRects.length >= 2 ||
    viewportWidthVp >= ClavigerLayout.wideTripleBreakpointVp
  ) {
    return 'wideTriple';
  }
  if (
    foldStatus === FOLD_STATUS_EXPANDED ||
    foldStatus === FOLD_STATUS_FOLDED_WITH_SECOND_EXPANDED ||
    foldStatus === FOLD_STATUS_HALF_FOLDED_WITH_SECOND_EXPANDED ||
    viewportWidthVp >= ClavigerLayout.tabletBreakpointVp
  ) {
    return 'bookDual';
  }
  return 'compactCover';
}

export function computeBookDualSplit(
  viewportWidthVp: number,
  creaseRects: CreaseRectVp[]
): DualPaneSplit {
  const margin = ClavigerFoldable.creaseSafetyMargin;
  const minGutter = ClavigerFoldable.minVirtualCreaseGutter;

  if (creaseRects.length > 0) {
    const hinge = creaseRects[0];
    const effectiveGutter = Math.max(hinge.width, minGutter) + 2 * margin;
    const centerX = hinge.left + hinge.width / 2;
    const leftWidth = Math.max(ClavigerFoldable.minLeftPaneWidth, centerX - effectiveGutter / 2);
    const rightWidth = Math.max(
      ClavigerFoldable.minRightPaneWidth,
      viewportWidthVp - (centerX + effectiveGutter / 2)
    );
    return { leftWidth, gutterWidth: effectiveGutter, rightWidth };
  }

  const effectiveGutter = minGutter;
  const half = Math.max(ClavigerFoldable.minLeftPaneWidth, (viewportWidthVp - effectiveGutter) / 2);
  return {
    leftWidth: half,
    gutterWidth: effectiveGutter,
    rightWidth: Math.max(ClavigerFoldable.minRightPaneWidth, viewportWidthVp - half - effectiveGutter)
  };
}

export function computeMateXtTripleSplit(
  viewportWidthVp: number,
  creaseRects: CreaseRectVp[]
): TriplePaneSplit {
  const margin = ClavigerFoldable.creaseSafetyMargin;
  const minGutter = ClavigerFoldable.minVirtualCreaseGutter;

  if (creaseRects.length >= 2) {
    const sorted = [...creaseRects].sort((a: CreaseRectVp, b: CreaseRectVp) => a.left - b.left);
    const hinge1 = sorted[0];
    const hinge2 = sorted[1];
    const gutter1 = Math.max(hinge1.width, minGutter) + 2 * margin;
    const gutter2 = Math.max(hinge2.width, minGutter) + 2 * margin;
    const center1 = hinge1.left + hinge1.width / 2;
    const center2 = hinge2.left + hinge2.width / 2;
    const sidebarWidth = Math.max(ClavigerLayout.sidebarWidth2in1, center1 - gutter1 / 2);
    const listWidth = Math.max(
      ClavigerFoldable.minLeftPaneWidth,
      center2 - center1 - (gutter1 + gutter2) / 2
    );
    return { sidebarWidth, gutter1Width: gutter1, listWidth, gutter2Width: gutter2 };
  }

  return {
    sidebarWidth: ClavigerLayout.sidebarWidth2in1,
    gutter1Width: 0,
    listWidth: Math.min(ClavigerLayout.listWidthTablet, Math.max(ClavigerFoldable.minLeftPaneWidth, viewportWidthVp * 0.32)),
    gutter2Width: 0
  };
}

export function parseCreaseRects(serialized: string): CreaseRectVp[] {
  if (!serialized || serialized.length === 0) {
    return [];
  }
  try {
    const parsed = JSON.parse(serialized) as CreaseRectVp[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

class FoldPostureService {
  private observing: boolean = false;
  private viewportWidthVp: number = 390;
  private viewportHeightVp: number = 844;
  private previousFoldStatus: number = FOLD_STATUS_UNKNOWN;
  private previousPosture: FoldPosture = 'compactCover';
  private foldStatusCallback?: (status: display.FoldStatus) => void;
  private foldDisplayModeCallback?: () => void;

  public initStorageDefaults(): void {
    AppStorage.setOrCreate<string>(STORAGE_KEY_FOLD_POSTURE, 'compactCover');
    AppStorage.setOrCreate<number>(STORAGE_KEY_FOLD_STATUS, FOLD_STATUS_UNKNOWN);
    AppStorage.setOrCreate<string>(STORAGE_KEY_CREASE_RECTS, '[]');
    AppStorage.setOrCreate<boolean>(STORAGE_KEY_LOCK_ON_FOLD, true);
    AppStorage.setOrCreate<number>(STORAGE_KEY_FORCE_LOCK_SEQ, 0);
    AppStorage.setOrCreate<number>(STORAGE_KEY_MASK_SECRETS_SEQ, 0);
  }

  public startObserving(): void {
    this.initStorageDefaults();
    if (this.observing) {
      return;
    }
    this.observing = true;
    this.refreshFromDisplay();

    try {
      if (display.isFoldable()) {
        this.foldStatusCallback = (status: display.FoldStatus) => {
          this.applyFoldUpdate(Number(status), this.readCreaseRectsVp());
        };
        this.foldDisplayModeCallback = () => {
          this.refreshFromDisplay();
        };
        display.on('foldStatusChange', this.foldStatusCallback);
        display.on('foldDisplayModeChange', this.foldDisplayModeCallback);
      }
    } catch (err) {
      console.warn(`Claviger FoldPostureService display observer unavailable: ${JSON.stringify(err)}`);
    }
  }

  public stopObserving(): void {
    if (!this.observing) {
      return;
    }
    this.observing = false;
    try {
      if (this.foldStatusCallback) {
        display.off('foldStatusChange', this.foldStatusCallback);
      }
      if (this.foldDisplayModeCallback) {
        display.off('foldDisplayModeChange', this.foldDisplayModeCallback);
      }
    } catch {
      // Ignore cleanup errors on non-foldable preview hosts.
    }
  }

  public updateViewport(widthVp: number, heightVp: number): void {
    if (widthVp <= 0) {
      return;
    }
    this.viewportWidthVp = widthVp;
    if (heightVp > 0) {
      this.viewportHeightVp = heightVp;
    }
    const currentStatus = AppStorage.get<number>(STORAGE_KEY_FOLD_STATUS) ?? FOLD_STATUS_UNKNOWN;
    const rects = this.readCreaseRectsVp();
    this.applyFoldUpdate(currentStatus, rects);
  }

  public requestMaskSecrets(): void {
    const seq = AppStorage.get<number>(STORAGE_KEY_MASK_SECRETS_SEQ) ?? 0;
    AppStorage.setOrCreate<number>(STORAGE_KEY_MASK_SECRETS_SEQ, seq + 1);
  }

  public requestForceLock(): void {
    this.requestMaskSecrets();
    const seq = AppStorage.get<number>(STORAGE_KEY_FORCE_LOCK_SEQ) ?? 0;
    AppStorage.setOrCreate<number>(STORAGE_KEY_FORCE_LOCK_SEQ, seq + 1);
  }

  private refreshFromDisplay(): void {
    let status = FOLD_STATUS_UNKNOWN;
    try {
      if (display.isFoldable()) {
        status = Number(display.getFoldStatus());
      }
    } catch {
      status = FOLD_STATUS_UNKNOWN;
    }
    this.applyFoldUpdate(status, this.readCreaseRectsVp());
  }

  private readCreaseRectsVp(): CreaseRectVp[] {
    try {
      if (!display.isFoldable()) {
        return [];
      }
      const region = display.getCurrentFoldCreaseRegion();
      if (!region || !region.creaseRects || region.creaseRects.length === 0) {
        return [];
      }
      return region.creaseRects.map((r: display.Rect): CreaseRectVp => ({
        left: pxToVpSafe(r.left),
        top: pxToVpSafe(r.top),
        width: pxToVpSafe(r.width),
        height: pxToVpSafe(r.height)
      }));
    } catch {
      return [];
    }
  }

  private applyFoldUpdate(newFoldStatus: number, creaseRects: CreaseRectVp[]): void {
    const newPosture = resolveFoldPosture(this.viewportWidthVp, newFoldStatus, creaseRects);
    const lockOnFold = AppStorage.get<boolean>(STORAGE_KEY_LOCK_ON_FOLD) ?? true;

    const foldedShut =
      this.previousFoldStatus !== FOLD_STATUS_UNKNOWN &&
      this.previousFoldStatus !== FOLD_STATUS_FOLDED &&
      newFoldStatus === FOLD_STATUS_FOLDED;

    const collapsedToCover =
      this.previousPosture !== 'compactCover' && newPosture === 'compactCover';

    if (collapsedToCover || foldedShut) {
      this.requestMaskSecrets();
      if (lockOnFold) {
        this.requestForceLock();
      }
    }

    this.previousFoldStatus = newFoldStatus;
    this.previousPosture = newPosture;

    AppStorage.setOrCreate<number>(STORAGE_KEY_FOLD_STATUS, newFoldStatus);
    AppStorage.setOrCreate<string>(STORAGE_KEY_CREASE_RECTS, JSON.stringify(creaseRects));
    AppStorage.setOrCreate<string>(STORAGE_KEY_FOLD_POSTURE, newPosture);
  }
}

export const foldPostureService = new FoldPostureService();
