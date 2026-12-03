/**
 * Claviger Design Tokens for HarmonyOS NEXT (API 12, ArkTS Stage Model)
 * Mirrors Apple ClavigerMetrics & Android theme tokens across Light and Dark modes.
 * All UI color literals MUST live exclusively in this file.
 */

export interface ClavigerColorPalette {
  bgCanvas: string;
  bgSurface: string;
  bgSurfaceElevated: string;
  bgSidebar: string;
  bgInput: string;
  bgChip: string;
  bgChipSelected: string;
  textPrimary: string;
  textSecondary: string;
  textTertiary: string;
  textOnAccent: string;
  accentPrimary: string;
  accentSecondary: string;
  borderHairline: string;
  borderControl: string;
  statusSuccess: string;
  statusWarning: string;
  statusDanger: string;
  totpRingTrack: string;
  totpRingActive: string;
  totpRingExpiring: string;
  badgeBlue: string;
  badgeTeal: string;
  badgePurple: string;
  badgeOrange: string;
  badgePink: string;
  badgeIndigo: string;
  secretLetter: string;
  secretDigit: string;
  secretSymbol: string;
}

export const CLAVIGER_LIGHT_COLORS: ClavigerColorPalette = {
  bgCanvas: '#F5F6F8',
  bgSurface: '#FFFFFF',
  bgSurfaceElevated: '#FAFBFC',
  bgSidebar: '#EEF0F4',
  bgInput: '#F0F2F5',
  bgChip: '#EBEEF2',
  bgChipSelected: '#175DDC',
  textPrimary: '#111827',
  textSecondary: '#4B5563',
  textTertiary: '#6B7280',
  textOnAccent: '#FFFFFF',
  accentPrimary: '#175DDC',
  accentSecondary: '#0F49B8',
  borderHairline: '#E5E7EB',
  borderControl: '#D1D5DB',
  statusSuccess: '#15803D',
  statusWarning: '#B45309',
  statusDanger: '#DC2626',
  totpRingTrack: '#E5E7EB',
  totpRingActive: '#175DDC',
  totpRingExpiring: '#DC2626',
  badgeBlue: '#2563EB',
  badgeTeal: '#0D9488',
  badgePurple: '#7C3AED',
  badgeOrange: '#EA580C',
  badgePink: '#DB2777',
  badgeIndigo: '#4F46E5',
  secretLetter: '#111827',
  secretDigit: '#2563EB',
  secretSymbol: '#EA580C'
};

export const CLAVIGER_DARK_COLORS: ClavigerColorPalette = {
  bgCanvas: '#0E1116',
  bgSurface: '#161B22',
  bgSurfaceElevated: '#1C2128',
  bgSidebar: '#12161C',
  bgInput: '#21262D',
  bgChip: '#21262D',
  bgChipSelected: '#3B82F6',
  textPrimary: '#F3F4F6',
  textSecondary: '#9CA3AF',
  textTertiary: '#6B7280',
  textOnAccent: '#FFFFFF',
  accentPrimary: '#3B82F6',
  accentSecondary: '#60A5FA',
  borderHairline: '#2D333B',
  borderControl: '#373E47',
  statusSuccess: '#22C55E',
  statusWarning: '#F59E0B',
  statusDanger: '#EF4444',
  totpRingTrack: '#2D333B',
  totpRingActive: '#3B82F6',
  totpRingExpiring: '#EF4444',
  badgeBlue: '#3B82F6',
  badgeTeal: '#14B8A6',
  badgePurple: '#8B5CF6',
  badgeOrange: '#F97316',
  badgePink: '#EC4899',
  badgeIndigo: '#6366F1',
  secretLetter: '#F3F4F6',
  secretDigit: '#60A5FA',
  secretSymbol: '#FB923C'
};

export class ClavigerSpacing {
  static readonly none: number = 0;
  static readonly xxs: number = 2;
  static readonly xs: number = 4;
  static readonly tight: number = 6;
  static readonly sm: number = 8;
  static readonly md: number = 12;
  static readonly lg: number = 16;
  static readonly xl: number = 24;
  static readonly xxl: number = 32;
}

export class ClavigerRadius {
  static readonly keycap: number = 5;
  static readonly subtle: number = 6;
  static readonly control: number = 8;
  static readonly row: number = 14;
  static readonly panel: number = 24;
  static readonly pill: number = 999;
}

export class ClavigerStroke {
  static readonly hairline: number = 0.5;
  static readonly standard: number = 1;
  static readonly totpRing: number = 2;
  static readonly totpRingTabletop: number = 3;
}

export class ClavigerOpacity {
  static readonly hidden: number = 0;
  static readonly surfaceSubtle: number = 0.08;
  static readonly chipSelected: number = 0.09;
  static readonly keycapBorder: number = 0.10;
  static readonly panelBorder: number = 0.12;
  static readonly badgeTint: number = 0.14;
  static readonly half: number = 0.50;
  static readonly actionIdle: number = 0.60;
  static readonly panelBackdrop: number = 0.65;
  static readonly full: number = 1.0;
}

export class ClavigerTypography {
  static readonly micro: number = 10;
  static readonly captionCompact: number = 11;
  static readonly rowSubtitle: number = 12;
  static readonly chip: number = 12;
  static readonly rowTitle: number = 14;
  static readonly body: number = 15;
  static readonly sectionTitle: number = 18;
  static readonly spotlightSearch: number = 22;
  static readonly totpCode: number = 26;
  static readonly tabletopTotpCode: number = 28;
  static readonly largeTypeGlyph: number = 28;
}

export class ClavigerIconSize {
  static readonly xs: number = 14;
  static readonly sm: number = 16;
  static readonly md: number = 18;
  static readonly lg: number = 22;
  static readonly hero: number = 28;
}

export class ClavigerLayout {
  static readonly minTouchTarget: number = 48;
  static readonly compactTouchTarget: number = 44;
  static readonly controlHeight: number = 40;
  static readonly primaryButtonHeight: number = 48;
  static readonly signInMaxWidth: number = 440;
  static readonly totpRingSize: number = 32;
  static readonly totpRingSizeTabletop: number = 40;
  static readonly totpExpiringThresholdSec: number = 5;
  static readonly itemMinHeight: number = 56;
  static readonly badgeRow: number = 34;
  static readonly badgeInspector: number = 44;
  static readonly sidebarWidth2in1: number = 220;
  static readonly listWidthTablet: number = 340;
  static readonly tabletBreakpointVp: number = 600;
  static readonly wideTripleBreakpointVp: number = 840;
  static readonly desktop2in1BreakpointVp: number = 1024;
  static readonly largeTypeCellSize: number = 44;
}

export class ClavigerFoldable {
  static readonly creaseSafetyMargin: number = 12;
  static readonly minVirtualCreaseGutter: number = 16;
  static readonly thumbBarHeight: number = 56;
  static readonly minLeftPaneWidth: number = 260;
  static readonly minRightPaneWidth: number = 300;
  static readonly tabletopRevealAutoMaskSec: number = 30;
  static readonly clipboardAutoClearSec: number = 30;
}

export function getClavigerColors(isDark: boolean): ClavigerColorPalette {
  return isDark ? CLAVIGER_DARK_COLORS : CLAVIGER_LIGHT_COLORS;
}

export function getBadgeColor(seed: string, colors: ClavigerColorPalette): string {
  const palette: string[] = [
    colors.badgeBlue,
    colors.badgeTeal,
    colors.badgePurple,
    colors.badgeOrange,
    colors.badgePink,
    colors.badgeIndigo
  ];
  let hash = 2166136261;
  const normalized = (seed || 'C').trim().toLowerCase();
  for (let i = 0; i < normalized.length; i++) {
    hash ^= normalized.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return palette[Math.abs(hash) % palette.length];
}
