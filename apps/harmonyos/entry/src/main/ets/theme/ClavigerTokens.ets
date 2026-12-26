/**
 * Claviger Design Tokens for HarmonyOS NEXT (API 12, ArkTS Stage Model)
 * Mirrors Apple ClavigerMetrics & Android theme tokens across Light and Dark modes.
 * Uses API 12+ $r('sys.color.*') semantic tokens and $r('app.color.*') resources (zero raw hex).
 */

export interface ClavigerColorPalette {
  bgCanvas: ResourceColor;
  bgSurface: ResourceColor;
  bgSurfaceElevated: ResourceColor;
  bgSidebar: ResourceColor;
  bgInput: ResourceColor;
  bgChip: ResourceColor;
  bgChipSelected: ResourceColor;
  textPrimary: ResourceColor;
  textSecondary: ResourceColor;
  textTertiary: ResourceColor;
  textOnAccent: ResourceColor;
  accentPrimary: ResourceColor;
  accentSecondary: ResourceColor;
  borderHairline: ResourceColor;
  borderControl: ResourceColor;
  statusSuccess: ResourceColor;
  statusWarning: ResourceColor;
  statusDanger: ResourceColor;
  totpRingTrack: ResourceColor;
  totpRingActive: ResourceColor;
  totpRingExpiring: ResourceColor;
  badgeBlue: ResourceColor;
  badgeTeal: ResourceColor;
  badgePurple: ResourceColor;
  badgeOrange: ResourceColor;
  badgePink: ResourceColor;
  badgeIndigo: ResourceColor;
  secretLetter: ResourceColor;
  secretDigit: ResourceColor;
  secretSymbol: ResourceColor;
}

export const CLAVIGER_LIGHT_COLORS: ClavigerColorPalette = {
  bgCanvas: $r('sys.color.background_secondary'),
  bgSurface: $r('sys.color.comp_background_list_card'),
  bgSurfaceElevated: $r('sys.color.comp_background_primary'),
  bgSidebar: $r('app.color.claviger_bg_sidebar'),
  bgInput: $r('app.color.claviger_bg_input'),
  bgChip: $r('app.color.claviger_bg_chip'),
  bgChipSelected: $r('app.color.claviger_bg_chip_selected'),
  textPrimary: $r('sys.color.font_primary'),
  textSecondary: $r('sys.color.font_secondary'),
  textTertiary: $r('sys.color.font_tertiary'),
  textOnAccent: $r('sys.color.font_on_primary'),
  accentPrimary: $r('sys.color.brand'),
  accentSecondary: $r('app.color.claviger_accent_secondary'),
  borderHairline: $r('sys.color.comp_divider'),
  borderControl: $r('app.color.claviger_border_control'),
  statusSuccess: $r('sys.color.confirm'),
  statusWarning: $r('sys.color.warning'),
  statusDanger: $r('app.color.claviger_light_status_danger'),
  totpRingTrack: $r('app.color.claviger_totp_ring_track'),
  totpRingActive: $r('sys.color.brand'),
  totpRingExpiring: $r('app.color.claviger_light_status_danger'),
  badgeBlue: $r('app.color.claviger_badge_blue'),
  badgeTeal: $r('app.color.claviger_badge_teal'),
  badgePurple: $r('app.color.claviger_badge_purple'),
  badgeOrange: $r('app.color.claviger_badge_orange'),
  badgePink: $r('app.color.claviger_badge_pink'),
  badgeIndigo: $r('app.color.claviger_badge_indigo'),
  secretLetter: $r('app.color.claviger_secret_letter'),
  secretDigit: $r('app.color.claviger_secret_digit'),
  secretSymbol: $r('app.color.claviger_secret_symbol')
};

export const CLAVIGER_DARK_COLORS: ClavigerColorPalette = {
  bgCanvas: $r('app.color.claviger_dark_bg_canvas'),
  bgSurface: $r('app.color.claviger_dark_bg_surface'),
  bgSurfaceElevated: $r('app.color.claviger_dark_bg_surface_elevated'),
  bgSidebar: $r('app.color.claviger_dark_bg_sidebar'),
  bgInput: $r('app.color.claviger_dark_bg_input'),
  bgChip: $r('app.color.claviger_dark_bg_chip'),
  bgChipSelected: $r('app.color.claviger_dark_bg_chip_selected'),
  textPrimary: $r('app.color.claviger_dark_text_primary'),
  textSecondary: $r('app.color.claviger_dark_text_secondary'),
  textTertiary: $r('app.color.claviger_dark_text_tertiary'),
  textOnAccent: $r('app.color.claviger_dark_text_on_accent'),
  accentPrimary: $r('app.color.claviger_dark_accent_primary'),
  accentSecondary: $r('app.color.claviger_dark_accent_secondary'),
  borderHairline: $r('app.color.claviger_dark_border_hairline'),
  borderControl: $r('app.color.claviger_dark_border_control'),
  statusSuccess: $r('app.color.claviger_dark_status_success'),
  statusWarning: $r('app.color.claviger_dark_status_warning'),
  statusDanger: $r('app.color.claviger_dark_status_danger'),
  totpRingTrack: $r('app.color.claviger_dark_totp_ring_track'),
  totpRingActive: $r('app.color.claviger_dark_totp_ring_active'),
  totpRingExpiring: $r('app.color.claviger_dark_totp_ring_expiring'),
  badgeBlue: $r('app.color.claviger_dark_badge_blue'),
  badgeTeal: $r('app.color.claviger_dark_badge_teal'),
  badgePurple: $r('app.color.claviger_dark_badge_purple'),
  badgeOrange: $r('app.color.claviger_dark_badge_orange'),
  badgePink: $r('app.color.claviger_dark_badge_pink'),
  badgeIndigo: $r('app.color.claviger_dark_badge_indigo'),
  secretLetter: $r('app.color.claviger_dark_secret_letter'),
  secretDigit: $r('app.color.claviger_dark_secret_digit'),
  secretSymbol: $r('app.color.claviger_dark_secret_symbol')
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
  static readonly sm: number = 6;
  static readonly subtle: number = 6;
  static readonly control: number = 8;
  static readonly row: number = 14;
  static readonly card: number = 14;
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
  static readonly caption: number = 12;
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
  static readonly xl: number = 28;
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

export interface ClavigerSystemBarPalette {
  statusBarColor: string;
  statusBarContentColor: string;
  navigationBarColor: string;
  navigationBarContentColor: string;
}

function rgbNumberToHex(rgb: number): string {
  return `#${(rgb & 0xFFFFFF).toString(16).padStart(6, '0').toUpperCase()}`;
}

export function getSystemBarColors(isDark: boolean): ClavigerSystemBarPalette {
  if (isDark) {
    return {
      statusBarColor: rgbNumberToHex(0x0E1116),
      statusBarContentColor: rgbNumberToHex(0xF3F4F6),
      navigationBarColor: rgbNumberToHex(0x0E1116),
      navigationBarContentColor: rgbNumberToHex(0xF3F4F6)
    };
  }
  return {
    statusBarColor: rgbNumberToHex(0xF1F3F5),
    statusBarContentColor: rgbNumberToHex(0x111827),
    navigationBarColor: rgbNumberToHex(0xF1F3F5),
    navigationBarContentColor: rgbNumberToHex(0x111827)
  };
}

export function getBadgeColor(seed: string, colors: ClavigerColorPalette): ResourceColor {
  const palette: ResourceColor[] = [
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
