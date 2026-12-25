import { listCiphers } from '../bridge/ClavigerCoreBridge';
import { ItemBadge, SymbolIconButton } from '../components/ClavigerComponents';
import { CipherItem } from '../model/VaultTypes';
import {
  computeSecurityHealth,
  HealthCategoryKey,
  SecurityHealthReport
} from '../services/SecurityHealthService';
import {
  ClavigerIconSize,
  ClavigerLayout,
  ClavigerRadius,
  ClavigerSpacing,
  ClavigerStroke,
  ClavigerTypography,
  getClavigerColors
} from '../theme/ClavigerTokens';

@Entry
@Component
export struct SecurityHealthPage {
  @Prop darkMode: boolean = false;
  onSelectCipher?: (item: CipherItem) => void;
  onClose?: () => void;

  @State report: SecurityHealthReport = computeSecurityHealth(listCiphers());
  @State expandedCategory: HealthCategoryKey | '' = '';

  aboutToAppear(): void {
    this.refreshReport();
  }

  public refreshReport(): void {
    this.report = computeSecurityHealth(listCiphers());
  }

  private scoreColor(): ResourceColor {
    const colors = getClavigerColors(this.darkMode);
    if (this.report.score >= 80) {
      return colors.statusSuccess;
    }
    if (this.report.score >= 55) {
      return colors.statusWarning;
    }
    return colors.statusDanger;
  }

  private toggleCategory(key: HealthCategoryKey): void {
    this.expandedCategory = this.expandedCategory === key ? '' : key;
  }

  @Builder
  HealthCheckCard(
    key: HealthCategoryKey,
    title: Resource,
    icon: Resource,
    items: CipherItem[],
    accentColor: ResourceColor
  ) {
    Column({ space: ClavigerSpacing.sm }) {
      Row({ space: ClavigerSpacing.md }) {
        SymbolGlyph(icon)
          .fontSize(ClavigerIconSize.lg)
          .fontColor([items.length > 0 ? accentColor : getClavigerColors(this.darkMode).statusSuccess])

        Text(title)
          .fontSize(ClavigerTypography.body)
          .fontWeight(FontWeight.Medium)
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
          .layoutWeight(1)

        Text(`${items.length}`)
          .fontSize(ClavigerTypography.body)
          .fontWeight(FontWeight.Bold)
          .fontColor(items.length > 0 ? accentColor : getClavigerColors(this.darkMode).statusSuccess)
          .padding({ left: ClavigerSpacing.sm, right: ClavigerSpacing.sm, top: 4, bottom: 4 })
          .backgroundColor(getClavigerColors(this.darkMode).bgChip)
          .borderRadius(ClavigerRadius.pill)
      }
      .width('100%')
      .constraintSize({ minHeight: ClavigerLayout.minTouchTarget })
      .onClick(() => {
        if (items.length > 0) {
          this.toggleCategory(key);
        }
      })

      if (this.expandedCategory === key && items.length > 0) {
        Column({ space: ClavigerSpacing.xs }) {
          ForEach(items, (item: CipherItem) => {
            Row({ space: ClavigerSpacing.sm }) {
              ItemBadge({
                darkMode: this.darkMode,
                title: item.name,
                host: item.uris.length > 0 ? item.uris[0] : '',
                itemType: item.type,
                badgeSize: 32
              })
              Column({ space: 2 }) {
                Text(item.name)
                  .fontSize(ClavigerTypography.rowTitle)
                  .fontColor(getClavigerColors(this.darkMode).textPrimary)
                  .maxLines(1)
                  .textOverflow({ overflow: TextOverflow.Ellipsis })
                if (item.username) {
                  Text(item.username)
                    .fontSize(ClavigerTypography.caption)
                    .fontColor(getClavigerColors(this.darkMode).textSecondary)
                    .maxLines(1)
                    .textOverflow({ overflow: TextOverflow.Ellipsis })
                }
              }
              .alignItems(HorizontalAlign.Start)
              .layoutWeight(1)

              SymbolGlyph($r('sys.symbol.chevron_right'))
                .fontSize(ClavigerIconSize.sm)
                .fontColor([getClavigerColors(this.darkMode).textTertiary])
            }
            .width('100%')
            .constraintSize({ minHeight: ClavigerLayout.minTouchTarget })
            .padding(ClavigerSpacing.sm)
            .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
            .borderRadius(ClavigerRadius.control)
            .onClick(() => {
              if (this.onSelectCipher) {
                this.onSelectCipher(item);
              }
            })
          }, (item: CipherItem) => `${key}-${item.id}`)
        }
        .width('100%')
      }
    }
    .width('100%')
    .padding(ClavigerSpacing.md)
    .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
    .borderRadius(ClavigerRadius.row)
    .border({
      width: ClavigerStroke.hairline,
      color: getClavigerColors(this.darkMode).borderHairline
    })
  }

  build() {
    Scroll() {
      Column({ space: ClavigerSpacing.md }) {
        Row({ space: ClavigerSpacing.sm }) {
          if (this.onClose) {
            SymbolIconButton({
              darkMode: this.darkMode,
              symbol: $r('sys.symbol.xmark'),
              labelText: 'Close',
              onAction: () => {
                if (this.onClose) {
                  this.onClose();
                }
              }
            })
          }
          Text($r('app.string.tab_health'))
            .fontSize(ClavigerTypography.sectionTitle)
            .fontWeight(FontWeight.Bold)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
            .layoutWeight(1)
          SymbolIconButton({
            darkMode: this.darkMode,
            symbol: $r('sys.symbol.arrow_clockwise'),
            labelText: 'Refresh health score',
            onAction: () => this.refreshReport()
          })
        }
        .width('100%')

        // Health Score Hero Card
        Column({ space: ClavigerSpacing.xs }) {
          Text(`${this.report.score}`)
            .fontSize(44)
            .fontWeight(FontWeight.Bold)
            .fontColor(this.scoreColor())
          Text($r('app.string.health_score_label'))
            .fontSize(ClavigerTypography.rowTitle)
            .fontWeight(FontWeight.Medium)
            .fontColor(getClavigerColors(this.darkMode).textPrimary)
          Text($r('app.string.health_score_subtitle'))
            .fontSize(ClavigerTypography.rowSubtitle)
            .fontColor(getClavigerColors(this.darkMode).textSecondary)
            .textAlign(TextAlign.Center)
        }
        .width('100%')
        .padding(ClavigerSpacing.xl)
        .alignItems(HorizontalAlign.Center)
        .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
        .borderRadius(ClavigerRadius.panel)
        .border({
          width: ClavigerStroke.hairline,
          color: getClavigerColors(this.darkMode).borderHairline
        })

        this.HealthCheckCard(
          'reused',
          $r('app.string.health_reused'),
          $r('sys.symbol.exclamationmark_triangle'),
          this.report.reused,
          getClavigerColors(this.darkMode).statusDanger
        )
        this.HealthCheckCard(
          'weak',
          $r('app.string.health_weak'),
          $r('sys.symbol.key_shield_slash'),
          this.report.weak,
          getClavigerColors(this.darkMode).statusDanger
        )
        this.HealthCheckCard(
          'short',
          $r('app.string.health_short'),
          $r('sys.symbol.key'),
          this.report.shortPasswords,
          getClavigerColors(this.darkMode).statusWarning
        )
        this.HealthCheckCard(
          'http',
          $r('app.string.health_http'),
          $r('sys.symbol.link'),
          this.report.httpOnly,
          getClavigerColors(this.darkMode).statusWarning
        )
        this.HealthCheckCard(
          'expiringCards',
          $r('app.string.health_expiring_cards'),
          $r('sys.symbol.creditcard'),
          this.report.expiringCards,
          getClavigerColors(this.darkMode).statusWarning
        )
        this.HealthCheckCard(
          'twoFactorEligible',
          $r('app.string.health_2fa_eligible'),
          $r('sys.symbol.lock_shield_fill'),
          this.report.twoFactorEligible,
          getClavigerColors(this.darkMode).accentPrimary
        )
      }
      .padding(ClavigerSpacing.md)
    }
    .width('100%')
    .height('100%')
    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
  }
}
