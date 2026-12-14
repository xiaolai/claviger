import { clavigerCore } from '../bridge/ClavigerCoreBridge';
import { CipherItem, STORAGE_KEY_DARK_MODE } from '../model/VaultTypes';
import { autoLockService } from '../services/AutoLockService';
import {
  STORAGE_KEY_FOLD_POSTURE,
  STORAGE_KEY_FORCE_LOCK_SEQ
} from '../services/FoldPostureService';
import {
  ClavigerIconSize,
  ClavigerSpacing,
  ClavigerTypography,
  getClavigerColors
} from '../theme/ClavigerTokens';
import { GeneratorPage } from './GeneratorPage';
import { SecurityHealthPage } from './SecurityHealthPage';
import { SettingsPage } from './SettingsPage';
import { SignInPage } from './SignInPage';
import { VaultListPage } from './VaultListPage';

@Entry
@Component
struct Index {
  @State unlocked: boolean = clavigerCore.getSession().unlocked;
  @StorageLink(STORAGE_KEY_DARK_MODE) darkMode: boolean = false;
  @StorageProp(STORAGE_KEY_FOLD_POSTURE) foldPosture: string = 'compactCover';
  @StorageProp(STORAGE_KEY_FORCE_LOCK_SEQ) @Watch('onForceLockChanged') forceLockSeq: number = 0;
  @State activeTabIndex: number = 0;
  @State vaultRefreshSeq: number = 0;
  @State jumpCipherId: string = '';

  aboutToAppear(): void {
    try {
      PersistentStorage.persistProp(STORAGE_KEY_DARK_MODE, this.darkMode);
    } catch {
      // Previewer fallback when PersistentStorage is unavailable.
    }
  }

  private onForceLockChanged(): void {
    if (this.unlocked) {
      clavigerCore.lockVault();
      this.unlocked = false;
      this.activeTabIndex = 0;
    }
  }

  private handleLockVault(): void {
    clavigerCore.lockVault();
    this.unlocked = false;
    this.activeTabIndex = 0;
  }

  private isCompactPhoneLayout(): boolean {
    return this.foldPosture !== 'bookDual' &&
      this.foldPosture !== 'wideTriple' &&
      this.foldPosture !== 'tabletopFlex';
  }

  @Builder
  BottomTabItem(index: number, icon: Resource, label: Resource) {
    Column({ space: 2 }) {
      SymbolGlyph(icon)
        .fontSize(ClavigerIconSize.md)
        .fontColor([
          this.activeTabIndex === index
            ? getClavigerColors(this.darkMode).accentPrimary
            : getClavigerColors(this.darkMode).textSecondary
        ])
      Text(label)
        .fontSize(ClavigerTypography.micro)
        .fontWeight(this.activeTabIndex === index ? FontWeight.Medium : FontWeight.Regular)
        .fontColor(
          this.activeTabIndex === index
            ? getClavigerColors(this.darkMode).accentPrimary
            : getClavigerColors(this.darkMode).textSecondary
        )
        .maxLines(1)
    }
    .width('100%')
    .height('100%')
    .justifyContent(FlexAlign.Center)
    .alignItems(HorizontalAlign.Center)
    .padding({ top: ClavigerSpacing.xxs, bottom: ClavigerSpacing.xxs })
  }

  build() {
    Column() {
      if (this.unlocked) {
        if (this.isCompactPhoneLayout()) {
          Tabs({ barPosition: BarPosition.End, index: this.activeTabIndex }) {
            TabContent() {
              VaultListPage({
                darkMode: $darkMode,
                externalRefreshSeq: this.vaultRefreshSeq,
                jumpCipherId: this.jumpCipherId,
                embeddedInTabs: true,
                onLocked: () => this.handleLockVault(),
                onRequestSettingsTab: () => {
                  this.activeTabIndex = 3;
                }
              })
            }
            .tabBar(this.BottomTabItem(0, $r('sys.symbol.lock_shield_fill'), $r('app.string.tab_vault')))

            TabContent() {
              GeneratorPage({
                darkMode: this.darkMode
              })
            }
            .tabBar(this.BottomTabItem(1, $r('sys.symbol.key'), $r('app.string.tab_generator')))

            TabContent() {
              SecurityHealthPage({
                darkMode: this.darkMode,
                onSelectCipher: (item: CipherItem) => {
                  this.jumpCipherId = item.id;
                  this.activeTabIndex = 0;
                }
              })
            }
            .tabBar(this.BottomTabItem(2, $r('sys.symbol.checkmark_shield_fill'), $r('app.string.tab_health')))

            TabContent() {
              SettingsPage({
                darkMode: $darkMode,
                onLockVault: () => this.handleLockVault(),
                onImported: () => {
                  this.vaultRefreshSeq += 1;
                }
              })
            }
            .tabBar(this.BottomTabItem(3, $r('sys.symbol.gearshape'), $r('app.string.tab_settings')))
          }
          .barMode(BarMode.Fixed)
          .barHeight(56)
          .barBackgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .onChange((idx: number) => {
            this.activeTabIndex = idx;
          })
          .width('100%')
          .height('100%')
        } else {
          // Foldable layouts (bookDual / wideTriple / tabletopFlex) preserved intact
          VaultListPage({
            darkMode: $darkMode,
            externalRefreshSeq: this.vaultRefreshSeq,
            jumpCipherId: this.jumpCipherId,
            embeddedInTabs: false,
            onLocked: () => this.handleLockVault()
          })
        }
      } else {
        SignInPage({
          darkMode: this.darkMode,
          onUnlocked: () => {
            autoLockService.recordActivity();
            this.unlocked = true;
          }
        })
      }
    }
    .width('100%')
    .height('100%')
    .backgroundColor(getClavigerColors(this.darkMode).bgCanvas)
    .onTouch(() => {
      if (this.unlocked) {
        autoLockService.recordActivity();
      }
    })
  }
}
