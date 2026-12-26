import BuildProfile from 'BuildProfile';
import { window } from '@kit.ArkUI';
import { clavigerCore, unlockLocalVault } from '../bridge/ClavigerCoreBridge';
import {
  CipherItem,
  STORAGE_KEY_DARK_MODE,
  STORAGE_KEY_DEBUG_FIXTURE,
  STORAGE_KEY_DEBUG_ITEM_ID,
  STORAGE_KEY_DEBUG_ROUTE,
  STORAGE_KEY_DEBUG_ROUTE_SEQ
} from '../model/VaultTypes';
import { autoLockService } from '../services/AutoLockService';
import {
  STORAGE_KEY_FOLD_POSTURE,
  STORAGE_KEY_FORCE_LOCK_SEQ
} from '../services/FoldPostureService';
import {
  ClavigerIconSize,
  ClavigerLayout,
  ClavigerRadius,
  ClavigerSpacing,
  ClavigerStroke,
  ClavigerTypography,
  getClavigerColors,
  getSystemBarColors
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
  @StorageLink(STORAGE_KEY_DARK_MODE) @Watch('onDarkModeChanged') darkMode: boolean = false;
  @StorageProp(STORAGE_KEY_FOLD_POSTURE) foldPosture: string = 'compactCover';
  @StorageProp(STORAGE_KEY_FORCE_LOCK_SEQ) @Watch('onForceLockChanged') forceLockSeq: number = 0;
  @StorageProp(STORAGE_KEY_DEBUG_ROUTE) debugRoute: string = '';
  @StorageProp(STORAGE_KEY_DEBUG_FIXTURE) debugFixture: string = '';
  @StorageProp(STORAGE_KEY_DEBUG_ITEM_ID) debugItemId: string = '';
  @StorageProp(STORAGE_KEY_DEBUG_ROUTE_SEQ) @Watch('onDebugRouteChanged') debugRouteSeq: number = 0;
  @State activeTabIndex: number = 0;
  @State vaultRefreshSeq: number = 0;
  @State vaultResetSeq: number = 0;
  @State jumpCipherId: string = '';
  @State showDebugSyncConflict: boolean = false;
  @State showDebugAutofill: boolean = false;
  private pendingCipherJump: boolean = false;

  aboutToAppear(): void {
    try {
      PersistentStorage.persistProp(STORAGE_KEY_DARK_MODE, this.darkMode);
    } catch {
      // Previewer fallback when PersistentStorage is unavailable.
    }
    if (BuildProfile.DEBUG && this.debugRouteSeq > 0) {
      this.applyDebugRoute();
    }
    this.syncSystemBars();
  }

  private syncSystemBars(): void {
    try {
      const dark = this.darkMode;
      window.getLastWindow(getContext(this)).then((win: window.Window) => {
        win.setWindowSystemBarProperties(getSystemBarColors(dark)).catch(() => {});
      }).catch(() => {});
    } catch {
      // Previewer fallback when window API is unavailable.
    }
  }

  private onDarkModeChanged(): void {
    this.syncSystemBars();
  }

  private onDebugRouteChanged(): void {
    if (BuildProfile.DEBUG) {
      this.applyDebugRoute();
    }
  }

  private ensureDebugUnlockedSession(): void {
    if (!BuildProfile.DEBUG) {
      return;
    }
    if (!clavigerCore.getSession().unlocked) {
      clavigerCore.setDemoFallbackEnabled(true);
      unlockLocalVault('fixture-preview.claviger', 'fixture-only-pass');
    }
    this.unlocked = true;
    this.vaultRefreshSeq += 1;
  }

  private applyDebugRoute(): void {
    if (!BuildProfile.DEBUG || this.debugRoute.length === 0) {
      return;
    }
    const route = this.debugRoute;
    const fixture = this.debugFixture;
    if (fixture.indexOf('dark') >= 0) {
      this.darkMode = true;
    } else if (fixture.indexOf('light') >= 0) {
      this.darkMode = false;
    }
    if (route === 'locked') {
      this.showDebugSyncConflict = false;
      this.showDebugAutofill = false;
      this.pendingCipherJump = false;
      this.handleLockVault();
      return;
    }
    if (route === 'sync-conflict') {
      this.showDebugAutofill = false;
      this.pendingCipherJump = false;
      this.jumpCipherId = '';
      this.vaultResetSeq += 1;
      this.ensureDebugUnlockedSession();
      this.showDebugSyncConflict = true;
      return;
    }
    if (route === 'autofill') {
      this.showDebugSyncConflict = false;
      this.pendingCipherJump = false;
      this.jumpCipherId = '';
      this.vaultResetSeq += 1;
      if (fixture.indexOf('locked') >= 0) {
        this.unlocked = false;
      } else {
        this.ensureDebugUnlockedSession();
      }
      this.showDebugAutofill = true;
      return;
    }
    this.showDebugSyncConflict = false;
    this.showDebugAutofill = false;
    this.ensureDebugUnlockedSession();
    if (route === 'generator') {
      this.pendingCipherJump = false;
      this.jumpCipherId = '';
      this.vaultResetSeq += 1;
      this.activeTabIndex = 1;
    } else if (route === 'settings') {
      this.pendingCipherJump = false;
      this.jumpCipherId = '';
      this.vaultResetSeq += 1;
      this.activeTabIndex = 3;
    } else if (route === 'item-detail') {
      this.pendingCipherJump = true;
      this.activeTabIndex = 0;
      const items = clavigerCore.listCiphers();
      this.jumpCipherId = this.debugItemId.length > 0
        ? this.debugItemId
        : (items.length > 0 ? items[0].id : '');
    } else {
      this.pendingCipherJump = false;
      this.jumpCipherId = '';
      this.vaultResetSeq += 1;
      this.activeTabIndex = 0;
    }
  }

  private onForceLockChanged(): void {
    if (this.unlocked) {
      clavigerCore.lockVault();
      this.unlocked = false;
      this.activeTabIndex = 0;
      this.pendingCipherJump = false;
      this.jumpCipherId = '';
      this.vaultResetSeq += 1;
    }
  }

  private handleLockVault(): void {
    clavigerCore.lockVault();
    this.unlocked = false;
    this.activeTabIndex = 0;
    this.pendingCipherJump = false;
    this.jumpCipherId = '';
    this.vaultResetSeq += 1;
  }

  private isCompactPhoneLayout(): boolean {
    return this.foldPosture !== 'bookDual' &&
      this.foldPosture !== 'wideTriple' &&
      this.foldPosture !== 'tabletopFlex';
  }

  @Builder
  BottomTabItem(index: number, icon: Resource, label: Resource, contractId: string = '') {
    Button({ type: ButtonType.Normal, stateEffect: false }) {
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
    }
    .id(contractId)
    .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
    .width('100%')
    .height('100%')
    .padding({ top: ClavigerSpacing.xxs, bottom: ClavigerSpacing.xxs })
    .onClick(() => {
      this.pendingCipherJump = false;
      this.jumpCipherId = '';
      this.activeTabIndex = index;
    })
  }

  @Builder
  DebugSyncConflictView() {
    Column({ space: ClavigerSpacing.md }) {
      Text($r('app.string.sync_conflict'))
        .fontSize(ClavigerTypography.sectionTitle)
        .fontWeight(FontWeight.Bold)
        .fontColor(getClavigerColors(this.darkMode).textPrimary)
      Text('GitHub Engineering · Password & Notes')
        .fontSize(ClavigerTypography.rowTitle)
        .fontColor(getClavigerColors(this.darkMode).textSecondary)
      Column({ space: ClavigerSpacing.xs }) {
        Text('Local Revision (2026-12-25 11:42 UTC)')
          .fontSize(ClavigerTypography.caption)
          .fontColor(getClavigerColors(this.darkMode).accentPrimary)
        Text('fixture-local-rev-14')
          .fontSize(ClavigerTypography.body)
          .fontFamily('monospace')
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
      }
      .width('100%')
      .padding(ClavigerSpacing.md)
      .backgroundColor(getClavigerColors(this.darkMode).bgSurface)
      .borderRadius(ClavigerRadius.row)
      .alignItems(HorizontalAlign.Start)

      Column({ space: ClavigerSpacing.xs }) {
        Text('Remote Revision (2026-12-25 11:49 UTC)')
          .fontSize(ClavigerTypography.caption)
          .fontColor(getClavigerColors(this.darkMode).statusWarning)
        Text('fixture-remote-rev-15')
          .fontSize(ClavigerTypography.body)
          .fontFamily('monospace')
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
      }
      .width('100%')
      .padding(ClavigerSpacing.md)
      .backgroundColor(getClavigerColors(this.darkMode).bgSurfaceElevated)
      .borderRadius(ClavigerRadius.row)
      .alignItems(HorizontalAlign.Start)

      Button('Keep Local')
        .id('conflict-keep-local-button')
        .width('100%')
        .height(ClavigerLayout.primaryButtonHeight)
        .borderRadius(ClavigerRadius.control)
        .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
        .fontColor(getClavigerColors(this.darkMode).textOnAccent)
        .onClick(() => {
          this.showDebugSyncConflict = false;
          this.activeTabIndex = 0;
        })

      Button('Keep Remote')
        .width('100%')
        .height(ClavigerLayout.primaryButtonHeight)
        .borderRadius(ClavigerRadius.control)
        .backgroundColor(getClavigerColors(this.darkMode).bgChip)
        .fontColor(getClavigerColors(this.darkMode).textPrimary)
        .onClick(() => {
          this.showDebugSyncConflict = false;
          this.activeTabIndex = 0;
        })
    }
    .width('100%')
    .height('100%')
    .padding(ClavigerSpacing.xl)
    .justifyContent(FlexAlign.Center)
    .alignItems(HorizontalAlign.Start)
  }

  @Builder
  DebugAutofillPreviewView() {
    Column({ space: ClavigerSpacing.md }) {
      Text('AutoFill Credentials')
        .fontSize(ClavigerTypography.sectionTitle)
        .fontWeight(FontWeight.Bold)
        .fontColor(getClavigerColors(this.darkMode).textPrimary)
      Text('https://github.com/login')
        .fontSize(ClavigerTypography.body)
        .fontFamily('monospace')
        .direction(Direction.Ltr)
        .fontColor(getClavigerColors(this.darkMode).textSecondary)
      if (!this.unlocked) {
        Text('Vault is locked — unlock Claviger to fill credentials.')
          .fontSize(ClavigerTypography.rowTitle)
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
      } else {
        Text('Matched fixture credentials ready for AutoFill.')
          .fontSize(ClavigerTypography.rowTitle)
          .fontColor(getClavigerColors(this.darkMode).textPrimary)
      }
      Button('Open Vault')
        .width('100%')
        .height(ClavigerLayout.primaryButtonHeight)
        .borderRadius(ClavigerRadius.control)
        .backgroundColor(getClavigerColors(this.darkMode).accentPrimary)
        .fontColor(getClavigerColors(this.darkMode).textOnAccent)
        .onClick(() => {
          this.showDebugAutofill = false;
          this.ensureDebugUnlockedSession();
          this.activeTabIndex = 0;
        })
    }
    .width('100%')
    .height('100%')
    .padding(ClavigerSpacing.xl)
    .justifyContent(FlexAlign.Center)
    .alignItems(HorizontalAlign.Start)
  }

  build() {
    Column() {
      if (BuildProfile.DEBUG && this.showDebugAutofill) {
        this.DebugAutofillPreviewView()
      } else if (BuildProfile.DEBUG && this.showDebugSyncConflict) {
        this.DebugSyncConflictView()
      } else if (this.unlocked) {
        if (this.isCompactPhoneLayout()) {
          Tabs({ barPosition: BarPosition.End, index: this.activeTabIndex }) {
            TabContent() {
              VaultListPage({
                darkMode: $darkMode,
                externalRefreshSeq: this.vaultRefreshSeq,
                jumpCipherId: this.jumpCipherId,
                clearSelectionSeq: this.vaultResetSeq,
                embeddedInTabs: true,
                onLocked: () => this.handleLockVault(),
                onClearJumpCipher: () => {
                  this.pendingCipherJump = false;
                  this.jumpCipherId = '';
                },
                onRequestSettingsTab: () => {
                  this.pendingCipherJump = false;
                  this.jumpCipherId = '';
                  this.activeTabIndex = 3;
                }
              })
            }
            .tabBar(this.BottomTabItem(0, $r('sys.symbol.lock_fill'), $r('app.string.tab_vault')))

            TabContent() {
              GeneratorPage({
                darkMode: this.darkMode
              })
            }
            .tabBar(this.BottomTabItem(1, $r('sys.symbol.key'), $r('app.string.tab_generator'), 'generator-button'))

            TabContent() {
              SecurityHealthPage({
                darkMode: this.darkMode,
                onSelectCipher: (item: CipherItem) => {
                  this.pendingCipherJump = true;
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
            .tabBar(this.BottomTabItem(3, $r('sys.symbol.gearshape'), $r('app.string.tab_settings'), 'settings-button'))
          }
          .barMode(BarMode.Fixed)
          .barHeight(56)
          .barBackgroundColor(getClavigerColors(this.darkMode).bgSurface)
          .onChange((idx: number) => {
            this.activeTabIndex = idx;
            if (idx === 0 && this.pendingCipherJump) {
              this.pendingCipherJump = false;
            } else {
              this.pendingCipherJump = false;
              this.jumpCipherId = '';
            }
          })
          .width('100%')
          .height('100%')
        } else {
          // Foldable layouts (bookDual / wideTriple / tabletopFlex) preserved intact
          VaultListPage({
            darkMode: $darkMode,
            externalRefreshSeq: this.vaultRefreshSeq,
            jumpCipherId: this.jumpCipherId,
            clearSelectionSeq: this.vaultResetSeq,
            embeddedInTabs: false,
            onLocked: () => this.handleLockVault(),
            onClearJumpCipher: () => {
              this.pendingCipherJump = false;
              this.jumpCipherId = '';
            }
          })
        }
      } else {
        SignInPage({
          darkMode: this.darkMode,
          debugFixtureMode: BuildProfile.DEBUG && this.debugRoute.length > 0,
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
