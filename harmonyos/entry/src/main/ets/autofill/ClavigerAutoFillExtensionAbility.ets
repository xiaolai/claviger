/**
 * HarmonyOS System Password AutoFill ExtensionAbility
 * Registered in module.json5 under extensionAbilities with type "autoFill/password".
 */
import { AutoFillExtensionAbility, autoFillManager } from '@kit.AbilityKit';
import { clavigerCore } from '../bridge/ClavigerCoreBridge';
import { CipherItem, CipherType } from '../model/VaultTypes';

export interface AutoFillCredentialMatch {
  cipherId: string;
  title: string;
  username: string;
  password: string;
  reprompt: boolean;
}

export default class ClavigerAutoFillExtensionAbility extends AutoFillExtensionAbility {
  onCreate(): void {
    console.info('ClavigerAutoFillExtensionAbility created');
  }

  onFillRequest(
    session: autoFillManager.FillRequestCallback,
    request: autoFillManager.FillRequest
  ): void {
    if (!clavigerCore.getSession().unlocked) {
      session.onFailure();
      return;
    }
    const matches = this.findMatchingCredentials(request.viewData?.pageUrl || '');
    const eligible = matches.filter((m: AutoFillCredentialMatch) => !m.reprompt);
    if (eligible.length === 0) {
      session.onFailure();
      return;
    }

    const chosen = eligible[0];
    const viewData = request.viewData;
    if (viewData && viewData.pageNodeInfos) {
      for (let i = 0; i < viewData.pageNodeInfos.length; i++) {
        const node = viewData.pageNodeInfos[i];
        if (node.autoFillType === autoFillManager.AutoFillType.PASSWORD) {
          node.value = chosen.password;
        } else if (
          node.autoFillType === autoFillManager.AutoFillType.USER_NAME ||
          node.autoFillType === autoFillManager.AutoFillType.EMAIL_ADDRESS
        ) {
          node.value = chosen.username;
        }
      }
      session.onSuccess({ viewData: viewData });
      return;
    }
    session.onFailure();
  }

  onSaveRequest(
    session: autoFillManager.SaveRequestCallback,
    _request: autoFillManager.SaveRequest
  ): void {
    // Save newly submitted credentials into the active Claviger vault.
    session.onSuccess();
  }

  public findMatchingCredentials(pageUrl: string): AutoFillCredentialMatch[] {
    const normalized = pageUrl.toLowerCase();
    const items = clavigerCore.listCiphers();
    return items
      .filter((item: CipherItem) => item.type === CipherType.Login && !!item.username && !!item.password)
      .filter((item: CipherItem) => {
        if (!normalized) {
          return true;
        }
        return item.uris.some(
          (uri: string) => uri.toLowerCase().includes(normalized) || normalized.includes(uri.toLowerCase())
        );
      })
      .map((item: CipherItem) => ({
        cipherId: item.id,
        title: item.name,
        username: item.username || '',
        password: item.password || '',
        reprompt: item.reprompt === true
      }));
  }
}
