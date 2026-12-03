// Run beside cipher-view-like-utils.spec.ts in the pinned Chromium build checkout.
import { UriMatchStrategy as Match } from "../../models/domain/domain-service";
import { CipherType } from "../enums";
import { CipherView } from "../models/view/cipher.view";
import { LoginUriView } from "../models/view/login-uri.view";
import { LoginView } from "../models/view/login.view";

import { CipherViewLikeUtils } from "./cipher-view-like-utils";

describe("Claviger URI match policy", () => {
  const origin = "https://signin.example.com/account/";
  const sibling = "https://support.example.com/account/";
  const exactHost = "https://signin.example.com/account/register";

  it.each([
    [undefined, Match.Domain, sibling, true],
    [undefined, Match.Host, sibling, false],
    [undefined, Match.Host, exactHost, true],
    [Match.Exact, Match.Domain, exactHost, false],
    [Match.StartsWith, Match.Host, exactHost, true],
    [Match.Never, Match.Domain, origin, false],
  ])("uses item match %s before the default %s for %s", (itemMatch, defaultMatch, url, expected) => {
    const cipher = new CipherView();
    cipher.type = CipherType.Login;
    cipher.login = new LoginView();
    const itemUri = new LoginUriView();
    itemUri.uri = origin;
    itemUri.match = itemMatch;
    cipher.login.uris = [itemUri];

    expect(CipherViewLikeUtils.matchesUri(cipher, url, new Set(), defaultMatch)).toBe(expected);
  });
});
