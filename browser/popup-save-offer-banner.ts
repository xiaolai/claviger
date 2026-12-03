/**
 * Claviger Browser Extension — Popup Pre-Armed Save Offer Banner
 *
 * Renders the top-of-popup banner for a 90-second pre-armed save/update offer
 * with one-click "Save to Claviger" / "Update in Claviger" / "Dismiss" actions.
 */

import type { PendingSaveOfferSummary } from "./prearmed-save-offer.ts";

export interface PopupSaveOfferBannerViewModel {
  readonly visible: boolean;
  readonly primaryLabel: "Save to Claviger" | "Update in Claviger" | null;
  readonly dismissLabel: "Dismiss";
  readonly headline: string;
  readonly subtitle: string;
  readonly remainingSeconds: number;
}

export interface PopupSaveOfferBannerActions {
  onSave(): Promise<void> | void;
  onDismiss(): Promise<void> | void;
}

export function buildSaveOfferBannerViewModel(
  offer: PendingSaveOfferSummary | null,
): PopupSaveOfferBannerViewModel {
  if (!offer || offer.remainingMs <= 0) {
    return {
      visible: false,
      primaryLabel: null,
      dismissLabel: "Dismiss",
      headline: "",
      subtitle: "",
      remainingSeconds: 0,
    };
  }

  const remainingSeconds = Math.ceil(offer.remainingMs / 1000);
  const host = (() => {
    try {
      return new URL(offer.origin).host;
    } catch {
      return offer.origin;
    }
  })();

  if (offer.mode === "update") {
    const label = offer.existingItemName || host;
    return {
      visible: true,
      primaryLabel: "Update in Claviger",
      dismissLabel: "Dismiss",
      headline: `Update password for ${label}?`,
      subtitle: offer.username ? `${offer.username} · expires in ${remainingSeconds}s` : `Expires in ${remainingSeconds}s`,
      remainingSeconds,
    };
  }

  return {
    visible: true,
    primaryLabel: "Save to Claviger",
    dismissLabel: "Dismiss",
    headline: `Save login for ${host}?`,
    subtitle: offer.username ? `${offer.username} · expires in ${remainingSeconds}s` : `Expires in ${remainingSeconds}s`,
    remainingSeconds,
  };
}

/**
 * Render the banner into a popup root container element.
 * Removes any previous banner cleanly if no offer is active.
 */
export function renderSaveOfferBanner(
  doc: Document,
  container: HTMLElement,
  offer: PendingSaveOfferSummary | null,
  actions: PopupSaveOfferBannerActions,
): HTMLElement | null {
  const existing = container.querySelector?.("[data-claviger-save-offer-banner]");
  if (existing && existing.parentNode) {
    existing.parentNode.removeChild(existing);
  }

  const vm = buildSaveOfferBannerViewModel(offer);
  if (!vm.visible || !vm.primaryLabel) {
    return null;
  }

  const banner = doc.createElement("section");
  banner.setAttribute("data-claviger-save-offer-banner", "true");
  banner.setAttribute("role", "region");
  banner.setAttribute("aria-label", vm.primaryLabel);

  const title = doc.createElement("div");
  title.setAttribute("data-claviger-banner-headline", "true");
  title.textContent = vm.headline;
  banner.appendChild(title);

  const sub = doc.createElement("div");
  sub.setAttribute("data-claviger-banner-subtitle", "true");
  sub.textContent = vm.subtitle;
  banner.appendChild(sub);

  const row = doc.createElement("div");
  row.setAttribute("data-claviger-banner-actions", "true");

  const saveBtn = doc.createElement("button");
  saveBtn.type = "button";
  saveBtn.setAttribute("data-claviger-banner-save", "true");
  saveBtn.textContent = vm.primaryLabel;
  saveBtn.addEventListener("click", () => {
    void actions.onSave();
  });
  row.appendChild(saveBtn);

  const dismissBtn = doc.createElement("button");
  dismissBtn.type = "button";
  dismissBtn.setAttribute("data-claviger-banner-dismiss", "true");
  dismissBtn.textContent = vm.dismissLabel;
  dismissBtn.addEventListener("click", () => {
    void actions.onDismiss();
  });
  row.appendChild(dismissBtn);

  banner.appendChild(row);
  if (container.firstChild) {
    container.insertBefore(banner, container.firstChild);
  } else {
    container.appendChild(banner);
  }
  return banner;
}
