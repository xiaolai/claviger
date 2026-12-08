import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  BRAND_ICONS,
  BRAND_ICON_COUNT,
  brandBadgePalette,
  getBrandIconById,
  resolveBrandIcon,
} from "../src/brand-icons.js";

describe("Offline Brand Icon Catalog & Resolver (MV3)", () => {
  it("bundles 200+ unique offline icons with valid SVG path data and zero network calls", () => {
    assert.ok(BRAND_ICON_COUNT >= 200, `Expected >= 200 icons, got ${BRAND_ICON_COUNT}`);
    assert.equal(BRAND_ICONS.length, BRAND_ICON_COUNT);

    const seen = new Set();
    for (const icon of BRAND_ICONS) {
      assert.ok(!seen.has(icon.id), `Duplicate id: ${icon.id}`);
      seen.add(icon.id);
      assert.match(icon.hex, /^[0-9A-F]{6}$/, `Invalid hex for ${icon.id}`);
      assert.match(icon.path, /^[MmLlHhVvCcSsQqTtAaZz0-9eE.,+\-\s]+$/, `Invalid SVG path for ${icon.id}`);
      assert.ok(icon.path.length >= 4, `Empty SVG path for ${icon.id}`);
    }

    const src = fs.readFileSync(new URL("../src/brand-icons.js", import.meta.url), "utf8");
    assert.doesNotMatch(src, /fetch\s*\(|XMLHttpRequest|favicons|google\.com\/s2/i);
  });

  it("matches specific subdomains before parent eTLD+1 domains", () => {
    assert.equal(resolveBrandIcon({ name: "Mail", host: "mail.google.com" })?.id, "gmail");
    assert.equal(resolveBrandIcon({ name: "Drive", host: "https://drive.google.com/drive" })?.id, "googledrive");
    assert.equal(resolveBrandIcon({ name: "GCP", host: "console.cloud.google.com" })?.id, "googlecloud");
    assert.equal(resolveBrandIcon({ name: "Gemini", host: "gemini.google.com" })?.id, "googlegemini");
    assert.equal(resolveBrandIcon({ name: "Google", host: "www.google.com" })?.id, "google");

    assert.equal(resolveBrandIcon({ name: "Prod", host: "us-east-1.console.aws.amazon.com" })?.id, "amazonaws");
    assert.equal(resolveBrandIcon({ name: "Shop", host: "amazon.com" })?.id, "amazon");

    assert.equal(resolveBrandIcon({ name: "API", host: "platform.openai.com" })?.id, "openai");
    assert.equal(resolveBrandIcon({ name: "Chat", host: "chat.openai.com" })?.id, "openai");
    assert.equal(resolveBrandIcon({ name: "Claude", host: "claude.ai" })?.id, "claude");
    assert.equal(resolveBrandIcon({ name: "Anthropic", host: "console.anthropic.com" })?.id, "anthropic");
    assert.equal(resolveBrandIcon({ name: "Grok", host: "x.ai" })?.id, "grok");

    assert.equal(resolveBrandIcon({ name: "WeChat MP", host: "mp.weixin.qq.com" })?.id, "wechat");
    assert.equal(resolveBrandIcon({ name: "QQ", host: "mail.qq.com" })?.id, "qq");
  });

  it("falls back to Chinese and English title aliases and returns null for unknown services", () => {
    assert.equal(resolveBrandIcon({ name: "微信" })?.id, "wechat");
    assert.equal(resolveBrandIcon({ name: "我的微信账号" })?.id, "wechat");
    assert.equal(resolveBrandIcon({ name: "支付宝" })?.id, "alipay");
    assert.equal(resolveBrandIcon({ name: "谷歌" })?.id, "google");
    assert.equal(resolveBrandIcon({ name: "谷歌邮箱" })?.id, "gmail");
    assert.equal(resolveBrandIcon({ name: "百度" })?.id, "baidu");
    assert.equal(resolveBrandIcon({ name: "哔哩哔哩" })?.id, "bilibili");
    assert.equal(resolveBrandIcon({ name: "B站" })?.id, "bilibili");
    assert.equal(resolveBrandIcon({ name: "淘宝" })?.id, "taobao");
    assert.equal(resolveBrandIcon({ name: "飞书" })?.id, "bytedance");
    assert.equal(resolveBrandIcon({ name: "钉钉" })?.id, "dingtalk");
    assert.equal(resolveBrandIcon({ name: "银联" })?.id, "unionpay");
    assert.equal(resolveBrandIcon({ name: "OpenAI Personal" })?.id, "openai");
    assert.equal(resolveBrandIcon({ name: "X" })?.id, "x");

    assert.equal(resolveBrandIcon({ name: "X-Ray Portal", host: "xray.hospital.example" }), null);
    assert.equal(resolveBrandIcon({ name: "Internal Router", host: "router.unknown.example" }), null);
  });

  it("computes WCAG adaptive light/dark container and glyph contrast", () => {
    const apple = getBrandIconById("apple");
    const snapchat = getBrandIconById("snapchat");
    const gmail = getBrandIconById("gmail");

    assert.equal(brandBadgePalette(apple.hex, true).background, "#2B303A");
    assert.equal(brandBadgePalette(apple.hex, true).foreground, "#FFFFFF");
    assert.equal(brandBadgePalette(snapchat.hex, false).foreground, "#111827");
    assert.equal(brandBadgePalette(gmail.hex, false).foreground, "#FFFFFF");
  });
});
