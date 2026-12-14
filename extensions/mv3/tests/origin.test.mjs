import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  getBaseDomain,
  isOriginMatch,
  normalizeAllowedOrigin,
  stripUrlQueryAndFragment,
  verifyFrameContext,
} from "../src/origin.js";

describe("anti-phishing origin & eTLD+1 matcher", () => {
  it("allows HTTPS and loopback HTTP, rejects insecure public HTTP and dangerous schemes", () => {
    assert.equal(normalizeAllowedOrigin("https://Accounts.Google.com/signin?x=1"), "https://accounts.google.com");
    assert.equal(normalizeAllowedOrigin("http://localhost:3000/login"), "http://localhost:3000");
    assert.equal(normalizeAllowedOrigin("http://127.0.0.1:8080/auth"), "http://127.0.0.1:8080");
    assert.equal(normalizeAllowedOrigin("http://example.com/login"), null);
    assert.equal(normalizeAllowedOrigin("javascript:alert(1)"), null);
    assert.equal(normalizeAllowedOrigin("data:text/html,<input>"), null);
    assert.equal(normalizeAllowedOrigin("file:///etc/passwd"), null);
    assert.equal(normalizeAllowedOrigin("https://google.com@evil.example/login"), null);
  });

  it("strips query strings and fragments cleanly", () => {
    assert.equal(
      stripUrlQueryAndFragment("https://app.example.com/login?token=secret#frag"),
      "https://app.example.com/login",
    );
    assert.equal(stripUrlQueryAndFragment("http://evil.com/login?a=1"), null);
  });

  it("matches subdomains on eTLD+1 while isolating public suffixes and lookalikes", () => {
    assert.equal(getBaseDomain("accounts.google.com"), "google.com");
    assert.equal(getBaseDomain("alice.github.io"), "alice.github.io");
    assert.equal(getBaseDomain("shop.example.co.uk"), "example.co.uk");

    assert.equal(isOriginMatch("https://accounts.google.com/v3", "https://mail.google.com/"), true);
    assert.equal(isOriginMatch("https://alice.github.io/app", "https://bob.github.io/app"), false);
    assert.equal(isOriginMatch("https://evil-google.com/login", "https://google.com/"), false);
    assert.equal(isOriginMatch("https://google.com.evil.net/login", "https://google.com/"), false);
    assert.equal(isOriginMatch("https://app.example.com/a", "https://app.example.com/b", 3), false);
    assert.equal(isOriginMatch("https://a.example.com/", "https://b.example.com/", 1), false);
    assert.equal(isOriginMatch("http://localhost:3000/", "http://localhost:4000/", 0), false);
  });

  it("verifies top-frame, same-origin iframe, same-site iframe, and blocks cross-origin iframes", () => {
    const top = verifyFrameContext({
      frameId: 0,
      frameUrl: "https://login.example.com/auth",
      topUrl: "https://login.example.com/auth",
    });
    assert.equal(top.allowed, true);
    assert.equal(top.origin, "https://login.example.com");

    const sameSite = verifyFrameContext({
      frameId: 2,
      frameUrl: "https://sso.example.com/embed",
      topUrl: "https://app.example.com/home",
    });
    assert.equal(sameSite.allowed, true);
    assert.equal(sameSite.reason, "same_site_iframe");

    const crossOrigin = verifyFrameContext({
      frameId: 3,
      frameUrl: "https://phish.evil.org/steal",
      topUrl: "https://app.example.com/home",
    });
    assert.equal(crossOrigin.allowed, false);
    assert.equal(crossOrigin.reason, "cross_origin_iframe_blocked");
  });

  it("isolates multi-label public suffixes like co.za and generic ccSLDs", () => {
    assert.equal(getBaseDomain("bank.co.za"), "bank.co.za");
    assert.equal(getBaseDomain("evil.co.za"), "evil.co.za");
    assert.equal(getBaseDomain("co.za"), null);
    assert.equal(isOriginMatch("https://bank.co.za/login", "https://evil.co.za/login"), false);
    assert.equal(isOriginMatch("https://app.bank.co.za/login", "https://bank.co.za/"), true);
    assert.equal(isOriginMatch("https://a.com.uy/", "https://b.com.uy/"), false);
    const crossTenantFrame = verifyFrameContext({
      frameId: 2,
      frameUrl: "https://evil.co.za/embed",
      topUrl: "https://bank.co.za/home",
    });
    assert.equal(crossTenantFrame.allowed, false);
    assert.equal(crossTenantFrame.reason, "cross_origin_iframe_blocked");
  });

  it("isolates multi-tenant hosting suffixes like codeberg.page and bubbleapps.io", () => {
    assert.equal(getBaseDomain("alice.codeberg.page"), null);
    assert.equal(getBaseDomain("tenant-a.bubbleapps.io"), null);
    assert.equal(isOriginMatch("https://alice.codeberg.page/login", "https://bob.codeberg.page/login"), false);
    assert.equal(isOriginMatch("https://a.bubbleapps.io/login", "https://b.bubbleapps.io/login"), false);
  });

  it("handles 3-label k12.<state>.us suffixes without collapsing and preserves valid 2-label ccTLDs like me.de", () => {
    assert.equal(getBaseDomain("k12.ca.us"), null);
    assert.equal(getBaseDomain("schoola.k12.ca.us"), "schoola.k12.ca.us");
    assert.equal(getBaseDomain("portal.schoola.k12.ca.us"), "schoola.k12.ca.us");
    assert.equal(isOriginMatch("https://schoola.k12.ca.us/login", "https://schoolb.k12.ca.us/login"), false);
    assert.equal(isOriginMatch("https://portal.schoola.k12.ca.us/login", "https://schoola.k12.ca.us/"), true);

    assert.equal(getBaseDomain("me.de"), "me.de");
    assert.equal(getBaseDomain("app.me.de"), "me.de");
    assert.equal(isOriginMatch("https://me.de/login", "https://app.me.de/"), true);
    assert.equal(getBaseDomain("me.uk"), null);
    assert.equal(getBaseDomain("alice.me.uk"), "alice.me.uk");

    assert.equal(getBaseDomain("me.ke"), null);
    assert.equal(getBaseDomain("a.me.ke"), "a.me.ke");
    assert.equal(getBaseDomain("b.me.ke"), "b.me.ke");
    assert.equal(isOriginMatch("https://a.me.ke/login", "https://b.me.ke/login"), false);
    assert.equal(isOriginMatch("https://app.a.me.ke/login", "https://a.me.ke/"), true);

    assert.equal(getBaseDomain("lib.ca.us"), null);
    assert.equal(getBaseDomain("sf.lib.ca.us"), "sf.lib.ca.us");
    assert.equal(isOriginMatch("https://sf.lib.ca.us/login", "https://la.lib.ca.us/login"), false);
    assert.equal(isOriginMatch("https://catalog.sf.lib.ca.us/login", "https://sf.lib.ca.us/"), true);
  });
});
