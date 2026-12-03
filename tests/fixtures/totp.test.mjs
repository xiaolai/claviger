import { strict as assert } from "node:assert";
import { test } from "node:test";
import { manifest } from "./fixture-cli.mjs";
import { totp } from "./totp.mjs";

test("the fixture clock and code match the fixed-time oracle", () => {
  const parameters = new URL(manifest.items.find((item) => item.login?.totp).login.totp).searchParams;
  assert.equal(totp(parameters.get("secret"), manifest.otpVector.unixTime, Number(parameters.get("digits"))), manifest.otpVector.code);
});
