import { readFileSync } from "node:fs";
import { fixtureBrowser, registerFixtureAccount } from "./browser.mjs";
import { seedFixtureItems } from "./fixture-cli.mjs";

const configPath = process.argv[2];
if (!configPath) throw new Error("Usage: node seed.mjs /path/to/fixture-config.json");
const config = JSON.parse(readFileSync(configPath, "utf8"));
const url = new URL(config.url);
if (url.protocol !== "https:" || url.hostname !== "localhost") {
  throw new Error("Fixture seeding requires a loopback HTTPS endpoint.");
}

const browser = await fixtureBrowser(config.leafCertificate ?? config.certificate);
try {
  for (const email of [config.primaryEmail, config.mfaEmail]) {
    const context = await browser.newContext();
    try {
      await registerFixtureAccount(await context.newPage(), config, email);
    } finally {
      await context.close();
    }
  }
} finally {
  await browser.close();
}

seedFixtureItems(configPath, config, config.primaryEmail, "seed-bw");
