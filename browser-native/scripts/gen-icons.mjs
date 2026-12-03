#!/usr/bin/env node
/**
 * Zero-dependency Claviger PNG icon generator (16, 32, 48, 128px)
 * Renders the Claviger rounded-navy badge with a crisp white key glyph.
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { deflateSync } from "node:zlib";

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "ascii");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function renderPng(size) {
  const raw = Buffer.alloc(size * (1 + size * 4));
  const r = size * 0.22;
  const cx = size * 0.5;
  const cy = size * 0.375;
  const ringR = size * 0.145;
  const stroke = Math.max(1.4, size * 0.075);

  for (let y = 0; y < size; y++) {
    const rowOff = y * (1 + size * 4);
    raw[rowOff] = 0;
    for (let x = 0; x < size; x++) {
      const px = rowOff + 1 + x * 4;
      // Rounded rect mask
      const dx = Math.max(r - x, 0, x - (size - 1 - r));
      const dy = Math.max(r - y, 0, y - (size - 1 - r));
      const inside = dx * dx + dy * dy <= r * r;
      if (!inside) {
        raw[px] = 0; raw[px + 1] = 0; raw[px + 2] = 0; raw[px + 3] = 0;
        continue;
      }
      // Navy gradient background (#1E3A8A -> #0F172A)
      const t = (x + y) / (2 * size);
      let R = Math.round(30 * (1 - t) + 15 * t);
      let G = Math.round(58 * (1 - t) + 23 * t);
      let B = Math.round(138 * (1 - t) + 42 * t);

      // White key glyph (ring + shaft + teeth)
      const distRing = Math.abs(Math.hypot(x - cx, y - cy) - ringR);
      const inRing = distRing <= stroke * 0.55;
      const inShaft = Math.abs(x - cx) <= stroke * 0.5 && y >= cy + ringR && y <= size * 0.78;
      const inTooth1 = x >= cx && x <= cx + size * 0.13 && Math.abs(y - size * 0.63) <= stroke * 0.45;
      const inTooth2 = x >= cx && x <= cx + size * 0.10 && Math.abs(y - size * 0.73) <= stroke * 0.45;

      if (inRing || inShaft || inTooth1 || inTooth2) {
        R = 248; G = 250; B = 252;
      }
      raw[px] = R; raw[px + 1] = G; raw[px + 2] = B; raw[px + 3] = 255;
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([sig, chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]);
}

const outDir = process.argv[2];
if (!outDir) {
  console.error("Usage: gen-icons.mjs <output-icons-dir>");
  process.exit(1);
}
mkdirSync(outDir, { recursive: true });
for (const size of [16, 32, 48, 128]) {
  writeFileSync(join(outDir, `claviger-${size}.png`), renderPng(size));
}
