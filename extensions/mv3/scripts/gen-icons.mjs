#!/usr/bin/env node
/**
 * Zero-dependency Claviger MV3 PNG icon generator (16, 32, 48, 128px).
 * Parses the canonical brand vector directly from extensions/mv3/icons/claviger.svg
 * and renders supersampled antialiased RGBA PNGs matching all other platforms.
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";

const __dirname = dirname(fileURLToPath(import.meta.url));
const defaultSvgPath = resolve(__dirname, "..", "icons", "claviger.svg");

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

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "ascii");
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function parseHexColor(hex) {
  const clean = hex.trim().replace(/^#/, "");
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) {
    throw new Error(`Invalid hex color in claviger.svg: ${hex}`);
  }
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function parseCanonicalSvg(svgPath) {
  const svg = readFileSync(svgPath, "utf8");
  const vbMatch = svg.match(/viewBox="0 0 (\d+(?:\.\d+)?) (\d+(?:\.\d+)?)"/);
  if (!vbMatch || vbMatch[1] !== vbMatch[2]) {
    throw new Error(`Expected square viewBox in ${svgPath}`);
  }
  const viewBox = Number(vbMatch[1]);

  const rxMatch = svg.match(/<rect[^>]*rx="(\d+(?:\.\d+)?)"/);
  if (!rxMatch) throw new Error(`Missing <rect rx="..."> in ${svgPath}`);
  const rx = Number(rxMatch[1]);

  const bgMatch = svg.match(/<linearGradient[^>]*id="claviger-bg"[\s\S]*?<stop[^>]*stop-color="(#[0-9a-fA-F]{6})"[\s\S]*?<stop[^>]*stop-color="(#[0-9a-fA-F]{6})"/);
  const fgMatch = svg.match(/<linearGradient[^>]*id="claviger-keyhole"[\s\S]*?<stop[^>]*stop-color="(#[0-9a-fA-F]{6})"[\s\S]*?<stop[^>]*stop-color="(#[0-9a-fA-F]{6})"/);
  if (!bgMatch || !fgMatch) {
    throw new Error(`Missing claviger-bg or claviger-keyhole gradient stops in ${svgPath}`);
  }

  const pathMatch = svg.match(/<path[^>]*d="([^"]+)"/);
  if (!pathMatch) throw new Error(`Missing <path d="..."> in ${svgPath}`);
  const d = pathMatch[1];

  const discMatch = d.match(/M([0-9.]+)\s+([0-9.]+)A([0-9.]+)\s+([0-9.]+)\s+0\s+1\s+1\s+[0-9.]+\s+([0-9.]+)/);
  const keyMatch = d.match(/M([0-9.]+)\s+([0-9.]+)L([0-9.]+)\s+([0-9.]+)A([0-9.]+)\s+([0-9.]+)\s+0\s+1\s+1\s+([0-9.]+)\s+([0-9.]+)L([0-9.]+)\s+([0-9.]+)Z/);
  if (!discMatch || !keyMatch) {
    throw new Error(`Unexpected canonical path geometry in ${svgPath}: ${d}`);
  }

  const discCx = Number(discMatch[1]);
  const discTop = Number(discMatch[2]);
  const discR = Number(discMatch[3]);
  const discCy = discTop + discR;

  const legBotLeftX = Number(keyMatch[1]);
  const legBotY = Number(keyMatch[2]);
  const legTopLeftX = Number(keyMatch[3]);
  const legTopY = Number(keyMatch[4]);
  const headR = Number(keyMatch[5]);
  const legTopRightX = Number(keyMatch[7]);
  const legBotRightX = Number(keyMatch[9]);
  const halfChord = (legTopRightX - legTopLeftX) / 2;
  const headCx = (legTopLeftX + legTopRightX) / 2;
  const headCy = legTopY - Math.sqrt(Math.max(0, headR * headR - halfChord * halfChord));

  return {
    viewBox,
    rx,
    bgTop: parseHexColor(bgMatch[1]),
    bgBottom: parseHexColor(bgMatch[2]),
    fgTop: parseHexColor(fgMatch[1]),
    fgBottom: parseHexColor(fgMatch[2]),
    discCx,
    discCy,
    discR,
    headCx,
    headCy,
    headR,
    legBotLeftX,
    legBotRightX,
    legBotY,
    legTopLeftX,
    legTopRightX,
    legTopY,
  };
}

function insideRoundedRect(x, y, size, rx) {
  const dx = Math.max(rx - x, 0, x - (size - rx));
  const dy = Math.max(rx - y, 0, y - (size - rx));
  return dx * dx + dy * dy <= rx * rx;
}

function insideKeyhole(u, v, g) {
  const hdx = u - g.headCx;
  const hdy = v - g.headCy;
  if (hdx * hdx + hdy * hdy <= g.headR * g.headR) return true;
  if (v >= g.legTopY && v <= g.legBotY) {
    const frac = (v - g.legTopY) / (g.legBotY - g.legTopY);
    const left = g.legTopLeftX + (g.legBotLeftX - g.legTopLeftX) * frac;
    const right = g.legTopRightX + (g.legBotRightX - g.legTopRightX) * frac;
    return u >= left && u <= right;
  }
  return false;
}

function lerpChannel(a, b, t) {
  return a + (b - a) * Math.max(0, Math.min(1, t));
}

function renderPng(size, g) {
  const ss = size <= 32 ? 12 : size <= 64 ? 8 : 4;
  const invTotal = 1 / (ss * ss);
  const scale = g.viewBox / size;
  const rxPx = (g.rx / g.viewBox) * size;
  const discR2 = g.discR * g.discR;
  const raw = Buffer.alloc(size * (1 + size * 4));

  for (let y = 0; y < size; y++) {
    const rowOff = y * (1 + size * 4);
    raw[rowOff] = 0;
    for (let x = 0; x < size; x++) {
      let plateHits = 0;
      let fgHits = 0;
      let accR = 0;
      let accG = 0;
      let accB = 0;
      let accA = 0;

      for (let sy = 0; sy < ss; sy++) {
        const py = y + (sy + 0.5) / ss;
        const v = py * scale;
        const tBg = py / size;
        const tFg = (v - (g.discCy - g.discR)) / (2 * g.discR);

        for (let sx = 0; sx < ss; sx++) {
          const px = x + (sx + 0.5) / ss;
          if (!insideRoundedRect(px, py, size, rxPx)) continue;
          plateHits++;

          const u = px * scale;
          const ddx = u - g.discCx;
          const ddy = v - g.discCy;
          const inDisc = ddx * ddx + ddy * ddy <= discR2;
          const inFg = inDisc && !insideKeyhole(u, v, g);

          if (inFg) {
            fgHits++;
            accR += lerpChannel(g.fgTop[0], g.fgBottom[0], tFg);
            accG += lerpChannel(g.fgTop[1], g.fgBottom[1], tFg);
            accB += lerpChannel(g.fgTop[2], g.fgBottom[2], tFg);
          } else {
            accR += lerpChannel(g.bgTop[0], g.bgBottom[0], tBg);
            accG += lerpChannel(g.bgTop[1], g.bgBottom[1], tBg);
            accB += lerpChannel(g.bgTop[2], g.bgBottom[2], tBg);
          }
          accA += 255;
        }
      }

      const pxOff = rowOff + 1 + x * 4;
      if (plateHits === 0) {
        raw[pxOff] = 0;
        raw[pxOff + 1] = 0;
        raw[pxOff + 2] = 0;
        raw[pxOff + 3] = 0;
      } else {
        // Straight (un-premultiplied) RGB for crisp PNG alpha edges
        raw[pxOff] = Math.round(accR / plateHits);
        raw[pxOff + 1] = Math.round(accG / plateHits);
        raw[pxOff + 2] = Math.round(accB / plateHits);
        raw[pxOff + 3] = Math.round(accA * invTotal);
      }
      void fgHits;
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", deflateSync(raw, { level: 9 })),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

const outDir = process.argv[2];
const svgPath = process.argv[3] ? resolve(process.argv[3]) : defaultSvgPath;
if (!outDir) {
  console.error("Usage: gen-icons.mjs <output-icons-dir> [claviger.svg]");
  process.exit(1);
}
const geometry = parseCanonicalSvg(svgPath);
mkdirSync(outDir, { recursive: true });
for (const size of [16, 32, 48, 128]) {
  writeFileSync(join(outDir, `claviger-${size}.png`), renderPng(size, geometry));
}
