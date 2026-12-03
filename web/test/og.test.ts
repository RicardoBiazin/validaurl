import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, statSync } from "node:fs";
import portao from "../netlify/edge-functions/portao.ts";

// Imagem de compartilhamento (og:image) da landing /sobre/.
const ler = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url));
const html = ler("public/sobre/index.html").toString("utf8");
const meta = (chave: string, _v = ""): string | undefined =>
  html.match(new RegExp(`<meta +(?:property|name)="${chave}" +content="([^"]*)"`))?.[1];

test("/sobre/ tem og:image absoluto apontando para arquivo existente em public/", () => {
  const url = meta("og:image", "");
  assert.ok(url, "og:image presente");
  assert.ok(url.startsWith("https://validaurl.biazin.com.br/"), "URL absoluta no domínio oficial");
  const arquivo = "public" + new URL(url).pathname;
  assert.ok(existsSync(new URL(`../${arquivo}`, import.meta.url)), `${arquivo} existe`);
  assert.equal(meta("og:image:width", ""), "1200");
  assert.equal(meta("og:image:height", ""), "630");
  assert.ok((meta("og:image:alt", "") ?? "").length > 10, "alt descritivo");
  assert.equal(meta("twitter:card", ""), "summary_large_image");
  assert.equal(meta("twitter:image", ""), url);
  for (const k of ["og:title", "og:description", "og:url", "og:type"]) assert.ok(meta(k, ""), k);
  assert.equal(meta("og:url", ""), "https://validaurl.biazin.com.br/sobre/");
  assert.equal(meta("og:type", ""), "website");
});

test("og.png é PNG 1200x630 com menos de 300 KB", () => {
  const png = ler("public/sobre/og.png");
  assert.deepEqual([...png.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.equal(png.readUInt32BE(16), 1200);
  assert.equal(png.readUInt32BE(20), 630);
  assert.ok(statSync(new URL("../public/sobre/og.png", import.meta.url)).size < 300 * 1024, "< 300 KB");
});

test("o portão deixa robô baixar a imagem sem cookie", async () => {
  const url = new URL(meta("og:image", "")!);
  let chamou = false;
  const ctx = { next: async () => { chamou = true; return new Response("png", { status: 200, headers: { "X-Robots-Tag": "noindex, nofollow" } }); } };
  for (const ua of ["Twitterbot/1.0", "facebookexternalhit/1.1", "WhatsApp/2.23", "Slackbot-LinkExpanding 1.0"]) {
    chamou = false;
    const r = await portao(new Request(url, { headers: { "user-agent": ua, accept: "image/png,*/*" } }), ctx);
    assert.equal(chamou, true, ua);
    assert.equal(r.status, 200, ua);
  }
});
