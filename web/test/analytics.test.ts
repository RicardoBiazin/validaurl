import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

// Cloudflare Web Analytics: beacon nas paginas publicas e CSP que o permite.
const TOKEN = "c6dc5595a1724a1d8fd0b6f11891047b";
const BEACON = "https://static.cloudflareinsights.com/beacon.min.js";
const ler = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), "utf8");

const PAGINAS = ["index.html", "public/sobre/index.html"];

test("beacon do Cloudflare Web Analytics em todas as paginas HTML publicas", () => {
  for (const p of PAGINAS) {
    const html = ler(p);
    const tags = html.match(/<script\b[^>]*cloudflareinsights[^>]*><\/script>/g) ?? [];
    assert.equal(tags.length, 1, `${p}: exatamente um beacon`);
    assert.match(tags[0], /\bdefer\b/, `${p}: defer`);
    assert.ok(tags[0].includes(`src="${BEACON}"`), `${p}: src do beacon`);
    assert.ok(tags[0].includes(`data-cf-beacon='{"token": "${TOKEN}"}'`), `${p}: token`);
    assert.ok(html.indexOf("cloudflareinsights") < html.indexOf("</head>"), `${p}: beacon no head`);
  }
});

test("scripts externos permitidos: so cdnjs e o beacon", () => {
  const toml = ler("netlify.toml");
  const csp = toml.match(/Content-Security-Policy = "([^"]+)"/)![1];
  const dir = (nome: string) => csp.split(";").map((s) => s.trim()).find((s) => s.startsWith(nome + " "))!;
  const script = dir("script-src").split(/\s+/).slice(1);
  assert.deepEqual(script.sort(), ["'self'", "https://cdnjs.cloudflare.com", "https://static.cloudflareinsights.com"].sort());
  assert.ok(!script.includes("'unsafe-inline'") && !script.includes("'unsafe-eval'"), "CSP proibe inline");
  assert.ok(dir("connect-src").split(/\s+/).includes("https://cloudflareinsights.com"), "connect-src do beacon");
  assert.ok(dir("default-src") === "default-src 'self'");

  // Os <script src> externos das paginas publicas devem estar todos na lista permitida.
  for (const p of PAGINAS) {
    for (const m of ler(p).matchAll(/<script\b[^>]*\bsrc="(https?:\/\/[^"]+)"/g)) {
      assert.ok(script.includes(new URL(m[1]).origin), `${p}: ${m[1]} fora da CSP`);
    }
  }
});

test("portao: /sobre/ passa sem cookie e o beacon nao e' barrado", async () => {
  const { default: portao } = await import("../netlify/edge-functions/portao.ts");
  (globalThis as any).Netlify = { env: { get: (n: string) => (n === "PORTAO_SEGREDO" ? "segredo-de-teste-com-mais-de-32-bytes!!" : undefined) } };
  const ctx = { next: async () => new Response("<html></html>", { headers: { "X-Robots-Tag": "noindex, nofollow" } }) };
  const r = await portao(new Request("https://site.exemplo/sobre/", { headers: { "user-agent": "Googlebot" } }), ctx);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("x-robots-tag"), "index, follow");
  // O beacon e o /cdn-cgi/rum sao pedidos ao dominio da Cloudflare, nao passam pelo portao do site.
  const fonte = ler("netlify/edge-functions/portao.ts");
  assert.ok(!fonte.includes("cloudflareinsights"), "portao nao trata o beacon");
});
