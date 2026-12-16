import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import {
  ajustes, buscarRdapDominio, classificarAlvo, consultarWhois, dadosDoh, jsonSeguro, limparBootstrap, linkRegistrador,
  mapaBootstrap, MAX_NIVEIS, niveisDominio, nomeReverso, resumoContatos, resumoTitular, trocarBuscaRegistrador,
  urlRdapSegura,
} from "../servidor/whois.ts";
import { textoOculto } from "../src/comum/titular.ts";

const vcard = (...campos: unknown[]) => ["vcard", [["version", {}, "text", "4.0"], ...campos]];

// Registro.br: o titular vem no próprio registro, com CPF/CNPJ e contatos aninhados.
const RDAP_DOMINIO = {
  ldhName: "EXEMPLO.COM.BR",
  status: ["client transfer prohibited"],
  events: [
    { eventAction: "registration", eventDate: "2001-03-01T00:00:00Z" },
    { eventAction: "expiration", eventDate: "2030-03-01T00:00:00Z" },
    { eventAction: "last changed", eventDate: "2026-01-10T00:00:00Z" },
  ],
  nameservers: [{ ldhName: "NS1.EXEMPLO.NET" }],
  links: [{ rel: "self", href: "https://rdap.registro.br/domain/exemplo.com.br" }],
  entities: [
    { roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Registro Exemplo Ltda"]]] },
    { roles: ["registrant"], legalRepresentative: "Fulana de Tal",
      publicIds: [{ type: "cnpj", identifier: "12.345.678/0001-99" }],
      vcardArray: vcard(["fn", {}, "text", "Empresa Exemplo Ltda"], ["adr", {}, "text", ["", "", "", "", "", "", "BR"]]),
      entities: [{ roles: ["administrative"],
        vcardArray: vcard(["fn", {}, "text", "Fulana de Tal"], ["email", {}, "text", "fulana@exemplo.com.br"]) }] },
    { roles: ["technical"], vcardArray: vcard(["fn", {}, "text", "Suporte"], ["email", {}, "text", "ti@exemplo.com.br"]) },
  ],
};
// .com: o registro só tem o registrador e o link "related" para o RDAP dele.
const LINK_REGISTRADOR = "https://rdap.registrador.net/rdap/domain/EXEMPLO.COM";
const RDAP_COM = {
  ldhName: "EXEMPLO.COM",
  events: [{ eventAction: "registration", eventDate: "2023-04-04T20:03:42Z" },
    { eventAction: "expiration", eventDate: "2027-04-04T20:03:42Z" }],
  links: [{ rel: "self", href: "https://rdap.verisign.com/com/v1/domain/EXEMPLO.COM" },
    { rel: "related", type: "application/rdap+json", href: LINK_REGISTRADOR }],
  entities: [{ roles: ["registrar"], vcardArray: vcard(["fn", {}, "text", "Registrador Inc."]),
    entities: [{ roles: ["abuse"], vcardArray: vcard(["email", {}, "text", "abuse@reg.net"]) }] }],
};
const RDAP_REGISTRADOR = {
  entities: [
    { roles: ["registrant"], vcardArray: vcard(["fn", {}, "text", "Domain Administrator"],
      ["org", {}, "text", "Exemplo Company"], ["adr", {}, "text", ["", "", "620 8th Avenue", "New York", "NY", "10018", ""]],
      ["email", {}, "text", "hostmaster@exemplo.com"], ["tel", {}, "uri", "tel:+1.2125551234"],
      ["contact-uri", {}, "uri", "https://rdap.registrador.net/contato/exemplo.com"]) },
    { roles: ["technical"], vcardArray: vcard(["fn", {}, "text", "Hostmaster"], ["email", {}, "text", "hostmaster@exemplo.com"]) },
    { roles: ["registrar"], vcardArray: vcard(["fn", {}, "text", "Registrador Inc."]),
      entities: [{ roles: ["abuse"], vcardArray: vcard(["email", {}, "text", "abuse@reg.net"]) }] },
  ],
};
const REGISTRANTE_OCULTO = {
  roles: ["registrant"], remarks: [{ title: "REDACTED FOR PRIVACY" }],
  vcardArray: vcard(["fn", {}, "text", "REDACTED REGISTRANT"], ["org", {}, "text", "REDACTED FOR PRIVACY"],
    ["adr", {}, "text", ["", "", ["DATA REDACTED", "DATA REDACTED"], "REDACTED FOR PRIVACY", "CA", "REDACTED FOR PRIVACY", ""]],
    ["email", {}, "text", "REDACTED FOR PRIVACY"], ["contact-uri", {}, "uri", "https://contato.reg.net/exemplo.com"]),
};
const RDAP_IP = { name: "GOOGLE", country: "US", startAddress: "8.8.8.0", endAddress: "8.8.8.255",
  links: [{ rel: "self", href: "https://rdap.arin.net/registry/ip/8.8.8.8" }],
  entities: [{ roles: ["registrant"], vcardArray: vcard(["fn", {}, "text", "Google LLC"],
    ["adr", { label: "1600 Amphitheatre Parkway\nMountain View\nCA" }, "text", ["", "", "", "", "", "", ""]]),
  entities: [{ roles: ["abuse"], vcardArray: vcard(["fn", {}, "text", "Abuse"], ["email", {}, "text", "network-abuse@google.com"]) }] }] };
const GEO = { status: "success", country: "Brasil", regionName: "São Paulo", city: "São Paulo", lat: -23.55,
  lon: -46.63, isp: "Provedor X", org: "", as: "AS1 Teste" };

const original = globalThis.fetch;
const dns: Record<string, { type: number; data: string }[]> = {};

before(() => {
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = new URL(String(input instanceof Request ? input.url : input));
    if (url.host === "rdap.org" && url.pathname === "/domain/exemplo.com.br") return Response.json(RDAP_DOMINIO);
    if (url.host === "rdap.org" && url.pathname === "/domain/exemplo.com") return Response.json(RDAP_COM);
    // Sufixo público: o Registro.br responde 200, mas sem data de registro.
    if (url.host === "rdap.org" && url.pathname === "/domain/com.br") return Response.json({ ldhName: "com.br", events: [] });
    if (url.host === "rdap.org" && url.pathname === "/ip/8.8.8.8") return Response.json(RDAP_IP);
    if (url.host === "rdap.org") return new Response("não achei", { status: 404 });
    if (url.host === "cloudflare-dns.com") {
      return Response.json({ Answer: dns[`${url.searchParams.get("name")}|${url.searchParams.get("type")}`] ?? [] });
    }
    if (url.host === "ip-api.com") return Response.json(GEO);
    return new Response("", { status: 500 });
  }) as typeof fetch;
});
after(() => {
  globalThis.fetch = original;
});

test("classificação do alvo (igual ao desktop)", () => {
  assert.deepEqual(classificarAlvo("Exemplo.com.br"), { tipo: "dominio", alvo: "exemplo.com.br" });
  assert.deepEqual(classificarAlvo("https://exemplo.com.br/x?y=1"), { tipo: "dominio", alvo: "exemplo.com.br" });
  assert.deepEqual(classificarAlvo("8.8.8.8"), { tipo: "ip", alvo: "8.8.8.8" });
  for (const ruim of ["", "localhost", "192.168.0.1", "127.0.0.1", "10.1.2.3", "nao é dominio", "a..b"]) {
    assert.throws(() => classificarAlvo(ruim), Error, ruim);
  }
});

test("nome reverso para PTR (igual a ipaddress.reverse_pointer)", () => {
  assert.equal(nomeReverso("8.8.8.8"), "8.8.8.8.in-addr.arpa");
  // 2001:4860:4860::8888 -> nibbles invertidos
  const nibbles = ["8", "8", "8", "8", ...Array(17).fill("0"), "6", "8", "4", "0", "6", "8", "4", "1", "0", "0", "2"];
  assert.equal(nomeReverso("2001:4860:4860::8888"), nibbles.join(".") + ".ip6.arpa");
});

test("dadosDoh filtra o tipo pedido", () => {
  const resp = { Answer: [{ type: 1, data: "93.184.216.34" }, { type: 5, data: "cname.x." },
    { type: 16, data: '"v=spf1 -all"' }] };
  assert.deepEqual(dadosDoh(resp, "A"), ["93.184.216.34"]);
  assert.deepEqual(dadosDoh(resp, "TXT"), ["v=spf1 -all"]);
  assert.deepEqual(dadosDoh({}, "MX"), []);
});

test("consulta de domínio: RDAP, DNS, PTR e geolocalização", async () => {
  dns["exemplo.com.br|A"] = [{ type: 1, data: "8.8.8.8" }];
  dns["exemplo.com.br|MX"] = [{ type: 15, data: "10 mx.exemplo.com.br." }];
  dns["8.8.8.8.in-addr.arpa|PTR"] = [{ type: 12, data: "dns.google." }];
  const rel = await consultarWhois("exemplo.com.br");
  assert.equal(rel.tipo, "dominio");
  assert.equal(rel.dominio?.registrador, "Registro Exemplo Ltda");
  assert.equal(rel.dominio?.expira, "2030-03-01T00:00:00Z");
  assert.deepEqual(rel.dns.MX, ["10 mx.exemplo.com.br."]);
  assert.equal(rel.enderecos.length, 1);
  assert.deepEqual([rel.enderecos[0].ip, rel.enderecos[0].ptr], ["8.8.8.8", "dns.google"]);
  assert.equal(rel.enderecos[0].geo?.city, "São Paulo");
  assert.deepEqual(rel.avisos, []);
  // Titular do .br vem do próprio registro, com CNPJ e responsável (igual ao desktop).
  const t = rel.titular!;
  assert.deepEqual([t.nome, t.documento, t.responsavel, t.pais, t.fonte, t.oculto],
    ["Empresa Exemplo Ltda", "CNPJ 12.345.678/0001-99", "Fulana de Tal", "BR", "rdap.registro.br", false]);
  assert.deepEqual(rel.contatos.map((c) => c.papel), ["Administrativo", "Técnico"]);
  assert.equal(rel.contatos[0].email, "fulana@exemplo.com.br");
  for (const k of Object.keys(dns)) delete dns[k];
});

test("gTLD: titular vem do RDAP do registrador", async () => {
  const pedidos: string[] = [];
  trocarBuscaRegistrador(async (url) => {
    pedidos.push(url);
    return { dados: RDAP_REGISTRADOR, erro: "" };
  });
  try {
    const rel = await consultarWhois("exemplo.com");
    const t = rel.titular!;
    assert.deepEqual([t.nome, t.organizacao, t.email, t.telefone],
      ["Domain Administrator", "Exemplo Company", "hostmaster@exemplo.com", "+1.2125551234"]);
    assert.equal(t.endereco, "620 8th Avenue, New York, NY, 10018");
    assert.equal(t.contato, "https://rdap.registrador.net/contato/exemplo.com");
    assert.equal(t.fonte, "rdap.registrador.net");
    assert.deepEqual(rel.contatos, [{ papel: "Técnico", nome: "Hostmaster", email: "hostmaster@exemplo.com", telefone: "" }],
      "abuso do registrador fica de fora");
    assert.deepEqual(pedidos, [LINK_REGISTRADOR]);
    trocarBuscaRegistrador(async () => ({ dados: null, erro: "HTTP 503" }));
    const falha = await consultarWhois("exemplo.com");
    assert.equal(falha.titular, null);
    assert.ok(falha.avisos.some((a) => a.includes("rdap.registrador.net") && a.includes("HTTP 503")), falha.avisos.join());
  } finally {
    trocarBuscaRegistrador(null);
  }
});

test("titular oculto por privacidade, link perigoso e vCard quebrado", () => {
  const t = resumoTitular(REGISTRANTE_OCULTO, "rdap.reg.net");
  assert.equal(t.oculto, true);
  assert.deepEqual([t.nome, t.organizacao, t.email, t.endereco], ["", "", "", "CA"]);
  assert.equal(t.contato, "https://contato.reg.net/exemplo.com");
  const ruim = resumoTitular({ publicIds: [{ type: "IANA Registrar ID", identifier: "292" }],
    vcardArray: vcard(["fn", {}, "text", "Dono"], ["contact-uri", {}, "uri", "javascript:alert(1)"], ["tel"], "lixo",
      ["email", "x", "text", "dono@x.com"]) }, "x");
  assert.deepEqual([ruim.nome, ruim.contato, ruim.documento, ruim.email], ["Dono", "", "", "dono@x.com"]);
  assert.equal(resumoTitular({ vcardArray: "quebrado" }, "x").nome, "");
  const repetidos = resumoContatos({ entities: [...RDAP_REGISTRADOR.entities, ...RDAP_REGISTRADOR.entities] });
  assert.deepEqual(repetidos.map((c) => c.papel), ["Técnico"]);
});

test("link do registrador só se for https com nome de domínio público", async () => {
  for (const boa of ["https://rdap.markmonitor.com/rdap/domain/X.COM", "https://rdap.godaddy.com:443/v1/domain/x"]) {
    assert.ok(urlRdapSegura(boa), boa);
  }
  for (const ruim of ["http://rdap.x.com/domain/a", "https://10.0.0.1/domain/a", "https://[::1]/domain/a",
    "https://localhost/domain/a", "https://rdap.empresa.internal/domain/a", "https://user:senha@rdap.x.com/domain/a",
    "https://rdap.x.com:8443/domain/a", "file:///c:/windows", "javascript:alert(1)", "", "https://0x7f.1/",
    "https://169.254.169.254/latest/meta-data/"]) {
    assert.ok(!urlRdapSegura(ruim), ruim);
    assert.equal((await jsonSeguro(ruim, 1000)).erro, "endereço recusado", ruim);
  }
  assert.equal(linkRegistrador(RDAP_COM), LINK_REGISTRADOR);
  assert.equal(linkRegistrador({ links: [{ rel: "related", type: "application/rdap+json", href: "https://169.254.169.254/" }] }), "");
});

/** Troca o fetch só dentro de `f` (o do before() volta depois). */
async function comFetch(falso: (url: URL) => Response | Promise<Response>, f: () => Promise<void>) {
  const anterior = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) =>
    falso(new URL(String(input instanceof Request ? input.url : input)))) as typeof fetch;
  limparBootstrap();
  try {
    await f();
  } finally {
    globalThis.fetch = anterior;
    limparBootstrap();
  }
}

test("subdomínio sobe até o domínio registrado; sufixo público não conta", async () => {
  assert.deepEqual(niveisDominio("exemplo.com"), ["exemplo.com"]);
  assert.deepEqual(niveisDominio("www.exemplo.com.br"), ["www.exemplo.com.br", "exemplo.com.br", "com.br"]);
  assert.equal(niveisDominio("a.b.c.d.e.exemplo.com").length, MAX_NIVEIS);
  limparBootstrap();
  trocarBuscaRegistrador(async () => ({ dados: RDAP_REGISTRADOR, erro: "" }));
  try {
    dns["www.exemplo.com|A"] = [{ type: 1, data: "8.8.8.8" }];
    const rel = await consultarWhois("https://www.exemplo.com/loja");
    assert.equal(rel.alvo, "www.exemplo.com");
    assert.equal(rel.dominio?.registrado, "exemplo.com");
    assert.equal(rel.dominio?.expira, "2027-04-04T20:03:42Z");
    assert.equal(rel.titular?.organizacao, "Exemplo Company");
    assert.equal(rel.enderecos[0].ip, "8.8.8.8", "DNS continua no nome digitado");
    assert.ok(!rel.avisos.some((a) => a.startsWith("WHOIS")), rel.avisos.join());
    delete dns["www.exemplo.com|A"];
  } finally {
    trocarBuscaRegistrador(null);
  }
  const sem = await consultarWhois("nao-existe.com.br");
  assert.equal(sem.dominio, null, "com.br é sufixo público, não o registro do domínio");
  assert.ok(sem.avisos.some((a) => a.includes("não encontrado no registro (RDAP 404)")), sem.avisos.join());
});

test("tabela da IANA vai direto ao registro e fica guardada", async () => {
  const bootstrap = { services: [[["com", "net"], ["http://inseguro.example/", "https://rdap.verisign.com/com/v1/"]],
    [["br"], ["https://rdap.registro.br/"]], "lixo", [["x"], []]] };
  assert.deepEqual(mapaBootstrap(bootstrap), { com: "https://rdap.verisign.com/com/v1/",
    net: "https://rdap.verisign.com/com/v1/", br: "https://rdap.registro.br/" });
  const pedidos: string[] = [];
  await comFetch((url) => {
    pedidos.push(url.toString());
    if (url.host === "data.iana.org") return Response.json(bootstrap);
    if (url.toString() === "https://rdap.verisign.com/com/v1/domain/exemplo.com") return Response.json(RDAP_COM);
    return new Response("", { status: 404 });
  }, async () => {
    const r = await buscarRdapDominio("www.exemplo.com");
    await buscarRdapDominio("www.exemplo.com");
    assert.equal(r.registrado, "exemplo.com");
    assert.equal(r.dados?.ldhName, "EXEMPLO.COM");
  });
  assert.ok(!pedidos.some((p) => p.includes("rdap.org")), "não passa pelo rdap.org");
  assert.equal(pedidos.filter((p) => p.includes("data.iana.org")).length, 1, "tabela fica guardada");
  assert.ok(pedidos.includes("https://rdap.verisign.com/com/v1/domain/www.exemplo.com"));
});

test("nova tentativa em falha passageira; 429 não sobe de nível", async () => {
  ajustes.pausaNovaTentativa = 0;
  try {
    let chamadas: string[] = [];
    await comFetch((url) => {
      if (url.host !== "rdap.org") return new Response("", { status: 404 });
      chamadas.push(url.pathname);
      return chamadas.length === 1 ? new Response("", { status: 503 }) : Response.json(RDAP_DOMINIO);
    }, async () => {
      const r = await buscarRdapDominio("www.exemplo.com.br");
      assert.equal(r.registrado, "exemplo.com.br", "Registro.br responde pelo www: vale o ldhName");
    });
    assert.deepEqual(chamadas, ["/domain/www.exemplo.com.br", "/domain/www.exemplo.com.br"]);
    chamadas = [];
    await comFetch((url) => {
      if (url.host === "rdap.org") chamadas.push(url.pathname);
      return new Response("", { status: url.host === "rdap.org" ? 429 : 404 });
    }, async () => {
      const r = await buscarRdapDominio("www.exemplo.com.br");
      assert.equal(r.erro, "HTTP 429");
    });
    assert.deepEqual(chamadas, ["/domain/www.exemplo.com.br", "/domain/www.exemplo.com.br"]);
  } finally {
    ajustes.pausaNovaTentativa = 800;
  }
});

test("serviço de privacidade no lugar do dono e país pelo cc", () => {
  const t = resumoTitular({ roles: ["registrant"], vcardArray: vcard(["fn", {}, "text", "Registration Private"],
    ["org", { type: "work" }, "text", "Domains By Proxy, LLC"],
    ["adr", { cc: "US" }, "text", ["", "", "100 S. Mill Ave", "Tempe", "Arizona", "85281", ""]],
    ["contact-uri", {}, "uri", "https://www.godaddy.com/whois/results.aspx?x=1"]) }, "rdap.godaddy.com");
  assert.equal(t.oculto, true);
  assert.deepEqual([t.organizacao, t.pais], ["Domains By Proxy, LLC", "US"]);
  assert.equal(resumoTitular(RDAP_REGISTRADOR.entities[0], "x").oculto, false);
  assert.equal(textoOculto(true, true), "Dados do titular ocultos por privacidade (LGPD/GDPR). O que aparece acima " +
    "pode ser do serviço de privacidade, não do dono. Para falar com o dono, use o formulário de contato.");
});

test("consulta de IP e domínio sem registro", async () => {
  const ip = await consultarWhois("8.8.8.8");
  assert.equal(ip.ip?.organizacao, "Google LLC");
  assert.equal(ip.ip?.faixa, "8.8.8.0 – 8.8.8.255");
  assert.equal(ip.enderecos[0].geo?.lat, -23.55);
  assert.equal(ip.titular?.endereco, "1600 Amphitheatre Parkway, Mountain View, CA");
  assert.equal(ip.titular?.fonte, "rdap.arin.net");
  assert.equal(ip.contatos[0].email, "network-abuse@google.com");
  const sem = await consultarWhois("nao-existe.com.br");
  assert.equal(sem.dominio, null);
  assert.ok(sem.avisos.some((a) => a.includes("RDAP")));
  assert.ok(sem.avisos.some((a) => a.includes("Nenhum endereço")));
});
