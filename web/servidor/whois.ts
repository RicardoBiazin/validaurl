/*
 * WHOIS (RDAP), DNS e geolocalização de um domínio ou IP, no servidor.
 * Mesma lógica de validaurl/whois.py. Só fala com três serviços públicos e
 * fixos: rdap.org (RDAP), Cloudflare DNS-over-HTTPS e ip-api.com (geolocalização).
 * O endereço consultado é validado antes de virar URL; nada vem do usuário
 * como URL completa.
 *
 * Titular (dono): o registro de .br e de muitos ccTLDs já traz o titular. Nos
 * gTLDs (.com, .net, .org...) o registro só aponta o registrador; o titular fica
 * no RDAP do próprio registrador, no link "related" da resposta. Esse link vem
 * da rede: só é seguido se for https, porta 443, com nome de domínio (nunca IP),
 * com o IP conferido na conexão (lookupSeguro), sem redirect e com corpo limitado.
 */

import https from "node:https";
import { isIP } from "node:net";
import { descreverErro, ipBloqueado, lookupSeguro } from "./rede.ts";

export const RE_DOMINIO = /^(?=.{4,253}$)(?!-)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$/;
export const URL_RDAP_DOMINIO = "https://rdap.org/domain/";
const URL_RDAP_IP = "https://rdap.org/ip/";
const URL_DOH = "https://cloudflare-dns.com/dns-query";
const URL_GEO = "http://ip-api.com/json/";
const TIPOS_DNS = ["A", "AAAA", "MX", "NS", "TXT"] as const;
const CODIGO_TIPO: Record<string, number> = { A: 1, NS: 2, MX: 15, TXT: 16, AAAA: 28, PTR: 12 };
const MAX_ENDERECOS = 8;
const TEMPO_RDAP = 4000;
const TEMPO_DNS = 3000;
const TEMPO_GEO = 3000;
const TEMPO_REGISTRADOR = 3000;
const USER_AGENT = "ValidaURL-web";
const ACEITA_RDAP = "application/rdap+json, application/json";
// Valor ocultado por privacidade (LGPD/GDPR): "REDACTED FOR PRIVACY", "DATA REDACTED",
// "WITHHELD FOR PRIVACY LLC", "redacted@nominet.uk"... O e-mail de encaminhamento
// (xyz@withheldforprivacy.com) não casa e continua visível: ele chega ao titular.
const RE_OCULTO = /\b(?:redacted|withheld|not disclosed|non-public|data protected)\b/i;
const RE_HOST_INTERNO = /\.(?:local|localhost|internal|intranet|lan|home|corp|arpa)$/;
const PAPEIS_CONTATO: Record<string, string> = {
  administrative: "administrativo", technical: "técnico", billing: "cobrança", abuse: "abuso",
};
const MAX_CONTATOS = 6;
const MAX_CORPO_RDAP = 1024 * 1024;

export interface Titular {
  nome: string;
  organizacao: string;
  documento: string;
  responsavel: string;
  email: string;
  telefone: string;
  endereco: string;
  pais: string;
  contato: string;
  oculto: boolean;
  fonte: string;
}

export interface Contato {
  papel: string;
  nome: string;
  email: string;
  telefone: string;
}

export interface Geo {
  country: string | null;
  regionName: string | null;
  city: string | null;
  lat: number | null;
  lon: number | null;
  isp: string | null;
  org: string | null;
  as: string | null;
}

export interface Endereco {
  ip: string;
  ptr: string;
  geo: Geo | null;
}

export interface Relatorio {
  tipo: "dominio" | "ip";
  alvo: string;
  dominio: {
    dominio: string;
    registrador: string;
    criado: string | null;
    expira: string | null;
    atualizado: string | null;
    status: string[];
    nameservers: string[];
  } | null;
  ip: { nome: string; pais: string; faixa: string; organizacao: string } | null;
  dns: Record<string, string[]>;
  enderecos: Endereco[];
  avisos: string[];
  titular: Titular | null;
  contatos: Contato[];
}

/** ('dominio', 'exemplo.com.br') ou ('ip', '8.8.8.8'). Lança Error se não for nada disso. */
export function classificarAlvo(texto: string): { tipo: "dominio" | "ip"; alvo: string } {
  const bruto = texto.trim();
  const t = bruto.toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/\.+$/, "");
  if (!t) throw new Error("Informe um domínio (ex.: exemplo.com.br) ou um IP.");
  if (isIP(t)) {
    if (ipBloqueado(t)) throw new Error("IP interno ou reservado: não tem registro público para consultar.");
    return { tipo: "ip", alvo: t };
  }
  if (RE_DOMINIO.test(t)) return { tipo: "dominio", alvo: t };
  throw new Error(`Não reconheço "${bruto}" como domínio nem como IP.`);
}

/** Nome para consulta PTR (equivale a ipaddress.reverse_pointer no Python). */
export function nomeReverso(ip: string): string {
  if (isIP(ip) === 4) return ip.split(".").reverse().join(".") + ".in-addr.arpa";
  return expandirIPv6(ip).split("").reverse().join(".") + ".ip6.arpa";
}

function expandirIPv6(ip: string): string {
  let partes: string[];
  if (ip.includes("::")) {
    const [a, b] = ip.split("::");
    const ea = a ? a.split(":") : [];
    const eb = b ? b.split(":") : [];
    partes = [...ea, ...Array(8 - ea.length - eb.length).fill("0"), ...eb];
  } else {
    partes = ip.split(":");
  }
  return partes.map((p) => p.padStart(4, "0")).join("");
}

/** Respostas de um tipo, do JSON do DNS-over-HTTPS. */
export function dadosDoh(resposta: { Answer?: { type: number; data: string }[] }, tipo: string): string[] {
  const codigo = CODIGO_TIPO[tipo];
  const saida: string[] = [];
  for (const item of resposta.Answer ?? []) {
    if (item.type !== codigo) continue;
    let dado = String(item.data ?? "").trim();
    if (tipo === "TXT") dado = dado.replace(/" "/g, "").replace(/^"|"$/g, "");
    if (dado) saida.push(dado);
  }
  return saida;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

function entidade(j: Json, papel: string): string {
  for (const e of j.entities ?? []) {
    if (!(e.roles ?? []).includes(papel)) continue;
    for (const campo of e.vcardArray?.[1] ?? []) {
      if (campo?.[0] === "fn" && campo.length > 3) return String(campo[3]);
    }
    if (e.handle) return String(e.handle);
  }
  return "";
}

export function resumoRdapDominio(j: Json): Relatorio["dominio"] {
  const eventos: Record<string, string> = {};
  for (const e of j.events ?? []) eventos[e.eventAction] = e.eventDate;
  return {
    dominio: j.ldhName ?? "",
    registrador: entidade(j, "registrar"),
    criado: eventos["registration"] ?? null,
    expira: eventos["expiration"] ?? null,
    atualizado: eventos["last changed"] ?? null,
    status: [...(j.status ?? [])],
    nameservers: (j.nameservers ?? []).filter((n: Json) => n.ldhName).map((n: Json) => String(n.ldhName).toLowerCase()),
  };
}

export function resumoRdapIp(j: Json): Relatorio["ip"] {
  const inicio = j.startAddress ?? "";
  const fim = j.endAddress ?? "";
  return {
    nome: j.name ?? "",
    pais: j.country ?? "",
    faixa: inicio && fim ? `${inicio} – ${fim}` : "",
    organizacao: entidade(j, "registrant"),
  };
}

export function resumoGeo(j: Json): Geo | null {
  if (j?.status !== "success") return null;
  return {
    country: j.country ?? null,
    regionName: j.regionName ?? null,
    city: j.city ?? null,
    lat: j.lat ?? null,
    lon: j.lon ?? null,
    isp: j.isp ?? null,
    org: j.org ?? null,
    as: j.as ?? null,
  };
}

// ------------------------------------------------------------------ titular e contatos

/** [parâmetros, valor] de cada campo `nome` do vCard (jCard) da entidade. */
function campos(e: Json, nome: string): [Record<string, unknown>, unknown][] {
  const vc = e?.vcardArray;
  const itens: unknown[] = Array.isArray(vc) && Array.isArray(vc[1]) ? vc[1] : [];
  const saida: [Record<string, unknown>, unknown][] = [];
  for (const c of itens) {
    if (!Array.isArray(c) || c.length <= 3 || c[0] !== nome) continue;
    const params = c[1] && typeof c[1] === "object" && !Array.isArray(c[1]) ? c[1] as Record<string, unknown> : {};
    saida.push([params, c[3]]);
  }
  return saida;
}

/** Texto do valor, ou "" se vazio ou ocultado por privacidade. */
function visivel(valor: unknown): string {
  if (Array.isArray(valor)) return valor.map(visivel).filter(Boolean).join(", ");
  if (valor === null || valor === undefined || typeof valor === "object") return "";
  const t = String(valor).trim();
  return RE_OCULTO.test(t) ? "" : t;
}

function primeiro(e: Json, nome: string): string {
  for (const [, valor] of campos(e, nome)) {
    const t = visivel(valor);
    if (t) return t;
  }
  return "";
}

function telefone(e: Json): string {
  return primeiro(e, "tel").replace(/^tel:/i, "");
}

/** [endereço, país]. O adr tem 7 partes; a rua pode ser lista. Sem partes, usa o "label". */
function endereco(e: Json): [string, string] {
  for (const [params, valor] of campos(e, "adr")) {
    const partes: unknown[] = Array.isArray(valor) ? valor : [];
    const pais = partes.length > 6 ? visivel(partes[6]) : "";
    let end = partes.slice(0, 6).map(visivel).filter(Boolean).join(", ");
    if (!end) end = String(params.label ?? "").split(/\r?\n/).map(visivel).filter(Boolean).join(", ");
    if (end || pais) return [end, pais];
  }
  return ["", ""];
}

/** CPF/CNPJ (Registro.br) ou outro identificador público; o ID IANA é do registrador, fica de fora. */
function documento(e: Json): string {
  for (const pid of Array.isArray(e?.publicIds) ? e.publicIds : []) {
    if (!pid || typeof pid !== "object") continue;
    const tipo = String(pid.type ?? "").trim();
    const ident = visivel(pid.identifier);
    if (ident && !tipo.toLowerCase().includes("iana")) return `${tipo.toUpperCase()} ${ident}`.trim();
  }
  return "";
}

/** Formulário de contato com o titular (contact-uri), só se for http(s). */
function contatoUrl(e: Json): string {
  for (const [, valor] of campos(e, "contact-uri")) {
    const t = String(valor ?? "").trim();
    if (/^https?:\/\/\S+$/i.test(t) && !RE_OCULTO.test(t)) return t;
  }
  return "";
}

/** Algum dado da entidade foi ocultado por privacidade? */
function oculto(e: Json): boolean {
  for (const r of Array.isArray(e?.remarks) ? e.remarks : []) {
    if (r && typeof r === "object" && RE_OCULTO.test(String(r.title ?? ""))) return true;
  }
  return ["fn", "org", "adr", "tel", "email"].some((n) => campos(e, n).some(([, v]) => RE_OCULTO.test(JSON.stringify(v))));
}

/** Dados públicos do titular (entidade "registrant") do RDAP. */
export function resumoTitular(e: Json, fonte: string): Titular {
  const [end, pais] = endereco(e);
  return {
    nome: primeiro(e, "fn"),
    organizacao: primeiro(e, "org"),
    documento: documento(e),
    responsavel: visivel(e?.legalRepresentative),
    email: primeiro(e, "email"),
    telefone: telefone(e),
    endereco: end,
    pais,
    contato: contatoUrl(e),
    oculto: oculto(e),
    fonte,
  };
}

export function temDados(t: Titular | null): boolean {
  return !!t && !!(t.nome || t.organizacao || t.documento || t.email || t.telefone);
}

function registrante(j: Json): Json | null {
  const busca = (entidades: unknown): Json | null => {
    for (const e of Array.isArray(entidades) ? entidades : []) {
      if (!e || typeof e !== "object") continue;
      if ((Array.isArray(e.roles) ? e.roles : []).includes("registrant")) return e;
      const achou = busca(e.entities);
      if (achou) return achou;
    }
    return null;
  };
  return busca(j?.entities);
}

/** Contatos administrativo, técnico, de cobrança e de abuso. Os do registrador ficam de fora. */
export function resumoContatos(j: Json): Contato[] {
  const saida: Contato[] = [];
  const vistos = new Set<string>();
  const visitar = (entidades: unknown) => {
    for (const e of Array.isArray(entidades) ? entidades : []) {
      if (!e || typeof e !== "object") continue;
      const papeis: string[] = Array.isArray(e.roles) ? e.roles : [];
      if (papeis.includes("registrar")) continue;
      const nomes = papeis.filter((p) => p in PAPEIS_CONTATO).map((p) => PAPEIS_CONTATO[p]);
      if (nomes.length) {
        const papel = nomes.join(" e ");
        const c: Contato = { papel: papel.charAt(0).toUpperCase() + papel.slice(1),
          nome: primeiro(e, "fn") || primeiro(e, "org"), email: primeiro(e, "email"), telefone: telefone(e) };
        const chave = JSON.stringify(c);
        if ((c.nome || c.email || c.telefone) && !vistos.has(chave)) {
          vistos.add(chave);
          saida.push(c);
        }
      }
      visitar(e.entities);
    }
  };
  visitar(j?.entities);
  return saida.slice(0, MAX_CONTATOS);
}

/** Servidor RDAP que respondeu (link "self"); rdap.org se não disser. */
function fonte(j: Json): string {
  for (const l of Array.isArray(j?.links) ? j.links : []) {
    if (l?.rel !== "self") continue;
    try {
      const host = new URL(String(l.href ?? "")).hostname;
      if (host) return host;
    } catch {
      // link quebrado: tenta o próximo
    }
  }
  return "rdap.org";
}

/** Link vindo da rede pode ser buscado? https, porta 443, sem usuário, nome de domínio público. */
export function urlRdapSegura(url: string): boolean {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  return u.protocol === "https:" && !u.username && !u.password && u.port === "" &&
    RE_DOMINIO.test(host) && !RE_HOST_INTERNO.test(host);
}

/** Link "related" para o RDAP do registrador (gTLDs), se for seguro seguir. */
export function linkRegistrador(j: Json): string {
  for (const l of Array.isArray(j?.links) ? j.links : []) {
    if (!l || typeof l !== "object" || l.rel !== "related") continue;
    const href = String(l.href ?? "");
    if ((String(l.type ?? "").toLowerCase().includes("rdap") || href.includes("/domain/")) && urlRdapSegura(href)) {
      return href;
    }
  }
  return "";
}

type Busca = { dados: Json | null; erro: string };

/** GET de JSON num link vindo da rede: IP conferido na conexão, sem redirect, corpo limitado. */
export function jsonSeguro(url: string, tempoMs: number): Promise<Busca> {
  if (!urlRdapSegura(url)) return Promise.resolve({ dados: null, erro: "endereço recusado" });
  return new Promise((resolve) => {
    const req = https.request(url, {
      method: "GET",
      headers: { "User-Agent": USER_AGENT, Accept: ACEITA_RDAP },
      lookup: lookupSeguro as never,
      timeout: tempoMs,
      signal: AbortSignal.timeout(tempoMs),
    }, (res) => {
      if (res.statusCode !== 200) {
        res.destroy();
        return resolve({ dados: null, erro: `HTTP ${res.statusCode}` });
      }
      const pedacos: Buffer[] = [];
      let total = 0;
      res.on("data", (b: Buffer) => {
        total += b.length;
        if (total > MAX_CORPO_RDAP) {
          res.destroy();
          return resolve({ dados: null, erro: "resposta grande demais" });
        }
        pedacos.push(b);
      });
      res.on("end", () => {
        try {
          const j = JSON.parse(Buffer.concat(pedacos).toString("utf8"));
          resolve(j && typeof j === "object" && !Array.isArray(j) ? { dados: j, erro: "" }
            : { dados: null, erro: "resposta inválida" });
        } catch {
          resolve({ dados: null, erro: "resposta inválida" });
        }
      });
      res.on("error", () => resolve({ dados: null, erro: "falha de conexão" }));
    });
    req.on("timeout", () => req.destroy(new Error("Tempo esgotado")));
    req.on("error", (e) => resolve({
      dados: null,
      erro: (e as Error).name === "TimeoutError" || (e as Error).name === "AbortError" ? "Tempo esgotado" : descreverErro(e),
    }));
    req.end();
  });
}

const buscaPadrao = (url: string) => jsonSeguro(url, TEMPO_REGISTRADOR);
let buscaRegistrador: (url: string) => Promise<Busca> = buscaPadrao;

/** SÓ para os testes: troca a busca no registrador (que usa https.request, não fetch). null volta ao normal. */
export function trocarBuscaRegistrador(f: ((url: string) => Promise<Busca>) | null): void {
  buscaRegistrador = f ?? buscaPadrao;
}

function juntarContatos(...listas: Contato[][]): Contato[] {
  const saida: Contato[] = [];
  const vistos = new Set<string>();
  for (const c of listas.flat()) {
    const chave = JSON.stringify(c);
    if (!vistos.has(chave)) {
      vistos.add(chave);
      saida.push(c);
    }
  }
  return saida.slice(0, MAX_CONTATOS);
}

/** Titular pelo registro; se ele não traz (gTLD), pelo RDAP do registrador. */
async function titularDoDominio(j: Json): Promise<{ titular: Titular | null; contatos: Contato[]; avisos: string[] }> {
  const ent = registrante(j);
  let titular = ent ? resumoTitular(ent, fonte(j)) : null;
  let contatos = resumoContatos(j);
  const avisos: string[] = [];
  const link = temDados(titular) ? "" : linkRegistrador(j);
  let falhou = false;
  if (link) {
    const host = new URL(link).hostname;
    const { dados, erro } = await buscaRegistrador(link);
    if (!dados) {
      avisos.push(`Titular indisponível no registrador (${host}): ${erro}`);
      falhou = true;
    } else {
      const ent2 = registrante(dados);
      const t2 = ent2 ? resumoTitular(ent2, host) : null;
      if (t2 && (temDados(t2) || titular === null || t2.contato)) titular = t2;
      contatos = juntarContatos(contatos, resumoContatos(dados));
    }
  }
  if (titular === null && !falhou) avisos.push("O registro do domínio não informa o titular.");
  return { titular, contatos, avisos };
}

export async function buscarJson(url: string, headers: Record<string, string>, tempoMs: number):
  Promise<{ dados: Json | null; erro: string }> {
  try {
    const r = await fetch(url, {
      headers: { "User-Agent": USER_AGENT, ...headers },
      redirect: "follow",
      signal: AbortSignal.timeout(tempoMs),
    });
    if (!r.ok) return { dados: null, erro: `HTTP ${r.status}` };
    return { dados: await r.json(), erro: "" };
  } catch (e) {
    return { dados: null, erro: (e as Error).name === "TimeoutError" ? "Tempo esgotado" : "falha de conexão" };
  }
}

async function dns(nome: string, tipo: string): Promise<string[]> {
  const url = new URL(URL_DOH);
  url.searchParams.set("name", nome);
  url.searchParams.set("type", tipo);
  const { dados } = await buscarJson(url.toString(), { Accept: "application/dns-json" }, TEMPO_DNS);
  return dados ? dadosDoh(dados, tipo) : [];
}

async function ptr(ip: string): Promise<string> {
  const respostas = await dns(nomeReverso(ip), "PTR");
  return respostas[0]?.replace(/\.$/, "") ?? "";
}

async function geo(ip: string): Promise<Geo | null> {
  // ip já foi validado por isIP: só hex, ':' e '.', nada que precise de encode.
  const { dados } = await buscarJson(`${URL_GEO}${ip}?fields=status,message,country,regionName,city,lat,lon,isp,org,as`,
    {}, TEMPO_GEO);
  return dados ? resumoGeo(dados) : null;
}

/** Consulta completa. Lança Error se o alvo for inválido. */
export async function consultarWhois(texto: string): Promise<Relatorio> {
  const { tipo, alvo } = classificarAlvo(texto);
  const rel: Relatorio = { tipo, alvo, dominio: null, ip: null, dns: {}, enderecos: [], avisos: [], titular: null,
    contatos: [] };
  let ips: string[];
  if (tipo === "dominio") {
    // RDAP do registro e, se preciso, do registrador, em paralelo com o DNS.
    const registro = (async () => {
      const r = await buscarJson(URL_RDAP_DOMINIO + alvo, { Accept: ACEITA_RDAP }, TEMPO_RDAP);
      return { r, dono: r.dados ? await titularDoDominio(r.dados) : null };
    })();
    const [{ r: rdap, dono }, ...respostas] = await Promise.all([registro, ...TIPOS_DNS.map((t) => dns(alvo, t))]);
    if (rdap.dados) rel.dominio = resumoRdapDominio(rdap.dados);
    else rel.avisos.push(`WHOIS (RDAP) indisponível: ${rdap.erro}`);
    if (dono) {
      rel.titular = dono.titular;
      rel.contatos = dono.contatos;
      rel.avisos.push(...dono.avisos);
    }
    TIPOS_DNS.forEach((t, i) => (rel.dns[t] = respostas[i]));
    ips = [...rel.dns.A, ...rel.dns.AAAA];
    if (!ips.length) rel.avisos.push("Nenhum endereço (A/AAAA) encontrado para o domínio.");
  } else {
    const rdap = await buscarJson(URL_RDAP_IP + alvo, { Accept: ACEITA_RDAP }, TEMPO_RDAP);
    if (rdap.dados) {
      rel.ip = resumoRdapIp(rdap.dados);
      const ent = registrante(rdap.dados);
      rel.titular = ent ? resumoTitular(ent, fonte(rdap.dados)) : null;
      rel.contatos = resumoContatos(rdap.dados);
    } else {
      rel.avisos.push(`RDAP do IP indisponível: ${rdap.erro}`);
    }
    ips = [alvo];
  }
  rel.enderecos = await Promise.all(ips.slice(0, MAX_ENDERECOS).map(async (ip) => {
    const [p, g] = await Promise.all([ptr(ip), geo(ip)]);
    return { ip, ptr: p, geo: g };
  }));
  return rel;
}
