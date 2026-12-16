/*
 * Consulta de vencimento de um domínio (RDAP), no servidor.
 * Mesma lógica de validaurl/dominios.py: só o RDAP, o mesmo da aba WHOIS
 * (tabela da IANA direto ao registro; subdomínio sobe até o domínio registrado).
 */

import type { DominioVerificado } from "../src/comum/dominios.ts";
import { buscarRdapDominio, classificarAlvo, resumoRdapDominio, textoErroRdap } from "./whois.ts";

const PRAZO_RDAP = 8000;

export async function verificarDominio(texto: string, agora: Date = new Date()): Promise<DominioVerificado> {
  const { tipo, alvo } = classificarAlvo(texto);
  if (tipo !== "dominio") throw new Error("Informe um domínio (ex.: exemplo.com.br), não um IP.");
  const verificado = agora.toISOString();
  // www.exemplo.com sobe até exemplo.com, que é o que vence; a lista continua com o nome digitado.
  const { dados, erro } = await buscarRdapDominio(alvo, Date.now() + PRAZO_RDAP);
  if (!dados) {
    return { dominio: alvo, expira: null, registrador: "", status: [], erro: textoErroRdap(erro), verificado };
  }
  const r = resumoRdapDominio(dados)!;
  return { dominio: alvo, expira: r.expira, registrador: r.registrador, status: r.status, erro: "", verificado };
}
