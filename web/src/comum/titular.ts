/*
 * Textos do titular (dono) no relatório WHOIS. Mesmo texto de validaurl/whois.py.
 * Fica em comum/ porque o navegador não pode importar servidor/whois.ts (usa node:https).
 */

/** Aviso de privacidade do titular. */
export function textoOculto(comDados: boolean, comContato: boolean): string {
  let texto = "Dados do titular ocultos por privacidade (LGPD/GDPR).";
  if (comDados) texto += " O que aparece acima pode ser do serviço de privacidade, não do dono.";
  if (comContato) texto += " Para falar com o dono, use o formulário de contato.";
  return texto;
}
