"""WHOIS (RDAP), DNS e geolocalização: tudo offline, com transporte falso do httpx."""

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from validaurl import whois  # noqa: E402
from validaurl.whois import (  # noqa: E402
    classificar_alvo, consultar, dados_doh, link_registrador, resumo_contatos, resumo_rdap_dominio, resumo_titular,
    url_rdap_segura,
)


def _vcard(*campos):
    return ["vcard", [["version", {}, "text", "4.0"], *campos]]


# Registro.br: o titular vem no próprio registro, com CPF/CNPJ e contatos aninhados.
RDAP_DOMINIO = {
    "ldhName": "EXEMPLO.COM.BR",
    "status": ["client transfer prohibited"],
    "events": [
        {"eventAction": "registration", "eventDate": "2001-03-01T00:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2030-03-01T00:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2026-01-10T00:00:00Z"},
    ],
    "nameservers": [{"ldhName": "NS1.EXEMPLO.NET"}, {"ldhName": "ns2.exemplo.net"}],
    "links": [{"rel": "self", "href": "https://rdap.registro.br/domain/exemplo.com.br"}],
    "entities": [
        {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Registro Exemplo Ltda"]]]},
        {"roles": ["registrant"], "handle": "12345678000199", "legalRepresentative": "Fulana de Tal",
         "publicIds": [{"type": "cnpj", "identifier": "12.345.678/0001-99"}],
         "vcardArray": _vcard(["fn", {}, "text", "Empresa Exemplo Ltda"],
                              ["adr", {}, "text", ["", "", "", "", "", "", "BR"]]),
         "entities": [{"roles": ["administrative"], "handle": "FUL12",
                       "vcardArray": _vcard(["fn", {}, "text", "Fulana de Tal"],
                                            ["email", {}, "text", "fulana@exemplo.com.br"])}]},
        {"roles": ["technical"], "vcardArray": _vcard(["fn", {}, "text", "Suporte"],
                                                      ["email", {}, "text", "ti@exemplo.com.br"])},
    ],
}
# .com: o registro (Verisign) só tem o registrador e o link "related" para o RDAP dele.
RDAP_COM = {
    "ldhName": "EXEMPLO.COM",
    "events": [{"eventAction": "registration", "eventDate": "2023-04-04T20:03:42Z"},
               {"eventAction": "expiration", "eventDate": "2027-04-04T20:03:42Z"}],
    "links": [{"rel": "self", "href": "https://rdap.verisign.com/com/v1/domain/EXEMPLO.COM"},
              {"rel": "related", "type": "application/rdap+json",
               "href": "https://rdap.registrador.net/rdap/domain/EXEMPLO.COM"}],
    "entities": [{"roles": ["registrar"], "vcardArray": _vcard(["fn", {}, "text", "Registrador Inc."]),
                  "entities": [{"roles": ["abuse"], "vcardArray": _vcard(["email", {}, "text", "abuse@reg.net"])}]}],
}
RDAP_REGISTRADOR = {
    "entities": [
        {"roles": ["registrant"],
         "vcardArray": _vcard(["fn", {}, "text", "Domain Administrator"],
                              ["org", {}, "text", "Exemplo Company"],
                              ["adr", {}, "text", ["", "", "620 8th Avenue", "New York", "NY", "10018", ""]],
                              ["email", {}, "text", "hostmaster@exemplo.com"],
                              ["tel", {}, "uri", "tel:+1.2125551234"],
                              ["contact-uri", {}, "uri", "https://rdap.registrador.net/contato/exemplo.com"])},
        {"roles": ["technical"], "vcardArray": _vcard(["fn", {}, "text", "Hostmaster"],
                                                      ["email", {}, "text", "hostmaster@exemplo.com"])},
        {"roles": ["registrar"], "vcardArray": _vcard(["fn", {}, "text", "Registrador Inc."]),
         "entities": [{"roles": ["abuse"], "vcardArray": _vcard(["email", {}, "text", "abuse@reg.net"])}]},
    ],
}
# Titular com privacidade (GDPR): só o estado e o formulário de contato são públicos.
REGISTRANTE_OCULTO = {
    "roles": ["registrant"], "remarks": [{"title": "REDACTED FOR PRIVACY"}],
    "vcardArray": _vcard(["fn", {}, "text", "REDACTED REGISTRANT"], ["org", {}, "text", "REDACTED FOR PRIVACY"],
                         ["adr", {}, "text", ["", "", ["DATA REDACTED", "DATA REDACTED"], "REDACTED FOR PRIVACY",
                                              "CA", "REDACTED FOR PRIVACY", ""]],
                         ["email", {}, "text", "REDACTED FOR PRIVACY"],
                         ["contact-uri", {}, "uri", "https://contato.reg.net/exemplo.com"]),
}
RDAP_IP = {"name": "GOOGLE", "country": "US", "startAddress": "8.8.8.0", "endAddress": "8.8.8.255",
           "links": [{"rel": "self", "href": "https://rdap.arin.net/registry/ip/8.8.8.8"}],
           "entities": [{"roles": ["registrant"],
                         "vcardArray": _vcard(["fn", {}, "text", "Google LLC"],
                                              ["adr", {"label": "1600 Amphitheatre Parkway\nMountain View\nCA"},
                                               "text", ["", "", "", "", "", "", ""]]),
                         "entities": [{"roles": ["abuse"],
                                       "vcardArray": _vcard(["fn", {}, "text", "Abuse"],
                                                            ["email", {}, "text", "network-abuse@google.com"])}]}]}
GEO_OK = {"status": "success", "country": "Brasil", "regionName": "São Paulo", "city": "São Paulo",
          "lat": -23.55, "lon": -46.63, "isp": "Provedor X", "org": "", "as": "AS1 Teste"}


def _transporte(seq_dns: dict[tuple[str, str], list[dict]], registrador=None, pedidos: list | None = None):
    """Respostas fixas por (nome, tipo) do DNS; RDAP e geolocalização por host."""
    def handler(request: httpx.Request) -> httpx.Response:
        host, caminho = request.url.host, request.url.path
        if pedidos is not None:
            pedidos.append(str(request.url))
        if host == "rdap.org" and caminho.startswith("/domain/exemplo.com.br"):
            return httpx.Response(200, json=RDAP_DOMINIO)
        if host == "rdap.org" and caminho.startswith("/domain/exemplo.com"):
            return httpx.Response(200, json=RDAP_COM)
        if host == "rdap.org" and caminho.startswith("/ip/8.8.8.8"):
            return httpx.Response(200, json=RDAP_IP)
        if host == "rdap.org" and caminho == "/domain/com.br":
            # Sufixo público: o Registro.br responde 200, mas sem data de registro.
            return httpx.Response(200, json={"ldhName": "com.br", "events": []})
        if host == "rdap.org":
            return httpx.Response(404)
        if host == "rdap.registrador.net":
            return registrador if registrador is not None else httpx.Response(200, json=RDAP_REGISTRADOR)
        if host == "cloudflare-dns.com":
            chave = (request.url.params["name"], request.url.params["type"])
            return httpx.Response(200, json={"Answer": seq_dns.get(chave, [])})
        if host == "ip-api.com":
            return httpx.Response(200, json=GEO_OK)
        return httpx.Response(500)
    return httpx.Client(transport=httpx.MockTransport(handler))


class TesteClassificar(unittest.TestCase):
    def test_dominio_e_ip(self):
        self.assertEqual(classificar_alvo("Exemplo.com.br"), ("dominio", "exemplo.com.br"))
        self.assertEqual(classificar_alvo("https://exemplo.com.br/pagina?x=1"), ("dominio", "exemplo.com.br"))
        self.assertEqual(classificar_alvo("8.8.8.8"), ("ip", "8.8.8.8"))
        self.assertEqual(classificar_alvo("  2001:4860:4860::8888 "), ("ip", "2001:4860:4860::8888"))

    def test_recusa(self):
        for ruim in ("", "   ", "localhost", "192.168.0.1", "127.0.0.1", "10.1.2.3", "nao é dominio", "a..b"):
            with self.assertRaises(ValueError, msg=ruim):
                classificar_alvo(ruim)


class TesteParsers(unittest.TestCase):
    def test_doh_filtra_tipo(self):
        resp = {"Answer": [{"type": 1, "data": "93.184.216.34"}, {"type": 5, "data": "cname.x."},
                           {"type": 16, "data": '"v=spf1 -all" "extra"'}]}
        self.assertEqual(dados_doh(resp, "A"), ["93.184.216.34"])
        self.assertEqual(dados_doh(resp, "TXT"), ["v=spf1 -all" + "extra"])
        self.assertEqual(dados_doh({}, "MX"), [])

    def test_rdap_dominio(self):
        r = resumo_rdap_dominio(RDAP_DOMINIO)
        self.assertEqual(r["dominio"], "EXEMPLO.COM.BR")
        self.assertEqual(r["registrador"], "Registro Exemplo Ltda")
        self.assertEqual(r["expira"], "2030-03-01T00:00:00Z")
        self.assertEqual(r["nameservers"], ["ns1.exemplo.net", "ns2.exemplo.net"])

    def test_titular_oculto_por_privacidade(self):
        t = resumo_titular(REGISTRANTE_OCULTO, "rdap.reg.net")
        self.assertTrue(t["oculto"])
        self.assertEqual((t["nome"], t["organizacao"], t["email"]), ("", "", ""))
        self.assertEqual(t["endereco"], "CA", "só o que não foi ocultado")
        self.assertEqual(t["contato"], "https://contato.reg.net/exemplo.com")

    def test_servico_de_privacidade_no_lugar_do_dono(self):
        # GoDaddy: "Domains By Proxy" aparece, mas não é o dono; país vem do parâmetro cc.
        e = {"roles": ["registrant"],
             "vcardArray": _vcard(["fn", {}, "text", "Registration Private"],
                                  ["org", {"type": "work"}, "text", "Domains By Proxy, LLC"],
                                  ["adr", {"cc": "US"}, "text", ["", "", "100 S. Mill Ave", "Tempe", "Arizona",
                                                                 "85281", ""]],
                                  ["contact-uri", {}, "uri", "https://www.godaddy.com/whois/results.aspx?x=1"])}
        t = resumo_titular(e, "rdap.godaddy.com")
        self.assertTrue(t["oculto"])
        self.assertEqual((t["organizacao"], t["pais"]), ("Domains By Proxy, LLC", "US"))
        self.assertFalse(resumo_titular(RDAP_REGISTRADOR["entities"][0], "x")["oculto"])

    def test_niveis_do_dominio(self):
        self.assertEqual(whois.niveis_dominio("exemplo.com"), ["exemplo.com"])
        self.assertEqual(whois.niveis_dominio("www.exemplo.com.br"), ["www.exemplo.com.br", "exemplo.com.br", "com.br"])
        self.assertEqual(len(whois.niveis_dominio("a.b.c.d.e.exemplo.com")), whois.MAX_NIVEIS)

    def test_titular_com_link_perigoso_e_vcard_quebrado(self):
        e = {"roles": ["registrant"], "publicIds": [{"type": "IANA Registrar ID", "identifier": "292"}],
             "vcardArray": _vcard(["fn", {}, "text", "Dono"], ["contact-uri", {}, "uri", "javascript:alert(1)"],
                                  ["tel"], "lixo", ["email", "x", "text", "dono@x.com"])}
        t = resumo_titular(e, "x")
        self.assertEqual((t["nome"], t["contato"], t["documento"], t["email"]), ("Dono", "", "", "dono@x.com"))
        self.assertEqual(resumo_titular({"vcardArray": "quebrado"}, "x")["nome"], "")

    def test_contatos_sem_registrador_e_sem_repetir(self):
        contatos = resumo_contatos(RDAP_REGISTRADOR | {"entities": RDAP_REGISTRADOR["entities"] * 2})
        self.assertEqual(len(contatos), 1)
        self.assertEqual(contatos[0]["papel"], "Técnico")

    def test_url_do_registrador(self):
        for boa in ("https://rdap.markmonitor.com/rdap/domain/X.COM", "https://rdap.godaddy.com:443/v1/domain/x"):
            self.assertTrue(url_rdap_segura(boa), boa)
        for ruim in ("http://rdap.x.com/domain/a", "https://10.0.0.1/domain/a", "https://[::1]/domain/a",
                     "https://localhost/domain/a", "https://rdap.empresa.internal/domain/a",
                     "https://user:senha@rdap.x.com/domain/a", "https://rdap.x.com:8443/domain/a",
                     "file:///c:/windows", "javascript:alert(1)", "", "https://"):
            self.assertFalse(url_rdap_segura(ruim), ruim)
        self.assertEqual(link_registrador(RDAP_COM), "https://rdap.registrador.net/rdap/domain/EXEMPLO.COM")
        perigoso = {"links": [{"rel": "related", "type": "application/rdap+json", "href": "https://169.254.169.254/"}]}
        self.assertEqual(link_registrador(perigoso), "")


class TesteConsulta(unittest.TestCase):
    def setUp(self):
        whois.limpar_bootstrap()  # sem tabela da IANA no transporte falso: vai pelo rdap.org

    def tearDown(self):
        whois.limpar_bootstrap()

    def test_tabela_da_iana_vai_direto_ao_registro(self):
        bootstrap = {"services": [[["com", "net"], ["http://inseguro.example/", "https://rdap.verisign.com/com/v1/"]],
                                  [["br"], ["https://rdap.registro.br/"]], "lixo", [["x"], []]]}
        self.assertEqual(whois.mapa_bootstrap(bootstrap), {"com": "https://rdap.verisign.com/com/v1/",
                                                           "net": "https://rdap.verisign.com/com/v1/",
                                                           "br": "https://rdap.registro.br/"})
        pedidos: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            pedidos.append(str(request.url))
            if request.url.host == "data.iana.org":
                return httpx.Response(200, json=bootstrap)
            if str(request.url) == "https://rdap.verisign.com/com/v1/domain/exemplo.com":
                return httpx.Response(200, json=RDAP_COM)
            if request.url.host == "rdap.verisign.com":
                return httpx.Response(404)
            return httpx.Response(200, json={})
        with mock.patch.object(whois, "_host_publico", return_value=False), \
                httpx.Client(transport=httpx.MockTransport(handler)) as cli:
            rel = consultar("www.exemplo.com", cli)
            consultar("www.exemplo.com", cli)
        self.assertEqual(rel.dominio["registrado"], "exemplo.com")
        self.assertEqual(rel.dominio["expira"], "2027-04-04T20:03:42Z")
        self.assertFalse(any("rdap.org" in p for p in pedidos), "não passa pelo rdap.org")
        self.assertEqual(sum("data.iana.org" in p for p in pedidos), 1, "tabela fica guardada")
        self.assertIn("https://rdap.verisign.com/com/v1/domain/www.exemplo.com", pedidos)

    def test_registro_br_responde_pelo_www(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "rdap.org" and request.url.path.startswith("/domain/"):
                return httpx.Response(200, json=RDAP_DOMINIO)  # ldhName EXEMPLO.COM.BR
            return httpx.Response(200, json={})
        with httpx.Client(transport=httpx.MockTransport(handler)) as cli:
            rel = consultar("www.exemplo.com.br", cli)
        self.assertEqual(rel.dominio["registrado"], "exemplo.com.br")
    def test_dominio_completo(self):
        dns = {("exemplo.com.br", "A"): [{"type": 1, "data": "8.8.8.8"}],
               ("exemplo.com.br", "MX"): [{"type": 15, "data": "10 mx.exemplo.com.br."}],
               ("8.8.8.8.in-addr.arpa", "PTR"): [{"type": 12, "data": "dns.google."}]}
        with _transporte(dns) as cli:
            rel = consultar("exemplo.com.br", cli)
        self.assertEqual(rel.tipo, "dominio")
        self.assertEqual(rel.dominio["registrador"], "Registro Exemplo Ltda")
        self.assertEqual(rel.dns["MX"], ["10 mx.exemplo.com.br."])
        self.assertEqual(rel.dns["AAAA"], [])
        self.assertEqual(len(rel.enderecos), 1)
        end = rel.enderecos[0]
        self.assertEqual((end["ip"], end["ptr"]), ("8.8.8.8", "dns.google"))
        self.assertEqual(end["geo"]["city"], "São Paulo")
        self.assertEqual(rel.avisos, [])
        # Titular do .br vem do próprio registro, com CNPJ e responsável.
        t = rel.titular
        self.assertEqual((t["nome"], t["documento"], t["responsavel"], t["pais"]),
                         ("Empresa Exemplo Ltda", "CNPJ 12.345.678/0001-99", "Fulana de Tal", "BR"))
        self.assertEqual(t["fonte"], "rdap.registro.br")
        self.assertFalse(t["oculto"])
        self.assertEqual([c["papel"] for c in rel.contatos], ["Administrativo", "Técnico"])
        self.assertEqual(rel.contatos[0]["email"], "fulana@exemplo.com.br")

    def test_dominio_com_titular_no_registrador(self):
        pedidos: list[str] = []
        with mock.patch.object(whois, "_host_publico", return_value=True), _transporte({}, pedidos=pedidos) as cli:
            rel = consultar("exemplo.com", cli)
        t = rel.titular
        self.assertEqual((t["nome"], t["organizacao"], t["email"], t["telefone"]),
                         ("Domain Administrator", "Exemplo Company", "hostmaster@exemplo.com", "+1.2125551234"))
        self.assertEqual(t["endereco"], "620 8th Avenue, New York, NY, 10018")
        self.assertEqual(t["contato"], "https://rdap.registrador.net/contato/exemplo.com")
        self.assertEqual(t["fonte"], "rdap.registrador.net")
        self.assertEqual(rel.contatos, [{"papel": "Técnico", "nome": "Hostmaster", "email": "hostmaster@exemplo.com",
                                         "telefone": ""}], "abuso do registrador fica de fora")
        self.assertIn("https://rdap.registrador.net/rdap/domain/EXEMPLO.COM", pedidos)
        self.assertFalse(any("titular" in a.lower() for a in rel.avisos))

    def test_registrador_fora_do_ar_vira_aviso(self):
        with mock.patch.object(whois, "_host_publico", return_value=True), \
                _transporte({}, registrador=httpx.Response(503)) as cli:
            rel = consultar("exemplo.com", cli)
        self.assertIsNone(rel.titular)
        self.assertTrue(any("rdap.registrador.net" in a and "HTTP 503" in a for a in rel.avisos), rel.avisos)

    def test_registrador_em_ip_interno_nao_e_consultado(self):
        pedidos: list[str] = []
        with mock.patch.object(whois, "_host_publico", return_value=False), _transporte({}, pedidos=pedidos) as cli:
            rel = consultar("exemplo.com", cli)
        self.assertFalse(any("registrador.net" in p for p in pedidos))
        self.assertTrue(any("interno" in a for a in rel.avisos), rel.avisos)

    def test_registrador_redirect_nao_e_seguido(self):
        redirect = httpx.Response(302, headers={"Location": "https://10.0.0.1/segredo"})
        pedidos: list[str] = []
        with mock.patch.object(whois, "_host_publico", return_value=True), \
                _transporte({}, registrador=redirect, pedidos=pedidos) as cli:
            rel = consultar("exemplo.com", cli)
        self.assertFalse(any("10.0.0.1" in p for p in pedidos))
        self.assertTrue(any("HTTP 302" in a for a in rel.avisos), rel.avisos)

    def test_dominio_sem_rdap_e_sem_registro(self):
        pedidos: list[str] = []
        with _transporte({}, pedidos=pedidos) as cli:
            rel = consultar("nao-existe.com.br", cli)
        self.assertIsNone(rel.dominio, "com.br é sufixo público, não o registro do domínio")
        self.assertIsNone(rel.titular)
        self.assertTrue(any("não encontrado no registro (RDAP 404)" in a for a in rel.avisos), rel.avisos)
        self.assertTrue(any("Nenhum endereço" in a for a in rel.avisos))
        self.assertIn("https://rdap.org/domain/com.br", pedidos)

    def test_subdominio_sobe_ate_o_dominio_registrado(self):
        dns = {("www.exemplo.com", "A"): [{"type": 1, "data": "8.8.8.8"}]}
        pedidos: list[str] = []
        with mock.patch.object(whois, "_host_publico", return_value=True), \
                _transporte(dns, pedidos=pedidos) as cli:
            rel = consultar("https://www.exemplo.com/loja", cli)
        self.assertEqual(rel.alvo, "www.exemplo.com")
        self.assertEqual(rel.dominio["registrado"], "exemplo.com")
        self.assertEqual(rel.dominio["expira"], "2027-04-04T20:03:42Z")
        self.assertEqual(rel.titular["organizacao"], "Exemplo Company")
        self.assertEqual(rel.enderecos[0]["ip"], "8.8.8.8", "DNS continua no nome digitado")
        rdap = [p for p in pedidos if "rdap.org/domain/" in p]
        self.assertEqual(rdap, ["https://rdap.org/domain/www.exemplo.com", "https://rdap.org/domain/exemplo.com"])
        self.assertFalse(any("WHOIS" in a for a in rel.avisos), rel.avisos)

    def test_nova_tentativa_em_falha_passageira(self):
        chamadas = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "rdap.org":
                chamadas.append(request.url.path)
                if len(chamadas) == 1:
                    raise httpx.ReadTimeout("lento", request=request)
                return httpx.Response(200, json=RDAP_DOMINIO)
            return httpx.Response(200, json={})
        with mock.patch.object(whois, "PAUSA_NOVA_TENTATIVA", 0), \
                httpx.Client(transport=httpx.MockTransport(handler)) as cli:
            rel = consultar("exemplo.com.br", cli)
        self.assertEqual(chamadas, ["/domain/exemplo.com.br"] * 2)
        self.assertEqual(rel.dominio["registrador"], "Registro Exemplo Ltda")
        chamadas.clear()

        def sempre_429(request: httpx.Request) -> httpx.Response:
            chamadas.append(request.url.path)
            return httpx.Response(429 if request.url.host == "rdap.org" else 200, json={})
        with mock.patch.object(whois, "PAUSA_NOVA_TENTATIVA", 0), \
                httpx.Client(transport=httpx.MockTransport(sempre_429)) as cli:
            rel = consultar("www.exemplo.com.br", cli)
        self.assertEqual(chamadas.count("/domain/www.exemplo.com.br"), 2, "tenta de novo uma vez só")
        self.assertNotIn("/domain/exemplo.com.br", chamadas, "429 não é 404: não sobe de nível")
        self.assertTrue(any("RDAP indisponível: HTTP 429" in a for a in rel.avisos), rel.avisos)

    def test_ip(self):
        with _transporte({}) as cli:
            rel = consultar("8.8.8.8", cli)
        self.assertEqual(rel.tipo, "ip")
        self.assertEqual(rel.ip["organizacao"], "Google LLC")
        self.assertEqual(rel.ip["faixa"], "8.8.8.0 – 8.8.8.255")
        self.assertEqual(rel.enderecos[0]["geo"]["lat"], -23.55)
        self.assertEqual(rel.enderecos[0]["ptr"], "")
        self.assertEqual(rel.titular["endereco"], "1600 Amphitheatre Parkway, Mountain View, CA")
        self.assertEqual(rel.titular["fonte"], "rdap.arin.net")
        self.assertEqual(rel.contatos[0]["email"], "network-abuse@google.com")

    def test_ip_interno_nao_consulta(self):
        with _transporte({}) as cli:
            with self.assertRaises(ValueError):
                consultar("192.168.1.1", cli)


if __name__ == "__main__":
    unittest.main()
