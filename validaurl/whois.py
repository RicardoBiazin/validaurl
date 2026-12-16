"""WHOIS (RDAP), DNS e geolocalização de um domínio ou IP.

Mesma lógica de web/servidor/whois.ts. Fala com serviços públicos e fixos:
tabela RDAP da IANA (data.iana.org) e o servidor RDAP do TLD que ela indica,
rdap.org (reserva e IPs), Cloudflare DNS-over-HTTPS e ip-api.com (geolocalização).
O endereço consultado nunca vira URL de requisição sem validação.

Titular (dono): o registro de .br e de muitos ccTLDs já traz o titular. Nos
gTLDs (.com, .net, .org...) o registro só aponta o registrador; os dados do
titular ficam no RDAP do próprio registrador, no link "related" da resposta.
Esse link vem da rede, então só é seguido se for https, porta 443, com nome
de domínio (nunca IP) e resolvendo só para IP público; sem redirect e com
corpo limitado.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import threading
import time
from dataclasses import asdict, dataclass, field

import httpx

from . import VERSAO

RE_DOMINIO = re.compile(r"^(?=.{4,253}$)(?!-)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
# Valor ocultado por privacidade (LGPD/GDPR): "REDACTED FOR PRIVACY", "DATA REDACTED",
# "WITHHELD FOR PRIVACY LLC", "redacted@nominet.uk"... O e-mail de encaminhamento
# (xyz@withheldforprivacy.com) não casa e continua visível: ele chega ao titular.
RE_OCULTO = re.compile(r"\b(?:redacted|withheld|not disclosed|non-public|data protected)\b", re.I)
# Serviço de privacidade no lugar do dono (GoDaddy "Domains By Proxy", Name.com...): o valor
# continua visível, mas o relatório avisa que não é o dono de verdade.
RE_PROXY = re.compile(r"domains by proxy|registration private|privacy (?:service|protect)|domain protection services"
                      r"|contact privacy|whois ?guard|perfect privacy|identity protect|private by design"
                      r"|privacy ?guardian|whois ?privacy|domain privacy", re.I)
# Só conta como domínio registrado o RDAP com data de registro ou de vencimento: sufixo
# público (com.br, co.uk) também responde 200, mas sem essas datas.
EVENTOS_REGISTRO = ("registration", "expiration")
MAX_NIVEIS = 4  # www.loja.exemplo.com.br -> no máximo 4 consultas subindo nível
PAUSA_NOVA_TENTATIVA = 0.8
# Tabela oficial da IANA: qual servidor RDAP atende cada TLD. Com ela a consulta vai direto
# ao registro (Verisign, Registro.br...), sem passar pelo rdap.org, que só aceita ~5 consultas
# a cada 10 s por IP (429). Sem a tabela, ou sem o TLD nela, o rdap.org continua de reserva.
URL_BOOTSTRAP = "https://data.iana.org/rdap/dns.json"
VALIDADE_BOOTSTRAP = 24 * 3600
VALIDADE_FALHA_BOOTSTRAP = 300
RE_HOST_INTERNO = re.compile(r"\.(?:local|localhost|internal|intranet|lan|home|corp|arpa)$")
PAPEIS_CONTATO = {"administrative": "administrativo", "technical": "técnico", "billing": "cobrança",
                  "abuse": "abuso"}
MAX_CONTATOS = 6
MAX_CORPO_RDAP = 1024 * 1024
URL_RDAP_DOMINIO = "https://rdap.org/domain/{}"
URL_RDAP_IP = "https://rdap.org/ip/{}"
URL_DOH = "https://cloudflare-dns.com/dns-query"
URL_GEO = "http://ip-api.com/json/{}?fields=status,message,country,regionName,city,lat,lon,isp,org,as"
CABECALHO_RDAP = {"Accept": "application/rdap+json, application/json"}
CABECALHO_DOH = {"Accept": "application/dns-json"}
TIPOS_DNS = ("A", "AAAA", "MX", "NS", "TXT")
CODIGO_TIPO = {"A": 1, "NS": 2, "MX": 15, "TXT": 16, "AAAA": 28, "PTR": 12}
MAX_ENDERECOS = 8


def classificar_alvo(texto: str) -> tuple[str, str]:
    """('dominio', 'exemplo.com.br') ou ('ip', '8.8.8.8'). Levanta ValueError se não for nada disso."""
    bruto = texto.strip()
    t = re.sub(r"^https?://", "", bruto.lower()).split("/")[0].rstrip(".")
    if not t:
        raise ValueError("Informe um domínio (ex.: exemplo.com.br) ou um IP.")
    try:
        ip = ipaddress.ip_address(t)
    except ValueError:
        if RE_DOMINIO.match(t):
            return "dominio", t
        raise ValueError(f"Não reconheço {bruto!r} como domínio nem como IP.") from None
    if not ip.is_global:
        raise ValueError("IP interno ou reservado: não tem registro público para consultar.")
    return "ip", str(ip)


def dados_doh(resposta: dict, tipo: str) -> list[str]:
    """Respostas de um tipo, do JSON do DNS-over-HTTPS."""
    codigo = CODIGO_TIPO[tipo]
    saida = []
    for item in resposta.get("Answer", []):
        if item.get("type") != codigo:
            continue
        dado = str(item.get("data", "")).strip()
        if tipo == "TXT":
            dado = dado.replace('" "', "").strip('"')
        if dado:
            saida.append(dado)
    return saida


def _entidade(j: dict, papel: str) -> str:
    for e in j.get("entities", []):
        if papel in e.get("roles", []):
            for campo in (e.get("vcardArray") or [None, []])[1]:
                if campo and campo[0] == "fn" and len(campo) > 3:
                    return str(campo[3])
            if e.get("handle"):
                return str(e["handle"])
    return ""


def resumo_rdap_dominio(j: dict) -> dict:
    eventos = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", [])}
    return {
        "dominio": j.get("ldhName") or "",
        "registrador": _entidade(j, "registrar"),
        "criado": eventos.get("registration"),
        "expira": eventos.get("expiration"),
        "atualizado": eventos.get("last changed"),
        "status": list(j.get("status", [])),
        "nameservers": [n["ldhName"].lower() for n in j.get("nameservers", []) if n.get("ldhName")],
    }


def resumo_rdap_ip(j: dict) -> dict:
    inicio, fim = j.get("startAddress", ""), j.get("endAddress", "")
    return {
        "nome": j.get("name") or "",
        "pais": j.get("country") or "",
        "faixa": f"{inicio} – {fim}" if inicio and fim else "",
        "organizacao": _entidade(j, "registrant"),
    }


def resumo_geo(j: dict) -> dict | None:
    if j.get("status") != "success":
        return None
    return {k: j.get(k) for k in ("country", "regionName", "city", "lat", "lon", "isp", "org", "as")}


# ------------------------------------------------------------------ titular e contatos
def _campos(e: dict, nome: str) -> list[tuple[dict, object]]:
    """(parâmetros, valor) de cada campo `nome` do vCard (jCard) da entidade."""
    vc = e.get("vcardArray")
    itens = vc[1] if isinstance(vc, list) and len(vc) > 1 and isinstance(vc[1], list) else []
    return [(c[1] if isinstance(c[1], dict) else {}, c[3]) for c in itens
            if isinstance(c, list) and len(c) > 3 and c[0] == nome]


def _visivel(valor) -> str:
    """Texto do valor, ou '' se vazio ou ocultado por privacidade."""
    if isinstance(valor, list):
        valor = ", ".join(t for t in (_visivel(v) for v in valor) if t)
    if isinstance(valor, dict):
        return ""
    t = str(valor or "").strip()
    return "" if RE_OCULTO.search(t) else t


def _primeiro(e: dict, nome: str) -> str:
    for _, valor in _campos(e, nome):
        t = _visivel(valor)
        if t:
            return t
    return ""


def _telefone(e: dict) -> str:
    return re.sub(r"^tel:", "", _primeiro(e, "tel"), flags=re.I)


def _endereco(e: dict) -> tuple[str, str]:
    """(endereço, país). O adr tem 7 partes; a rua pode ser lista. Sem partes, usa o 'label'."""
    for params, valor in _campos(e, "adr"):
        partes = valor if isinstance(valor, list) else []
        pais = (_visivel(partes[6]) if len(partes) > 6 else "") or _visivel(params.get("cc"))
        endereco = ", ".join(t for t in (_visivel(p) for p in partes[:6]) if t)
        if not endereco:
            endereco = ", ".join(t for t in (_visivel(x) for x in str(params.get("label", "")).splitlines()) if t)
        if endereco or pais:
            return endereco, pais
    return "", ""


def _documento(e: dict) -> str:
    """CPF/CNPJ (Registro.br) ou outro identificador público; o ID IANA é do registrador, fica de fora."""
    for pid in e.get("publicIds") or []:
        if not isinstance(pid, dict):
            continue
        tipo, ident = str(pid.get("type", "")).strip(), _visivel(pid.get("identifier"))
        if ident and "iana" not in tipo.lower():
            return f"{tipo.upper()} {ident}".strip()
    return ""


def _contato_url(e: dict) -> str:
    """Formulário de contato com o titular (contact-uri), só se for http(s)."""
    for _, valor in _campos(e, "contact-uri"):
        t = str(valor or "").strip()
        if re.match(r"^https?://\S+$", t, re.I) and not RE_OCULTO.search(t):
            return t
    return ""


def _oculto(e: dict) -> bool:
    """Algum dado da entidade foi ocultado por privacidade?"""
    for r in e.get("remarks") or []:
        if isinstance(r, dict) and RE_OCULTO.search(str(r.get("title", ""))):
            return True
    vc = e.get("vcardArray")
    itens = vc[1] if isinstance(vc, list) and len(vc) > 1 and isinstance(vc[1], list) else []
    for c in itens:
        if not (isinstance(c, list) and len(c) > 3 and c[0] in ("fn", "org", "adr", "tel", "email")):
            continue
        texto = json.dumps(c[3], ensure_ascii=False)
        if RE_OCULTO.search(texto) or (c[0] in ("fn", "org") and RE_PROXY.search(texto)):
            return True
    return False


def resumo_titular(e: dict, fonte: str) -> dict:
    """Dados públicos do titular (entidade 'registrant') do RDAP."""
    endereco, pais = _endereco(e)
    return {
        "nome": _primeiro(e, "fn"),
        "organizacao": _primeiro(e, "org"),
        "documento": _documento(e),
        "responsavel": _visivel(e.get("legalRepresentative")),
        "email": _primeiro(e, "email"),
        "telefone": _telefone(e),
        "endereco": endereco,
        "pais": pais,
        "contato": _contato_url(e),
        "oculto": _oculto(e),
        "fonte": fonte,
    }


def texto_oculto(com_dados: bool, com_contato: bool) -> str:
    """Aviso de privacidade do titular (mesmo texto na web)."""
    texto = "Dados do titular ocultos por privacidade (LGPD/GDPR)."
    if com_dados:
        texto += " O que aparece acima pode ser do serviço de privacidade, não do dono."
    if com_contato:
        texto += " Para falar com o dono, use o formulário de contato."
    return texto


def tem_dados(titular: dict | None) -> bool:
    return bool(titular) and any(titular[k] for k in ("nome", "organizacao", "documento", "email", "telefone"))


def _registrante(j: dict) -> dict | None:
    def busca(entidades):
        for e in entidades or []:
            if not isinstance(e, dict):
                continue
            if "registrant" in (e.get("roles") or []):
                return e
            achou = busca(e.get("entities"))
            if achou:
                return achou
        return None
    return busca(j.get("entities"))


def resumo_contatos(j: dict) -> list[dict]:
    """Contatos administrativo, técnico, de cobrança e de abuso. Os do registrador ficam de fora."""
    saida: list[dict] = []
    vistos: set[tuple] = set()

    def visitar(entidades):
        for e in entidades or []:
            if not isinstance(e, dict):
                continue
            papeis = e.get("roles") or []
            if "registrar" in papeis:
                continue
            nomes = [PAPEIS_CONTATO[p] for p in papeis if p in PAPEIS_CONTATO]
            if nomes:
                c = {"papel": " e ".join(nomes).capitalize(), "nome": _primeiro(e, "fn") or _primeiro(e, "org"),
                     "email": _primeiro(e, "email"), "telefone": _telefone(e)}
                chave = tuple(c.values())
                if (c["nome"] or c["email"] or c["telefone"]) and chave not in vistos:
                    vistos.add(chave)
                    saida.append(c)
            visitar(e.get("entities"))

    visitar(j.get("entities"))
    return saida[:MAX_CONTATOS]


def _fonte(j: dict) -> str:
    """Servidor RDAP que respondeu (link 'self'); rdap.org se não disser."""
    for link in j.get("links") or []:
        if isinstance(link, dict) and link.get("rel") == "self":
            try:
                host = httpx.URL(str(link.get("href", ""))).host
            except (httpx.InvalidURL, TypeError, ValueError):
                continue
            if host:
                return host
    return "rdap.org"


def url_rdap_segura(url: str) -> bool:
    """Link vindo da rede pode ser buscado? https, porta 443, sem usuário, nome de domínio público."""
    try:
        u = httpx.URL(url)
    except (httpx.InvalidURL, TypeError, ValueError):
        return False
    host = (u.host or "").lower().rstrip(".")
    return (u.scheme == "https" and not u.userinfo and u.port in (None, 443)
            and bool(RE_DOMINIO.match(host)) and not RE_HOST_INTERNO.search(host))


def link_registrador(j: dict) -> str:
    """Link 'related' para o RDAP do registrador (gTLDs), se for seguro seguir."""
    for link in j.get("links") or []:
        if not isinstance(link, dict) or link.get("rel") != "related":
            continue
        href = str(link.get("href", ""))
        if ("rdap" in str(link.get("type", "")).lower() or "/domain/" in href) and url_rdap_segura(href):
            return href
    return ""


@dataclass
class Relatorio:
    tipo: str
    alvo: str
    dominio: dict | None = None
    ip: dict | None = None
    dns: dict[str, list[str]] = field(default_factory=dict)
    enderecos: list[dict] = field(default_factory=list)
    avisos: list[str] = field(default_factory=list)
    titular: dict | None = None
    contatos: list[dict] = field(default_factory=list)

    def como_dict(self) -> dict:
        return asdict(self)


def _cliente_padrao() -> httpx.Client:
    return httpx.Client(headers={"User-Agent": f"ValidaURL/{VERSAO}", "Accept-Language": "pt-BR"},
                        timeout=8, follow_redirects=True)


def _buscar(cliente: httpx.Client, url: str, params: dict | None = None,
            headers: dict | None = None) -> tuple[dict | None, str]:
    try:
        r = cliente.get(url, params=params, headers=headers)
    except httpx.HTTPError as exc:
        return None, type(exc).__name__
    if r.status_code != 200:
        return None, f"HTTP {r.status_code}"
    try:
        return r.json(), ""
    except ValueError:
        return None, "resposta inválida"


def _passageiro(erro: str) -> bool:
    """Falha que costuma passar ao tentar de novo: rede/tempo, 429 (limite do rdap.org) e 5xx."""
    if erro.startswith("HTTP "):
        return erro == "HTTP 429" or erro.startswith("HTTP 5")
    return erro != "resposta inválida"


def _buscar_rdap(cliente: httpx.Client, url: str) -> tuple[dict | None, str]:
    """GET do RDAP com uma nova tentativa em falha passageira."""
    j, erro = _buscar(cliente, url, headers=CABECALHO_RDAP)
    if j is None and _passageiro(erro):
        time.sleep(PAUSA_NOVA_TENTATIVA)
        j, erro = _buscar(cliente, url, headers=CABECALHO_RDAP)
    return j, erro


_bootstrap: dict[str, str] | None = None
_bootstrap_vale_ate = 0.0
_bootstrap_trava = threading.Lock()


def mapa_bootstrap(j: dict) -> dict[str, str]:
    """TLD -> URL base https do RDAP, a partir do dns.json da IANA."""
    mapa: dict[str, str] = {}
    for servico in j.get("services") or []:
        if not (isinstance(servico, list) and len(servico) >= 2 and isinstance(servico[0], list)
                and isinstance(servico[1], list)):
            continue
        base = next((u for u in servico[1] if isinstance(u, str) and u.lower().startswith("https://")), "")
        if not base:
            continue
        base = base if base.endswith("/") else base + "/"
        for tld in servico[0]:
            if isinstance(tld, str) and tld.strip("."):
                mapa[tld.lower().strip(".")] = base
    return mapa


def limpar_bootstrap() -> None:
    """Esquece a tabela da IANA (usado pelos testes)."""
    global _bootstrap, _bootstrap_vale_ate
    with _bootstrap_trava:
        _bootstrap, _bootstrap_vale_ate = None, 0.0


def url_rdap_dominio(cliente: httpx.Client, nome: str) -> str:
    """URL do RDAP do domínio direto no registro do TLD; rdap.org se não souber."""
    global _bootstrap, _bootstrap_vale_ate
    with _bootstrap_trava:
        agora = time.monotonic()
        if _bootstrap is None or agora > _bootstrap_vale_ate:
            j, _ = _buscar(cliente, URL_BOOTSTRAP)
            mapa = mapa_bootstrap(j) if isinstance(j, dict) else {}
            _bootstrap = mapa
            _bootstrap_vale_ate = agora + (VALIDADE_BOOTSTRAP if mapa else VALIDADE_FALHA_BOOTSTRAP)
        mapa = _bootstrap
    partes = nome.split(".")
    for i in range(1, len(partes)):
        base = mapa.get(".".join(partes[i:]))
        if base:
            return f"{base}domain/{nome}"
    return URL_RDAP_DOMINIO.format(nome)


def niveis_dominio(alvo: str) -> list[str]:
    """www.loja.exemplo.com.br -> [www.loja.exemplo.com.br, loja.exemplo.com.br, exemplo.com.br, com.br]."""
    partes = alvo.split(".")
    return [".".join(partes[i:]) for i in range(len(partes) - 1)][:MAX_NIVEIS]


def _tem_registro(j: dict) -> bool:
    return any(isinstance(e, dict) and e.get("eventAction") in EVENTOS_REGISTRO for e in j.get("events") or [])


def buscar_rdap_dominio(cliente: httpx.Client, alvo: str) -> tuple[dict | None, str, str]:
    """RDAP do domínio. Subdomínio (www.exemplo.com) não tem registro próprio (404): sobe um
    nível por vez até achar o domínio registrado. Devolve (json, erro, domínio consultado)."""
    erro_alvo = ""
    for i, nome in enumerate(niveis_dominio(alvo)):
        j, erro = _buscar_rdap(cliente, url_rdap_dominio(cliente, nome))
        if j is not None:
            if i == 0 or _tem_registro(j):
                # O Registro.br responde até por www.exemplo.com.br; o ldhName diz o domínio de fato.
                ldh = str(j.get("ldhName") or "").lower().rstrip(".")
                return j, "", ldh if ldh and nome.endswith(ldh) else nome
            break  # chegou num sufixo público (com.br, co.uk): não é registro de ninguém
        if i == 0:
            erro_alvo = erro
        if erro != "HTTP 404":
            return None, erro, nome
    return None, erro_alvo or "HTTP 404", alvo


def texto_erro_rdap(erro: str) -> str:
    if erro == "HTTP 404":
        return "não encontrado no registro (RDAP 404); pode não estar registrado"
    return f"RDAP indisponível: {erro}"


def _dns(cliente: httpx.Client, nome: str, tipo: str) -> list[str]:
    j, _ = _buscar(cliente, URL_DOH, params={"name": nome, "type": tipo}, headers=CABECALHO_DOH)
    return dados_doh(j, tipo) if j else []


def _ptr(cliente: httpx.Client, ip: str) -> str:
    respostas = _dns(cliente, ipaddress.ip_address(ip).reverse_pointer, "PTR")
    return respostas[0].rstrip(".") if respostas else ""


def _geo(cliente: httpx.Client, ip: str) -> dict | None:
    j, _ = _buscar(cliente, URL_GEO.format(ip))
    return resumo_geo(j) if j else None


def _host_publico(host: str) -> bool:
    """Todos os IPs do host são públicos? (o link do registrador não pode apontar para a rede local)"""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return False
    ips = {str(i[4][0]).split("%")[0] for i in infos}
    try:
        return bool(ips) and all(ipaddress.ip_address(ip).is_global for ip in ips)
    except ValueError:
        return False


def _buscar_registrador(cliente: httpx.Client, url: str) -> tuple[dict | None, str]:
    """RDAP do registrador: link vindo da rede, então sem redirect e com corpo limitado."""
    if not url_rdap_segura(url):
        return None, "endereço recusado"
    if not _host_publico(httpx.URL(url).host):
        return None, "endereço interno ou sem DNS"
    try:
        with cliente.stream("GET", url, headers=CABECALHO_RDAP, follow_redirects=False) as r:
            if r.status_code != 200:
                return None, f"HTTP {r.status_code}"
            corpo = bytearray()
            for pedaco in r.iter_bytes():
                corpo += pedaco
                if len(corpo) > MAX_CORPO_RDAP:
                    return None, "resposta grande demais"
    except httpx.HTTPError as exc:
        return None, type(exc).__name__
    try:
        j = json.loads(bytes(corpo))
    except ValueError:
        return None, "resposta inválida"
    return (j, "") if isinstance(j, dict) else (None, "resposta inválida")


def _juntar_contatos(*listas: list[dict]) -> list[dict]:
    saida: list[dict] = []
    for c in (c for lista in listas for c in lista):
        if c not in saida:
            saida.append(c)
    return saida[:MAX_CONTATOS]


def _titular_do_dominio(cli: httpx.Client, rel: Relatorio, j: dict) -> None:
    """Titular pelo registro; se ele não traz (gTLD), pelo RDAP do registrador."""
    ent = _registrante(j)
    titular = resumo_titular(ent, _fonte(j)) if ent else None
    contatos = resumo_contatos(j)
    link = "" if tem_dados(titular) else link_registrador(j)
    falhou = False
    if link:
        host = httpx.URL(link).host
        j2, erro = _buscar_registrador(cli, link)
        if j2 is None:
            rel.avisos.append(f"Titular indisponível no registrador ({host}): {erro}")
            falhou = True
        else:
            ent2 = _registrante(j2)
            t2 = resumo_titular(ent2, host) if ent2 else None
            if t2 and (tem_dados(t2) or titular is None or t2["contato"]):
                titular = t2
            contatos = _juntar_contatos(contatos, resumo_contatos(j2))
    rel.titular = titular
    rel.contatos = contatos
    if titular is None and not falhou:
        rel.avisos.append("O registro do domínio não informa o titular.")


def consultar(texto: str, cliente: httpx.Client | None = None) -> Relatorio:
    """Consulta WHOIS (RDAP), DNS, PTR e geolocalização. Levanta ValueError se o alvo for inválido."""
    tipo, alvo = classificar_alvo(texto)
    proprio = cliente is None
    cli = cliente or _cliente_padrao()
    try:
        rel = Relatorio(tipo, alvo)
        if tipo == "dominio":
            j, erro, registrado = buscar_rdap_dominio(cli, alvo)
            if j:
                rel.dominio = resumo_rdap_dominio(j)
                rel.dominio["registrado"] = registrado
                _titular_do_dominio(cli, rel, j)
            else:
                rel.avisos.append(f"WHOIS: {texto_erro_rdap(erro)}")
            for t in TIPOS_DNS:
                rel.dns[t] = _dns(cli, alvo, t)
            ips = rel.dns["A"] + rel.dns["AAAA"]
            if not ips:
                rel.avisos.append("Nenhum endereço (A/AAAA) encontrado para o domínio.")
        else:
            j, erro = _buscar_rdap(cli, URL_RDAP_IP.format(alvo))
            if j:
                rel.ip = resumo_rdap_ip(j)
                ent = _registrante(j)
                rel.titular = resumo_titular(ent, _fonte(j)) if ent else None
                rel.contatos = resumo_contatos(j)
            else:
                rel.avisos.append(f"RDAP do IP indisponível: {erro}")
            ips = [alvo]
        for ip in ips[:MAX_ENDERECOS]:
            rel.enderecos.append({"ip": ip, "ptr": _ptr(cli, ip), "geo": _geo(cli, ip)})
        return rel
    finally:
        if proprio:
            cli.close()
