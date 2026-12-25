# ValidaURL

**Página da ferramenta:** https://biazin.com.br/ferramentas/validaurl/

Confere se links respondem **OK (200)**. Há uma versão **desktop** (Windows, PySide6) e uma **web** (Netlify).

- **Lista de URLs**: cole o texto ou abra um arquivo TXT, CSV, XLSX ou HTML. A lista pode ser salva em arquivo, e o programa a grava sozinho enquanto você digita: ela volta na próxima vez, mesmo que o Windows desligue com ele aberto.
- **Rastrear site**: segue os links internos e checa tudo o que encontrar, inclusive imagens, CSS e JS. A coluna *Encontrado em* mostra em qual página está o link quebrado.
- **Sitemap**: aceita sitemap index e `.xml.gz`. Se você informar só o site, ele procura o sitemap no `robots.txt` e em `/sitemap.xml`.
- **Domínios**: lista de domínios com o dia em que cada um vence, há quantos dias, quem o registrou e onde registrar ou renovar (Registro.br para `.br`; registradores gerais para o resto). Avisa quando faltam 15 dias ou menos ou quando já venceu. No desktop a lista fica nas configurações, é consultada ao abrir e a cada 12 horas, e o aviso sai pela bandeja do Windows e, se configurados, por e-mail e webhook. Na web a lista fica neste navegador e o aviso aparece na página (e como notificação, se você permitir); sem a página aberta, a web não avisa.
- **WHOIS**: para um domínio (ex.: `exemplo.com.br`) ou um IP, mostra o titular (dono), o registrador, as datas de criação e vencimento, os servidores DNS, os registros A/AAAA/MX/NS/TXT e o reverso (PTR) de cada IP. Para um IP, mostra a rede que o possui (RDAP). A localização de cada IP (país, cidade, provedor e coordenadas) vem do [ip-api.com](https://ip-api.com), que recebe o IP consultado. O desktop abre o mapa no navegador (OpenStreetMap); a web mostra o mapa na própria página.
  - **Titular (dono)**: nome, organização, CPF/CNPJ (no `.br`, como o Registro.br publica, às vezes mascarado), responsável, e-mail, telefone, endereço, link do formulário de contato e de onde veio o dado. Mostra também os contatos administrativo, técnico, de cobrança e de abuso (os do registrador ficam de fora).
  - No `.br` e em muitos domínios de país, o titular vem do próprio registro. Nos genéricos (`.com`, `.net`, `.org`, `.app`...) o registro só aponta o registrador, e o titular é buscado no RDAP do registrador, pelo link `related` da resposta.
  - Muitos titulares de domínios genéricos estão ocultos por privacidade (LGPD/GDPR): aparece o que for público, como estado, país ou empresa de privacidade, mais o aviso e o formulário de contato do registrador. Valores como `REDACTED FOR PRIVACY` não são mostrados.
  - **Subdomínio** (`www.exemplo.com`, `loja.exemplo.com.br`): não tem registro próprio. O WHOIS e a aba Domínios sobem um nível por vez até achar o domínio registrado (`exemplo.com`), no máximo 4 consultas. Param em sufixo público como `com.br` ou `co.uk`, que responde no RDAP mas sem data de registro. O DNS continua no nome digitado.
  - Consultas: a tabela RDAP da IANA (`data.iana.org/rdap/dns.json`, guardada por 1 dia) diz qual servidor atende cada TLD, e a consulta vai direto a ele (Verisign, Registro.br...). O `rdap.org` fica de reserva e atende os IPs; ele só aceita umas 5 consultas a cada 10 segundos por IP (responde 429). Falha passageira (tempo esgotado, 429, 5xx) ganha uma nova tentativa. DNS por HTTPS na Cloudflare (`cloudflare-dns.com`) e `ip-api.com`. O único endereço que vem da rede é o do RDAP do registrador. Ele só é seguido se for `https` na porta 443, com nome de domínio (nunca IP) e resolvendo só para IP público. Na web, o IP é conferido na conexão. A busca não segue redirect e lê até 1 MB.
  - Limite do ip-api.com no plano gratuito: 45 consultas por minuto, uso não comercial.
- **Monitoramento**: repete a checagem a cada X minutos e avisa quando um link **passa a falhar** ou **volta ao normal**, por e-mail, webhook ou notificação.

Cada URL é checada assim:

1. Primeiro vai um HEAD. Se o HEAD falhar ou responder ≥ 400, a checagem repete com GET, porque muitos servidores tratam o HEAD errado.
2. A cadeia de redirects é seguida e registrada, com detecção de loop.
3. O User-Agent é de navegador.

| Categoria | Quando |
|---|---|
| OK | 2xx sem redirect |
| Redirecionado | 2xx depois de redirect(s) |
| Redirect (não seguido) | 3xx com "Seguir redirects" desligado |
| Erro 4xx / Erro 5xx | código final 4xx / 5xx |
| Falha | sem resposta: DNS, timeout, SSL, conexão recusada, loop de redirect |

## Desktop (Windows)

Baixe o `ValidaURL.exe` em [Releases](https://github.com/RicardoBiazin/validaurl/releases). Ele é portátil e dispensa instalação.

- **Repetir a cada X min**: se você fechar a janela, o programa vai para a bandeja e continua monitorando. Para sair de vez, use o menu do ícone na bandeja.
- **Avisos (e-mail, webhook, notificação)**:
  - **Notificação**: aparece na bandeja do Windows.
  - **E-mail**: vai pelo seu SMTP. No Gmail e no Outlook, use uma "senha de app". A senha fica gravada cifrada pela DPAPI do Windows.
  - **Webhook**: manda um JSON que já serve para Slack e Google Chat (`text`), Discord (`content`) e Teams, além dos dados estruturados.
- **Google Chat**: no espaço, abra *Apps e integrações → Webhooks → Adicionar webhook*, copie a URL (`https://chat.googleapis.com/v1/spaces/…`) e cole no campo Webhook. O ValidaURL manda só `{"text"}`, com o título em negrito, que é o formato que o Google Chat aceita. Para Discord e Slack, o formato também é ajustado sozinho.
- A exportação sai em XLSX (colorido), CSV (`;` com BOM, abre direto no Excel) ou JSON. Exporta só o que o filtro está mostrando.
- O divisor entre a lista e a tabela pode ser arrastado.

### Linha de comando

```
python -m validaurl urls.txt --saida resultado.xlsx
python -m validaurl --rastrear https://www.site.com.br --so-problemas
python -m validaurl --sitemap https://www.site.com.br/sitemap.xml --repetir 15 --webhook https://hooks.slack.com/...
```

O código de saída é `1` quando há algum problema, o que serve para Agendador de Tarefas e CI.

### Desenvolvimento

```
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app.py
.venv\Scripts\python.exe tests\rodar_todos.py   # suíte inteira, sem internet (servidores HTTP e SMTP locais)
build.bat                                       # suíte -> dist\ValidaURL.exe -> autoverificação do .exe
```

A versão fica em `validaurl/__init__.py`, `versao.txt`, `ValidaURL.manifest` e `web/package.json`. O teste confere que as quatro batem.

## Web

O endereço é https://validaurl.biazin.com.br. O navegador não consegue checar sites de terceiros por causa do CORS, então quem faz as requisições são as **Netlify Functions**. A fila de checagem fica no navegador, que manda lotes pequenos para as Functions.

- `/api/checar`: checa um lote de até 10 URLs.
- `/api/pagina`: devolve os links de uma página, as URLs de um sitemap ou as regras do robots.txt.
- `/api/monitores` e `/api/confirmar`: cuidam dos monitores e da confirmação de e-mail.
- A Function agendada `agendado` roda a cada 5 min e checa os monitores vencidos.

### Monitores (no servidor)

Os monitores ficam no Netlify Blobs e rodam mesmo com o navegador fechado. Não há login: quem cria o monitor recebe um **link secreto** (`#monitor=ID&chave=…`), e o servidor guarda só o SHA-256 da chave. Os avisos saem por:

- **e-mail**, pela API da Resend, com dupla confirmação e link de descadastro em todo e-mail;
- **webhook** (https);
- **notificação push** do navegador (Web Push/VAPID).

### Controle de uso indevido (robôs)

- **Portão anti-robô** (Edge Function): uma prova de trabalho (~1 s) troca a visita por um cookie assinado de 7 dias. Não usa serviço de terceiros.
- As **Functions** também conferem o cookie e a origem, e aceitam só POST do próprio site.
- **Limites por IP:**
  - 300 URLs/min em `/api/checar` e 120 páginas/min em `/api/pagina`;
  - `rateLimit` do Netlify em cada Function;
  - 5 monitores criados por dia por IP e 300 monitores no total;
  - até 25 URLs por monitor e intervalo mínimo de 5 min.
- **Contra SSRF:**
  - só http/https nas portas 80, 443, 8080 e 8443;
  - o IP é conferido **na conexão**, o que também barra DNS rebinding, e de novo a cada redirect;
  - ficam bloqueadas as redes privadas, loopback, link-local, metadados de nuvem e as faixas reservadas.
- O corpo das páginas nunca volta ao navegador, só o status e os links. O HTML é lido até 2 MB.
- `noindex`, `robots.txt` com `Disallow: /` (exceto `/sobre/`) e CSP restrita.

### Página de apresentação (`/sobre/`)

https://validaurl.biazin.com.br/sobre/ é uma landing estática (`web/public/sobre/`) e a única parte indexável do site. O portão deixa passar sem cookie só `/sobre/`, `/robots.txt` e `/sitemap.xml`, e troca o `X-Robots-Tag` de `/sobre/` para `index, follow`. O app (`/`) e as Functions (`/api/*`) continuam atrás do portão. O `sitemap.xml` lista só `/sobre/`.

### Estatísticas de acesso

O app (`/`) e a landing (`/sobre/`) carregam o beacon do Cloudflare Web Analytics (sem cookies; o token do site é público). A CSP em `web/netlify.toml` libera só `https://static.cloudflareinsights.com` em `script-src` (além do cdnjs) e `https://cloudflareinsights.com` em `connect-src`; `web/test/analytics.test.ts` confere. A mudança entrou sem trocar o número da versão, porque o teste de paridade (`tests/teste_cli_versao.py`) exige web = desktop.

### Imagem de compartilhamento

`web/public/sobre/og.png` (1200x630, PNG, menos de 300 KB) é o `og:image` e o `twitter:image` de `/sobre/`. Fica em `/sobre/` porque o portão só libera para robôs `/sobre/`, `/sobre/sobre.css`, `/sobre/og.png`, `/robots.txt`, `/sitemap.xml` e `/llms.txt`; fora disso a prévia de link (WhatsApp, Slack, X) receberia o desafio do portão. `web/test/og.test.ts` confere as metatags, o arquivo e a passagem pelo portão. A imagem foi gerada de um HTML com o Edge headless (`--screenshot`, `--window-size=1200,630`). Também entrou sem trocar o número da versão (web 0.6.3, desktop 0.6.0), porque o teste de paridade exige web = desktop.

### Variáveis no Netlify

| Variável | Para quê |
|---|---|
| `PORTAO_SEGREDO` | obrigatória (32+ caracteres aleatórios). Sem ela, o site responde 500 de propósito |
| `RESEND_API_KEY`, `AVISO_REMETENTE` | e-mail dos monitores (opcional) |
| `VAPID_PUBLICA`, `VAPID_PRIVADA`, `VAPID_CONTATO` | notificação push (opcional): `npx web-push generate-vapid-keys` |

### Desenvolvimento

```
cd web
npm install
npm test                 # node --test: portão, SSRF, Functions, monitores (servidor HTTP local)
npm run typecheck
npm run build && netlify dev        # http://localhost:8888 (serve o build de verdade)
node scripts/fumaca.mjs --monitor   # Chrome headless contra o netlify dev
node scripts/fumaca.mjs --url=https://validaurl.biazin.com.br
netlify deploy --build --prod
```

## Licença

MIT.

## Código de conduta

Veja [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Visibilidade para agentes de IA

`web/public/llms.txt` descreve o programa para assistentes de IA (padrão llmstxt.org). O portão deixa passar só `/llms.txt`, `/robots.txt`, `/sitemap.xml` e `/sobre/`; `robots.txt` libera os rastreadores de IA conhecidos para essas páginas.
