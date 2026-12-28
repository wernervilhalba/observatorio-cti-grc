# Observatório CTI & GRC - Criado 100 % com Antigravity

Observatório estático de **Cyber Threat Intelligence (CTI)**, **Governança, Riscos e Conformidade (GRC)** e resposta a incidentes sob a **LGPD (Lei nº 13.709/2018)** e a **Resolução CD/ANPD nº 15/2024**, hospedado no **GitHub Pages** sem backend nem banco de dados.

**Site publicado:** [https://wernervilhalba.github.io/observatorio-cti-grc/](https://wernervilhalba.github.io/observatorio-cti-grc/)

## Arquitetura GitOps Híbrida

O pipeline em [.github/workflows/coleta-lote.yml](.github/workflows/coleta-lote.yml) executa a cada 6 horas (ou via `workflow_dispatch`) em 3 jobs encadeados, autenticando-se exclusivamente com o **`GITHUB_TOKEN` nativo** do GitHub Actions (com permissões mínimas por job), sem necessidade de tokens pessoais (`PAT`):

1. **`coleta-auto` (`--modo auto`)**: coleta fontes estruturadas de baixo ruído (**CISA KEV** e **Ransomware.live**), marca os casos com `origem_curadoria: "auto_estruturado"`, atualiza `data/casos.json`, `data/vistos.json`, `data/saude_feeds.json` e `data/mapa_ataques.json`, sela a cadeia SHA-256 via `scripts/selar_auditoria.py` e faz commit direto na `main` com `[skip ci]`.
2. **`deploy-auto`**: quando `coleta-auto` registra novos dados, monta `_site/` (`site/` na raiz + `data/` em `_site/data/`) e publica automaticamente no GitHub Pages.
3. **`quarentena-rss` (`--modo rss`)**: coleta feeds RSS abertos com filtro anti-ruído (`eh_incidente_real`), marca candidatos com `origem_curadoria: "curadoria_pr"` e, somente quando há novos candidatos (`novos_rss > 0`), abre ou atualiza um Pull Request na branch `cti/quarentena-lote` para revisão editorial humana antes do merge na `main`.

Pushes manuais na `main` e merges de Pull Requests disparam [.github/workflows/auditoria-deploy.yml](.github/workflows/auditoria-deploy.yml) (ignorando commits com `[skip ci]`), selando novos blocos em `data/audit_log.json` e republicando o GitHub Pages.

## Configuração de Segredos (`RANSOMWARE_LIVE_API_KEY`)

- Acesse **Settings → Secrets and variables → Actions → New repository secret** no repositório GitHub.
- Crie a secret `RANSOMWARE_LIVE_API_KEY` com sua chave da API Pro do Ransomware.live.
- Caso a variável não esteja configurada, o coletor ignora a fonte graciosamente sem interromper o pipeline.

## Preview Local

Para testar localmente reproduzindo exatamente a estrutura publicada no GitHub Pages (`site/` na raiz + `./data/`):

```powershell
python -m py_compile scripts/coletor.py scripts/selar_auditoria.py
python scripts/selar_auditoria.py
```

Sirva um diretório de preview contendo `site/*` na raiz e `data/*.json` em `./data/` (por exemplo, `python -m http.server 8765 --directory <pasta_preview>`) e acesse `http://localhost:8765`.

## Metodologia, Atribuição e Limitações Técnicas

- **Base Cartográfica:** mapa mundi vetorial derivado de `Simplemaps.com — World Map SVG (MIT License, Robinson)`, conforme registrado no campo `"fonte"` de `data/mapa_paises.json`.
- **Classificação Determinística de Criticidade:** os incidentes são categorizados por regras estritamente determinísticas e auditáveis (sem inferência por modelos generativos), cruzando fonte estruturada, exploração ativa confirmada (ex.: catálogo CISA KEV e vítimas confirmadas de ransomware), vetor técnico e severidade reportada nos níveis `critica`, `alta`, `media`, `baixa` ou fallback explícito `nao_classificada` quando a fonte original não informa indicadores suficientes.
- **Cabeçalhos HTTP no GitHub Pages:** o GitHub Pages estático não suporta configuração de cabeçalhos HTTP de resposta customizados (como `Content-Security-Policy` via header, `X-Frame-Options` ou `frame-ancestors`). Por isso, o endurecimento de execução (`default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'`) é aplicado via tag `<meta http-equiv="Content-Security-Policy">`.
- **Limite da Cadeia SHA-256 no Git:** o arquivo `data/audit_log.json` versionado no próprio repositório garante rastreabilidade editorial, batimento cruzado contra `data/casos.json` no navegador (Web Crypto API) e detecção imediata de divergências acidentais, mas não impede que um detentor de permissão privilegiada de escrita/reescrita no Git recalcule toda a cadeia. Como evolução futura de não-repúdio externo, prevê-se ancoragem criptográfica independente via assinaturas **GPG** ou **Sigstore/Cosign**.

## Aviso Legal

> Simulador e observatório de apoio técnico e educacional baseado na LGPD (Art. 48) e na Resolução CD/ANPD nº 15/2024. Os resultados são referenciais e não substituem a análise formal do Encarregado (DPO) ou assessoria jurídica em incidentes reais.
