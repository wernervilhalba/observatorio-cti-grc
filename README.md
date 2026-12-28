# Observatório CTI & GRC - Criado 100 % com Antigravity

Observatório estático de **Cyber Threat Intelligence (CTI)**, **Governança, Riscos e Conformidade (GRC)** e resposta a incidentes sob a **LGPD (Lei nº 13.709/2018)** e a **Resolução CD/ANPD nº 15/2024**, hospedado no **GitHub Pages** sem backend nem banco de dados.

## Arquitetura GitOps Híbrida (Opção 3)

O pipeline em [.github/workflows/coleta-lote.yml](.github/workflows/coleta-lote.yml) executa a cada 6 horas (ou via `workflow_dispatch`) em 3 jobs encadeados sem necessidade de PAT:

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

## Aviso Legal

> Simulador e observatório de apoio técnico e educacional baseado na LGPD (Art. 48) e na Resolução CD/ANPD nº 15/2024. Os resultados são referenciais e não substituem a análise formal do Encarregado (DPO) ou assessoria jurídica em incidentes reais.
