#!/usr/bin/env python3
"""
Coletor CTI & GRC para curadoria em lote via Pull Request.
Fontes: CISA KEV, Ransomware.live (opcional via env) e feeds RSS de cibersegurança.
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import feedparser
import requests

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
CASOS_PATH = DATA_DIR / "casos.json"
VISTOS_PATH = DATA_DIR / "vistos.json"
SAUDE_PATH = DATA_DIR / "saude_feeds.json"
PR_BODY_PATH = DATA_DIR / "pr_body.md"

HTTP_TIMEOUT = 10
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/128.0.0.0 Safari/537.36 ObservatorioCTIGRC/1.0"
)

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
RANSOMWARE_LIVE_URL = "https://api-pro.ransomware.live/victims/recent"

RSS_FEEDS = [
    {
        "nome": "BleepingComputer",
        "url": "https://www.bleepingcomputer.com/feed/",
        "tipo": "rss",
    },
    {
        "nome": "The Hacker News",
        "url": "https://feeds.feedburner.com/TheHackersNews",
        "tipo": "rss",
    },
    {
        "nome": "CISA Advisories",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        "tipo": "rss",
    },
]

CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
HTML_TAG_REGEX = re.compile(r"<[^>]+>")
CTRL_CHAR_REGEX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

NOISE_PATTERNS = [
    r"\bhow to\b",
    r"\bcomo proteger\b",
    r"\bbest practices\b",
    r"\bmelhores pr[aá]ticas\b",
    r"\bhabits\b",
    r"\bpodcast\b",
    r"\bwebinar\b",
    r"\bopinion\b",
    r"\bopini[aã]o\b",
    r"\bmarket\s+(size|report|forecast)\b",
    r"\btop\s+\d+\s+(tips|ways|tools)\b",
    r"\bguide\s+to\b",
    r"\bchecklist\b",
    r"\bsponsored\b",
]

CONCRETE_INCIDENT_PATTERNS = [
    r"\bransomware\b",
    r"\bdata\s+breach\b",
    r"\bvazamento\b",
    r"\bzero[- ]day\b",
    r"\bexploited\b",
    r"\bexplora[çc][aã]o\b",
    r"\battack(ed|s)?\b",
    r"\bataque\b",
    r"\bcompromis(ed|e)\b",
    r"\bexfiltrat(ed|ion)\b",
    r"\bleak(ed|s)?\b",
    r"\bphishing\b",
    r"\bmalware\b",
    r"\bbackdoor\b",
    r"\bsupply[- ]chain\b",
    r"\bddos\b",
    r"\bintrusion\b",
    r"\bsequestro de dados\b",
]

BRASIL_TERMS = [
    "brazil", "brasil", "brasileir", ".gov.br", ".com.br",
    "anpd", "cert.br", "pix", "sus ", "serpro", "dataprev",
]
LATAM_TERMS = [
    "latam", "latin america", "américa latina", "argentina", "chile",
    "colombia", "mexico", "méxico", "peru", "uruguay", "paraguay",
]

VECTOR_MAPPINGS: dict[str, dict[str, Any]] = {
    "ransomware": {
        "mitre": ["T1486", "T1490", "T1078"],
        "mitre_taticas": ["Initial Access", "Impact", "Defense Evasion"],
        "nist": ["PR.AA", "PR.DS", "DE.CM", "RS.MI", "RC.RP"],
        "cobit": ["DSS04", "DSS05", "APO12", "APO13"],
    },
    "vuln": {
        "mitre": ["T1190", "T1068", "T1059"],
        "mitre_taticas": ["Initial Access", "Execution", "Privilege Escalation"],
        "nist": ["ID.RA", "PR.PS", "DE.CM", "RS.MI"],
        "cobit": ["BAI06", "BAI10", "DSS05", "APO12"],
    },
    "vazamento": {
        "mitre": ["T1530", "T1567", "T1078"],
        "mitre_taticas": ["Collection", "Exfiltration", "Credential Access"],
        "nist": ["PR.DS", "DE.AE", "RS.CO", "GV.RM"],
        "cobit": ["APO14", "DSS05", "MEA03", "EDM03"],
    },
    "phishing": {
        "mitre": ["T1566", "T1078", "T1110"],
        "mitre_taticas": ["Initial Access", "Credential Access", "Persistence"],
        "nist": ["PR.AA", "DE.CM", "RS.MA", "RS.CO"],
        "cobit": ["DSS02", "DSS05", "APO13", "MEA02"],
    },
    "supply": {
        "mitre": ["T1195", "T1199", "T1498"],
        "mitre_taticas": ["Initial Access", "Execution", "Impact"],
        "nist": ["GV.SC", "ID.RA", "PR.IR", "RC.RP"],
        "cobit": ["APO10", "APO12", "DSS04", "EDM03"],
    },
}


def sanitizar_texto(texto: str | None, limite: int) -> str:
    """Remove tags HTML, caracteres de controle e limita comprimento."""
    if not texto:
        return ""
    limpo = html.unescape(str(texto))
    limpo = HTML_TAG_REGEX.sub(" ", limpo)
    limpo = CTRL_CHAR_REGEX.sub("", limpo)
    limpo = re.sub(r"\s+", " ", limpo).strip()
    if len(limpo) > limite:
        limpo = limpo[: limite - 1].rstrip() + "…"
    return limpo


def validar_url_https(url: str | None) -> str:
    """Permite estritamente URLs com esquema https://."""
    if not url or not isinstance(url, str):
        return ""
    candidata = url.strip()
    try:
        parsed = urlparse(candidata)
    except ValueError:
        return ""
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return ""
    return candidata


def escapar_markdown(texto: str) -> str:
    """Escapa caracteres Markdown para prevenir Markdown Injection em tabelas de PR."""
    if not texto:
        return ""
    escapado = texto.replace("\\", "\\\\")
    for ch in ("|", "[", "]", "(", ")"):
        escapado = escapado.replace(ch, f"\\{ch}")
    return escapado.replace("\n", " ").replace("\r", " ")


def extrair_cves(texto: str) -> list[str]:
    return sorted({m.upper() for m in CVE_REGEX.findall(texto or "")})


def eh_incidente_real(
    titulo: str,
    resumo: str,
    tipo_feed: str,
    cves: list[str],
) -> bool:
    """Filtro anti-ruído: descarta artigos educativos/mercado sem CVE nem ataque concreto."""
    if tipo_feed in ("cisa_kev", "ransomware_live"):
        return True
    if cves:
        return True

    corpus = f"{titulo} {resumo}".lower()
    tem_ruido = any(re.search(pat, corpus) for pat in NOISE_PATTERNS)
    tem_indicio = any(re.search(pat, corpus) for pat in CONCRETE_INCIDENT_PATTERNS)

    if tem_ruido and not tem_indicio:
        return False
    return tem_indicio


def gerar_hash_dedup(titulo: str, url: str) -> str:
    normalizado = re.sub(r"\W+", " ", titulo.lower()).strip()
    base = f"{normalizado}|{url.lower().strip()}"
    return hashlib.sha256(base.encode("utf-8")).hexdigest()


def classificar_regiao(texto: str) -> str:
    low = texto.lower()
    if any(t in low for t in BRASIL_TERMS):
        return "Brasil"
    if any(t in low for t in LATAM_TERMS):
        return "LATAM"
    return "Global"


def classificar_vetor(texto: str, tipo_feed: str, cves: list[str]) -> str:
    if tipo_feed == "ransomware_live":
        return "ransomware"
    if tipo_feed == "cisa_kev":
        return "vuln"
    low = texto.lower()
    if any(k in low for k in ("ransomware", "lockbit", "alphv", "akira", "play ", "extortion", "sequestro")):
        return "ransomware"
    if any(k in low for k in ("supply chain", "cadeia de suprimentos", "ddos", "terceiro", "fornecedor")):
        return "supply"
    if any(k in low for k in ("phishing", "credential", "credencia", "mfa fatigue", "bec ")):
        return "phishing"
    if any(k in low for k in ("breach", "vazamento", "exfiltrat", "bucket", "exposed database", "leak")):
        return "vazamento"
    if cves or any(k in low for k in ("zero-day", "zero day", "rce", "vulnerab", "patch")):
        return "vuln"
    return "vazamento"


def classificar_severidade(vetor: str, tipo_feed: str, cves: list[str]) -> str:
    if tipo_feed in ("cisa_kev", "ransomware_live") or vetor == "ransomware":
        return "Crítica"
    if cves or vetor in ("vuln", "supply"):
        return "Alta"
    return "Média"


def carregar_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def salvar_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


def coletar_cisa_kev(session: requests.Session) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    agora = datetime.now(timezone.utc).isoformat()
    try:
        resp = session.get(CISA_KEV_URL, timeout=HTTP_TIMEOUT)
        resp.raise_for_status()
        payload = resp.json()
        vulns = payload.get("vulnerabilities", [])[:15]
        itens = []
        for v in vulns:
            cve = sanitizar_texto(v.get("cveID", ""), 40).upper()
            titulo = sanitizar_texto(
                f"{cve}: {v.get('vendorProject', '')} {v.get('product', '')} - {v.get('vulnerabilityName', '')}",
                240,
            )
            resumo = sanitizar_texto(v.get("shortDescription", ""), 600)
            url = validar_url_https(f"https://nvd.nist.gov/vuln/detail/{cve}") if cve else ""
            itens.append(
                {
                    "titulo": titulo,
                    "resumo": resumo,
                    "url": url,
                    "fonte": "CISA KEV",
                    "tipo_feed": "cisa_kev",
                    "data": sanitizar_texto(v.get("dateAdded", agora[:10]), 20),
                    "cves": [cve] if cve else [],
                }
            )
        return itens, {"fonte": "CISA KEV", "status": "ok", "itens": len(itens), "atualizado_em": agora}
    except Exception as exc:
        return [], {"fonte": "CISA KEV", "status": "erro", "detalhe": sanitizar_texto(str(exc), 160), "itens": 0, "atualizado_em": agora}


def coletar_ransomware_live(session: requests.Session) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    agora = datetime.now(timezone.utc).isoformat()
    api_key = os.environ.get("RANSOMWARE_LIVE_API_KEY", "").strip()
    if not api_key:
        return [], {
            "fonte": "Ransomware.live",
            "status": "ignorado",
            "detalhe": "RANSOMWARE_LIVE_API_KEY ausente; coleta pulada sem erro.",
            "itens": 0,
            "atualizado_em": agora,
        }
    try:
        resp = session.get(
            RANSOMWARE_LIVE_URL,
            headers={"X-API-KEY": api_key},
            timeout=HTTP_TIMEOUT,
        )
        resp.raise_for_status()
        victims = resp.json()
        if isinstance(victims, dict):
            victims = victims.get("victims", [])
        itens = []
        for v in victims[:15]:
            vitima = sanitizar_texto(v.get("victim") or v.get("post_title") or "Organização", 120)
            grupo = sanitizar_texto(v.get("group") or v.get("group_name") or "Grupo desconhecido", 60)
            pais = sanitizar_texto(v.get("country") or "", 40)
            titulo = sanitizar_texto(f"Ransomware {grupo} reivindica ataque contra {vitima} ({pais or 'Global'})", 240)
            resumo = sanitizar_texto(v.get("description") or f"Incidente de ransomware atribuído ao grupo {grupo}.", 600)
            url = validar_url_https(v.get("claim_url") or v.get("post_url") or "https://www.ransomware.live/")
            itens.append(
                {
                    "titulo": titulo,
                    "resumo": resumo,
                    "url": url,
                    "fonte": "Ransomware.live",
                    "tipo_feed": "ransomware_live",
                    "data": sanitizar_texto(str(v.get("discovered") or agora[:10])[:10], 20),
                    "cves": [],
                }
            )
        return itens, {"fonte": "Ransomware.live", "status": "ok", "itens": len(itens), "atualizado_em": agora}
    except Exception as exc:
        return [], {"fonte": "Ransomware.live", "status": "erro", "detalhe": sanitizar_texto(str(exc), 160), "itens": 0, "atualizado_em": agora}


def coletar_rss(session: requests.Session) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    agora = datetime.now(timezone.utc).isoformat()
    todos_itens: list[dict[str, Any]] = []
    saude: list[dict[str, Any]] = []
    for feed_cfg in RSS_FEEDS:
        nome = feed_cfg["nome"]
        url_feed = feed_cfg["url"]
        try:
            resp = session.get(url_feed, timeout=HTTP_TIMEOUT)
            resp.raise_for_status()
            parsed = feedparser.parse(resp.content)
            count = 0
            for entry in parsed.entries[:12]:
                titulo = sanitizar_texto(entry.get("title", ""), 240)
                resumo = sanitizar_texto(entry.get("summary") or entry.get("description") or "", 600)
                link = validar_url_https(entry.get("link", ""))
                if not titulo or not link:
                    continue
                cves = extrair_cves(f"{titulo} {resumo}")
                todos_itens.append(
                    {
                        "titulo": titulo,
                        "resumo": resumo,
                        "url": link,
                        "fonte": nome,
                        "tipo_feed": "rss",
                        "data": agora[:10],
                        "cves": cves,
                    }
                )
                count += 1
            saude.append({"fonte": nome, "status": "ok", "itens": count, "atualizado_em": agora})
        except Exception as exc:
            saude.append(
                {
                    "fonte": nome,
                    "status": "erro",
                    "detalhe": sanitizar_texto(str(exc), 160),
                    "itens": 0,
                    "atualizado_em": agora,
                }
            )
    return todos_itens, saude


def montar_pr_body(novos_casos: list[dict[str, Any]]) -> str:
    linhas = [
        "# Quarentena CTI — Lote de Curadoria",
        "",
        f"Foram coletados **{len(novos_casos)}** novos candidatos para revisão editorial.",
        "",
        "## Instruções Rápidas de Curadoria",
        "- Para **aprovar** um caso, mantenha-o em `data/casos.json` e faça o **Merge** deste PR.",
        "- Para **descartar** um falso positivo, remova apenas o objeto correspondente de `data/casos.json`, **mantendo o hash em `data/vistos.json`** para evitar reentrada nos próximos lotes.",
        "",
        "| ID | Data | Fonte | Região | Vetor | Severidade | Título |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for c in novos_casos:
        linhas.append(
            f"| {escapar_markdown(c['id'])} "
            f"| {escapar_markdown(c['data'])} "
            f"| {escapar_markdown(c['fonte'])} "
            f"| {escapar_markdown(c['regiao'])} "
            f"| {escapar_markdown(c['vetor'])} "
            f"| {escapar_markdown(c['severidade'])} "
            f"| {escapar_markdown(c['titulo'])} |"
        )
    linhas.append("")
    return "\n".join(linhas)


def main() -> int:
    casos: list[dict[str, Any]] = carregar_json(CASOS_PATH, [])
    vistos: dict[str, Any] = carregar_json(VISTOS_PATH, {"hashes": [], "cves": []})
    hashes_vistos = set(vistos.get("hashes", []))
    cves_vistos = set(vistos.get("cves", []))

    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "application/json, application/xml, text/xml, */*"})

    candidatos: list[dict[str, Any]] = []
    saude_feeds: list[dict[str, Any]] = []

    kev_itens, kev_saude = coletar_cisa_kev(session)
    candidatos.extend(kev_itens)
    saude_feeds.append(kev_saude)

    rw_itens, rw_saude = coletar_ransomware_live(session)
    candidatos.extend(rw_itens)
    saude_feeds.append(rw_saude)

    rss_itens, rss_saude = coletar_rss(session)
    candidatos.extend(rss_itens)
    saude_feeds.extend(rss_saude)

    novos_casos: list[dict[str, Any]] = []
    for item in candidatos:
        if not eh_incidente_real(item["titulo"], item["resumo"], item["tipo_feed"], item["cves"]):
            continue
        url_segura = validar_url_https(item["url"])
        if not url_segura:
            continue

        h = gerar_hash_dedup(item["titulo"], url_segura)
        if h in hashes_vistos:
            continue
        if item["cves"] and all(c in cves_vistos for c in item["cves"]) and item["tipo_feed"] == "cisa_kev":
            continue

        corpus = f"{item['titulo']} {item['resumo']}"
        vetor = classificar_vetor(corpus, item["tipo_feed"], item["cves"])
        regiao = classificar_regiao(corpus)
        severidade = classificar_severidade(vetor, item["tipo_feed"], item["cves"])
        mapa = VECTOR_MAPPINGS[vetor]

        caso_id = f"cti-{item['data'].replace('-', '')}-{h[:8]}"
        novo = {
            "id": caso_id,
            "data": item["data"],
            "titulo": item["titulo"],
            "resumo": item["resumo"],
            "fonte": item["fonte"],
            "url": url_segura,
            "regiao": regiao,
            "vetor": vetor,
            "severidade": severidade,
            "cves": item["cves"],
            "mitre": mapa["mitre"],
            "mitre_taticas": mapa["mitre_taticas"],
            "nist": mapa["nist"],
            "cobit": mapa["cobit"],
            "lgpd_relevante": vetor in ("ransomware", "vazamento", "phishing"),
        }
        novos_casos.append(novo)
        hashes_vistos.add(h)
        cves_vistos.update(item["cves"])

    if novos_casos:
        casos = novos_casos + casos
        salvar_json(CASOS_PATH, casos)

    salvar_json(
        VISTOS_PATH,
        {
            "atualizado_em": datetime.now(timezone.utc).isoformat(),
            "hashes": sorted(hashes_vistos),
            "cves": sorted(cves_vistos),
        },
    )
    salvar_json(
        SAUDE_PATH,
        {
            "ultima_execucao": datetime.now(timezone.utc).isoformat(),
            "feeds": saude_feeds,
        },
    )
    PR_BODY_PATH.write_text(montar_pr_body(novos_casos), encoding="utf-8")
    print(f"Coleta concluída: {len(novos_casos)} novos candidatos.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
