#!/usr/bin/env python3
"""
Coletor CTI & GRC Híbrido (Opção 3):
  --modo auto : fontes estruturadas de baixo ruído (CISA KEV e Ransomware.live)
  --modo rss  : feeds RSS abertos para curadoria via Pull Request em lote
"""

from __future__ import annotations

import argparse
import email.utils
import hashlib
import html
import importlib
import json
import os
import re
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
CASOS_PATH = DATA_DIR / "casos.json"
VISTOS_PATH = DATA_DIR / "vistos.json"
SAUDE_PATH = DATA_DIR / "saude_feeds.json"
MAPA_ATAQUES_PATH = DATA_DIR / "mapa_ataques.json"
PR_BODY_PATH = DATA_DIR / "pr_body.md"

HTTP_TIMEOUT = 10
MAX_NOVOS_POR_LOTE = 25
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/128.0.0.0 Safari/537.36 ObservatorioCTIGRC/2.0"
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
    "anpd", "cert.br", "pix", "serpro", "dataprev",
]
LATAM_TERMS = [
    "latam", "latin america", "américa latina", "argentina", "chile",
    "colombia", "mexico", "méxico", "peru", "uruguay", "paraguay",
]

COUNTRY_ALIASES: dict[str, str] = {
    "BR": "BR", "BRAZIL": "BR", "BRASIL": "BR",
    "US": "US", "USA": "US", "UNITED STATES": "US", "EUA": "US",
    "GB": "GB", "UK": "GB", "UNITED KINGDOM": "GB", "REINO UNIDO": "GB",
    "DE": "DE", "GERMANY": "DE", "ALEMANHA": "DE",
    "CA": "CA", "CANADA": "CA", "CANADÁ": "CA",
    "FR": "FR", "FRANCE": "FR", "FRANÇA": "FR",
    "IT": "IT", "ITALY": "IT", "ITÁLIA": "IT",
    "ES": "ES", "SPAIN": "ES", "ESPANHA": "ES",
    "NL": "NL", "NETHERLANDS": "NL", "HOLANDA": "NL",
    "PL": "PL", "POLAND": "PL", "POLÔNIA": "PL",
    "RU": "RU", "RUSSIA": "RU", "RÚSSIA": "RU",
    "UA": "UA", "UKRAINE": "UA", "UCRÂNIA": "UA",
    "CN": "CN", "CHINA": "CN",
    "JP": "JP", "JAPAN": "JP", "JAPÃO": "JP",
    "KR": "KR", "SOUTH KOREA": "KR", "COREIA DO SUL": "KR",
    "IN": "IN", "INDIA": "IN", "ÍNDIA": "IN",
    "AU": "AU", "AUSTRALIA": "AU", "AUSTRÁLIA": "AU",
    "MX": "MX", "MEXICO": "MX", "MÉXICO": "MX",
    "AR": "AR", "ARGENTINA": "AR",
    "CO": "CO", "COLOMBIA": "CO", "COLÔMBIA": "CO",
    "CL": "CL", "CHILE": "CL",
    "PE": "PE", "PERU": "PE",
    "ZA": "ZA", "SOUTH AFRICA": "ZA", "ÁFRICA DO SUL": "ZA",
    "EG": "EG", "EGYPT": "EG", "EGITO": "EG",
    "NG": "NG", "NIGERIA": "NG", "NIGÉRIA": "NG",
    "TR": "TR", "TURKEY": "TR", "TURQUIA": "TR",
    "IL": "IL", "ISRAEL": "IL",
    "AE": "AE", "UAE": "AE", "UNITED ARAB EMIRATES": "AE",
    "SG": "SG", "SINGAPORE": "SG", "SINGAPURA": "SG",
    "ID": "ID", "INDONESIA": "ID", "INDONÉSIA": "ID",
}

LATAM_ISOS = {"BR", "MX", "AR", "CO", "CL", "PE"}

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
        "mitre": ["T1195", "T1199"],
        "mitre_taticas": ["Initial Access", "Execution", "Lateral Movement"],
        "nist": ["GV.SC", "ID.RA", "PR.IR", "RC.RP"],
        "cobit": ["APO10", "APO12", "DSS04", "EDM03"],
    },
    "ddos": {
        "mitre": ["T1498", "T1499"],
        "mitre_taticas": ["Impact"],
        "nist": ["PR.IR", "DE.CM", "RS.MI", "RC.RP"],
        "cobit": ["DSS04", "DSS05", "APO12"],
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


def classificar_pais_iso(texto: str, pais_explicito: str | None = None) -> str | None:
    if pais_explicito:
        chave = sanitizar_texto(pais_explicito, 40).upper()
        if chave in COUNTRY_ALIASES:
            return COUNTRY_ALIASES[chave]
        if len(chave) == 2 and chave.isalpha():
            return chave

    low = (texto or "").lower()
    if any(t in low for t in BRASIL_TERMS):
        return "BR"
    for alias, iso in COUNTRY_ALIASES.items():
        if (len(alias) > 2 or alias == "UK") and re.search(rf"\b{re.escape(alias.lower())}\b", low):
            return iso
    return None


def classificar_regiao(texto: str, pais_iso: str | None = None) -> str:
    if pais_iso == "BR":
        return "Brasil"
    if pais_iso in LATAM_ISOS:
        return "LATAM"
    low = (texto or "").lower()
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
    if any(k in low for k in ("ddos", "denial of service", "negação de serviço", "amplification", "botnet")):
        return "ddos"
    if any(k in low for k in ("supply chain", "supply-chain", "cadeia de suprimentos", "terceiro", "fornecedor")):
        return "supply"
    if any(k in low for k in ("phishing", "credential", "credencia", "mfa fatigue", "bec ")):
        return "phishing"
    if any(k in low for k in ("breach", "vazamento", "exfiltrat", "bucket", "exposed database", "leak")):
        return "vazamento"
    if cves or any(k in low for k in ("zero-day", "zero day", "rce", "vulnerab", "patch")):
        return "vuln"
    return "vazamento"


CRITICIDADE_LABELS = {
    "critica": "Crítica",
    "alta": "Alta",
    "media": "Média",
    "baixa": "Baixa",
    "nao_classificada": "Não classificada",
}


def classificar_criticidade(
    texto: str,
    vetor: str,
    tipo_feed: str,
    cves: list[str],
    severidade_fonte: str | None = None,
    known_ransomware: bool = False,
) -> str:
    """
    Regra determinística de criticidade (sem inventar CVSS):
    - critica: Ransomware ativo (Ransomware.live ou vetor ransomware) ou CISA KEV com ransomware/RCE.
    - alta: Demais itens CISA KEV, vulnerabilidades com CVE ou cadeia de suprimentos,
            ou vazamento relevante envolvendo dados pessoais/LGPD.
    - media: Phishing, DDoS ou incidente concreto sem indicador crítico explícito.
    - baixa: Quando explicitamente classificado como baixa pela fonte.
    - nao_classificada: Ausência de severidade ou indicador determinístico na fonte.
    """
    if severidade_fonte:
        norm = severidade_fonte.strip().lower()
        if norm in ("critica", "crítica", "critical"):
            return "critica"
        if norm in ("alta", "high"):
            return "alta"
        if norm in ("media", "média", "medium"):
            return "media"
        if norm in ("baixa", "low"):
            return "baixa"

    low = (texto or "").lower()
    if tipo_feed == "ransomware_live" or vetor == "ransomware":
        return "critica"
    if tipo_feed == "cisa_kev":
        if known_ransomware or any(k in low for k in ("ransomware", "remote code execution", "execução remota", "rce")):
            return "critica"
        return "alta"
    if vetor == "vazamento" and any(k in low for k in ("cpf", "dados pessoais", "pii", "lgpd", "pacientes", "senhas", "credentials")):
        return "alta"
    if cves or vetor in ("vuln", "supply"):
        return "alta"
    if vetor in ("phishing", "ddos", "vazamento"):
        return "media"
    return "nao_classificada"


def classificar_severidade(vetor: str, tipo_feed: str, cves: list[str], texto: str = "") -> str:
    crit = classificar_criticidade(texto, vetor, tipo_feed, cves)
    return CRITICIDADE_LABELS.get(crit, "Não classificada")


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


def escrever_github_output(pares: dict[str, str]) -> None:
    out_file = os.environ.get("GITHUB_OUTPUT", "").strip()
    if not out_file:
        return
    with open(out_file, "a", encoding="utf-8") as fh:
        for k, v in pares.items():
            fh.write(f"{k}={v}\n")


def escrever_step_summary(linhas: list[str]) -> None:
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_file:
        return
    with open(summary_file, "a", encoding="utf-8") as fh:
        fh.write("\n".join(linhas) + "\n")


class HttpClient:
    """Cliente HTTP com preferência por requests (em CI) e fallback stdlib (urllib.request)."""

    def __init__(self, headers: dict[str, str]) -> None:
        self._headers = dict(headers)
        self._session: Any = None
        try:
            req_mod = importlib.import_module("requests")
            sess = req_mod.Session()
            sess.headers.update(self._headers)
            self._session = sess
        except ModuleNotFoundError:
            self._session = None

    def get_bytes(self, url: str, extra_headers: dict[str, str] | None = None) -> bytes:
        merged = dict(self._headers)
        if extra_headers:
            merged.update(extra_headers)
        if self._session is not None:
            resp = self._session.get(url, headers=extra_headers, timeout=HTTP_TIMEOUT)
            resp.raise_for_status()
            return bytes(resp.content)
        req = urllib.request.Request(url, headers=merged, method="GET")
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:  # noqa: S310
            status = getattr(resp, "status", 200)
            if status >= 400:
                raise RuntimeError(f"HTTP {status} para {url}")
            return bytes(resp.read())

    def get_json(self, url: str, extra_headers: dict[str, str] | None = None) -> Any:
        raw = self.get_bytes(url, extra_headers=extra_headers)
        return json.loads(raw.decode("utf-8"))


def extrair_data_iso_rss(valor_raw: str | None, fallback_iso: str) -> str:
    """Converte pubDate (RFC 2822) ou ISO-8601 de item RSS/Atom em YYYY-MM-DD."""
    if not valor_raw:
        return fallback_iso
    texto = str(valor_raw).strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}", texto):
        return texto[:10]
    try:
        dt = email.utils.parsedate_to_datetime(texto)
        return dt.astimezone(timezone.utc).date().isoformat()
    except (TypeError, ValueError, IndexError):
        return fallback_iso


def parsear_entradas_feed(raw_bytes: bytes, fallback_iso: str) -> list[dict[str, str]]:
    """Extrai entradas de feed RSS 2.0 / Atom usando feedparser (se disponível) ou stdlib XML."""
    try:
        fp_mod = importlib.import_module("feedparser")
        parsed = fp_mod.parse(raw_bytes)
        resultados: list[dict[str, str]] = []
        for entry in list(getattr(parsed, "entries", []))[:12]:
            pub_raw = entry.get("published") or entry.get("updated") or ""
            resultados.append(
                {
                    "title": str(entry.get("title") or ""),
                    "summary": str(entry.get("summary") or entry.get("description") or ""),
                    "link": str(entry.get("link") or ""),
                    "date": extrair_data_iso_rss(str(pub_raw), fallback_iso),
                }
            )
        return resultados
    except ModuleNotFoundError:
        pass

    root = ET.fromstring(raw_bytes)
    entradas_xml: list[dict[str, str]] = []
    for elem in root.iter():
        tag = elem.tag.split("}")[-1].lower()
        if tag not in ("item", "entry"):
            continue
        titulo = ""
        resumo = ""
        link = ""
        pub = ""
        for child in elem:
            ctag = child.tag.split("}")[-1].lower()
            txt = (child.text or "").strip()
            if ctag == "title" and not titulo:
                titulo = txt
            elif ctag in ("description", "summary", "content") and not resumo:
                resumo = txt
            elif ctag == "link" and not link:
                link = (child.attrib.get("href") or txt).strip()
            elif ctag in ("pubdate", "published", "updated") and not pub:
                pub = txt
        entradas_xml.append(
            {
                "title": titulo,
                "summary": resumo,
                "link": link,
                "date": extrair_data_iso_rss(pub, fallback_iso),
            }
        )
        if len(entradas_xml) >= 12:
            break
    return entradas_xml


def coletar_cisa_kev(client: HttpClient) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    agora = datetime.now(timezone.utc).isoformat()
    try:
        payload = client.get_json(CISA_KEV_URL)
        vulns_raw = payload.get("vulnerabilities", []) if isinstance(payload, dict) else []
        vulns = vulns_raw[:15] if isinstance(vulns_raw, list) else []
        itens: list[dict[str, Any]] = []
        for v in vulns:
            if not isinstance(v, dict):
                continue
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
                    "pais_explicito": None,
                    "grupo_ransomware": None,
                    "known_ransomware": str(v.get("knownRansomwareCampaignUse", "")).strip().lower() == "known",
                }
            )
        return itens, {
            "fonte": "CISA KEV",
            "tipo": "auto_estruturado",
            "status": "ok",
            "itens": len(itens),
            "atualizado_em": agora,
        }
    except Exception as exc:
        return [], {
            "fonte": "CISA KEV",
            "tipo": "auto_estruturado",
            "status": "erro",
            "detalhe": sanitizar_texto(str(exc), 160),
            "itens": 0,
            "atualizado_em": agora,
        }


def coletar_ransomware_live(client: HttpClient) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    agora = datetime.now(timezone.utc).isoformat()
    api_key = os.environ.get("RANSOMWARE_LIVE_API_KEY", "").strip()
    if not api_key:
        return [], {
            "fonte": "Ransomware.live",
            "tipo": "auto_estruturado",
            "status": "ignorado",
            "detalhe": "RANSOMWARE_LIVE_API_KEY ausente; coleta pulada sem erro.",
            "itens": 0,
            "atualizado_em": agora,
        }
    try:
        raw_payload = client.get_json(
            RANSOMWARE_LIVE_URL,
            extra_headers={"X-API-KEY": api_key},
        )
        victims: list[Any]
        if isinstance(raw_payload, dict):
            cand = raw_payload.get("victims") or raw_payload.get("data") or []
            victims = cand if isinstance(cand, list) else []
        elif isinstance(raw_payload, list):
            victims = raw_payload
        else:
            victims = []

        itens: list[dict[str, Any]] = []
        for v in victims[:20]:
            if not isinstance(v, dict):
                continue
            vitima = sanitizar_texto(v.get("victim") or v.get("post_title") or v.get("name") or "Organização", 120)
            grupo = sanitizar_texto(v.get("group") or v.get("group_name") or "Grupo desconhecido", 60)
            pais_raw = sanitizar_texto(v.get("country") or "", 40)
            data_raw = sanitizar_texto(str(v.get("discovered") or v.get("published") or agora[:10])[:10], 20)
            titulo = sanitizar_texto(
                f"Ransomware {grupo} reivindica ataque contra {vitima} ({pais_raw or 'País não identificado'})",
                240,
            )
            resumo = sanitizar_texto(
                v.get("description") or f"Incidente de ransomware atribuído ao grupo {grupo}.",
                600,
            )
            url = validar_url_https(v.get("claim_url") or v.get("post_url") or "https://www.ransomware.live/")
            itens.append(
                {
                    "titulo": titulo,
                    "resumo": resumo,
                    "url": url,
                    "fonte": "Ransomware.live",
                    "tipo_feed": "ransomware_live",
                    "data": data_raw,
                    "cves": [],
                    "pais_explicito": pais_raw or None,
                    "grupo_ransomware": grupo,
                }
            )
        return itens, {
            "fonte": "Ransomware.live",
            "tipo": "auto_estruturado",
            "status": "ok",
            "itens": len(itens),
            "atualizado_em": agora,
        }
    except Exception as exc:
        return [], {
            "fonte": "Ransomware.live",
            "tipo": "auto_estruturado",
            "status": "erro",
            "detalhe": sanitizar_texto(str(exc), 160),
            "itens": 0,
            "atualizado_em": agora,
        }


def coletar_rss(client: HttpClient) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    agora = datetime.now(timezone.utc).isoformat()
    todos_itens: list[dict[str, Any]] = []
    saude: list[dict[str, Any]] = []
    for feed_cfg in RSS_FEEDS:
        nome = feed_cfg["nome"]
        url_feed = feed_cfg["url"]
        try:
            raw_bytes = client.get_bytes(url_feed)
            entradas = parsear_entradas_feed(raw_bytes, agora[:10])
            count = 0
            for entry in entradas:
                titulo = sanitizar_texto(entry.get("title", ""), 240)
                resumo = sanitizar_texto(entry.get("summary", ""), 600)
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
                        "data": entry.get("date") or agora[:10],
                        "cves": cves,
                        "pais_explicito": None,
                        "grupo_ransomware": None,
                    }
                )
                count += 1
            saude.append({
                "fonte": nome,
                "tipo": "quarentena_rss",
                "status": "ok",
                "itens": count,
                "atualizado_em": agora,
            })
        except Exception as exc:
            saude.append(
                {
                    "fonte": nome,
                    "tipo": "quarentena_rss",
                    "status": "erro",
                    "detalhe": sanitizar_texto(str(exc), 160),
                    "itens": 0,
                    "atualizado_em": agora,
                }
            )
    return todos_itens, saude


def atualizar_saude_feeds(saude_atual: dict[str, Any], novas_entradas: list[dict[str, Any]]) -> dict[str, Any]:
    mapa = {f["fonte"]: f for f in saude_atual.get("feeds", []) if isinstance(f, dict) and f.get("fonte")}
    for entry in novas_entradas:
        mapa[entry["fonte"]] = entry
    return {
        "ultima_execucao": datetime.now(timezone.utc).isoformat(),
        "feeds": list(mapa.values()),
    }


def _total_pais(item: dict[str, Any]) -> int:
    return int(item.get("total", 0))


def agregar_mapa_ataques(casos: list[dict[str, Any]]) -> dict[str, Any]:
    agora = datetime.now(timezone.utc)
    limite = (agora - timedelta(days=30)).date()
    por_pais: dict[str, dict[str, Any]] = {}
    ataques: list[dict[str, Any]] = []
    nao_identificado = 0

    for c in casos:
        data_str = str(c.get("data", ""))[:10]
        try:
            dt = datetime.strptime(data_str, "%Y-%m-%d").date()
        except ValueError:
            dt = agora.date()
            data_str = dt.isoformat()

        iso = c.get("pais_iso")
        if not iso:
            if dt >= limite:
                nao_identificado += 1
            continue

        criticidade = c.get("criticidade") or "nao_classificada"
        vetor = c.get("vetor") or "outro"
        ataques.append(
            {
                "id": c.get("id", ""),
                "iso2": iso,
                "data": data_str,
                "criticidade": criticidade,
                "vetor": vetor,
            }
        )

        if dt < limite:
            continue

        if iso not in por_pais:
            por_pais[iso] = {
                "pais_iso": iso,
                "total": 0,
                "vetores": {},
                "grupos": [],
            }
        registro = por_pais[iso]
        registro["total"] += 1
        registro["vetores"][vetor] = registro["vetores"].get(vetor, 0) + 1
        grupo = c.get("grupo_ransomware")
        if grupo and grupo not in registro["grupos"]:
            registro["grupos"].append(grupo)

    paises_ordenados = sorted(por_pais.values(), key=_total_pais, reverse=True)
    return {
        "janela_dias": 30,
        "atualizado_em": agora.isoformat(),
        "nao_identificado": nao_identificado,
        "paises": paises_ordenados,
        "ataques": ataques,
    }


def montar_pr_body(novos_casos: list[dict[str, Any]]) -> str:
    linhas = [
        "# Quarentena CTI (RSS Aberto) — Lote de Curadoria",
        "",
        f"Foram coletados **{len(novos_casos)}** novos candidatos via feeds RSS para revisão editorial.",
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


def processar_candidatos(
    candidatos: list[dict[str, Any]],
    hashes_vistos: set[str],
    cves_vistos: set[str],
    origem_curadoria: str,
    fonte_tipo: str,
) -> list[dict[str, Any]]:
    novos_casos: list[dict[str, Any]] = []
    for item in candidatos:
        if len(novos_casos) >= MAX_NOVOS_POR_LOTE:
            break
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
        pais_iso = classificar_pais_iso(corpus, item.get("pais_explicito"))
        regiao = classificar_regiao(corpus, pais_iso)
        criticidade = classificar_criticidade(
            corpus,
            vetor,
            item["tipo_feed"],
            item["cves"],
            known_ransomware=bool(item.get("known_ransomware")),
        )
        severidade = CRITICIDADE_LABELS.get(criticidade, "Não classificada")
        mapa = VECTOR_MAPPINGS[vetor]

        caso_id = f"cti-{item['data'].replace('-', '')}-{h[:8]}"
        novo: dict[str, Any] = {
            "id": caso_id,
            "data": item["data"],
            "titulo": item["titulo"],
            "resumo": item["resumo"],
            "fonte": item["fonte"],
            "fonte_tipo": fonte_tipo,
            "origem_curadoria": origem_curadoria,
            "url": url_segura,
            "regiao": regiao,
            "pais_iso": pais_iso,
            "vetor": vetor,
            "criticidade": criticidade,
            "severidade": severidade,
            "cves": item["cves"],
            "mitre": mapa["mitre"],
            "mitre_taticas": mapa["mitre_taticas"],
            "nist": mapa["nist"],
            "cobit": mapa["cobit"],
            "lgpd_relevante": vetor in ("ransomware", "vazamento", "phishing")
            or any(
                k in corpus.lower()
                for k in (
                    "dados pessoais",
                    "personal data",
                    "pii",
                    "cpf",
                    "lgpd",
                    "pacientes",
                    "clientes",
                    "customer data",
                    "pagamento",
                    "payment",
                )
            ),
        }
        if item.get("grupo_ransomware"):
            novo["grupo_ransomware"] = item["grupo_ransomware"]

        novos_casos.append(novo)
        hashes_vistos.add(h)
        cves_vistos.update(item["cves"])

    return novos_casos


def main() -> int:
    parser = argparse.ArgumentParser(description="Coletor CTI & GRC Híbrido")
    parser.add_argument(
        "--modo",
        choices=("auto", "rss"),
        default="auto",
        help="auto = fontes estruturadas; rss = feeds abertos para PR de curadoria",
    )
    args = parser.parse_args()

    casos: list[dict[str, Any]] = carregar_json(CASOS_PATH, [])
    vistos: dict[str, Any] = carregar_json(VISTOS_PATH, {"hashes": [], "cves": []})
    saude_atual: dict[str, Any] = carregar_json(SAUDE_PATH, {"feeds": []})
    hashes_vistos: set[str] = set(vistos.get("hashes", []))
    cves_vistos: set[str] = set(vistos.get("cves", []))
    for c_exist in casos:
        if isinstance(c_exist, dict):
            t_ex = str(c_exist.get("titulo") or "")
            u_ex = str(c_exist.get("url") or "")
            if t_ex and u_ex:
                hashes_vistos.add(gerar_hash_dedup(t_ex, u_ex))
            for cv_ex in c_exist.get("cves") or []:
                cves_vistos.add(str(cv_ex).upper())

    client = HttpClient(
        {"User-Agent": USER_AGENT, "Accept": "application/json, application/xml, text/xml, */*"}
    )

    if args.modo == "auto":
        candidatos: list[dict[str, Any]] = []
        saude_novos: list[dict[str, Any]] = []

        kev_itens, kev_saude = coletar_cisa_kev(client)
        candidatos.extend(kev_itens)
        saude_novos.append(kev_saude)

        rw_itens, rw_saude = coletar_ransomware_live(client)
        candidatos.extend(rw_itens)
        saude_novos.append(rw_saude)

        novos_auto = processar_candidatos(
            candidatos,
            hashes_vistos,
            cves_vistos,
            origem_curadoria="auto_estruturado",
            fonte_tipo="estruturada",
        )

        if novos_auto:
            casos = novos_auto + casos
            salvar_json(CASOS_PATH, casos)
            salvar_json(
                VISTOS_PATH,
                {
                    "atualizado_em": datetime.now(timezone.utc).isoformat(),
                    "hashes": sorted(hashes_vistos),
                    "cves": sorted(cves_vistos),
                },
            )
            salvar_json(MAPA_ATAQUES_PATH, agregar_mapa_ataques(casos))

        salvar_json(SAUDE_PATH, atualizar_saude_feeds(saude_atual, saude_novos))
        alterou = "true" if novos_auto else "false"
        escrever_github_output({"novos_auto": str(len(novos_auto)), "alterou_dados": alterou})
        print(f"Modo auto concluído: {len(novos_auto)} novo(s) caso(s).")
        return 0

    rss_itens, rss_saude = coletar_rss(client)
    novos_rss = processar_candidatos(
        rss_itens,
        hashes_vistos,
        cves_vistos,
        origem_curadoria="curadoria_pr",
        fonte_tipo="rss_aberto",
    )

    if novos_rss:
        casos = novos_rss + casos
        salvar_json(CASOS_PATH, casos)
        salvar_json(
            VISTOS_PATH,
            {
                "atualizado_em": datetime.now(timezone.utc).isoformat(),
                "hashes": sorted(hashes_vistos),
                "cves": sorted(cves_vistos),
            },
        )
        salvar_json(SAUDE_PATH, atualizar_saude_feeds(saude_atual, rss_saude))
        salvar_json(MAPA_ATAQUES_PATH, agregar_mapa_ataques(casos))
        PR_BODY_PATH.write_text(montar_pr_body(novos_rss), encoding="utf-8")
    else:
        resumo_linhas = ["### Resumo Coleta RSS (Quarentena)", "Nenhum candidato novo neste ciclo."]
        for s in rss_saude:
            resumo_linhas.append(f"- **{s['fonte']}**: {s['status']} ({s['itens']} itens)")
        escrever_step_summary(resumo_linhas)

    escrever_github_output({"novos_rss": str(len(novos_rss))})
    print(f"Modo rss concluído: {len(novos_rss)} novo(s) candidato(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
