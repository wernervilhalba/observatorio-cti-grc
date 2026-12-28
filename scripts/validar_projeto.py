#!/usr/bin/env python3
"""
Smoke test e validação de integridade do Observatório CTI & GRC.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
SITE_DIR = ROOT / "site"
BUILD_DIR = ROOT / "_site"

GENESIS_HASH = "0" * 64
CRITICIDADES_VALIDAS = {"critica", "alta", "media", "baixa", "nao_classificada"}
VETORES_VALIDOS = {"ransomware", "vuln", "vazamento", "phishing", "supply", "ddos"}

RE_XSS_INSECURE = re.compile(r"\binnerHTML\b|\beval\s*\(")
RE_INLINE_HANDLER = re.compile(r"\bon[a-z]{3,20}\s*=", re.IGNORECASE)


def calcular_hash_bloco(bloco: dict[str, Any]) -> str:
    origem = bloco.get("origem_curadoria") or ""
    payload = (
        f"{bloco['indice']}|"
        f"{bloco['timestamp']}|"
        f"{bloco['caso_id']}|"
        f"{bloco['titulo']}|"
        f"{bloco['fonte']}|"
        f"{origem}|"
        f"{bloco['hash_anterior']}"
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def validar_jsons(erros: list[str]) -> dict[str, Any]:
    carregados: dict[str, Any] = {}
    arquivos = sorted(DATA_DIR.glob("*.json"))
    if not arquivos:
        erros.append("Nenhum arquivo JSON encontrado em data/.")
        return carregados

    for path in arquivos:
        try:
            with path.open("r", encoding="utf-8") as fh:
                carregados[path.name] = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            erros.append(f"JSON inválido em data/{path.name}: {exc}")

    # Chaves obrigatórias por arquivo
    chaves_dict = {
        "audit_log.json": {"algoritmo", "blocos", "atualizado_em"},
        "glossario.json": {"termos", "matriz_situacoes"},
        "mapa_ataques.json": {"janela_dias", "atualizado_em", "paises", "ataques"},
        "mapa_paises.json": {"viewBox", "fonte", "paises"},
        "mitre_rede.json": {"metodologia", "nodes", "edges"},
        "saude_feeds.json": {"ultima_execucao", "feeds"},
        "vistos.json": {"atualizado_em", "hashes", "cves"},
    }
    for nome, obrig in chaves_dict.items():
        if nome not in carregados:
            erros.append(f"Arquivo obrigatório ausente: data/{nome}")
            continue
        obj = carregados[nome]
        if not isinstance(obj, dict):
            erros.append(f"data/{nome} deve ser um objeto JSON.")
            continue
        faltantes = sorted(obrig - set(obj.keys()))
        if faltantes:
            erros.append(f"data/{nome} sem chaves obrigatórias: {faltantes}")

    # Validação de casos.json
    casos = carregados.get("casos.json")
    if not isinstance(casos, list):
        erros.append("data/casos.json deve ser uma lista.")
    else:
        req_caso = {"id", "data", "titulo", "fonte", "origem_curadoria", "vetor", "criticidade"}
        for idx, c in enumerate(casos):
            if not isinstance(c, dict):
                erros.append(f"data/casos.json[{idx}] não é objeto.")
                continue
            falt = sorted(req_caso - set(c.keys()))
            if falt:
                erros.append(f"data/casos.json[{idx}] ({c.get('id', '?')}) sem chaves: {falt}")
            crit = c.get("criticidade")
            if crit not in CRITICIDADES_VALIDAS:
                erros.append(f"data/casos.json[{idx}] criticidade inválida: {crit!r}")
            vet = c.get("vetor")
            if vet not in VETORES_VALIDOS:
                erros.append(f"data/casos.json[{idx}] vetor inválido: {vet!r}")

    # Validação de mapa_ataques.json -> ataques
    mapa_ataques = carregados.get("mapa_ataques.json")
    if isinstance(mapa_ataques, dict):
        ataques = mapa_ataques.get("ataques")
        if not isinstance(ataques, list):
            erros.append("data/mapa_ataques.json['ataques'] deve ser uma lista.")
        else:
            for idx, a in enumerate(ataques):
                if not isinstance(a, dict):
                    erros.append(f"data/mapa_ataques.json['ataques'][{idx}] não é objeto.")
                    continue
                for campo in ("iso2", "data", "criticidade"):
                    if not a.get(campo):
                        erros.append(f"data/mapa_ataques.json['ataques'][{idx}] sem '{campo}'.")
                if a.get("criticidade") not in CRITICIDADES_VALIDAS:
                    erros.append(
                        f"data/mapa_ataques.json['ataques'][{idx}] criticidade inválida: {a.get('criticidade')!r}"
                    )

    # Validação de mapa_paises.json (> 150 países e campos obrigatórios)
    mapa_paises = carregados.get("mapa_paises.json")
    if isinstance(mapa_paises, dict):
        paises = mapa_paises.get("paises")
        if not isinstance(paises, list) or len(paises) <= 150:
            qtd = len(paises) if isinstance(paises, list) else 0
            erros.append(f"data/mapa_paises.json deve conter > 150 países (encontrado: {qtd}).")
        else:
            for idx, p in enumerate(paises):
                if not isinstance(p, dict) or not p.get("iso2") or not p.get("nome") or not p.get("d"):
                    erros.append(f"data/mapa_paises.json['paises'][{idx}] sem iso2/nome/d válido.")

    # Validação de warroom_cenarios.json
    cenarios = carregados.get("warroom_cenarios.json")
    if not isinstance(cenarios, list):
        erros.append("data/warroom_cenarios.json deve ser uma lista.")

    return carregados


def validar_auditoria(carregados: dict[str, Any], erros: list[str]) -> None:
    audit = carregados.get("audit_log.json")
    casos = carregados.get("casos.json")
    if not isinstance(audit, dict) or not isinstance(casos, list):
        return

    blocos = audit.get("blocos")
    if not isinstance(blocos, list):
        erros.append("data/audit_log.json['blocos'] deve ser uma lista.")
        return
    casos_por_id = {c["id"]: c for c in casos if isinstance(c, dict) and "id" in c}
    anterior = GENESIS_HASH

    for idx, bloco in enumerate(blocos):
        if bloco.get("indice") != idx:
            erros.append(f"audit_log bloco {idx}: índice inválido ({bloco.get('indice')}).")
        if bloco.get("hash_anterior") != anterior:
            erros.append(f"audit_log bloco {idx} ({bloco.get('caso_id')}): hash_anterior divergente.")
        esperado = calcular_hash_bloco(bloco)
        if bloco.get("hash_bloco") != esperado:
            erros.append(f"audit_log bloco {idx} ({bloco.get('caso_id')}): hash_bloco inválido.")
        anterior = esperado

        cid = bloco.get("caso_id")
        if cid not in casos_por_id:
            erros.append(f"audit_log bloco {idx}: caso_id '{cid}' ausente em data/casos.json.")
        else:
            caso = casos_por_id[cid]
            for campo in ("titulo", "fonte", "origem_curadoria"):
                if bloco.get(campo) != caso.get(campo):
                    erros.append(
                        f"audit_log bloco {idx} ({cid}): campo '{campo}' diverge de data/casos.json."
                    )


def varrer_frontend(estrito: bool, erros: list[str], avisos: list[str]) -> None:
    destino = erros if estrito else avisos

    if not (SITE_DIR / "favicon.svg").exists():
        destino.append("site/favicon.svg ausente.")

    for ext in ("*.html", "*.js", "*.svg"):
        for path in sorted(SITE_DIR.rglob(ext)):
            try:
                linhas = path.read_text(encoding="utf-8").splitlines()
            except OSError as exc:
                erros.append(f"Falha ao ler {path}: {exc}")
                continue
            rel = path.relative_to(ROOT).as_posix()
            for num, linha in enumerate(linhas, start=1):
                if RE_XSS_INSECURE.search(linha):
                    destino.append(f"Uso inseguro (innerHTML/eval) em {rel}:{num}")
                if RE_INLINE_HANDLER.search(linha):
                    destino.append(f"Handler inline (on*=) em {rel}:{num}")

    if estrito and BUILD_DIR.exists():
        for src in sorted(SITE_DIR.rglob("*")):
            if src.is_dir():
                continue
            rel = src.relative_to(SITE_DIR)
            dst = BUILD_DIR / rel
            if not dst.exists():
                erros.append(f"Arquivo de site/ não copiado para _site/: {rel.as_posix()}")
        for src_json in sorted(DATA_DIR.glob("*.json")):
            dst_json = BUILD_DIR / "data" / src_json.name
            if not dst_json.exists():
                erros.append(f"Arquivo de data/ não copiado para _site/data/: {src_json.name}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validação e smoke test do projeto.")
    parser.add_argument(
        "--estrito",
        action="store_true",
        help="Falha em pendências de frontend (innerHTML/eval/inline handlers, favicon.svg e _site/).",
    )
    args = parser.parse_args()

    erros: list[str] = []
    avisos: list[str] = []

    carregados = validar_jsons(erros)
    validar_auditoria(carregados, erros)
    varrer_frontend(args.estrito, erros, avisos)

    for av in avisos:
        print(f"[AVISO] {av}")
    for err in erros:
        print(f"[ERRO] {err}", file=sys.stderr)

    if erros:
        print(f"Validação falhou: {len(erros)} erro(s), {len(avisos)} aviso(s).", file=sys.stderr)
        return 1

    modo = "estrito" if args.estrito else "padrão"
    print(f"Validação concluída ({modo}): 0 erro(s), {len(avisos)} aviso(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
