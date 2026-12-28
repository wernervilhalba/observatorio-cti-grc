#!/usr/bin/env python3
"""
Sela novos casos aprovados em data/casos.json com blocos encadeados SHA-256
em data/audit_log.json e valida toda a integridade da cadeia.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
CASOS_PATH = DATA_DIR / "casos.json"
AUDIT_PATH = DATA_DIR / "audit_log.json"

GENESIS_HASH = "0" * 64


def calcular_hash_bloco(bloco: dict[str, Any]) -> str:
    """
    Calcula SHA-256 determinístico compatível com Web Crypto API no navegador.
    Fórmula canônica: SHA-256(indice|timestamp|caso_id|titulo|fonte|origem_curadoria|hash_anterior)
    em UTF-8 sem espaços extras, com bloco #0 apontando para "0" * 64.
    """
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


def validar_cadeia(blocos: list[dict[str, Any]]) -> tuple[bool, str]:
    anterior = GENESIS_HASH
    for idx, bloco in enumerate(blocos):
        if bloco.get("indice") != idx:
            return False, f"Índice inválido no bloco {idx}: encontrado {bloco.get('indice')}"
        if bloco.get("hash_anterior") != anterior:
            return False, f"Encadeamento quebrado no bloco {idx} ({bloco.get('caso_id')})"
        esperado = calcular_hash_bloco(bloco)
        if bloco.get("hash_bloco") != esperado:
            return False, f"Hash adulterado no bloco {idx} ({bloco.get('caso_id')})"
        anterior = esperado
    return True, f"Cadeia íntegra com {len(blocos)} bloco(s)."


def main() -> int:
    parser = argparse.ArgumentParser(description="Selagem de auditoria SHA-256.")
    parser.add_argument(
        "--re-selar",
        action="store_true",
        help="Reconstrói toda a cadeia do bloco #0 ao último a partir de data/casos.json.",
    )
    args = parser.parse_args()

    if not CASOS_PATH.exists():
        print("ERRO: data/casos.json não encontrado.", file=sys.stderr)
        return 1

    with CASOS_PATH.open("r", encoding="utf-8") as fh:
        casos: list[dict[str, Any]] = json.load(fh)

    audit_data: dict[str, Any]
    if not args.re_selar and AUDIT_PATH.exists():
        with AUDIT_PATH.open("r", encoding="utf-8") as fh:
            loaded = json.load(fh)
            audit_data = loaded if isinstance(loaded, dict) else {"algoritmo": "SHA-256", "blocos": []}
    else:
        audit_data = {"algoritmo": "SHA-256", "blocos": []}

    raw_blocos = audit_data.get("blocos")
    blocos: list[dict[str, Any]] = raw_blocos if isinstance(raw_blocos, list) else []

    if not args.re_selar:
        ok, msg = validar_cadeia(blocos)
        if not ok:
            print(f"ERRO DE INTEGRIDADE: {msg}", file=sys.stderr)
            return 1

    selados = {b["caso_id"] for b in blocos}
    novos = 0
    for caso in reversed(casos):
        cid = caso["id"]
        if cid in selados:
            continue
        hash_anterior = blocos[-1]["hash_bloco"] if blocos else GENESIS_HASH
        bloco: dict[str, Any] = {
            "indice": len(blocos),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "caso_id": cid,
            "titulo": caso["titulo"],
            "fonte": caso["fonte"],
            "origem_curadoria": caso.get("origem_curadoria") or "curadoria_pr",
            "hash_anterior": hash_anterior,
        }
        bloco["hash_bloco"] = calcular_hash_bloco(bloco)
        blocos.append(bloco)
        selados.add(cid)
        novos += 1

    audit_data["algoritmo"] = "SHA-256"
    audit_data["atualizado_em"] = datetime.now(timezone.utc).isoformat()
    audit_data["blocos"] = blocos

    ok_final, msg_final = validar_cadeia(blocos)
    if not ok_final:
        print(f"ERRO PÓS-SELAGEM: {msg_final}", file=sys.stderr)
        return 1

    with AUDIT_PATH.open("w", encoding="utf-8") as fh:
        json.dump(audit_data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")

    print(f"Selagem concluída: +{novos} novo(s) bloco(s). {msg_final}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
