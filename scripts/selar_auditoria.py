#!/usr/bin/env python3
"""
Sela novos casos aprovados em data/casos.json com blocos encadeados SHA-256
em data/audit_log.json e valida toda a integridade da cadeia.
"""

from __future__ import annotations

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
    """Calcula SHA-256 determinístico compatível com Web Crypto API no navegador."""
    origem = bloco.get("origem_curadoria", "")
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
    if not CASOS_PATH.exists():
        print("ERRO: data/casos.json não encontrado.", file=sys.stderr)
        return 1

    with CASOS_PATH.open("r", encoding="utf-8") as fh:
        casos: list[dict[str, Any]] = json.load(fh)

    if AUDIT_PATH.exists():
        with AUDIT_PATH.open("r", encoding="utf-8") as fh:
            audit_data: dict[str, Any] = json.load(fh)
    else:
        audit_data = {"algoritmo": "SHA-256", "blocos": []}

    blocos: list[dict[str, Any]] = audit_data.get("blocos", [])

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
        bloco = {
            "indice": len(blocos),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "caso_id": cid,
            "titulo": caso["titulo"],
            "fonte": caso["fonte"],
            "origem_curadoria": caso.get("origem_curadoria", "curadoria_pr"),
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
