#!/usr/bin/env python3
"""
Converte mapa vetorial gratuito (SVG ou GeoJSON) para data/mapa_paises.json
usando apenas a biblioteca padrão do Python.
"""

from __future__ import annotations

import json
import math
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "scripts" / "assets"
SVG_PATH = ASSETS_DIR / "world.svg"
GEOJSON_PATH = ASSETS_DIR / "countries.geojson"
OUTPUT_PATH = ROOT / "data" / "mapa_paises.json"

IGNORAR_IDS: set[str] = {
    "aq",
    "ocean",
    "background",
    "frame",
    "border",
    "sphere",
    "graticule",
    "antarctica",
}

ID_ALIASES_ISO2: dict[str, str] = {
    "BQBO": "BQ",
    "BQSE": "BQ",
    "BQSA": "BQ",
}

# Mapeamento de classes nominais presentes em SVGs (ex.: Simplemaps / Wikimedia) para ISO-2
CLASS_TO_ISO2: dict[str, str] = {
    "American Samoa": "AS",
    "Angola": "AO",
    "Antigua and Barbuda": "AG",
    "Argentina": "AR",
    "Australia": "AU",
    "Azerbaijan": "AZ",
    "Bahamas": "BS",
    "Canada": "CA",
    "Canary Islands (Spain)": "ES",
    "Cape Verde": "CV",
    "Cayman Islands": "KY",
    "Chile": "CL",
    "China": "CN",
    "Comoros": "KM",
    "Cyprus": "CY",
    "Denmark": "DK",
    "Faeroe Islands": "FO",
    "Falkland Islands": "FK",
    "Federated States of Micronesia": "FM",
    "Fiji": "FJ",
    "France": "FR",
    "French Polynesia": "PF",
    "Greece": "GR",
    "Guadeloupe": "GP",
    "Indonesia": "ID",
    "Italy": "IT",
    "Japan": "JP",
    "Malaysia": "MY",
    "Malta": "MT",
    "Mauritius": "MU",
    "New Caledonia": "NC",
    "New Zealand": "NZ",
    "Northern Mariana Islands": "MP",
    "Norway": "NO",
    "Oman": "OM",
    "Papua New Guinea": "PG",
    "Philippines": "PH",
    "Puerto Rico": "PR",
    "Russian Federation": "RU",
    "Saint Kitts and Nevis": "KN",
    "Samoa": "WS",
    "Seychelles": "SC",
    "Solomon Islands": "SB",
    "São Tomé and Principe": "ST",
    "Tonga": "TO",
    "Trinidad and Tobago": "TT",
    "Turkey": "TR",
    "Turks and Caicos Islands": "TC",
    "United Kingdom": "GB",
    "United States": "US",
    "United States Virgin Islands": "VI",
    "Vanuatu": "VU",
}

NOMES_PT: dict[str, str] = {
    "AE": "Emirados Árabes Unidos",
    "AF": "Afeganistão",
    "AL": "Albânia",
    "AM": "Armênia",
    "AO": "Angola",
    "AR": "Argentina",
    "AT": "Áustria",
    "AU": "Austrália",
    "AZ": "Azerbaijão",
    "BA": "Bósnia e Herzegovina",
    "BD": "Bangladesh",
    "BE": "Bélgica",
    "BG": "Bulgária",
    "BH": "Bahrein",
    "BO": "Bolívia",
    "BQ": "Países Baixos Caribenhos",
    "BR": "Brasil",
    "BY": "Bielorrússia",
    "CA": "Canadá",
    "CH": "Suíça",
    "CL": "Chile",
    "CN": "China",
    "CO": "Colômbia",
    "CR": "Costa Rica",
    "CU": "Cuba",
    "CY": "Chipre",
    "CZ": "Tchéquia",
    "DE": "Alemanha",
    "DK": "Dinamarca",
    "DO": "República Dominicana",
    "DZ": "Argélia",
    "EC": "Equador",
    "EE": "Estônia",
    "EG": "Egito",
    "ES": "Espanha",
    "ET": "Etiópia",
    "FI": "Finlândia",
    "FR": "França",
    "GB": "Reino Unido",
    "GE": "Geórgia",
    "GH": "Gana",
    "GR": "Grécia",
    "GT": "Guatemala",
    "HN": "Honduras",
    "HR": "Croácia",
    "HU": "Hungria",
    "ID": "Indonésia",
    "IE": "Irlanda",
    "IL": "Israel",
    "IN": "Índia",
    "IQ": "Iraque",
    "IR": "Irã",
    "IS": "Islândia",
    "IT": "Itália",
    "JM": "Jamaica",
    "JO": "Jordânia",
    "JP": "Japão",
    "KE": "Quênia",
    "KH": "Camboja",
    "KP": "Coreia do Norte",
    "KR": "Coreia do Sul",
    "KW": "Kuwait",
    "KZ": "Cazaquistão",
    "LB": "Líbano",
    "LK": "Sri Lanka",
    "LT": "Lituânia",
    "LU": "Luxemburgo",
    "LV": "Letônia",
    "LY": "Líbia",
    "MA": "Marrocos",
    "MD": "Moldávia",
    "ME": "Montenegro",
    "MK": "Macedônia do Norte",
    "MM": "Mianmar",
    "MN": "Mongólia",
    "MX": "México",
    "MY": "Malásia",
    "MZ": "Moçambique",
    "NG": "Nigéria",
    "NI": "Nicarágua",
    "NL": "Países Baixos",
    "NO": "Noruega",
    "NP": "Nepal",
    "NZ": "Nova Zelândia",
    "OM": "Omã",
    "PA": "Panamá",
    "PE": "Peru",
    "PH": "Filipinas",
    "PK": "Paquistão",
    "PL": "Polônia",
    "PR": "Porto Rico",
    "PT": "Portugal",
    "PY": "Paraguai",
    "QA": "Catar",
    "RO": "Romênia",
    "RS": "Sérvia",
    "RU": "Rússia",
    "SA": "Arábia Saudita",
    "SD": "Sudão",
    "SE": "Suécia",
    "SG": "Singapura",
    "SI": "Eslovênia",
    "SK": "Eslováquia",
    "SV": "El Salvador",
    "SY": "Síria",
    "TH": "Tailândia",
    "TN": "Tunísia",
    "TR": "Turquia",
    "TW": "Taiwan",
    "TZ": "Tanzânia",
    "UA": "Ucrânia",
    "UG": "Uganda",
    "US": "Estados Unidos",
    "UY": "Uruguai",
    "UZ": "Uzbequistão",
    "VE": "Venezuela",
    "VN": "Vietnã",
    "ZA": "África do Sul",
}

# Tabela padrão da projeção de Robinson (19 latitudes de 0° a 90°, passo de 5°): (X_coef, Y_coef)
ROBINSON_TABLE: list[tuple[float, float]] = [
    (1.0000, 0.0000),
    (0.9986, 0.0620),
    (0.9954, 0.1240),
    (0.9900, 0.1860),
    (0.9822, 0.2480),
    (0.9730, 0.3100),
    (0.9600, 0.3720),
    (0.9427, 0.4340),
    (0.9216, 0.4958),
    (0.8962, 0.5571),
    (0.8679, 0.6176),
    (0.8350, 0.6769),
    (0.7986, 0.7346),
    (0.7597, 0.7903),
    (0.7186, 0.8435),
    (0.6732, 0.8936),
    (0.6213, 0.9394),
    (0.5722, 0.9761),
    (0.5322, 1.0000),
]


def extrair_iso2_elemento(elem: ET.Element, parent_map: dict[ET.Element, ET.Element]) -> tuple[str | None, str | None]:
    """Extrai código ISO-2 e nome base a partir de id, class ou grupo <g> pai."""
    atual: ET.Element | None = elem
    nome_base: str | None = elem.attrib.get("name") or elem.attrib.get("data-name")

    while atual is not None:
        eid = (atual.attrib.get("id") or "").strip()
        ecls = (atual.attrib.get("class") or "").strip()
        if not nome_base:
            nome_base = atual.attrib.get("name") or atual.attrib.get("data-name")

        if eid.lower() in IGNORAR_IDS or ecls.lower() in IGNORAR_IDS:
            return None, None

        eid_upper = eid.upper()
        if eid_upper in ID_ALIASES_ISO2:
            iso_alias = ID_ALIASES_ISO2[eid_upper]
            return iso_alias, nome_base or iso_alias

        if re.fullmatch(r"[A-Za-z]{2}", eid):
            return eid_upper, nome_base or eid_upper

        if ecls in CLASS_TO_ISO2:
            return CLASS_TO_ISO2[ecls], nome_base or ecls

        for token in ecls.split():
            if re.fullmatch(r"[A-Za-z]{2}", token) and token.lower() not in IGNORAR_IDS:
                tok_upper = token.upper()
                return tok_upper, nome_base or tok_upper

        atual = parent_map.get(atual)

    return None, None


def converter_svg(svg_path: Path) -> dict[str, object]:
    tree = ET.parse(svg_path)
    root = tree.getroot()
    if root is None:
        raise ValueError(f"SVG inválido em {svg_path}: elemento raiz ausente.")

    parent_map: dict[ET.Element, ET.Element] = {
        child: parent for parent in root.iter() for child in parent
    }

    view_box = (
        root.attrib.get("viewBox")
        or root.attrib.get("viewbox")
        or f"0 0 {root.attrib.get('width', '2000')} {root.attrib.get('height', '857')}"
    )

    nomes_por_iso: dict[str, str] = {}
    paths_por_iso: dict[str, list[str]] = {}

    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag != "path":
            continue
        d_attr = (elem.attrib.get("d") or "").strip()
        if not d_attr:
            continue

        iso2, nome_base = extrair_iso2_elemento(elem, parent_map)
        if not iso2 or iso2 == "AQ":
            continue

        if iso2 not in paths_por_iso:
            nomes_por_iso[iso2] = NOMES_PT.get(iso2, nome_base or iso2)
            paths_por_iso[iso2] = []
        paths_por_iso[iso2].append(d_attr)

    paises: list[dict[str, str]] = [
        {
            "iso2": iso2,
            "nome": nomes_por_iso[iso2],
            "d": " ".join(paths_por_iso[iso2]),
        }
        for iso2 in sorted(paths_por_iso)
    ]

    raw_svg = svg_path.read_text(encoding="utf-8", errors="ignore").lower()
    if "simplemaps.com" in raw_svg:
        fonte = "Simplemaps.com — World Map SVG (MIT License, Robinson)"
    else:
        fonte = "Wikimedia Commons — BlankMap-World.svg (Domínio Público, Robinson)"

    return {
        "viewBox": view_box,
        "fonte": fonte,
        "paises": paises,
    }


def projetar_robinson(lon: float, lat: float, largura: float = 1000.0, altura: float = 508.0) -> tuple[float, float]:
    """Projeção de Robinson em SVG puro (coordenadas arredondadas para 1 casa decimal)."""
    abs_lat = min(90.0, abs(lat))
    idx_f = abs_lat / 5.0
    idx0 = min(17, int(math.floor(idx_f)))
    frac = idx_f - idx0

    x0, y0 = ROBINSON_TABLE[idx0]
    x1, y1 = ROBINSON_TABLE[idx0 + 1]
    xc = x0 + (x1 - x0) * frac
    yc = y0 + (y1 - y0) * frac

    x_norm = (lon / 180.0) * xc
    y_norm = yc if lat >= 0 else -yc

    svg_x = round((x_norm + 1.0) * 0.5 * largura, 1)
    svg_y = round((1.0 - y_norm) * 0.5 * altura, 1)
    return svg_x, svg_y


def anel_para_path(coords: Sequence[Sequence[float]]) -> str:
    if len(coords) < 3:
        return ""
    partes: list[str] = []
    for i, pt in enumerate(coords):
        lon, lat = float(pt[0]), float(pt[1])
        x, y = projetar_robinson(lon, lat)
        cmd = "M" if i == 0 else "L"
        partes.append(f"{cmd}{x} {y}")
    partes.append("Z")
    return " ".join(partes)


def converter_geojson(geojson_path: Path) -> dict[str, object]:
    with geojson_path.open("r", encoding="utf-8") as fh:
        geo = json.load(fh)

    nomes_por_iso: dict[str, str] = {}
    paths_por_iso: dict[str, list[str]] = {}

    features = geo.get("features", []) if isinstance(geo, dict) else []
    for feat in features:
        if not isinstance(feat, dict):
            continue
        props = feat.get("properties")
        if not isinstance(props, dict):
            props = {}
        iso_eh = str(props.get("ISO_A2_EH") or "").strip().upper()
        iso_a2 = str(props.get("ISO_A2") or "").strip().upper()
        iso2 = iso_eh if iso_eh and iso_eh != "-99" else iso_a2
        if not iso2 or iso2 == "-99" or iso2 == "AQ" or len(iso2) != 2:
            continue

        geom = feat.get("geometry")
        if not isinstance(geom, dict):
            continue
        gtype = geom.get("type")
        coords = geom.get("coordinates")
        if not isinstance(coords, list):
            continue
        paths: list[str] = []

        if gtype == "Polygon":
            for ring in coords:
                if isinstance(ring, list):
                    p = anel_para_path(ring)
                    if p:
                        paths.append(p)
        elif gtype == "MultiPolygon":
            for poly in coords:
                if isinstance(poly, list):
                    for ring in poly:
                        if isinstance(ring, list):
                            p = anel_para_path(ring)
                            if p:
                                paths.append(p)

        if not paths:
            continue

        nome_base = props.get("NAME_PT") or props.get("NAME") or props.get("ADMIN") or iso2
        if iso2 not in paths_por_iso:
            nomes_por_iso[iso2] = NOMES_PT.get(iso2, str(nome_base))
            paths_por_iso[iso2] = []
        paths_por_iso[iso2].extend(paths)

    paises: list[dict[str, str]] = [
        {
            "iso2": iso2,
            "nome": nomes_por_iso[iso2],
            "d": " ".join(paths_por_iso[iso2]),
        }
        for iso2 in sorted(paths_por_iso)
    ]

    return {
        "viewBox": "0 0 1000 508",
        "fonte": "Natural Earth — Admin 0 Countries (Domínio Público, Robinson)",
        "paises": paises,
    }


def main() -> int:
    if SVG_PATH.exists():
        resultado = converter_svg(SVG_PATH)
    elif GEOJSON_PATH.exists():
        resultado = converter_geojson(GEOJSON_PATH)
    else:
        print(
            "ERRO: Nenhum arquivo de mapa encontrado em scripts/assets/ (world.svg ou countries.geojson).",
            file=sys.stderr,
        )
        return 1

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT_PATH.open("w", encoding="utf-8") as fh:
        json.dump(resultado, fh, ensure_ascii=False, separators=(",", ":"))
        _ = fh.write("\n")

    paises_obj = resultado.get("paises")
    paises = paises_obj if isinstance(paises_obj, list) else []
    isos = {str(p.get("iso2", "")) for p in paises if isinstance(p, dict)}
    obrigatorios = {"BR", "US", "DE", "JP", "RU", "CN", "GB", "FR"}
    faltantes = sorted(obrigatorios - isos)
    print(f"Mapa gerado em {OUTPUT_PATH}: {len(paises)} países | Fonte: {resultado.get('fonte')}")
    if len(paises) <= 150 or faltantes:
        print(f"ERRO: Países insuficientes ({len(paises)}) ou faltantes ({faltantes}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
