#!/usr/bin/env python3
"""
namespaces.py

Gestisce il recupero e la selezione dei namespace da analizzare.
"""

import json
import subprocess
import sys
from typing import Any, Dict, List

def _run_oc_json(args: List[str], timeout: int = 60) -> Dict[str, Any]:
    cmd = ["oc"] + args + ["-o", "json"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True,
            timeout=timeout,
        )
        return json.loads(proc.stdout or "{}")
    except FileNotFoundError:
        raise RuntimeError("Errore: comando 'oc' non trovato nel PATH.")
    except subprocess.CalledProcessError as e:
        stderr = (e.stderr or "").strip()
        raise RuntimeError(
            f"Comando fallito: {' '.join(cmd)} (rc={e.returncode}): {stderr}"
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Comando in timeout: {' '.join(cmd)}")

def _get_all_namespaces() -> List[str]:
    data = _run_oc_json(["get", "namespaces"])
    items = data.get("items") or []
    namespaces: List[str] = []
    for item in items:
        meta = item.get("metadata") or {}
        name = meta.get("name")
        if name:
            namespaces.append(name)
    return sorted(namespaces)

def select_namespaces() -> List[str]:
    """
    Restituisce la lista di namespace da analizzare.

    - Mostra tutti i namespace numerati
    - L'utente può inserire numeri (es: 1,3,5) o nomi (es: cbev,cbev-test)
    - Invio vuoto => usa solo i namespace “non di sistema” come default
    """
    try:
        all_namespaces = _get_all_namespaces()
    except RuntimeError as e:
        print(f"Errore recuperando namespaces: {e}", file=sys.stderr)
        return []

    if not all_namespaces:
        print("Nessun namespace disponibile nel cluster.", file=sys.stderr)
        return []

    # Heuristica semplice per i namespace “non di sistema”
    default_namespaces = [
        ns for ns in all_namespaces
        if not (
            ns.startswith("kube-")
            or ns.startswith("openshift-")
            or ns in ("default",)
        )
    ] or all_namespaces

    print("\nNamespaces disponibili:")
    for idx, ns in enumerate(all_namespaces, start=1):
        mark = " *" if ns in default_namespaces else ""
        print(f"  {idx:3d}) {ns}{mark}")
    print("\n* = selezione di default se premi solo Invio")

    print(
        "\nInserire una lista di indici o nomi di namespace separati da virgola "
        "(es: 3,5,7 oppure cbev,cbev-test).\n"
        "Lasciare vuoto e premere Invio per usare la selezione di default (*)."
    )

    raw = input("Namespaces da considerare: ").strip()
    if not raw:
        return default_namespaces

    tokens = [t.strip() for t in raw.split(",") if t.strip()]
    selected: List[str] = []

    for tok in tokens:
        # prova come indice
        try:
            idx = int(tok)
            if 1 <= idx <= len(all_namespaces):
                selected.append(all_namespaces[idx - 1])
                continue
        except ValueError:
            pass
        # prova come nome
        if tok in all_namespaces:
            selected.append(tok)
        else:
            print(f"[WARN] Namespace '{tok}' non trovato, ignorato.", file=sys.stderr)

    # dedup preservando l'ordine
    seen = set()
    unique_selected = []
    for ns in selected:
        if ns not in seen:
            seen.add(ns)
            unique_selected.append(ns)

    if not unique_selected:
        print("Nessun namespace valido selezionato; uso la selezione di default (*).", file=sys.stderr)
        return default_namespaces

    return unique_selected
