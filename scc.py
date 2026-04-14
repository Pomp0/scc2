#!/usr/bin/env python3
"""
scc.py

Gestisce il recupero delle SCC e la selezione della lista da valutare.

L'ordinamento di default segue il profilo di sicurezza che hai descritto:
- restrittive (highrestricted, restricted-v2, restricted, nonroot-v2, nonroot)
- intermedie (hostnetwork-*, anyuid, machine-api-termination-handler)
- permissive (hostaccess, hostmount-anyuid, node-exporter, privileged)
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

def get_scc_map() -> Dict[str, Any]:
    data = _run_oc_json(["get", "scc"])
    items = data.get("items") or []
    scc_map: Dict[str, Any] = {}
    for item in items:
        meta = item.get("metadata") or {}
        name = meta.get("name")
        if not name:
            continue
        scc_map[name] = item
    return scc_map

def order_sccs_by_security_profile(scc_map: Dict[str, Any]) -> List[str]:
    """
    Ordina le SCC in base al profilo di sicurezza (più restrittiva -> più permissiva),
    seguendo lo schema condiviso:

      🔴 Restrictive:
        highrestricted, restricted-v2, restricted, nonroot-v2, nonroot
      🟡 Intermediate:
        hostnetwork-v2, hostnetwork, anyuid, machine-api-termination-handler
      🟢 Permissive:
        hostaccess, hostmount-anyuid, node-exporter, privileged
    """
    preferred_order = [
        # 🔴 Restrictive (use for 99% of workloads)
        "highrestricted",
        "restricted-v2",
        "restricted",
        "nonroot-v2",
        "nonroot",

        # 🟡 Intermediate (host network / flexible UID)
        "hostnetwork-v2",
        "hostnetwork",
        "anyuid",
        "machine-api-termination-handler",

        # 🟢 Permissive (infrastructure / root / hostPath / host access)
        "hostaccess",
        "hostmount-anyuid",
        "node-exporter",
        "privileged",
    ]

    # 1) prendi le SCC presenti nel cluster seguendo l'ordine preferito
    ordered = [name for name in preferred_order if name in scc_map]

    # 2) aggiungi in coda eventuali SCC custom non nella lista
    remaining = [name for name in scc_map.keys() if name not in ordered]
    ordered.extend(sorted(remaining))

    return ordered

def select_sccs_interactive(scc_map: Dict[str, Any]) -> List[str]:
    """
    Permette all'utente di selezionare la lista di SCC da valutare, partendo
    dall'ordine di sicurezza definito in order_sccs_by_security_profile().
    """
    if not scc_map:
        print("Nessuna SCC trovata nel cluster.", file=sys.stderr)
        return []

    default_order = order_sccs_by_security_profile(scc_map)

    print("\nSCC disponibili (ordine suggerito, dalla più restrittiva alla più permissiva):")
    for i, name in enumerate(default_order, start=1):
        print(f"  {i:2d}) {name}")

    print(
        "\nInserire una lista di nomi SCC, separati da virgola, "
        "nell'ordine desiderato (più restrittiva -> più permissiva).\n"
        "Lasciare vuoto e premere Invio per usare l'ordine suggerito completo."
    )

    raw = input("SCC da considerare: ").strip()
    if not raw:
        return default_order

    selected_names = [s.strip() for s in raw.split(",") if s.strip()]
    final = [s for s in selected_names if s in scc_map]
    if not final:
        print("Nessuna SCC valida selezionata; uso l'ordine suggerito completo.", file=sys.stderr)
        return default_order
    return final
