#!/usr/bin/env python3
"""
main.py

CLI tool to audit Security Context Constraints (SCC) in an OpenShift cluster.

- Namespace selection: namespaces.select_namespaces()
- SCC loading & selection: scc.get_scc_map() + scc.select_sccs_interactive()
- PodSpec analysis: logic_engine.SCCLogicEngine
- Console output (clean): ServiceAccount | Currently Assigned | Observed | Recommended
- Verbose per-workload log with reasoning is written to: scc_workload_log.csv
"""

import json
import subprocess
import sys
from typing import Any, Dict, List, Tuple, Set

from logic_engine import SCCLogicEngine, NO_MATCH
from namespaces import select_namespaces
from scc import get_scc_map, select_sccs_interactive

# ---------------------------------------------------------------------- #
#                    GENERIC `oc` JSON HELPER                            #
# ---------------------------------------------------------------------- #

def run_oc_json(args: List[str], timeout: int = 60) -> Dict[str, Any]:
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
        raise RuntimeError("Error: `oc` command not found in PATH.")
    except subprocess.CalledProcessError as e:
        stderr = (e.stderr or "").strip()
        raise RuntimeError(
            f"Command failed: {' '.join(cmd)} (rc={e.returncode}): {stderr}"
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Command timed out: {' '.join(cmd)}")

# ---------------------------------------------------------------------- #
#                      WORKLOAD & PODSPEC                                #
# ---------------------------------------------------------------------- #

# You can restrict this list (e.g. ["deployment", "pod"]) to speed up scans.
WORKLOAD_KINDS = ["deployment", "statefulset", "daemonset", "pod", "cronjob"]

def fetch_workloads(namespace: str) -> List[Dict[str, Any]]:
    """
    Fetch workloads (Deployments, StatefulSets, DaemonSets, Pods, CronJobs)
    from a namespace.
    """
    workloads: List[Dict[str, Any]] = []
    for kind in WORKLOAD_KINDS:
        try:
            data = run_oc_json(["get", kind, "-n", namespace])
        except RuntimeError as e:
            print(f"[WARN] Namespace {namespace}: unable to get {kind}: {e}", file=sys.stderr)
            continue

        items = data.get("items") or []
        for item in items:
            item_kind = (item.get("kind") or kind).capitalize()
            item["kind"] = item_kind
            workloads.append(item)
    return workloads

def extract_pod_spec_from_workload(workload: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """
    Extract a normalized PodSpec from workloads:
      - Deployment, StatefulSet, DaemonSet, Pod, CronJob

    Returns:
      - service_account_key: "namespace/serviceAccountName"
      - pod_spec_details: dict with the fields needed by SCCLogicEngine
    """
    kind = workload.get("kind") or ""
    meta = workload.get("metadata") or {}
    ns = meta.get("namespace") or "default"

    spec = workload.get("spec") or {}
    if kind in ("Deployment", "StatefulSet", "DaemonSet"):
        spec = (workload.get("spec") or {}).get("template", {}).get("spec", {}) or {}
    elif kind == "CronJob":
        spec = (
            (workload.get("spec") or {})
            .get("jobTemplate", {})
            .get("spec", {})
            .get("template", {})
            .get("spec", {})
            or {}
        )
    elif kind == "Pod":
        spec = workload.get("spec") or {}

    sa_name = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"

    pod_spec_details: Dict[str, Any] = {
        "containers": spec.get("containers") or [],
        "initContainers": spec.get("initContainers") or [],
        "ephemeralContainers": spec.get("ephemeralContainers") or [],
        "volumes": spec.get("volumes") or [],
        "securityContext": spec.get("securityContext") or {},
        "hostNetwork": bool(spec.get("hostNetwork", False)),
        "hostPID": bool(spec.get("hostPID", False)),
        "hostIPC": bool(spec.get("hostIPC", False)),
    }

    service_account_key = f"{ns}/{sa_name}"
    return service_account_key, pod_spec_details

# ---------------------------------------------------------------------- #
#           `oc auth can-i use scc/<name>` CHECK                         #
# ---------------------------------------------------------------------- #

def can_service_account_use_scc(sa_full: str, scc_name: str) -> bool:
    """
    Runs:
      oc auth can-i use scc/<scc_name> --as=system:serviceaccount:<ns>:<sa> -n <ns>
    """
    if "/" not in sa_full:
        return False

    ns, sa = sa_full.split("/", 1)
    cmd = [
        "oc",
        "auth",
        "can-i",
        "use",
        f"scc/{scc_name}",
        f"--as=system:serviceaccount:{ns}:{sa}",
        "-n",
        ns,
    ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        print("Error: `oc` not found while running `auth can-i`.", file=sys.stderr)
        return False
    except Exception as e:
        print(f"[WARN] Error executing '{' '.join(cmd)}': {e}", file=sys.stderr)
        return False

    if proc.returncode != 0:
        return False

    stdout = (proc.stdout or "").strip().lower()
    return "yes" in stdout

# ---------------------------------------------------------------------- #
#           CURRENTLY ASSIGNED & OBSERVED SCCs PER SA                    #
# ---------------------------------------------------------------------- #

def get_current_assignments(scc_map_full: Dict[str, Any], namespaces: List[str]) -> Dict[str, List[str]]:
    """
    Builds a map "ns/sa" -> [SCCs that are currently assigned to that SA]
    based on SCC .users / .groups (RBAC association).
    """
    # Collect all ServiceAccounts per namespace
    ns_to_sas: Dict[str, List[str]] = {}
    for ns in namespaces:
        try:
            data = run_oc_json(["get", "sa", "-n", ns])
            items = data.get("items") or []
            ns_to_sas[ns] = [
                i.get("metadata", {}).get("name")
                for i in items
                if "metadata" in i
            ]
        except Exception as e:
            print(f"[WARN] Unable to list ServiceAccounts in {ns}: {e}", file=sys.stderr)
            ns_to_sas[ns] = []

    all_sa_keys: Set[str] = {f"{ns}/{sa}" for ns, sas in ns_to_sas.items() for sa in sas}
    current_assignments: Dict[str, Set[str]] = {}

    for scc_name, scc in (scc_map_full or {}).items():
        users = scc.get("users") or []
        groups = scc.get("groups") or []

        # Direct users: system:serviceaccount:<ns>:<sa>
        for user in users:
            if user.startswith("system:serviceaccount:"):
                parts = user.split(":")
                if len(parts) >= 4:
                    key = f"{parts[2]}/{parts[3]}"
                    if key in all_sa_keys:
                        current_assignments.setdefault(key, set()).add(scc_name)

        # Groups: system:serviceaccounts, system:authenticated, system:serviceaccounts:<ns>
        for g in groups:
            if g in ("system:serviceaccounts", "system:authenticated"):
                for key in all_sa_keys:
                    current_assignments.setdefault(key, set()).add(scc_name)
            elif g.startswith("system:serviceaccounts:"):
                ns = g.split(":")[2]
                for sa in ns_to_sas.get(ns, []):
                    current_assignments.setdefault(f"{ns}/{sa}", set()).add(scc_name)

    return {k: sorted(list(v)) for k, v in current_assignments.items()}

def collect_observed_sccs(namespaces: List[str]) -> Dict[str, List[str]]:
    """
    Map "ns/sa" -> [SCCs actually observed on Pods],
    via Pod annotation 'openshift.io/scc'.
    """
    observed: Dict[str, Set[str]] = {}
    for ns in namespaces:
        try:
            data = run_oc_json(["get", "pods", "-n", ns])
        except RuntimeError as e:
            print(f"[WARN] Unable to collect observed SCCs in {ns}: {e}", file=sys.stderr)
            continue

        for item in data.get("items") or []:
            meta = item.get("metadata") or {}
            ann = meta.get("annotations") or {}
            scc = ann.get("openshift.io/scc")
            if not scc:
                continue
            spec = item.get("spec") or {}
            sa = spec.get("serviceAccountName") or "default"
            key = f"{ns}/{sa}"
            observed.setdefault(key, set()).add(scc)

    return {k: sorted(list(v)) for k, v in observed.items()}

# ---------------------------------------------------------------------- #
#                CLEAN SA SUMMARY TABLE (CONSOLE)                        #
# ---------------------------------------------------------------------- #

def print_sa_summary_table(
    sa_recommended: Dict[str, Set[str]],
    current_assignments: Dict[str, List[str]],
    observed_sccs: Dict[str, List[str]],
) -> None:
    """
    Prints a clean summary:

      ServiceAccount | Currently Assigned | Observed | Recommended

    where:
      - Currently Assigned: SCCs assigned via SCC.users / SCC.groups
      - Observed: SCCs seen in Pod annotations (openshift.io/scc)
      - Recommended: set of SCCs recommended across workloads for that SA
    """
    # union of all SAs we know about
    all_sa_keys = set(sa_recommended.keys()) | set(current_assignments.keys()) | set(observed_sccs.keys())
    if not all_sa_keys:
        print("No ServiceAccounts found to summarize.")
        return

    rows: List[Dict[str, str]] = []
    for sa in sorted(all_sa_keys):
        curr = ",".join(current_assignments.get(sa, [])) or "-"
        obs = ",".join(observed_sccs.get(sa, [])) or "-"
        rec_set = sa_recommended.get(sa) or set()
        rec = ",".join(sorted(rec_set)) if rec_set else "-"
        rows.append(
            {
                "service_account": sa,
                "current": curr,
                "observed": obs,
                "recommended": rec,
            }
        )

    sa_header = "ServiceAccount"
    cur_header = "Currently Assigned"
    obs_header = "Observed"
    rec_header = "Recommended"

    sa_width = max(len(sa_header), max(len(r["service_account"]) for r in rows))
    cur_width = max(len(cur_header), max(len(r["current"]) for r in rows))
    obs_width = max(len(obs_header), max(len(r["observed"]) for r in rows))

    header = (
        f"{sa_header:<{sa_width}} | "
        f"{cur_header:<{cur_width}} | "
        f"{obs_header:<{obs_width}} | "
        f"{rec_header}"
    )
    sep = "-" * len(header)

    print("\n" + header)
    print(sep)
    for r in rows:
        print(
            f"{r['service_account']:<{sa_width}} | "
            f"{r['current']:<{cur_width}} | "
            f"{r['observed']:<{obs_width}} | "
            f"{r['recommended']}"
        )
    print(sep + "\n")

# ---------------------------------------------------------------------- #
#                      VERBOSE LOG → CSV FILE                            #
# ---------------------------------------------------------------------- #

def write_workload_log_csv(rows: List[Dict[str, str]], path: str) -> None:
    """
    Writes a CSV file with verbose per-workload decisions:

      ServiceAccount, RecommendedSCC, Reasoning
    """
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("ServiceAccount,RecommendedSCC,Reasoning\n")
            for r in rows:
                sa = (r.get("service_account", "") or "").replace('"', '""')
                scc = (r.get("best_scc", "") or "").replace('"', '""')
                reasoning = (r.get("reasoning", "") or "").replace('"', '""')
                f.write(f'"{sa}","{scc}","{reasoning}"\n')
        print(f"Verbose workload log written to: {path}")
    except Exception as e:
        print(f"[WARN] Failed to write CSV log '{path}': {e}", file=sys.stderr)

# ---------------------------------------------------------------------- #
#                               MAIN                                     #
# ---------------------------------------------------------------------- #

def main() -> None:
    # 1) Namespace selection
    namespaces = select_namespaces()
    if not namespaces:
        print("No namespaces selected, exiting.", file=sys.stderr)
        sys.exit(1)

    print("\nSelected namespaces:")
    for ns in namespaces:
        print(f"  - {ns}")

    # 2) SCC loading and selection
    try:
        scc_map = get_scc_map()
    except RuntimeError as e:
        print(f"Error fetching SCCs: {e}", file=sys.stderr)
        sys.exit(1)

    if not scc_map:
        print("No SCCs available in the cluster.", file=sys.stderr)
        sys.exit(1)

    ordered_scc_names = select_sccs_interactive(scc_map)
    if not ordered_scc_names:
        print("No SCCs selected for evaluation.", file=sys.stderr)
        sys.exit(1)

    engine = SCCLogicEngine(scc_map=scc_map, ordered_scc_names=ordered_scc_names)

    print("\nStarting workload analysis...\n")

    # Verbose per-workload rows (for CSV)
    workload_rows: List[Dict[str, str]] = []

    # For clean SA summary: SA -> set of recommended SCCs
    sa_recommended: Dict[str, Set[str]] = {}

    # Cache to avoid repeating `oc auth can-i` for the same (SA, SCC)
    can_i_cache: Dict[Tuple[str, str], bool] = {}

    for ns in namespaces:
        print(f"[INFO] Scanning namespace: {ns}")
        workloads = fetch_workloads(ns)
        if not workloads:
            print(f"[INFO] No workloads found in namespace {ns}.")
            continue

        for wl in workloads:
            meta = wl.get("metadata") or {}
            wl_name = meta.get("name") or "<noname>"
            wl_kind = wl.get("kind") or "<kind>"

            try:
                sa_key, pod_spec = extract_pod_spec_from_workload(wl)
            except Exception as e:
                print(
                    f"[WARN] Unable to extract PodSpec from {wl_kind}/{wl_name} "
                    f"in namespace {ns}: {e}",
                    file=sys.stderr,
                )
                continue

            try:
                rec = engine.recommend_scc_for_pod(pod_spec)
            except Exception as e:
                print(
                    f"[WARN] Error in SCC logic for {wl_kind}/{wl_name} ({sa_key}): {e}",
                    file=sys.stderr,
                )
                rec = {
                    "best_scc": NO_MATCH,
                    "reasoning": "Internal error in logic engine during evaluation.",
                    "blockers": [],
                }

            best_scc = rec.get("best_scc") or NO_MATCH
            reasoning = rec.get("reasoning") or ""

            wl_prefix = f"[Workload {wl_kind}/{wl_name}]"
            if reasoning:
                reasoning = f"{wl_prefix} {reasoning}"
            else:
                reasoning = f"{wl_prefix} No details available."

            # `oc auth can-i use` for the recommended SCC
            if best_scc != NO_MATCH:
                key = (sa_key, best_scc)
                if key in can_i_cache:
                    can_use = can_i_cache[key]
                else:
                    can_use = can_service_account_use_scc(sa_key, best_scc)
                    can_i_cache[key] = can_use

                if not can_use:
                    reasoning += (
                        f" Note: ServiceAccount '{sa_key}' "
                        f"currently does NOT have permission to use 'scc/{best_scc}' "
                        f"(oc auth can-i use)."
                    )

                # collect for SA summary
                sa_recommended.setdefault(sa_key, set()).add(best_scc)

            # store verbose row
            workload_rows.append(
                {
                    "service_account": sa_key,
                    "best_scc": str(best_scc),
                    "reasoning": str(reasoning),
                }
            )

    # 3) Build SA summary (Currently Assigned / Observed / Recommended)
    current_assignments = get_current_assignments(scc_map, namespaces)
    observed_sccs = collect_observed_sccs(namespaces)

    print_sa_summary_table(
        sa_recommended=sa_recommended,
        current_assignments=current_assignments,
        observed_sccs=observed_sccs,
    )

    # 4) Write verbose workload log to CSV
    write_workload_log_csv(workload_rows, "scc_workload_log.csv")

    print("Analysis completed.")

if __name__ == "__main__":
    main()
