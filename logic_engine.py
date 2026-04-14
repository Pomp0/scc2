#!/usr/bin/env python3
"""
logic_engine.py

Contains the SCCLogicEngine class, which implements the pure comparison logic
between a PodSpec and a set of SCCs, without external calls or OpenShift
dependencies.

Compatible with Python 3.8+ and standard library only.
"""

from typing import Dict, Any, List, Tuple

NO_MATCH = "NO_MATCH_FOUND"

class SCCLogicEngine:
    """
    Logic engine to evaluate the most restrictive SCC compatible with a PodSpec.

    The priority order of SCCs (from most restrictive to most permissive)
    is defined by the ordered_scc_names list passed to the constructor.
    """

    def __init__(self, scc_map: Dict[str, Any], ordered_scc_names: List[str]) -> None:
        """
        :param scc_map: map scc_name -> SCC definition (JSON dict from `oc get scc -o json`)
        :param ordered_scc_names: ordered list of SCC names to evaluate
                                  (from most restrictive to most permissive)
        """
        self.scc_map = scc_map or {}
        self.ordered_scc_names = ordered_scc_names or []

    # ------------------------------------------------------------------ #
    #                     PODSPEC SUPPORT HELPERS                        #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _get_all_containers(pod_spec: Dict[str, Any]) -> List[Dict[str, Any]]:
        containers: List[Dict[str, Any]] = []
        containers.extend(pod_spec.get("containers", []) or [])
        containers.extend(pod_spec.get("initContainers", []) or [])
        containers.extend(pod_spec.get("ephemeralContainers", []) or [])
        return containers

    @staticmethod
    def _container_name(container: Dict[str, Any]) -> str:
        return container.get("name") or "<unnamed>"

    @staticmethod
    def _is_container_privileged(container: Dict[str, Any]) -> bool:
        sc = container.get("securityContext") or {}
        return bool(sc.get("privileged", False))

    @staticmethod
    def _get_container_run_as_user(
        container: Dict[str, Any],
        pod_security_context: Dict[str, Any],
    ) -> int:
        """
        Returns the effective UID configured for the container (if explicitly set),
        or -1 if it cannot be determined from the PodSpec.
        """
        c_sc = container.get("securityContext") or {}
        uid = c_sc.get("runAsUser")
        if uid is None:
            uid = (pod_security_context or {}).get("runAsUser")

        if uid is None:
            return -1

        try:
            return int(uid)
        except (TypeError, ValueError):
            return -1

    @staticmethod
    def _get_added_capabilities(container: Dict[str, Any]) -> List[str]:
        sc = container.get("securityContext") or {}
        caps = sc.get("capabilities") or {}
        add = caps.get("add") or []
        return [str(c) for c in add if c is not None]

    @staticmethod
    def _pod_uses_hostpath(pod_spec: Dict[str, Any]) -> List[str]:
        """
        Returns the list of volume names that use hostPath.
        """
        volumes = pod_spec.get("volumes") or []
        hostpath_vols: List[str] = []
        for v in volumes:
            if not isinstance(v, dict):
                continue
            if v.get("hostPath") is not None:
                hostpath_vols.append(v.get("name") or "<unnamed>")
        return hostpath_vols

    # ------------------------------------------------------------------ #
    #              PODSPEC vs SINGLE SCC EVALUATION                      #
    # ------------------------------------------------------------------ #

    def evaluate_pod_against_scc(
        self,
        pod_spec: Dict[str, Any],
        scc_name: str,
    ) -> Tuple[bool, List[str]]:
        """
        Checks whether the PodSpec is compatible with the given SCC.

        :return: (is_compatible, blockers)
                 is_compatible: True if the Pod can use the SCC, False otherwise
                 blockers: list of technical reasons why the Pod is not compatible
        """
        blockers: List[str] = []

        scc = self.scc_map.get(scc_name) or {}

        # Values from PodSpec
        pod_sc = pod_spec.get("securityContext") or {}
        host_network = bool(pod_spec.get("hostNetwork", False))
        host_pid = bool(pod_spec.get("hostPID", False))
        host_ipc = bool(pod_spec.get("hostIPC", False))
        hostpath_volumes = self._pod_uses_hostpath(pod_spec)
        containers = self._get_all_containers(pod_spec)

        # Values from SCC
        allow_privileged = bool(scc.get("allowPrivilegedContainer", False))
        allow_host_network = bool(scc.get("allowHostNetwork", False))
        allow_host_pid = bool(scc.get("allowHostPID", False))
        allow_host_ipc = bool(scc.get("allowHostIPC", False))
        scc_volumes = scc.get("volumes") or []
        scc_volumes_set = set(str(v) for v in scc_volumes if v is not None)
        allowed_caps = scc.get("allowedCapabilities") or []
        allowed_caps_set = set(str(c) for c in allowed_caps if c is not None)

        run_as_user_cfg = scc.get("runAsUser") or {}
        # some versions use "type", others "strategy"
        run_as_user_type = (
            run_as_user_cfg.get("type")
            or run_as_user_cfg.get("strategy")
            or ""
        )

        # 1) allowPrivilegedContainer
        for c in containers:
            if self._is_container_privileged(c) and not allow_privileged:
                cname = self._container_name(c)
                blockers.append(
                    f"Container '{cname}' has privileged=true, but SCC '{scc_name}' "
                    f"has allowPrivilegedContainer=false."
                )

        # 2) hostNetwork / hostPID / hostIPC
        if host_network and not allow_host_network:
            blockers.append(
                f"The PodSpec requires hostNetwork=true, but SCC '{scc_name}' "
                f"has allowHostNetwork=false."
            )
        if host_pid and not allow_host_pid:
            blockers.append(
                f"The PodSpec requires hostPID=true, but SCC '{scc_name}' "
                f"has allowHostPID=false."
            )
        if host_ipc and not allow_host_ipc:
            blockers.append(
                f"The PodSpec requires hostIPC=true, but SCC '{scc_name}' "
                f"has allowHostIPC=false."
            )

        # 3) Volumes: hostPath
        if hostpath_volumes:
            # "*" means all volume types are allowed
            hostpath_allowed = (
                "hostPath" in scc_volumes_set or "*" in scc_volumes_set
            )
            if not hostpath_allowed:
                vols_str = ", ".join(hostpath_volumes)
                blockers.append(
                    f"The PodSpec uses hostPath volumes [{vols_str}], "
                    f"but SCC '{scc_name}' does not include 'hostPath' in .volumes."
                )

        # 4) allowedCapabilities: all added capabilities must be allowed
        for c in containers:
            cname = self._container_name(c)
            added_caps = self._get_added_capabilities(c)
            for cap in added_caps:
                # "*" in allowedCapabilities would allow any capability
                if cap not in allowed_caps_set and "*" not in allowed_caps_set:
                    blockers.append(
                        f"Container '{cname}' adds capability '{cap}', "
                        f"which is not listed in allowedCapabilities of SCC '{scc_name}'."
                    )

        # 5) runAsUser: root vs MustRunAsNonRoot
        if run_as_user_type == "MustRunAsNonRoot":
            for c in containers:
                cname = self._container_name(c)
                uid = self._get_container_run_as_user(c, pod_sc)
                if uid == 0:
                    blockers.append(
                        f"Container '{cname}' is configured with runAsUser=0 (root), "
                        f"but SCC '{scc_name}' has runAsUser.type=MustRunAsNonRoot."
                    )

        return len(blockers) == 0, blockers

    # ------------------------------------------------------------------ #
    #                 BEST SCC RECOMMENDATION                            #
    # ------------------------------------------------------------------ #

    def recommend_scc_for_pod(self, pod_spec: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluates the PodSpec against the SCCs in the given order
        (most restrictive -> most permissive) and returns the first
        compatible SCC, plus details about why more restrictive SCCs
        were discarded.

        Output:
            {
              "best_scc": <scc_name> | "NO_MATCH_FOUND",
              "reasoning": <textual explanation>,
              "blockers": [
                  {
                      "scc": <discarded_scc_name>,
                      "reasons": [ <list of reasons> ]
                  },
                  ...
              ]
            }
        """
        blockers_per_scc: List[Dict[str, Any]] = []
        best_scc: str = NO_MATCH

        for scc_name in self.ordered_scc_names:
            if scc_name not in self.scc_map:
                # SCC not available in map, treat as not compatible
                blockers_per_scc.append(
                    {
                        "scc": scc_name,
                        "reasons": [
                            f"SCC '{scc_name}' is not present in the provided scc_map."
                        ],
                    }
                )
                continue

            compatible, blockers = self.evaluate_pod_against_scc(pod_spec, scc_name)
            if compatible:
                best_scc = scc_name
                # stop at the first compatible SCC (most restrictive possible)
                break
            else:
                if not blockers:
                    blockers = ["Incompatibility reason could not be determined."]
                blockers_per_scc.append(
                    {
                        "scc": scc_name,
                        "reasons": blockers,
                    }
                )

        # Build reasoning text
        lines: List[str] = []
        if best_scc != NO_MATCH:
            lines.append(
                f"Selected SCC '{best_scc}' as the most restrictive SCC compatible with the PodSpec."
            )
            if blockers_per_scc:
                lines.append(
                    "More restrictive SCCs were discarded due to the following Pod requirements:"
                )
        else:
            lines.append(
                "NO_MATCH_FOUND: none of the SCCs in the list is compatible with the PodSpec."
            )
            if blockers_per_scc:
                lines.append("Main incompatibility reasons for the evaluated SCCs:")

        for entry in blockers_per_scc:
            scc_name = entry.get("scc") or "<unknown>"
            reasons = entry.get("reasons") or []
            if not reasons:
                reasons = ["No specific reasons were provided."]
            reason_str = "; ".join(reasons)
            lines.append(f"- SCC '{scc_name}' discarded because: {reason_str}")

        reasoning = " ".join(lines)

        return {
            "best_scc": best_scc,
            "reasoning": reasoning,
            "blockers": blockers_per_scc,
        }
