import base64
import json
import logging
import re
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests

from utils.lm_calls.agent_directives import attach_directives
from utils.lm_calls.paragon.constants import con
from utils.lm_calls.tools.helper import validate_org_id

logger = logging.getLogger(__name__)

FILTER_KEY = "selection.filtering.filter"
SORT_KEY = "selection.sort.keys"
PAGE_SIZE_KEY = "selection.pagination.pageSize"
PAGE_OFFSET_KEY = "selection.pagination.pageOffset"
DEFAULT_PROFILE = "xccdf_org.cisecurity.benchmarks_profile_Level_2"

def _handle_trust_error(context: str, exc: requests.exceptions.RequestException) -> Dict[str, Any]:
    logger.error("%s: %s", context, exc, exc_info=True)
    return {"error": context, "details": str(exc)}

def _add_filter(params: dict, clause: str, op: str = "AND") -> None:
    if FILTER_KEY in params and params[FILTER_KEY]:
        params[FILTER_KEY] += f" {op} {clause}"
    else:
        params[FILTER_KEY] = clause

def _trust_request(
        org_id: str,
        method: str,
        path: str,
        params: Optional[Dict[str, str]] = None,
        json_body: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    encoded_params = urllib.parse.urlencode(params or {})
    query = f"?{encoded_params}" if encoded_params else ""
    try:
        url = f"/trust/api/v1/orgs/{org_id}{path}{query}"
        res = con.request(method=method, url=url, json=json_body)
    except requests.exceptions.RequestException as exp:
        return _handle_trust_error(f"Trust request failed: {method} {path}", exp)
    else:
        return res.json()


@validate_org_id
def get_trust_devices(org_id:str, device_id: Optional[str] = None, device_name: Optional[str] = None, model: Optional[str] = None, os_name: Optional[str] = None, limit:int = 50, offset:int = 0) -> dict:
    """
    Retrieve trust devices. For all compliance related tests targetIDs needs to be retrieved from trust devices.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param device_id: TRUST ID (id) or EMS UUID (sourceId) of the device. Optional parameter.
    param device_name: Hostname, Friendly Name or IP Address of the device. Optional parameter.
    param model: Model of the device. Optional parameter.
    param os_name: Operating system name of the device. Optional parameter.
    param limit: Maximum number of devices to return. Optional parameter, defaults to 50, do not change this value unless the user specifically requests for more device details.
    param offset: Number of devices to skip before starting to return results, used for pagination. Optional parameter, defaults to 0. For example, to fetch the second page of 50 devices, set offset to 50.
    return: Dictionary containing trust device details
    """
    params = {}

    # Setup pagination to avoid overwhelming the response.
    params[PAGE_OFFSET_KEY] = str(offset)
    params[PAGE_SIZE_KEY] = str(limit)

    _add_filter(params=params, clause=f"(host_name=\"{device_name}\" OR address =\"{device_name}\" OR friendly_name=\"{device_name}\")")  if device_name else None
    _add_filter(params=params, clause=f"id=\"{device_id}\" OR source_id=\"{device_id}\"", op="OR") if device_id else None
    _add_filter(params=params, clause=f"model=\"{model}\"", op="OR") if model else None
    _add_filter(params=params, clause=f"os_name=\"{os_name}\"", op="OR") if os_name else None

    resp = _trust_request(org_id=org_id, method="GET", path="/devices", params=params)

    num_devices = resp.get("paging", {}).get("totalItems", 0)
    if num_devices > limit:
       comment = (f"There are a total of {num_devices} devices available. Displaying the first {limit} results. "
                   f"For more specific results, please search by Hostname, IP Address, Friendly Name, Model or OS Name")
    else:
        comment = f"There are a total of {num_devices} devices available. Displaying all the results."

    result = {
        "total_devices": num_devices,
        "devices": resp.get("devices", []),
        "comment": comment
    }

    attach_directives(result, """List devices by Hostname, Friendly Name or IP Address. Include both the Trust ID (id) and EMS UUID (sourceId) for each device.""")

    return result


@validate_org_id
def list_compliance_scans(org_id: str, scan_name: Optional[str] = None, device_name: Optional[str] = None, limit:int = 50, offset:int = 0) -> dict:
    """
    List compliance scans for a given device.

    With a scan id in hand, use get_compliance_scan_details instead.

    Do not offer to export a document and do not provide an external link.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param scan_name: Compliance scan name. This is an optional parameter.
    param device_name: Name or IP of the device on which scan is run. This is an optional parameter.
    param limit: Maximum number of devices to return. Optional parameter, defaults to 50, do not change this value unless the user specifically requests for more device details.
    param offset: Number of devices to skip before starting to return results, used for pagination. Optional parameter, defaults to 0. For example, to fetch the second page of 50 devices, set offset to 50.
    return: Dictionary containing compliance scan details
    """
    params = {}

    # Setup pagination to avoid overwhelming the response.
    params[PAGE_OFFSET_KEY] = str(offset)
    params[PAGE_SIZE_KEY] = str(limit)

    _add_filter(params=params, clause=f"request_name=\"*{scan_name}*\"")  if scan_name else None
    _add_filter(params=params, clause=f"(host_name=\"{device_name}\" OR address =\"{device_name}\" OR friendly_name=\"{device_name}\")", op="OR")  if device_name else None

    # Add sorting by start time (started_at) in descending order
    params[SORT_KEY] = "started_at desc"

    resp = _trust_request(org_id=org_id, method="GET", path="/compliance/scans", params=params)

    num_scans = resp.get("paging", {}).get("totalItems", 0)
    if num_scans > limit:
       comment = (f"There are a total of {num_scans} scans available. Displaying the first {limit} results. "
                   f"For more specific results, please search by Scan Name, Hostname, Friendly Name, or IP address")
    else:
        comment = f"There are a total of {num_scans} scans available. Displaying all the results."

    result = {
        "total_scans": num_scans,
        "scans": resp.get("scans", []),
        "comment": comment
    }
    attach_directives(result, """List by scan name. Translate the profile into a human-readable form.""")

    return result


@validate_org_id
def get_compliance_scan_details(
        org_id: str,
        scan_id: str) -> dict:
    """
    Retrieve compliance scan by scan ID. Prefer this over listing all scans and filtering if scan_id is known.

    For many scans, or when the scan id is not known, use list_compliance_scans.

    Do not offer to export a document and do not provide an external link.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param scan_id: Scan ID of the compliance scan. This is a mandatory parameter.
    return: Dictionary containing compliance scan details
    """
    details =  _trust_request(org_id=org_id, method="GET", path=f"/compliance/scans/{scan_id}")
    if "error" not in details and "context" not in details:
        attach_directives(details, """If details of a particular scan is requested, then give detailed summary.
        1) Retrieve "results" from the scan
        2) There can be multiple objects in results. For each result object get resultDocId. Call get_compliance_doc with that ID to retrieve the detailed scan results
        3) Based on the data summarize the compliance status of the devices
        """)

    return details


@validate_org_id
def list_compliance_scan_benchmark_docs(
        org_id: str,
        name: Optional[str] = None,
        source: Optional[str] = None,
        version: Optional[str] = None) -> dict:
    """
    List compliance scan benchmark documents.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param name: Name of the benchmark document. This is an optional parameter.
    param source: Source of the benchmark document. This is an optional parameter.
    param version: Version of the benchmark document. This is an optional parameter.
    return: Dictionary containing compliance scan benchmark documents
    """
    params = {}
    _add_filter(params=params, clause=f"name=\"*{name}*\"")  if name else None
    _add_filter(params=params, clause=f"location=\"/benchmark/{source}*\" OR location=\"/oval/{source}*\" OR location=\"/tailoring/{source}*\"")  if source else None
    _add_filter(params=params, clause=f"version=\"*{version}*\"")  if version else None

    res = _trust_request(org_id=org_id, method="GET", path="/compliance/documents/search", params=params)
    attach_directives(res, """List compliance scan benchmark documents by name, source or version. Only show benchmark or tailoring documents unless a request is made to display all documents or other types of documents, or the request is related to compliance scan results.""")

    return res


@validate_org_id
def get_compliance_doc(
        org_id: str,
        document_id: str) -> dict:
    """
    Retrieve compliance document by document ID.

    If a benchmark or result document is requested only give a detailed summary. Do not offer to export a document and do not provide an external link.

    Document can be one of:
      1) benchmark document
      2) result document(resultDocId) from compliance scan or
      3) any other compliance document.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param document_id: Document ID of the compliance document. This is a mandatory parameter. For result documents, this should be the resultDocId from a compliance scan. For benchmark documents, this should be the benchmark_doc_id.
    return: Dictionary containing compliance document details
    """
    # Trust uses the document ID in the URL and the document ID could contain special characters.
    # Encoding the document ID to make it URL safe.
    encoded_document_id = urllib.parse.quote(document_id, safe='')
    details = _trust_request(org_id=org_id, method="GET", path=f"/compliance/documents/{encoded_document_id}")
    if "document" in details:
        document_data = details.get("document", {}).get("document", "")
        if document_data:
            details["document"]["document"] = str(base64.b64decode(document_data))

    return details


@validate_org_id
def create_compliance_scan(
        org_id: str,
        scan_name: str,
        benchmark_doc_id: str,
        device_target_ids: List[str],
        description: Optional[str] = None,
        tailoring_doc_id: Optional[str] = None,
        labels: Dict[str, str] = {},
        profile: Optional[str] = DEFAULT_PROFILE) -> dict:
    """
    Create a compliance scan for given devices. Use list_compliance_scan_benchmark_docs to get the benchmark document ID or tailoring document ID and get_trust_devices to get the targetIDs of the devices on which scan needs to be run.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param scan_name: Name of the compliance scan. This is a mandatory parameter.
    param description: Description of the compliance scan. This is an optional parameter.
    param device_target_ids: List of device targetIDs on which the scan needs to be run. These needs to be retrieved using get_trust_devices. This is a mandatory parameter.
    param benchmark_doc_id: Benchmark document ID to be used for the scan. This is a mandatory parameter.
    param tailoring_doc_id: Tailoring document ID to be used for the scan. This is an optional parameter.
    param profile: Profile to be used for the scan. This is an optional parameter. Can be one of 'xccdf_org.cisecurity.benchmarks_profile_Level_1', 'xccdf_org.cisecurity.benchmarks_profile_Level_2'
    param labels: List of labels described as key-value pairs to be associated with the scan. This is an optional parameter.
    return: Dictionary containing compliance scan creation response
    """
    body = {
        "details": {
            "name": scan_name,
            "description": description,
            "targetIds": device_target_ids,
            "benchmarkDoc": benchmark_doc_id,
            "tailoringDoc": tailoring_doc_id,
            "profile": profile,
            "labels": labels,
        },
    }
    return _trust_request(org_id=org_id, method="POST", path="/compliance/scans", json_body=body)


# -----------------------------------------------------------------------------
# SIRT vulnerability advisories
# -----------------------------------------------------------------------------

@validate_org_id
def list_device_advisory_ids(org_id: str, trust_device_id: str) -> Dict[str, Any]:
    """
    List the SIRT advisory IDs that apply to a specific trust device.

    Use when one device is named. For advisories across the whole organisation, or filtered by
    severity, use list_vulnerability_advisories.

    The trust subsystem uses its own per-device UUID (the `id` field returned
    by get_trust_devices), not the EMS device UUID. Use the EMS UUID's last
    12 hex characters (the device MAC) to match a trust device's `macAddress`,
    or match `sourceId` directly against the EMS UUID, then pass the trust
    device's `id` here.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param trust_device_id: The trust subsystem's device id.
    return: {"advisoryIds": [...]} or an error dict.
    """
    return _trust_request(org_id=org_id, method="GET",
                          path=f"/vulnerability/device/{trust_device_id}")


@validate_org_id
def get_advisory_details(org_id: str, advisory_id: str) -> Dict[str, Any]:
    """
    Fetch the full definition of a single SIRT advisory by ID (sirtId/JSAxxxxx
    is NOT the ID accepted here; use the UUID returned by
    list_device_advisory_ids or list_vulnerability_advisories).

    The response includes the advisory definition with: sirtId (JSA number),
    title, conditions, description, workaround, productCategories,
    affectedReleases, cvssScore, severity.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param advisory_id: The advisory UUID.
    return: The advisory definition dict, or an error dict.
    """
    encoded = urllib.parse.quote(advisory_id, safe='')
    return _trust_request(org_id=org_id, method="GET",
                          path=f"/vulnerability/advisories/{encoded}")


@validate_org_id
def get_vulnerability_statistics(org_id: str) -> Dict[str, Any]:
    """
    Get current org-wide vulnerability statistics from the trust component.
    Useful as a fast first call to see if any SIRT advisories apply at all.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    return: {"currentStats": {...}}
    """
    return _trust_request(org_id=org_id, method="GET",
                          path="/vulnerability/statistics/current")


# Advisory keyword <-> live-config keyword pairs used by the cross-reference
# orchestrator. Heuristic only — both sides must match before a finding is
# flagged as "exposed". Keep the list narrow to limit false positives.
_FEATURE_RULES = [
    ("snmp",        r"\bSNMP\b",                                       r"\bsnmp\b"),
    ("dhcp_relay",  r"\bDHCP\b.*\brelay\b|\bjdhcpd\b|\boption[- ]?82\b", r"dhcp-relay|forwarding-options[^}]*dhcp"),
    ("dhcp",        r"\bDHCP\b",                                       r"\bdhcp(-relay|-local-server|-security)?\b"),
    ("netconf",     r"\bNETCONF\b",                                    r"\bnetconf\b"),
    ("ssh",         r"\bSSH\b|\bsshd\b",                               r"\bssh\b"),
    ("telnet",      r"\btelnet\b",                                     r"\btelnet\b"),
    ("jweb_http",   r"\bJ-?Web\b|web-management|\bhttps?\b",           r"web-management|\bhttps?\b"),
    ("rest_api",    r"\bREST\b\s*API|\bjsd\b",                         r"\brest\b"),
    ("ftp",         r"\bFTP\b",                                        r"\bftp\b"),
    ("bgp",         r"\bBGP\b",                                        r"\bbgp\b"),
    ("ospf",        r"\bOSPF(v3)?\b",                                  r"\bospf3?\b"),
    ("isis",        r"\bIS-?IS\b",                                     r"\bisis\b"),
    ("ldp",         r"\bLDP\b",                                        r"\bldp\b"),
    ("rsvp",        r"\bRSVP\b",                                       r"\brsvp\b"),
    ("mpls",        r"\bMPLS\b",                                       r"\bmpls\b"),
    ("pim",         r"\bPIM\b",                                        r"\bpim\b"),
    ("evpn",        r"\bEVPN\b",                                       r"\bevpn\b|encapsulation vxlan"),
    ("ipsec_ike",   r"\bIPSec\b|\bIKE\b",                              r"\b(ipsec|ike)\b"),
    ("macsec",      r"\bMACsec\b",                                     r"\bmacsec\b"),
    ("dot1x",       r"\b802\.1[xX]\b|\bdot1x\b",                       r"\bdot1x\b|\b802\.1[xX]\b"),
    ("l2tp",        r"\bL2TP\b",                                       r"\bl2tp\b"),
    ("pppoe",       r"\bPPPoE\b",                                      r"\bpppoe\b"),
    ("radius",      r"\bRADIUS\b",                                     r"\bradius\b"),
    ("tacacs",      r"\bTACACS\b",                                     r"\btacacs\b"),
    ("ntp",         r"\bNTP\b",                                        r"\bntp\b"),
    ("sampling",    r"\bsFlow\b|\bjflow\b|\bsampling\b",               r"\bsampling\b|\bsflow\b"),
    ("port_mirror", r"port-?mirror|\banalyzer\b",                      r"\banalyzer\b|port-mirror"),
]
_FEATURE_RULES_COMPILED = [
    (name, re.compile(adv_rx, re.I), re.compile(cfg_rx, re.I))
    for name, adv_rx, cfg_rx in _FEATURE_RULES
]


def _advisory_text(adv: dict) -> str:
    if not isinstance(adv, dict):
        return ""
    d = (adv.get("advisory") or {}).get("definition") or {}
    parts = [d.get("title", ""), d.get("conditions", ""),
             d.get("description", ""), d.get("workaround", "")]
    parts.append(" ".join(d.get("productCategories") or []))
    return " ".join(p for p in parts if p)


@validate_org_id
def correlate_sirt_with_active_config(
        org_id: str,
        device_ids: Optional[List[str]] = None,
        include_unmatched: bool = False,
) -> Dict[str, Any]:
    """
    End-to-end SIRT-vs-active-config cross reference.

    For every device that has at least one trust vulnerability advisory:
      1. Look up the device's EMS profile (hostname, mac, management_ip).
      2. Bridge to its trust subsystem id via macAddress / sourceId / address.
      3. Fetch the list of advisory IDs that apply.
      4. Fetch each advisory definition (sirtId, title, workaround, ...).
      5. Pull the device's latest_config from Routing Director.
      6. Heuristically flag advisories whose subject overlaps with features
         that are actually enabled in the running configuration.

    Output is a structured report — use this single call instead of orchestrating
    get_trust_devices + list_device_advisory_ids + get_advisory_details +
    get_device_latest_config manually.

    param org_id: ORG ID of the organization. Mandatory.
    param device_ids: Optional list of EMS device UUIDs to restrict the scan to.
                      If omitted, every device with at least one SIRT advisory
                      is included.
    param include_unmatched: When True, advisories that apply to the device but
                             have no feature overlap with the running config are
                             listed under "unmatched_findings". Default False
                             to keep the payload small.
    return: {
      "summary": {...},
      "devices": [
        {
          "hostname", "management_ip", "ems_uuid", "trust_id",
          "model", "firmware",
          "advisory_count", "config_bytes",
          "exposed_findings": [
            {"advisoryId","sirtId","title","matches":[...],"workaround"},
          ],
          "unmatched_findings": [ ... ]   # only when include_unmatched=True
        }
      ]
    }
    """
    from utils.lm_calls.tools.ems.ems import get_device_latest_config
    from utils.lm_calls.tools.trust.junos_version import (
        extract_config_commands,
        normalize_severity,
        recommend_upgrade,
    )

    # 1. Pull trust device list once to build EMS↔trust bridges.
    trust_devs_resp = get_trust_devices(org_id=org_id)
    trust_items = (trust_devs_resp.get("devices") or trust_devs_resp.get("data")
                   or trust_devs_resp.get("results") or []) if isinstance(trust_devs_resp, dict) else []
    trust_by_ems = {}
    trust_by_mac = {}
    trust_by_addr = {}
    for d in trust_items:
        tid = d.get("id") or d.get("targetId") or d.get("deviceId")
        if not tid:
            continue
        if d.get("sourceId"):
            trust_by_ems[d["sourceId"]] = tid
        if d.get("macAddress"):
            trust_by_mac[d["macAddress"].lower()] = tid
        if d.get("address"):
            trust_by_addr[d["address"]] = tid

    # 2. Decide which EMS UUIDs to look at.
    candidate_ems_uuids = []
    if device_ids:
        candidate_ems_uuids = list(device_ids)
    else:
        # Use trust source IDs as the candidate set (devices known to trust).
        candidate_ems_uuids = [d.get("sourceId") for d in trust_items if d.get("sourceId")]

    # 3. Per device: profile + advisory IDs + advisories + latest_config + correlate.
    adv_cache: Dict[str, dict] = {}

    def _ems_profile(ems_uuid: str) -> Optional[dict]:
        try:
            r = con.request(method="GET",
                            url=f"/api/v1/orgs/{org_id}/device/profiles/search",
                            params={"id": ems_uuid})
        except requests.exceptions.RequestException as exp:
            logger.warning("EMS profile lookup failed for %s: %s", ems_uuid, exp)
            return None
        if r.status_code != 200:
            logger.warning("EMS profile lookup for %s returned HTTP %s", ems_uuid, r.status_code)
            return None
        try:
            res = r.json().get("results") or []
        except Exception as exp:
            logger.warning("EMS profile response for %s was not JSON: %s", ems_uuid, exp)
            return None
        return res[0] if res else None

    devices_out = []
    total_exposed = 0
    for ems_uuid in candidate_ems_uuids:
        prof = _ems_profile(ems_uuid) or {}
        mac = (prof.get("mac") or "").lower()
        mgmt_ip = prof.get("management_ip") or prof.get("address")
        trust_id = (trust_by_ems.get(ems_uuid)
                    or trust_by_mac.get(mac)
                    or trust_by_addr.get(mgmt_ip))

        adv_ids: List[str] = []
        if trust_id:
            adv_resp = list_device_advisory_ids(org_id=org_id, trust_device_id=trust_id)
            if isinstance(adv_resp, dict):
                adv_ids = adv_resp.get("advisoryIds") or adv_resp.get("ids") or []

        if not adv_ids:
            # Device has no advisories; only include if it was explicitly requested.
            if device_ids:
                devices_out.append({
                    "hostname": prof.get("name") or prof.get("hostname"),
                    "management_ip": mgmt_ip,
                    "ems_uuid": ems_uuid, "trust_id": trust_id,
                    "model": prof.get("model"), "firmware": prof.get("version"),
                    "advisory_count": 0,
                    "exposed_findings": [],
                })
            continue

        # latest_config
        cfg_text = ""
        cfg_error = None
        cfg_raw = get_device_latest_config(org_id=org_id, device_id=ems_uuid)
        try:
            cfg_obj = json.loads(cfg_raw)
        except Exception:
            cfg_obj = {"error": "non-JSON response"}
        if isinstance(cfg_obj, dict) and "error" in cfg_obj and "config" not in cfg_obj:
            cfg_error = cfg_obj.get("error")
        else:
            inner = cfg_obj.get("config") if isinstance(cfg_obj, dict) else None
            cfg_text = inner if isinstance(inner, str) else json.dumps(inner) if inner else ""

        exposed = []
        unmatched = []
        for aid in adv_ids:
            if aid not in adv_cache:
                adv_cache[aid] = get_advisory_details(org_id=org_id, advisory_id=aid)
            adv = adv_cache[aid]
            # Skip advisory fetches that returned an error envelope rather than a
            # real definition. We log once per advisory so the report doesn't end
            # up with rows of null sirtId/title.
            if not isinstance(adv, dict) or not (adv.get("advisory") or {}).get("definition"):
                logger.warning("Advisory %s missing definition; skipping (response=%r)",
                               aid, adv if not isinstance(adv, dict) else list(adv.keys()))
                continue
            d = (adv.get("advisory") or {}).get("definition") or {}
            text = _advisory_text(adv)
            matches: List[str] = []
            if cfg_text:
                for name, adv_rx, cfg_rx in _FEATURE_RULES_COMPILED:
                    if adv_rx.search(text) and cfg_rx.search(cfg_text):
                        matches.append(name)
            affected_versions = d.get("affectedVersions") or []
            workaround_text = (d.get("workaround") or "")
            entry = {
                "advisoryId": aid,
                "sirtId": d.get("sirtId"),
                "title": d.get("title"),
                "severity": normalize_severity(d.get("severityLevel"), d.get("cvssScore")),
                "cvssScore": d.get("cvssScore"),
                "cveIds": d.get("cveIds") or [],
                "matches": matches,
                "workaround": workaround_text[:1500],
                "configCommands": extract_config_commands(workaround_text),
                "affectedVersions": affected_versions,
            }
            (exposed if matches else unmatched).append(entry)
        total_exposed += len(exposed)
        firmware = prof.get("version")
        pooled_affected = set()
        for e in exposed:
            pooled_affected.update(e.get("affectedVersions") or [])
        upgrade = recommend_upgrade(firmware, pooled_affected) if exposed else {
            "current": firmware,
            "recommendation": "No exposed findings — no upgrade required for the analysed advisories.",
            "target": firmware,
            "rationale": "No exposed advisories.",
        }
        dev_entry = {
            "hostname": prof.get("name") or prof.get("hostname"),
            "management_ip": mgmt_ip,
            "ems_uuid": ems_uuid,
            "trust_id": trust_id,
            "model": prof.get("model"),
            "firmware": firmware,
            "advisory_count": len(adv_ids),
            "config_bytes": len(cfg_text),
            "config_error": cfg_error,
            "recommended_release": upgrade.get("target"),
            "upgrade_recommendation": upgrade.get("recommendation"),
            "upgrade_rationale": upgrade.get("rationale"),
            "exposed_findings": exposed,
        }
        if include_unmatched:
            dev_entry["unmatched_findings"] = unmatched
        else:
            dev_entry["unmatched_count"] = len(unmatched)
        devices_out.append(dev_entry)

    return {
        "summary": {
            "devices_evaluated": len(devices_out),
            "devices_with_exposure": sum(1 for d in devices_out if d.get("exposed_findings")),
            "total_exposed_findings": total_exposed,
        },
        "instructions": (
            "exposed_findings flags advisories whose subject overlaps with features "
            "enabled in latest_config (heuristic — verify with the workaround text "
            "and the actual config stanza). Set include_unmatched=True to also see "
            "advisories that apply to the device but don't match enabled features."
        ),
        "devices": devices_out,
    }

@validate_org_id
def list_vulnerability_advisories(org_id: str, trust_device_ids: Optional[List[str]] = None,
                                  severity: Optional[str] = "None", exclude_acked: bool = True, limit: int = 50,
                                  offset: int = 0) -> dict:
    """
    List all Advisories in the trust subsystem matching the selection criteria. If trust_device_ids are provided only return Advisories that affect those devices. If a request asks for all devices, then retrieve all trust_device_ids and return only those Advisories that affected them. The severity value can be: None, Low, Medium, High, Critical.

    Use when no advisory id is known. For one advisory by its JSA id use get_advisory_details.
    For the advisory ids of one named device use list_device_advisory_ids.

    The response includes a list of advisory definitions with details including: sirtId (JSA number),
    title, conditions, description, workaround, productCategories,
    affectedReleases, cvssScore, severity as well as details of the devices (id, hostname, ipAddress, model) that are affected by the Advisory.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param trust_device_ids: The trust subsystem's device ids. Optional parameter, if provided will filter the Advisories to only those that affect the given devices.
    param severity: Filter Advisories by severity. Optional parameter. Filter the Advisories to only those whose severity level is greater than or equal to the given severity.
    param exclude_acked: If True, only return Advisories that have not been acknowledged. Optional parameter with default value of True.
    param limit: Maximum number of Advisories to return. Optional parameter, defaults to 50, do not change this value unless the user specifically requests for more details.
    param offset: Number of Advisories to skip before starting to return results, used for pagination. Optional parameter, defaults to 0. For example, to fetch the second page of 50 Advisories, set offset to 50.
    return: Dictionary containing Advisories details.
    """

    params = {
        PAGE_OFFSET_KEY: str(offset),
        PAGE_SIZE_KEY: str(limit),
    }

    # Add filter for each device in the trust_device_ids list.
    # The filtering precedence is that the trust_device_ids are applied first with the severity and exclude_acked filters applied to the returned Advisories:
    #     e.g. "(dev_id: {dev1} OR dev_id: {dev2}) AND severity_level >= Medium AND acked = false".
    for trust_device_id in (trust_device_ids or []):
        _add_filter(params=params, clause=f"dev_id:\"{trust_device_id}\"", op="OR")

    _add_filter(params=params, clause=f"severity_level >= \"{severity}\"") if severity else None

    # Add filter for only Unacknowledged Advisories
    if exclude_acked:
        _add_filter(params=params, clause="acked = false")


    resp = _trust_request(org_id=org_id, method="GET",
                          path="/vulnerability/advisories/search", params=params)

    num_advisories = resp.get("paging", {}).get("totalItems", 0)
    if num_advisories > limit:
       comment = (f"There are a total of {num_advisories} Advisories available. Displaying the first {limit} results. "
                   f"For more specific results, please search by severity or trust device IDs")
    else:
        comment = f"There are a total of {num_advisories} Advisories available. Displaying all the results."

    result = {
        "total_advisories": num_advisories,
        "advisories": resp.get("advisories", []),
        "comment": comment
    }

    return result

# -----------------------------------------------------------------------------
# PBN vulnerabilities
# -----------------------------------------------------------------------------

@validate_org_id
def list_device_pbn_ids(org_id: str, trust_device_id: str) -> Dict[str, Any]:
    """
    List the PBNs (Product Bulletin Notices) that apply to one specific trust device, as PBN ids.

    Use when one device is named ("which PBNs apply to this router?"). For the title and text of
    each id returned, call get_pbn_details per id — do not fall back to
    list_vulnerability_pbns, which is the org-wide list for when no device is named.

    The trust subsystem uses its own per-device UUID (the `id` field returned
    by get_trust_devices), not the EMS device UUID. Use the EMS UUID's last
    12 hex characters (the device MAC) to match a trust device's `macAddress`,
    or match `sourceId` directly against the EMS UUID, then pass the trust
    device's `id` here.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param trust_device_id: The trust subsystem's device id.
    return: {"pbnIds": [...]} or an error dict.
    """
    return _trust_request(org_id=org_id, method="GET",
                          path=f"/vulnerability/device/pbns/{trust_device_id}")


@validate_org_id
def list_vulnerability_pbns(org_id: str, trust_device_ids: Optional[List[str]] = None, severity: Optional[str] = "Critical", exclude_acked: bool = True, limit: int = 50, offset: int = 0) -> dict:
    """
    List all PBNs in the trust subsystem matching the selection criteria. If trust_device_ids are provided only return PBNs that affect those devices. If a request asks for all devices, then retrieve all trust_device_ids and return only those PBNs that affected them. The severity value can be: None, Minor, Major, Critical.

    For the PBNs of one named device use list_device_pbn_ids.

    The response includes a list of pbn definitions with details including:
      bugID, headline, trigger, description, platformCategory, productCategory,
      affectedVersion, fixedIn, customerRisk, problemLevel as well as details of the devices (id, hostname, ipAddress, model) that are affected by the PBN

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param trust_device_ids: The trust subsystem's device ids. This is an optional parameter, if provided will filter the PBNs to only those that affect the given devices.
    param severity: Filter PBNs by customer_risk. This is an optional parameter with default value of Critical. Use default value unless provided by user, in which case filter the PBNs to only those whose customer_risk is greater than or equal to the given severity.
    param exclude_acked: If True, only return PBNs that are unacknowledged. This is an optional parameter with default value of True.
    param limit: Maximum number of PBNs to return. Optional parameter, defaults to 50, do not change this value unless the user specifically requests for more details.
    param offset: Number of PBNs to skip before starting to return results, used for pagination. Optional parameter, defaults to 0. For example, to fetch the second page of 50 PBNs, set offset to 50.
    return: Dictionary containing PBN details.
    """

    params = {
        PAGE_OFFSET_KEY: str(offset),
        PAGE_SIZE_KEY: str(limit),
    }

    # Add filter for each device in the trust_device_ids list.
    # The filtering precedence is that the trust_device_ids are applied first with the severity and exclude_acked filters applied to the returned PBNs.
    #     e.g. "(dev_id: {dev1} OR dev_id: {dev2}) AND customer_risk >= Major AND acked = false".
    for trust_device_id in (trust_device_ids or []):
        _add_filter(params=params, clause=f"dev_id:\"{trust_device_id}\"", op="OR")

    _add_filter(params=params, clause=f"customer_risk >= \"{severity}\"") if severity else None

    # Add filter for only Unacknowledged PBNs
    if exclude_acked:
        _add_filter(params=params, clause="acked = false")


    resp = _trust_request(org_id=org_id, method="GET",
                          path="/vulnerability/pbns", params=params)

    num_pbns = resp.get("paging", {}).get("totalItems", 0)
    if num_pbns > limit:
       comment = (f"There are a total of {num_pbns} PBNs available. Displaying the first {limit} results. "
                   f"For more specific results, please search by severity or trust device IDs")
    else:
        comment = f"There are a total of {num_pbns} PBNs available. Displaying all the results."

    result = {
        "total_pbns": num_pbns,
        "pbns": resp.get("pbns", []),
        "comment": comment
    }

    return result


@validate_org_id
def get_pbn_details(org_id: str, pbn_id: str) -> Dict[str, Any]:
    """
    Fetch the full definition of a single PBN by ID (use the UUID returned by
    list_device_pbn_ids).

    The response includes the pbn definition with: bugID, headline,
    trigger, description, platformCategory, productCategory, affectedVersion,
    fixedIn, customerRisk, problemLevel

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param pbn_id: The PBN UUID. This is a mandatory parameter.
    return: The PBN definition dict, or an error dict.
    """

    encoded = urllib.parse.quote(pbn_id, safe='')
    return _trust_request(org_id=org_id, method="GET",
                          path=f"/vulnerability/pbns/{encoded}")

# ---------------------------------------------------------------------
# Integrity - HW EOL
# ---------------------------------------------------------------------

@validate_org_id
def list_hweol_devices(org_id: str, trust_device_ids: Optional[List[str]] = None,
                       exclude_unused_components: bool = True, is_hweol: bool = True, limit: int = 50, offset: int = 0) -> dict:
    """
    List HW EOL components matching the selection criteria. If trust_device_ids are provided, return information only for those devices. For requests covering all devices, retrieve all trust_device_ids, set is_hweol=False, and return all HW EOL information related to those devices, including components that have not reached their end-of-service date.

    The response includes a list of HW EOL components with details including:
      modelId, replacementModel, description, endServiceDate, endSupportDate, endEngineeringDate as well as details of the devices (id, hostname, ipAddress, model) that are affected by the component.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param trust_device_ids: The trust subsystem's device ids. This is an optional parameter, if provided will filter the HW EOL components to only those that affect the given devices.
    param exclude_unused_components: Whether to exclude HW EOL components that are not used by any devices. Optional parameter, defaults to True.
    param is_hweol: Whether to filter for HW EOL components that are past their end of service date. Optional parameter, defaults to True.
    param limit: Maximum number of HW EOL components to return. Optional parameter, defaults to 50, do not change this value unless the user specifically requests for more details.
    param offset: Number of HW EOL components to skip before starting to return results, used for pagination.  Optional parameter, defaults to 0. For example, to fetch the second page of 50 HW EOL components, set offset to 50.
    return: Dictionary containing HW EOL component details.
    """

    params = {
        PAGE_OFFSET_KEY: str(offset),
        PAGE_SIZE_KEY: str(limit),
    }

    # Add filter for each device in the trust_device_ids list.
    # The filtering precedence is that the trust_device_ids are applied first with the exclude_unused_components and is_hweol filters applied to the returned HW EOL components:
    #  e.g. (dev_id: {dev1} OR dev_id: {dev2}) AND device_count > 0 AND end_service_date <=   \"2026-09-01T00:00:00Z\".
    for trust_device_id in (trust_device_ids or []):
        _add_filter(params=params, clause=f"device_ids:\"{trust_device_id}\"", op="OR")

    if exclude_unused_components:
        _add_filter(params=params, clause="device_count > 0")

    if is_hweol:
        _add_filter(params=params, clause=f"end_service_date <= \"{datetime.now(tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}\"")

    resp = _trust_request(org_id=org_id, method="GET",
                          path="/integrity/skusdevices/search", params=params)

    num_skusdevices = resp.get("paging", {}).get("totalItems", 0)
    if num_skusdevices > limit:
       comment = (f"There are a total of {num_skusdevices} HW EOL components available. Displaying the first {limit} results. "
                   f"For more specific results, please search by trust device IDs")
    else:
        comment = f"There are a total of {num_skusdevices} HW EOL components available. Displaying all the results."

    result = {
        "total_skusdevices": num_skusdevices,
        "skusdevices": resp.get("skusDevices", []),
        "comment": comment
    }

    return result

# ---------------------------------------------------------------------
# Integrity - SW EOL
# ---------------------------------------------------------------------

@validate_org_id
def list_sweol_devices(org_id: str, trust_device_ids: Optional[List[str]] = None,
                       is_sweol: bool = True, limit: int = 50, offset: int = 0) -> dict:
    """
    List SW EOL information for devices matching the selection criteria. If trust_device_ids are provided, return information only for those devices. For requests covering all devices, retrieve all trust_device_ids, set
    is_sweol=False, and return all SW EOL information related to those devices, including entries that have not reached their end-of-life date.

    The response includes a list of SW EOL information with details including:
      name, version, description, frsDate, endOfEngDate, endOfLifeDate as well as details of the devices (id, hostname, ipAddress, model) that are affected by the SW EOL information.

    param org_id: ORG ID of the organization. This is a mandatory parameter.
    param trust_device_ids: The trust subsystem's device ids. This is an optional parameter, if provided will filter the SW EOL data to only those that affect the given devices.
    param is_sweol: Whether to filter for SW EOL data whose end of life date has passed. Optional parameter, defaults to True.
    param limit: Maximum number of SW EOL entries to return. Optional parameter, defaults to 50, do not change this value unless the user specifically requests for more details.
    param offset: Number of SW EOL entries to skip before starting to return results, used for pagination.  Optional parameter, defaults to 0. For example, to fetch the second page of 50 SW EOL entries, set offset to 50.
    return: Dictionary containing SW EOL details.
    """

    params = {
        PAGE_OFFSET_KEY: str(offset),
        PAGE_SIZE_KEY: str(limit),
    }

    # Add filter for each device in the trust_device_ids list.
    # The filtering precedence is that the trust_device_ids are applied first with the is_sweol filter applied to the returned SW EOL data:
    #  e.g. (dev_id: {dev1} OR dev_id: {dev2}) AND end_of_life_date <= \"2026-09-01T00:00:00Z\".
    for trust_device_id in (trust_device_ids or []):
        _add_filter(params=params, clause=f"device_ids:\"{trust_device_id}\"", op="OR")

    # Add filter for SW EOL entries that are end of life.
    if is_sweol:
        _add_filter(params=params, clause=f"end_of_life_date <= \"{datetime.now(tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}\"")

    resp = _trust_request(org_id=org_id, method="GET",
                          path="/integrity/swdevices", params=params)

    num_sweol = resp.get("paging", {}).get("totalItems", 0)
    if num_sweol > limit:
       comment = (f"There are a total of {num_sweol} SW EOL entries available. Displaying the first {limit} results. "
                   f"For more specific results, please search by trust device IDs")
    else:
        comment = f"There are a total of {num_sweol} SW EOL entries available. Displaying all the results."

    result = {
        "total_sweol": num_sweol,
        "sw_eol_entries": resp.get("softwareDevices", []),
        "comment": comment
    }

    return result
