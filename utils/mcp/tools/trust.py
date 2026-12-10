from utils.lm_calls.tools.trust.security_report import generate_security_report
from utils.lm_calls.tools.trust.trust import (
    correlate_sirt_with_active_config,
    create_compliance_scan,
    get_advisory_details,
    get_compliance_doc,
    get_compliance_scan_details,
    get_pbn_details,
    get_trust_devices,
    get_vulnerability_statistics,
    list_compliance_scan_benchmark_docs,
    list_compliance_scans,
    list_device_advisory_ids,
    list_device_pbn_ids,
    list_hweol_devices,
    list_sweol_devices,
    list_vulnerability_advisories,
    list_vulnerability_pbns,
)
from utils.mcp.server import mcp

mcp.tool(get_trust_devices, tags={'custom-default'})
mcp.tool(list_compliance_scans, tags={'custom-default'})
mcp.tool(list_compliance_scan_benchmark_docs, tags={'custom-default'})
mcp.tool(create_compliance_scan, tags={'custom-default'})
mcp.tool(get_compliance_doc, tags={'custom-default'})
mcp.tool(get_compliance_scan_details, tags={'custom-default'})
mcp.tool(list_device_advisory_ids, tags={'custom-default'})
mcp.tool(get_advisory_details, tags={'custom-default'})
mcp.tool(get_vulnerability_statistics, tags={'custom-default'})
mcp.tool(correlate_sirt_with_active_config, tags={'custom-default'})
mcp.tool(generate_security_report, tags={'custom-default'})
mcp.tool(list_vulnerability_advisories, tags={'custom-default'})
mcp.tool(list_device_pbn_ids, tags={'custom-default'})
mcp.tool(get_pbn_details, tags={'custom-default'})
mcp.tool(list_vulnerability_pbns, tags={'custom-default'})
mcp.tool(list_hweol_devices, tags={'custom-default'})
mcp.tool(list_sweol_devices, tags={'custom-default'})
