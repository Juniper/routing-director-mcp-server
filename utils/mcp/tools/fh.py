from utils.mcp.server import mcp
from utils.lm_calls.tools.fh import (
    get_customers, get_customer, list_available_vpns, get_vpn_metrics, list_service_designs, describe_service_design,
    write_any_service_instance, validate_service_instance_payload, get_service_instance, list_service_instances,
    list_devices, get_device_configurations, get_device_instances,
    get_candidate_instance, list_candidate_instances, create_candidate_instance, create_candidate_from_instance,
    update_candidate_instance, commit_candidate_instance, create_customer, modify_customer,
)

mcp.tool(get_customers, tags={'custom-default'})
mcp.tool(get_customer, tags={'custom-default'})
mcp.tool(list_available_vpns, tags={'custom-default'})
mcp.tool(get_vpn_metrics, tags={'custom-default'})
mcp.tool(list_service_designs, tags={'custom-default'})
mcp.tool(describe_service_design, tags={'custom-default'})
mcp.tool(write_any_service_instance, tags={'custom-default'})
mcp.tool(validate_service_instance_payload, tags={'custom-default'})
mcp.tool(get_service_instance, tags={'custom-default'})
mcp.tool(list_service_instances, tags={'custom-default'})
mcp.tool(list_devices, tags={'custom-default'})
mcp.tool(get_device_configurations, tags={'custom-default'})
mcp.tool(get_device_instances, tags={'custom-default'})
mcp.tool(get_candidate_instance, tags={'custom-default'})
mcp.tool(list_candidate_instances, tags={'custom-default'})
# State-changing order/customer tools; also registered in chat (fetch_tools in agents.py)
mcp.tool(create_candidate_instance, tags={'custom-default'})
mcp.tool(create_candidate_from_instance, tags={'custom-default'})
mcp.tool(update_candidate_instance, tags={'custom-default'})
mcp.tool(commit_candidate_instance, tags={'custom-default'})
mcp.tool(create_customer, tags={'custom-default'})
mcp.tool(modify_customer, tags={'custom-default'})