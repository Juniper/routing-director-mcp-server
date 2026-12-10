from utils.mcp.server import mcp
from utils.lm_calls.tools.active_assurance.active_assurance import (active_assurance_list_test_agents,
                                                                    active_assurance_list_monitors,
                                                                    active_assurance_list_tests,
                                                                    active_assurance_list_plugin_schema,
                                                                    active_assurance_list_measurements_with_metrics,
                                                                    active_assurance_get_current_time,
                                                                    active_assurance_resolve_resource,
                                                                    active_assurance_list_streams,
                                                                    active_assurance_aggregate_metric,
                                                                    active_assurance_list_alerts,
                                                                    active_assurance_create_resource,
                                                                    active_assurance_delete_resource,
                                                                    active_assurance_update_resource,
                                                                    active_assurance_control_resource)


mcp.tool(active_assurance_list_test_agents, tags={'custom-default'})
mcp.tool(active_assurance_list_monitors, tags={'custom-default'})
mcp.tool(active_assurance_list_tests, tags={'custom-default'})
mcp.tool(active_assurance_list_plugin_schema, tags={'custom-default'})
mcp.tool(active_assurance_list_measurements_with_metrics, tags={'custom-default'})
mcp.tool(active_assurance_get_current_time, tags={'custom-default'})
mcp.tool(active_assurance_resolve_resource, tags={'custom-default'})
mcp.tool(active_assurance_list_streams, tags={'custom-default'})
mcp.tool(active_assurance_aggregate_metric, tags={'custom-default'})
mcp.tool(active_assurance_list_alerts, tags={'custom-default'})
mcp.tool(active_assurance_create_resource, tags={'custom-default'})
mcp.tool(active_assurance_delete_resource, tags={'custom-default'})
mcp.tool(active_assurance_update_resource, tags={'custom-default'})
mcp.tool(active_assurance_control_resource, tags={'custom-default'})

