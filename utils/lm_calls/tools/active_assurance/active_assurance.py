import json
import functools
import re
from datetime import datetime, timezone, timedelta
from dateutil import parser
import logging
import urllib.parse
from utils.lm_calls.paragon.constants import PAA_URL, ALERTMANAGER_URL, METRICS_SERVICE_URL, con
from utils.lm_calls.tools.helper import get_full_eop_host, validate_org_id
from typing import Optional, Dict, Any, List


MAX_PAA_RESOURCES_COUNT = 15
MAX_PAA_WORST_RESOURCES_COUNT = 5
MAX_PAA_RECENT_RESOURCES_COUNT = 5
MAX_PAA_ALL_RESOURCES_COUNT = 500
MAX_PAA_ALERTS_COUNT = 20
MAX_AGGREGATE_SPLITS = 10
MAX_AGGREGATE_CONSECUTIVE_FAILURES = 10
MAX_ALERT_GROUP_LIMIT = 2000

# Severities accepted by active_assurance_list_alerts, lowest to highest.
ALERT_SEVERITIES = ('info', 'warning', 'minor', 'major', 'critical')
# subject_type -> the alert `subject[<key>]` field it maps to.
ALERT_SUBJECT_TYPES = {
    'test_agent': 'test_agent_id',
    'monitor': 'monitor_id',
    'test': 'test_id',
}

PAA_RECENT = "recent"
PAA_WORST = "worst"
PAA_FILTER = "filter"
PAA_ALL = "all"

logger = logging.getLogger(__name__)


RESOURCE_CONFIG = {
    'monitor': {
        'list_api_path': '/active-assurance/api/v2/orgs/{org_id}/monitors',
        'list_object_key': 'monitors',
        'name_filter_expression': 'metadata.name="{name}"',
        'recent_order_by': 'create_time desc',
        'failed_filter': 'status="STATUS_ERROR"',
        'worst_alert_group_by': 'subject.monitor_id',
        'identifier_error_message': "Either `id` or `name` has to be specified",
        'not_found_validation_message': 'Monitor not found',
        'empty_filtered_not_found_template': 'No monitors found with {filter}.',
        'empty_recent_not_found_message': 'No monitors found.',
        'empty_failed_recent_message': 'No monitors are currently in STATUS_ERROR. To see monitors with active major/critical alerts, ask for the worst monitors.',
        'empty_worst_not_found_message': 'No monitors found with major active alerts.',
        'resolve_api_path': '/active-assurance/api/v2/orgs/{org_id}/monitors',
        'resolve_object_key': 'monitors',
        'resolve_filters': ('id="{identifier}"', 'metadata.name="{identifier}"'),
    },
    'test_agent': {
        'list_api_path': '/active-assurance/api/v2/orgs/{org_id}/test_agents',
        'list_object_key': 'test_agents',
        'worst_alert_group_by': 'subject.test_agent_id',
        'empty_worst_not_found_message': 'No test agents found with major alert.',
        'worst_empty_group_result': '[]',
    },
    'test': {
        'list_api_path': '/active-assurance/api/v2/orgs/{org_id}/tests/-/executions',
        'list_object_key': 'test_executions',
        'name_filter_expression': 'test.metadata.name="{name}"',
        'recent_order_by': 'execution_start_time desc',
        'failed_filter': 'status="STATUS_FAILED"',
        'worst_alert_group_by': 'subject.test_id',
        'identifier_error_message': "Either `id` or `name` has to be specified",
        'not_found_validation_message': 'Test not found',
        'empty_filtered_not_found_template': 'No tests found with {filter}.',
        'empty_recent_not_found_message': 'No tests found.',
        'empty_worst_not_found_message': 'No tests found with major active alerts.',
        'resolve_api_path': '/active-assurance/api/v2/orgs/{org_id}/tests/-/executions',
        'resolve_object_key': 'test_executions',
        'resolve_filters': ('test.id="{identifier}"', 'id="{identifier}"', 'test.metadata.name="{identifier}"'),
    },
    'measurement': {
        'resolve_api_path': '/active-assurance/api/v2/orgs/{org_id}/measurements',
        'resolve_object_key': 'measurements',
        'resolve_filters': ('id="{identifier}"', 'metadata.name="{identifier}"'),
    },
}

RESOURCE_PATHS = {
    'measurement': 'measurements',
    'monitor': 'monitors',
    'test': 'tests',
}


def _get_resource_config(resource_type: str) -> Optional[Dict[str, Any]]:
    return RESOURCE_CONFIG.get(resource_type)


def _error(kind: str, message: str, **extra: Any) -> str:
    payload = {
        'error': kind,
        'message': message,
    }
    payload.update(extra)
    return json.dumps(payload)


def _error_from_dict(error_obj: Dict[str, Any], default_kind: str = 'APIError',
                     default_message: str = 'Operation failed') -> str:
    if isinstance(error_obj, dict) and error_obj.get('error'):
        extra = {k: v for k, v in error_obj.items() if k not in ('error', 'message')}
        return _error(error_obj.get('error', default_kind), error_obj.get('message', default_message), **extra)
    return _error(default_kind, default_message)


def _escape_filter_value(value: Any) -> str:
    """Escape a value before interpolating it into an AA filter expression's quoted string.

    Neutralizes quote/backslash injection so a free-form name/id cannot break out of the
    quoted literal and alter the filter query semantics.
    """
    return str(value).replace('\\', '\\\\').replace('"', '\\"')


def _sanitize_site_addr_filter_value(value: Any) -> str:
    """Sanitize user input for site address wildcard search.

    The tool intentionally wraps the value in outer wildcards. Any user-provided wildcard
    characters are removed to avoid altering the intended matching shape.
    """
    return _escape_filter_value(value).replace('*', '').replace('?', '')


class ToolPropagatedError(Exception):
    """Carries an already-structured tool error payload so it can be surfaced verbatim."""

    def __init__(self, payload: str):
        super().__init__(payload)
        self.payload = payload


class PaaUpstreamError(Exception):
    def __init__(self, service: str, method: str, url: str, status: Optional[int], message: str, body_snippet: str = ""):
        super().__init__(message)
        self.service = service
        self.method = method
        self.url = url
        self.status = status
        self.message = message
        self.body_snippet = body_snippet

    def public_message(self) -> str:
        status_part = f" status={self.status}" if self.status is not None else ""
        base = f"{self.service} request failed ({self.method} {self.url}{status_part}): {self.message}"
        # Include the upstream body so callers can see the actual validation reason, not just the status code.
        if self.body_snippet:
            base = f"{base} - response body: {self.body_snippet}"
        return base


def _is_data_related_error(ex: Exception) -> bool:
    if not isinstance(ex, PaaUpstreamError):
        return False
    return ex.status is not None and 400 <= ex.status < 500


def aa_tool_safe(func):
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except PaaUpstreamError as ex:
            logger.error(ex.public_message())
            return _error(
                'UpstreamError',
                ex.public_message(),
                service=ex.service,
                status=ex.status,
            )
        except ToolPropagatedError as ex:
            return ex.payload
        except Exception as ex:
            logger.exception('Unexpected error in %s', func.__name__)
            return _error('UnexpectedError', str(ex))

    return wrapper


def _safe_enrich(warnings: List[str], label: str, fn, default):
    try:
        return fn()
    except Exception as ex:
        logger.warning('Best-effort fallback for %s due to: %s', label, str(ex))
        warnings.append(label)
        return default


def _format_items_best_effort(org_id: str, items: List[Dict[str, Any]], formatter):
    formatted_items = []
    skipped = []
    for item in items:
        try:
            formatted = formatter(org_id, item)
            if formatted is not None:
                formatted_items.append(formatted)
        except Exception as ex:
            item_id = item.get('id') or item.get('metadata', {}).get('name') or 'unknown'
            logger.warning('Best-effort skip for formatter on item %s due to: %s', item_id, str(ex))
            skipped.append(item_id)

    return formatted_items, skipped


def _request_json(service: str, method: str, base_url: str, path: str, params: Dict[str, Any] = None, body: Any = None):
    try:
        response = _request(method=method, base_url=base_url, path=path, params=params, body=body)
    except Exception as ex:
        raise PaaUpstreamError(service, method, path, None, f'connection/timeout error: {str(ex)}') from ex

    status = getattr(response, 'status_code', None)
    if status is not None and status >= 400:
        text = getattr(response, 'text', '')
        snippet = text[:2000] if isinstance(text, str) else ''
        raise PaaUpstreamError(service, method, path, status, f'non-success status code {status}', body_snippet=snippet)

    # A successful response with no content (e.g. 204 or empty body from DELETE/PATCH)
    # is a success, not a JSON-decode failure.
    if status == 204:
        return {}
    body_text = getattr(response, 'text', None)
    if isinstance(body_text, str) and body_text.strip() == '':
        return {}

    try:
        return response.json()
    except ValueError as ex:
        text = getattr(response, 'text', '')
        snippet = text[:300] if isinstance(text, str) else ''
        raise PaaUpstreamError(service, method, path, status, f'non-JSON response: {str(ex)}', body_snippet=snippet) from ex


def _request(method: str, base_url: str, path: str, params: Dict[str, Any] = None, body: Any = None):
    # Relative URL: InternalSyncClient resolves this against the public papi gateway with the
    # end-user session (cookie + CSRF) attached, instead of hitting base_url as a service account.
    return con.request(
        method=method,
        url=path,
        params=params,
        json=body,
    )


def _get(path, params=None):
    logger.info(f'GET {PAA_URL}{path}, params=%s', params)
    return _request_json(service='PAA', method='GET', base_url=PAA_URL, path=path, params=params)


def _get_paginated_response(path, object_name, params=None):
    result_obj_list = []
    page = 1

    new_param = {}
    if params:
        new_param = params.copy()

    while True:
        new_param['page'] = page

        logger.debug(f'paginated GET {PAA_URL}{path} with page = {page}')
        res = _get(path, params=new_param)

        page_of_objects = res.get(f'{object_name}', [])
        total_results = int(res.get('total', 0))

        if page_of_objects:
            result_obj_list.extend(page_of_objects)

        if not page_of_objects or len(result_obj_list) >= total_results:
            break

        page += 1

    return {f'{object_name}': result_obj_list}


def _post(path, body=None):
    logger.info(f'POST {PAA_URL}{path}, body=%s', body)
    return _request_json(service='PAA', method='POST', base_url=PAA_URL, path=path, body=body)


def _delete(path):
    logger.info(f'DELETE {PAA_URL}{path}')
    return _request_json(service='PAA', method='DELETE', base_url=PAA_URL, path=path)


def _patch(path, body=None, params=None):
    logger.info(f'PATCH {PAA_URL}{path}, body=%s, params=%s', body, params)
    return _request_json(service='PAA', method='PATCH', base_url=PAA_URL, path=path, params=params, body=body)


def _metricsservice_post(path, body=None):
    logger.info(f'POST {METRICS_SERVICE_URL}{path}, body=%s', body)
    return _request_json(service='MetricsService', method='POST', base_url=METRICS_SERVICE_URL, path=path, body=body)


def _metricsservice_get(path, params=None):
    logger.info(f'GET {METRICS_SERVICE_URL}{path}, params=%s', params)
    return _request_json(service='MetricsService', method='GET', base_url=METRICS_SERVICE_URL, path=path, params=params)


def _alertmanager_get(path, params=None):
    logger.info(f'GET {ALERTMANAGER_URL}{path}, params=%s', params)
    return _request_json(service='AlertManager', method='GET', base_url=ALERTMANAGER_URL, path=path, params=params)


def format_time(t: str) -> str:
    if t is None:
        return None

    try:
        target_time = parser.isoparse(t)
    except ValueError:
        logger.debug(f'Invalid time format {t}')
        return None

    current_time = datetime.now(tz=timezone.utc)
    delta = target_time - current_time
    is_future = delta.total_seconds() > 0
    abs_delta = abs(delta)

    units = [
        (2592000, "month"),
        (86400, "day"),
        (3600, "hour"),
        (60, "minute"),
        (1, "second")
    ]

    parts = []
    remaining_seconds = abs_delta.total_seconds()

    for seconds_per_unit, unit_name in units:
        if remaining_seconds >= seconds_per_unit:
            num_units = int(remaining_seconds / seconds_per_unit)

            if num_units > 0:
                parts.append(f"{num_units} {unit_name}{'s' if num_units > 1 else ''}")

            remaining_seconds %= seconds_per_unit

    # i.e. where the difference is less than a second.
    if not parts:
        return "just now"

    if len(parts) > 1:
        return f"{', '.join(parts[:-1])} and {parts[-1]}{' from now' if is_future else ' ago'}"
    else:
        return f"{parts[0]}{' from now' if is_future else ' ago'}"


def format_alert(alert):
    # TODO: Add human readable description (CCA-3266)
    # Posibly resolve based on plugin metadata, for example from `active-assurance.plugins.http.metrics.es`

    return {
        'type': alert['type'],
        'severity': alert['severity'][len('SEVERITY_'):].lower(),
        'raise_time': format_time(alert['raise_time']),
        'clear_time': format_time(alert['clear_time']),
        'test_agent_id': alert['subject'].get('test_agent_id'),
        'test_type': alert['subject'].get('plugin_name'),
        'expression': alert['subject'].get('expression')
    }


########## Test Agent ##########

def format_interface(interface):
    addresses = []
    if interface['state'] != None:
        addresses = interface['state']['ipv4s'] + interface['state']['ipv6s']

    return {
        'name': interface['name'],
        'addresses': addresses
    }


@validate_org_id
def format_test_agent(org_id, test_agent, plugin_name: str = None, *, include_alerts: bool = True):
    id = test_agent['id']
    name = test_agent['metadata']['name']
    warnings = []

    stream_count_details = _safe_enrich(
        warnings,
        'stream_count',
        lambda: get_streams_count(org_id=org_id, ta_id=id, plugin_name=plugin_name),
        {
            'number_of_streams': 0,
            'num_of_measurements_with_specific_plugin': 0,
            'stream_count_per_plugin': [],
        },
    )
    stream_count = stream_count_details["number_of_streams"]
    measurments_with_plugin = stream_count_details["num_of_measurements_with_specific_plugin"]
    stream_per_plugin = stream_count_details["stream_count_per_plugin"]

    if plugin_name and measurments_with_plugin == 0:
        return {'number_of_measurements_with_plugin': 0}

    if not include_alerts:
        alert_count = {}
    else:
        # Get 5 most severe alerts and total alert count for this Test Agent
        # alerts = _alertmanager_get(f'/alert-manager/api/v1/orgs/{org_id}/alerts', params={
        #     'subject[test_agent_id]': test_agent['id'],
        #     'limit': 5,
        # })
        raw_alert_count = _safe_enrich(
            warnings,
            'alert_count',
            lambda: _alertmanager_get(
                f'/alert-manager/api/v1/orgs/{org_id}/alerts/count',
                params={
                    'subject[test_agent_id]': test_agent['id'],
                    'group_by_severity': 'true',
                },
            ),
            {},
        )
        if isinstance(raw_alert_count, dict) and raw_alert_count.get('groups'):
            alert_count = raw_alert_count['groups'][0].get('severity', {})
        else:
            alert_count = {}

    interfaces = _safe_enrich(
        warnings,
        'interfaces',
        lambda: _get(f'/active-assurance/api/v2/orgs/{org_id}/test_agents/{test_agent["id"]}/interfaces'),
        {'test_agent_interfaces': []},
    )

    site = None
    if 'site' in test_agent:
        site = test_agent['site']

    device = None
    if 'device' in test_agent:
        device = test_agent['device']

    # For TYPE_APPLICATION and TYPE_APPLIANCE the online status is based on this attribute
    ta_online = test_agent['online']

    ta_device_online = False
    if device:
        ta_device_online = device['online']

    ta_type = test_agent['types']
    if ta_type:
        if "TYPE_DEVICE" in ta_type:
            if "TYPE_APPLICATION" in ta_type:
                ta_online = ta_online and ta_device_online
            else:
                ta_online = ta_device_online

    formatted_test_agent_info = {
        'id': id,
        'name': name,
        'site': site,
        'online': ta_online,
        'stream_count': stream_count,
        'last_connect_time': format_time(test_agent['last_connect_time']),
        'last_disconnect_time': format_time(test_agent['last_disconnect_time']),
        'interfaces': [format_interface(interface) for interface in interfaces['test_agent_interfaces']],
        'appliance': test_agent['appliance'],
        'types': test_agent['types'],
        'device': device,
        'active_alert_count': alert_count,
    }

    if plugin_name:
        formatted_test_agent_info["number_of_measurements_with_plugin"] = measurments_with_plugin
    else:
        formatted_test_agent_info["measurements_per_plugin"] = stream_per_plugin

    formatted_test_agent_info[
        'details_url'] = f'{get_full_eop_host()}/test-agents/test-agents?details_active_tab=overview&id={id}&name={name}'

    if warnings:
        formatted_test_agent_info['_partial'] = sorted(set(warnings))

    return formatted_test_agent_info


@validate_org_id
def get_streams_count(org_id, ta_id: str, plugin_name: str = None, ):
    """
    List all the streams for a test agent. Also check the count of measurement by plugin_name

    Args:
        ta_id (str): the test-agent Id.
        plugin_name (str): the plugin name (optional).

    Returns:
        A map with count of Streams running for the test_agent and number of measurements with specific plugin
    """

    body = {
        'filter': f'measurement.test_agent.id="{_escape_filter_value(ta_id)}"'
    }

    try:
        res = _metricsservice_get(f'/active-assurance/api/v2/orgs/{org_id}/streams', params=body)
    except Exception as ex:
        logger.warning('Best-effort fallback for stream_count on test agent %s due to: %s', ta_id, str(ex))
        return {
            "number_of_streams": 0,
            "num_of_measurements_with_specific_plugin": 0,
            "stream_count_per_plugin": [],
        }

    num_meas_with_plugin = 0
    total_number_of_streams = 0
    stream_count_per_plugin_dict: dict[str, int] = {}
    for stream_info in res.get("streams", []):
        meas_info = stream_info["measurement"]
        if not meas_info or meas_info["status"] != 'STATUS_RUNNING':
            continue

        plugin_info = meas_info["plugin"]
        if not plugin_info:
            continue

        curr_plugin = plugin_info["name"]

        total_number_of_streams += 1
        stream_count_per_plugin_dict[curr_plugin] = stream_count_per_plugin_dict.get(curr_plugin, 0) + 1

        if plugin_name and curr_plugin == plugin_name:
            num_meas_with_plugin += 1

    stream_per_plugin = [
        {"plugin_name": name, "number_of_measurements": count}
        for name, count in stream_count_per_plugin_dict.items()
    ]

    return {"number_of_streams": total_number_of_streams,
            "num_of_measurements_with_specific_plugin": num_meas_with_plugin,
            "stream_count_per_plugin": stream_per_plugin}


@validate_org_id
def format_task(org_id, task, *, include_alerts: bool = True, task_alert_map: Optional[Dict[str, Any]] = None,
                include_alert_sample: bool = True):
    warnings = []
    task_id = task['id']

    active_alerts = []
    if include_alerts and include_alert_sample:
        # Get the most severe active alerts for this task.
        alerts = _safe_enrich(
            warnings,
            'task_alerts',
            lambda: _alertmanager_get(
                f'/alert-manager/api/v1/orgs/{org_id}/alerts',
                params={
                    'subject[task_id]': task_id,
                    'limit': 5,
                },
            ),
            {'results': []},
        )
        active_alerts = [format_alert(alert) for alert in alerts.get('results', [])]

    if not include_alerts:
        active_alert_count = 0
    elif task_alert_map is not None:
        # Batched: count already fetched in one grouped call for all tasks.
        active_alert_count = task_alert_map.get(task_id, 0)
    else:
        alert_count = _safe_enrich(
            warnings,
            'task_alert_count',
            lambda: _alertmanager_get(
                f'/alert-manager/api/v1/orgs/{org_id}/alerts/count',
                params={
                    'subject[task_id]': task_id,
                    'group_by_severity': 'true',
                },
            ),
            {'groups': []},
        )
        active_alert_count = 0
        groups = alert_count.get('groups') if isinstance(alert_count, dict) else None
        if groups:
            active_alert_count = groups[0].get('severity', 0)

    formatted_task = {
        'task_id': task_id,
        'task_name': task['metadata']['name'],
        'plugin': task['plugin'],
        'config': task['config'],
        'create_time': task['create_time'],
        'active_alert_count': active_alert_count,
        'active_alerts': active_alerts,
    }

    if warnings:
        formatted_task['_partial'] = sorted(set(warnings))

    return formatted_task


@aa_tool_safe
@validate_org_id
def active_assurance_list_test_agents(
        org_id: str,
        action: str,
        id: str,
        name: str,
        site_name: str,
        site_addr: str,
        device_mac: str,
        device_name: str,
        plugin_name: str,
        aggregation_action: str,
) -> str:
    """
    Get information about Test Agents. Use `action="worst"` when asking about Test Agents with alerts.
    Use `action=\"filter\"` when ranking/counting Test Agents based on measurements,
    or filtering on `id`, `name`, `site`, `device_mac`, `plugin_name`. Use `action=\"all\"` to list every
    Test Agent.

    Args:
        org_id (str): The ID of the organization.
        action (str): The action to list worst Test Agents, filter Test Agents, or list all Test Agents (e.g. "worst", "filter", "all")
        id (str): The ID of the Test Agent (optional). Default is None.
        name (str): The name of the Test Agent (optional). Default is None.
        site_name (str): The name of the site where the Test Agent is located (optional). Default is None.
        site_addr (str): The address of the site where the Test Agent is located (optional). Default is None.
        device_mac (str): MAC address of the device associated with test agent (optional). Default is None.
        device_name (str): Name of the device associated with test agent (optional). Default is None.
        plugin_name (str): Name of the plugin to get the number of measurements running with that plugin (optional). Default is None.
        aggregation_action(str): values `max` or `min` for number of measurements. Only valid with action="filter". (optional) Default is None.

    Returns:
        str: The Test Agent information in JSON format.
    """

    # Any identity/site/device/plugin filter or aggregation request implies filter mode.
    filter_signals = bool(plugin_name or id or name or device_mac or site_name or site_addr or aggregation_action)

    # STRICTNESS: Infer action when omitted to support out-of-box listing.
    if not action:
        action = PAA_FILTER if filter_signals else PAA_RECENT

    # STRICTNESS: When any filter/aggregation signal is present, force filter mode to avoid ambiguous action handling.
    if filter_signals:
        action = PAA_FILTER

    action, action_error = _validate_list_action(action)
    if action_error:
        return action_error

    # STRICTNESS: Validate plugin_name against the live plugin inventory when provided.
    if plugin_name:
        plugin_details = active_assurance_list_plugin_schema(
            org_id=org_id, plugin_name="", brief=False)
        if not plugin_details:
            return _error('ValidationError', f"Fetching plugins to verify plugin name `{plugin_name}` failed")

        plugin_details = json.loads(plugin_details)
        if isinstance(plugin_details, dict) and plugin_details.get('error'):
            return _error(
                'ValidationError',
                f"Fetching plugins to verify plugin name `{plugin_name}` failed",
                cause=plugin_details,
            )

        valid_titles = [p["plugin_name"] for p in plugin_details]

        # STRICTNESS: plugin_name must exactly match one of the known plugin names.
        if plugin_name not in valid_titles:
            return _error(
                'ValidationError',
                f"`{plugin_name}` is not a valid plugin. Use any of the following `{valid_titles}`",
            )

    test_agents = ""
    if action == PAA_WORST:
        test_agents = list_worst_test_agents(org_id=org_id)
    elif action == PAA_FILTER:
        test_agents = list_test_agents(org_id, id, name, site_name, site_addr, device_mac, device_name, plugin_name,
                                       aggregation_action)
    elif action == PAA_RECENT or action == PAA_ALL:
        # Test agents do not have a "recent" or "all" ordering primitive.
        test_agents = list_test_agents(org_id, "", "", "", "", "", "", "", "")

    return test_agents


@validate_org_id
def list_worst_test_agents(org_id) -> str:
    """
    Get a list of upto 5 Test Agents with the most major or critical Alerts.

    Returns:
        str: A list of Test Agents in JSON format.
    """

    return _list_worst_resources(
        org_id=org_id,
        resource_type='test_agent',
        formatter=format_test_agent,
    )


@validate_org_id
def list_test_agents(org_id: str, id: str = None, name: str = None, site_name: str = None, site_addr: str = None,
                     device_mac: str = None, device_name: str = None, plugin_name: str = None,
                     aggregation_action: str = None) -> str:
    """
    Get information about a single test agent or multiple Test Agents. Either `id`, `name` or `site` or
       `device MAC` or `device name` has to be specified to filter the results.

    Args:
        org_id (str): The ID of the organization. It is a mandatory parameter.
        id (str): The ID of the Test Agent (optional).
        name (str): The name of the Test Agent (optional).
        site_name (str): The name of the site where the Test Agent is located (optional).
        site_addr (str): The address of the site where the Test Agent is located (optional).
        device_mac (str): MAC address of the device associated with test agent (optional).
        device_name (str): Name of the device associated with test agent (optional).
        plugin_name (str): Name of the plugin. (optional).
        aggregation_action(str): test_agents with max/min number of measurements (optional).

    Returns:
        str: The Test Agent information in JSON format.
    """

    params = {}

    # STRICTNESS: identity/site/device filters are exact-match selectors over a single backend filter expression.
    if id:
        params['filter'] = f'id="{_escape_filter_value(id)}"'
    if name:
        params['filter'] = f'metadata.name="{_escape_filter_value(name)}"'
    if site_name:
        params['filter'] = f'site.name="{_escape_filter_value(site_name)}"'
    if site_addr:
        params['filter'] = f'site.address="*{_sanitize_site_addr_filter_value(site_addr)}*"'
    if device_mac:
        params['filter'] = f'device.mac="{_escape_filter_value(device_mac)}"'
    if device_name:
        params['filter'] = f'device.name="{_escape_filter_value(device_name)}"'
    # STRICTNESS: no filters means bounded listing only.
    no_filter = not any([id, name, site_name, site_addr, device_mac, device_name, plugin_name, aggregation_action])
    if no_filter:
        # With no filter limit the maximum number of results upto MAX_PAA_ALL_RESOURCES_COUNT
        params['limit'] = MAX_PAA_ALL_RESOURCES_COUNT

    try:
        raw_agents: List[Dict[str, Any]] = _fetch_resource_collection(
            org_id,
            'test_agent',
            params=params,
            paginated=True,
        )
        if not raw_agents:
            return _error('NotFound', 'No Test Agents found for the given criteria.')

        if plugin_name:
            formatted_agents, skipped = _format_items_best_effort(
                org_id,
                raw_agents,
                lambda inner_org_id, item: format_test_agent(inner_org_id, item, plugin_name=plugin_name),
            )
            test_agents = [
                agent for agent in formatted_agents
                if agent.get('number_of_measurements_with_plugin', 0) > 0
            ]
            if skipped:
                for agent in test_agents:
                    agent.setdefault('_partial', [])
                    agent['_partial'] = sorted(set(agent['_partial'] + ['formatter_skip']))
        else:
            # A bare "list all" (no filter at all) skips per-agent alert enrichment.
            formatter_fn = (
                (lambda inner_org_id, item: format_test_agent(inner_org_id, item, include_alerts=False))
                if no_filter else format_test_agent
            )
            test_agents, skipped = _format_items_best_effort(org_id, raw_agents, formatter_fn)
            if skipped:
                for agent in test_agents:
                    agent.setdefault('_partial', [])
                    agent['_partial'] = sorted(set(agent['_partial'] + ['formatter_skip']))

        if aggregation_action:
            test_agents = aggregate_test_agents_with_measurements(
                test_agent_details=test_agents,
                aggregation_action=aggregation_action,
                plugin_name=plugin_name if plugin_name else None
            )

        if not test_agents:
            filters = []

            if params and "filter" in params:
                filters.append(f"filter={params['filter']}")
            if plugin_name:
                filters.append(f"plugin_name={plugin_name}")
            if aggregation_action:
                filters.append(f"aggregation_action={aggregation_action}")

            filter_str = ", ".join(filters) if filters else "no filters"

            return _error('NotFound', f'No test agents found with {filter_str}.')

        return json.dumps(test_agents)

    except ValueError as e:
        return _error('ValidationError', str(e))  # Return error as json.

    except Exception as e:
        return _error('Exception', str(e))  # Return other errors as json.


def aggregate_test_agents_with_measurements(test_agent_details: list[any], aggregation_action: str,
                                            plugin_name: str = None):
    key = 'number_of_measurements_with_plugin' if plugin_name else 'stream_count'
    measurements = [item[key] for item in test_agent_details]

    if not measurements:
        return test_agent_details

    if aggregation_action == 'max':
        max_value = max(measurements)
        return [item for item in test_agent_details if item[key] == max_value]
    elif aggregation_action == 'min':
        min_value = min(measurements)
        return [item for item in test_agent_details if item[key] == min_value]

    return test_agent_details


def _list_resource_by_identifier(
    org_id: str,
    id: str,
    name: str,
    *,
    resource_type: str,
    formatter,
) -> str:
    cfg = _get_resource_config(resource_type)
    if not cfg:
        return _error('ValidationError', f'Unsupported resource type for listing: {resource_type}')

    params = {
        'limit': MAX_PAA_RESOURCES_COUNT
    }

    if id:
        params['filter'] = f'id="{_escape_filter_value(id)}"'
    elif name:
        params['filter'] = cfg['name_filter_expression'].format(name=_escape_filter_value(name))
    else:
        return _error('ValidationError', cfg['identifier_error_message'])

    res = _get(cfg['list_api_path'].format(org_id=org_id), params=params)
    if int(res.get('total', 0)) == 0:
        return _error('ValidationError', cfg['not_found_validation_message'])

    resources, _ = _format_items_best_effort(org_id, res.get(cfg['list_object_key'], []), formatter)

    if not resources:
        return _error('NotFound', cfg['empty_filtered_not_found_template'].format(filter=params['filter']))

    return json.dumps(resources)


def _fetch_resource_collection(org_id: str, resource_type: str, params: Dict[str, Any], *, paginated: bool = False) -> List[Dict[str, Any]]:
    cfg = _get_resource_config(resource_type)
    if not cfg:
        return []

    api_path = cfg['list_api_path'].format(org_id=org_id)
    object_key = cfg['list_object_key']
    if paginated:
        result = _get_paginated_response(api_path, object_name=object_key, params=params)
    else:
        result = _get(api_path, params=params)
    return result.get(object_key, [])


def _list_recent_resources(
    org_id: str,
    *,
    resource_type: str,
    formatter,
    only_failed: bool,
    limit: int = MAX_PAA_RECENT_RESOURCES_COUNT,
) -> str:
    cfg = _get_resource_config(resource_type)
    if not cfg:
        return _error('ValidationError', f'Unsupported resource type for listing: {resource_type}')

    params = {
        'order_by': cfg['recent_order_by'],
        'limit': limit,
    }
    if only_failed:
        failed_filter = cfg.get('failed_filter')
        if failed_filter:
            params['filter'] = failed_filter

    res = _get(cfg['list_api_path'].format(org_id=org_id), params=params)
    resources, _ = _format_items_best_effort(org_id, res.get(cfg['list_object_key'], []), formatter)

    if not resources:
        if only_failed and cfg.get('empty_failed_recent_message'):
            return _error('NotFound', cfg['empty_failed_recent_message'])
        return _error('NotFound', cfg['empty_recent_not_found_message'])

    return json.dumps(resources)


def _list_worst_resources(
    org_id: str,
    *,
    resource_type: str,
    formatter,
) -> str:
    cfg = _get_resource_config(resource_type)
    if not cfg:
        return _error('ValidationError', f'Unsupported resource type for listing: {resource_type}')

    alert_count = _alertmanager_get(f'/alert-manager/api/v1/orgs/{org_id}/alerts/count', params={
        'group_by': cfg['worst_alert_group_by'],
        'group_limit': MAX_PAA_WORST_RESOURCES_COUNT + 1,
        'severity': 'SEVERITY_MAJOR',
    })

    not_found = _error('NotFound', cfg['empty_worst_not_found_message'])

    ids = [group["name"] for group in alert_count.get('groups', []) if group["name"] != ''][:MAX_PAA_WORST_RESOURCES_COUNT]
    if not ids:
        return cfg.get('worst_empty_group_result', not_found)

    raw_resources = _fetch_resource_collection(
        org_id,
        resource_type,
        params={'filter': ' OR '.join(f'id="{_escape_filter_value(id)}"' for id in ids)},
        paginated=False,
    )

    resources, _ = _format_items_best_effort(org_id, raw_resources, formatter)

    if not resources:
        return not_found

    return json.dumps(resources)


def _dispatch_list_action(
    action: str,
    id: str,
    name: str,
    *,
    list_recent_fn,
    list_worst_fn,
    list_filter_fn,
) -> str:
    if action == PAA_RECENT:
        return list_recent_fn()
    if action == PAA_WORST:
        return list_worst_fn()
    if action == PAA_FILTER:
        return list_filter_fn(id, name)
    return ""


def _validate_list_action(action: str) -> tuple[Optional[str], Optional[str]]:
    normalized_action = (action or '').strip().lower()
    valid_actions = [PAA_RECENT, PAA_WORST, PAA_FILTER, PAA_ALL]
    if normalized_action in valid_actions:
        return normalized_action, None
    return None, _error(
        'ValidationError',
        f"Invalid action `{action}`. Use one of: {', '.join(valid_actions)}.",
        invalid_action=action,
        valid_actions=valid_actions,
    )


def _filter_resources_by_plugin(resources_json: str, plugin_name: str, resource_label: str) -> str:
    if not plugin_name:
        return resources_json

    resources = json.loads(resources_json)
    if isinstance(resources, dict) and resources.get('error'):
        return resources_json

    filtered_resources = [
        resource for resource in resources
        if any(task.get('plugin', {}).get('name') == plugin_name for task in resource.get('tasks', []))
    ]

    if not filtered_resources:
        return _error('NotFound', f'No {resource_label} found using plugin `{plugin_name}`.')

    return json.dumps(filtered_resources)


def _raw_resource_has_plugin(resource_type: str, raw: Dict[str, Any], plugin_name: str) -> bool:
    if resource_type == 'monitor':
        tasks = raw.get('tasks', [])
    elif resource_type == 'test':
        tasks = [task for step in raw.get('test', {}).get('test_steps', []) for task in step.get('tasks', [])]
    else:
        return False
    return any(task.get('plugin', {}).get('name') == plugin_name for task in tasks)


def _fetch_alert_severity_counts(org_id: str, group_by_field: str, group_limit: int = MAX_ALERT_GROUP_LIMIT) -> Dict[str, Dict[str, int]]:
    """Batch alert-severity counts for every subject of `group_by_field` in a single call."""
    try:
        res = _alertmanager_get(
            f'/alert-manager/api/v1/orgs/{org_id}/alerts/count',
            params={
                'group_by': group_by_field,
                'group_by_severity': 'true',
                'group_limit': group_limit,
            },
        )
    except Exception as ex:
        logger.warning('Best-effort fallback for batched alert counts (group_by=%s) due to: %s', group_by_field, str(ex))
        return {}

    groups = res.get('groups', []) if isinstance(res, dict) else []
    # The unattributed group (empty name) is not a real subject id.
    return {group['name']: group.get('severity', {}) for group in groups if group.get('name')}


def _list_resources_for_plugin(
    org_id: str,
    *,
    resource_type: str,
    formatter,
    limit: int = None,
    only_failed: bool = False,
    plugin_name: str = None,
    include_alerts: bool = True,
) -> str:
    cfg = _get_resource_config(resource_type)
    if not cfg:
        return _error('ValidationError', f'Unsupported resource type for listing: {resource_type}')

    params = {'order_by': cfg['recent_order_by']}
    if only_failed:
        failed_filter = cfg.get('failed_filter')
        if failed_filter:
            params['filter'] = failed_filter

    raw_resources = _fetch_resource_collection(
        org_id,
        resource_type,
        params=params,
        paginated=True,
    )

    # STRICTNESS: filter by plugin before enrichment so non-matching resources are never enriched.
    if plugin_name:
        raw_resources = [r for r in raw_resources if _raw_resource_has_plugin(resource_type, r, plugin_name)]

    # STRICTNESS: cap the paginated-all fetch to bound per-item enrichment cost (alert lookups) and response size.
    if limit is not None:
        raw_resources = raw_resources[:limit]

    if include_alerts and raw_resources:
        # One grouped alerts/count call per subject type replaces one call per item.
        task_alert_map = _fetch_alert_severity_counts(org_id, 'subject.task_id')
        if resource_type == 'monitor':
            monitor_alert_map = _fetch_alert_severity_counts(org_id, 'subject.monitor_id')
            formatter_fn = lambda item_org_id, item: formatter(
                item_org_id, item,
                include_alerts=True,
                monitor_alert_map=monitor_alert_map,
                task_alert_map=task_alert_map,
                include_alert_sample=False,
            )
        else:
            formatter_fn = lambda item_org_id, item: formatter(
                item_org_id, item,
                include_alerts=True,
                task_alert_map=task_alert_map,
                include_alert_sample=False,
            )
    else:
        formatter_fn = lambda item_org_id, item: formatter(item_org_id, item, include_alerts=False)

    resources, _ = _format_items_best_effort(org_id, raw_resources, formatter_fn)

    if not resources:
        return _error('NotFound', cfg['empty_recent_not_found_message'])

    return json.dumps(resources)


@validate_org_id
def format_monitor(org_id, monitor, *, include_alerts: bool = True, monitor_alert_map: Optional[Dict[str, Any]] = None,
                    task_alert_map: Optional[Dict[str, Any]] = None, include_alert_sample: bool = True):
    warnings = []
    id = monitor['id']

    if not include_alerts:
        alert_count = {}
    elif monitor_alert_map is not None:
        # Batched: count already fetched in one grouped call for all monitors.
        alert_count = monitor_alert_map.get(id, {})
    else:
        raw_alert_count = _safe_enrich(
            warnings,
            'monitor_alert_count',
            lambda: _alertmanager_get(
                f'/alert-manager/api/v1/orgs/{org_id}/alerts/count',
                params={
                    'subject[monitor_id]': id,
                    'group_by_severity': 'true',
                },
            ),
            {'groups': []},
        )
        if raw_alert_count.get('groups'):
            alert_count = raw_alert_count['groups'][0].get('severity', {})
        else:
            alert_count = {}

    name = monitor['metadata']['name']
    formatted_monitor = {
        'id': id,
        'name': name,
        'status': monitor['status_message'],
        'active_alert_count': alert_count,
        'tasks': [
            format_task(
                org_id, task,
                include_alerts=include_alerts,
                task_alert_map=task_alert_map,
                include_alert_sample=include_alert_sample,
            )
            for task in monitor['tasks']
        ],
        'details_url': f'{get_full_eop_host()}/monitors/monitors?id={id}&mode=monitor_detail&name={name}'
    }

    if warnings:
        formatted_monitor['_partial'] = sorted(set(warnings))

    return formatted_monitor


@aa_tool_safe
@validate_org_id
def active_assurance_list_monitors(org_id: str, action: str, id: str, name: str,
                                         only_failed: bool, plugin_name: str = None) -> str:
    """
    Get information about a single monitor or multiple Monitors. If the action is "recent" it lists recent monitors.
    If the action is "worst" it lists worst monitors. If action is "filter" it lists monitors based on specific
    id or name. If action is "all" it lists every monitor (up to `MAX_PAA_ALL_RESOURCES_COUNT`), optionally narrowed
    by `plugin_name`.

    Monitors are continuous checks. For one-off test runs use active_assurance_list_tests.

    Args:
        org_id (str): The ID of the organization. It is a mandatory parameter.
        action (str): The type of action to perform (e.g., "recent", "worst", "filter", "all")
        id (str): The ID of the Monitor (optional). Default is None.
        name (str): The name of the Monitor (optional). Default is None.
        only_failed (bool): Only return failed monitors. Default is False.
        plugin_name (str): Optional plugin name post-filter (optional). Default is None.

    Returns:
        str: The Monitor information in JSON format.
    """

    # STRICTNESS: Infer action to reduce prompt rigidity while preserving existing semantics.
    if not action:
        action = PAA_FILTER if (id or name) else PAA_RECENT

    action, action_error = _validate_list_action(action)
    if action_error:
        return action_error

    # STRICTNESS: In filter mode, at least one monitor identifier or plugin name is required.
    if action == PAA_FILTER:
        if not (id or name or plugin_name):
            return _error('ValidationError', "Either `id`, `name`, or `plugin_name` has to be specified")

    if action == PAA_ALL:
        monitors = _list_resources_for_plugin(
            org_id=org_id,
            resource_type='monitor',
            formatter=format_monitor,
            limit=MAX_PAA_ALL_RESOURCES_COUNT,
            only_failed=only_failed,
            plugin_name=plugin_name,
            # A bare "list all" (no filter) skips alert enrichment; any filter keeps it (batched).
            include_alerts=bool(plugin_name or only_failed),
        )
    elif action == PAA_FILTER and plugin_name and not (id or name):
        monitors = _list_resources_for_plugin(
            org_id=org_id,
            resource_type='monitor',
            formatter=format_monitor,
            only_failed=only_failed,
            plugin_name=plugin_name,
        )
    else:
        monitors = _dispatch_list_action(
            action=action,
            id=id,
            name=name,
            list_recent_fn=lambda: list_recent_monitors(org_id, only_failed),
            list_worst_fn=lambda: list_worst_monitors(org_id=org_id),
            list_filter_fn=lambda monitor_id, monitor_name: list_monitors(org_id, monitor_id, monitor_name),
        )

    return _filter_resources_by_plugin(monitors, plugin_name, 'monitors')


@validate_org_id
def list_monitors(org_id: str, id: str = None, name: str = None) -> str:
    """
    Get information about a single monitor or multiple Monitors. Either `id` or `name` has to be specified.
    It filters monitor based on id or name.

    Args:
        org_id (str): The ID of the organization. It is a mandatory parameter.
        id (str): The ID of the Monitor (optional).
        name (str): The name of the Monitor (optional).

    Returns:
        str: The Monitor information in JSON format.
    """

    # STRICTNESS: monitor filtering requires a stable identifier (id or exact name).
    return _list_resource_by_identifier(
        org_id=org_id,
        id=id,
        name=name,
        resource_type='monitor',
        formatter=format_monitor,
    )


@validate_org_id
def list_worst_monitors(org_id) -> str:
    """Get a list of upto 5 Monitors with the most major or critical Alerts.

    Args:
        org_id (str): The ID of the organization. It is a mandatory parameter.
    Returns:
        str: A list of Monitors in JSON format.
    """

    return _list_worst_resources(
        org_id=org_id,
        resource_type='monitor',
        formatter=format_monitor,
    )


@validate_org_id
def list_recent_monitors(org_id, only_failed: bool = False) -> str:
    """
    Get a list of upto 5 most recent Monitors.

    Args:
        org_id (str): The ID of the organization. It is a mandatory parameter.
        only_failed (bool): Only return failed tests.

    Returns:
        str: A list of Monitors in JSON format.
    """

    return _list_recent_resources(
        org_id=org_id,
        resource_type='monitor',
        formatter=format_monitor,
        only_failed=only_failed,
    )


########## Test ##########


@validate_org_id
def format_test(org_id, test, *, include_alerts: bool = True, task_alert_map: Optional[Dict[str, Any]] = None,
                include_alert_sample: bool = True):
    exec_id = test['id']
    test_id = test['test']['id']
    name = test['test']['metadata']['name']
    return {
        'test_id': test_id,
        'execution_id': exec_id,
        'name': name,
        'status': test['status'][len('STATUS_'):].lower(),
        'execution_start_time': format_time(test['execution_start_time']),
        'execution_end_time': format_time(test['execution_end_time']),
        'tasks': [
            format_task(
                org_id, task,
                include_alerts=include_alerts,
                task_alert_map=task_alert_map,
                include_alert_sample=include_alert_sample,
            )
            for step in test['test']['test_steps'] for task in step.get('tasks', [])
        ],
        'details_url': f'{get_full_eop_host()}/tests/tests?execution_id={exec_id}&id={test_id}&mode=test_detail&name={name}'
    }


@aa_tool_safe
@validate_org_id
def active_assurance_list_tests(org_id: str, action: str, id: str, name: str,
                                      only_failed: bool, plugin_name: str = None) -> str:
    """
    Get information about a single test or multiple tests. If the action is "recent" it lists recent tests.
    If the action is "worst" it lists worst tests. If action is "filter" it lists tests
    filtered on specific id or name. If action is "all" it lists every test (up to `MAX_PAA_ALL_RESOURCES_COUNT`),
    optionally narrowed by `plugin_name`.

    Tests are one-off runs. For continuous checks use active_assurance_list_monitors.

    Args:
        org_id (str): The ID of the organization. It is a mandatory parameter.
        action (str): The type of action to perform (e.g., "recent", "worst", "filter", "all")
        id (str): The ID of the Test (optional). Default is None.
        name (str): The name of the Test (optional). Default is None.
        only_failed (bool): Only return failed tests. Default is False.
        plugin_name (str): Optional plugin name post-filter (optional). Default is None.

    Returns:
        str: The Test information in JSON format.
    """

    # STRICTNESS: Infer action to reduce prompt rigidity while preserving existing semantics.
    if not action:
        action = PAA_FILTER if (id or name) else PAA_RECENT

    action, action_error = _validate_list_action(action)
    if action_error:
        return action_error

    # STRICTNESS: In filter mode, at least one test identifier or plugin name is required.
    if action == PAA_FILTER:
        if not (id or name or plugin_name):
            return _error('ValidationError', "Either `id`, `name`, or `plugin_name` has to be specified")

    if action == PAA_ALL:
        tests = _list_resources_for_plugin(
            org_id=org_id,
            resource_type='test',
            formatter=format_test,
            limit=MAX_PAA_ALL_RESOURCES_COUNT,
            only_failed=only_failed,
            plugin_name=plugin_name,
            # A bare "list all" (no filter) skips alert enrichment; any filter keeps it (batched).
            include_alerts=bool(plugin_name or only_failed),
        )
    elif action == PAA_FILTER and plugin_name and not (id or name):
        tests = _list_resources_for_plugin(
            org_id=org_id,
            resource_type='test',
            formatter=format_test,
            only_failed=only_failed,
            plugin_name=plugin_name,
        )
    else:
        tests = _dispatch_list_action(
            action=action,
            id=id,
            name=name,
            list_recent_fn=lambda: list_recent_tests(org_id, only_failed),
            list_worst_fn=lambda: list_worst_tests(org_id),
            list_filter_fn=lambda test_id, test_name: list_tests(org_id, test_id, test_name),
        )

    return _filter_resources_by_plugin(tests, plugin_name, 'tests')


@validate_org_id
def list_tests(org_id: str, id: str = None, name: str = None) -> str:
    """
    Get information about a single test or multiple Tests. Either `id` or `name` has to be specified.

    Args:
        org_id (str): The ID of the organization. It is a mandatory parameter.
        id (str): The ID of the Test (optional).
        name (str): The name of the Test (optional).

    Returns:
        str: The Test information in JSON format.
    """

    # STRICTNESS: test filtering requires a stable identifier (id or exact name).
    return _list_resource_by_identifier(
        org_id=org_id,
        id=id,
        name=name,
        resource_type='test',
        formatter=format_test,
    )


@validate_org_id
def list_worst_tests(org_id) -> str:
    """
    Get a list of upto 5 Tests with the most major or critical Alerts.

    Args:
        org_id (str): The ID of the organization. It is a mandatory parameter.
    Returns:
        str: A list of Tests in JSON format.
    """

    return _list_worst_resources(
        org_id=org_id,
        resource_type='test',
        formatter=format_test,
    )


@validate_org_id
def list_recent_tests(org_id: str, only_failed: bool = False) -> str:
    """
    Get a list of upto 5 most recent Tests.

    Args:
        org_id (str): The ID of the organization. It is a mandatory parameter.
        only_failed (bool): Only return failed tests.

    Returns:
        str: A list of Tests in JSON format.
    """

    return _list_recent_resources(
        org_id=org_id,
        resource_type='test',
        formatter=format_test,
        only_failed=only_failed,
    )


########## Plugin ##########


def format_plugin(plugin, brief=False):
    metadata = plugin.get('metadata', {})
    plugin_name = metadata.get('name', '')
    plugin_display_name = metadata.get('display_name', '')
    schema = plugin.get('schema', {})
    config = schema.get('config', [])
    metrics = schema.get('metrics', [])
    metrics_container = []
    for metric in metrics:
        metric_name = metric.get('name', '')
        metric_description = metric.get('description', '')
        metric_unit = metric.get('unit', 'N/A')
        metric_display_name = metric.get('label', '')
        metric_container = {
            "metric_name": metric_name,
            "description": f'{metric_display_name} : {metric_description}'
        }
        if not brief:
            metric_container["unit"] = metric_unit
        else:
            metric_container["plugin_name"] = plugin_name
        metrics_container.append(metric_container)

    if brief:
        return metrics_container

    config_container = []
    for config_item in config:
        config_name = config_item.get('name', '')
        config_required = config_item.get('required', False)
        config_description = config_item.get('description', '')
        config_default = config_item.get('default', 'N/A')
        config_container.append({
            "config_name": config_name,
            "description": config_description,
            "required": config_required,
            "default": config_default
        })

    return {
        "plugin_name": plugin_name,
        "display_name": plugin_display_name,
        "enabled": plugin.get('enabled', ""),
        "metrics": metrics_container,
        "config": config_container,
    }


@aa_tool_safe
@validate_org_id
def active_assurance_list_plugin_schema(org_id: str, plugin_name: str, brief: bool) -> str:
    """
    Get details of single plugin schema or for all plugin schemas if no plugin name specified.
    Plugin schema for a plugin includes metrics definitions reported by the plugin.

    Args:
        org_id (str): The ID of the organization
        plugin_name (str): Name of plugin
        brief (bool): True if being called from another function call `active_assurance_list_measurements_with_metrics`

    Returns:
        str: The plugin schema containing plugin_name, display_name, config and metric definitions reported in JSON format.
    """

    params = None
    try:
        res = _get(f'/active-assurance/api/v2/orgs/{org_id}/plugins', params=params)
    except Exception as e:
        logger.error(f'Error in getting plugin schema: {e}')
        return _error('APIError', 'Failed to fetch plugin schema list')

    # STRICTNESS: empty, *, or all explicitly means "list all plugins".
    if not plugin_name or plugin_name == '*' or plugin_name == 'all':
        brief = False
        plugins = []
        for plugin in res['plugins']:
            info = {}
            metadata = plugin.get("metadata", {})
            info["plugin_name"] = metadata["name"]
            info["display_name"] = metadata["display_name"]
            info["description"] = metadata["description"]
            plugins.append(info)
        return json.dumps(plugins)
    # STRICTNESS: plugin lookup is exact-match against canonical name/display_name (case-insensitive).
    else:
        plugin_name = plugin_name.lower()
        plugin_entry = None
        for plugin in res['plugins']:
            if plugin['metadata']['name'].lower() == plugin_name or plugin['metadata'][
                'display_name'].lower() == plugin_name:
                plugin_entry = plugin
                break

        if not plugin_entry:
            return _error('NotFound', f'Plugin [{plugin_name}] not found.')

        try:
            return json.dumps(format_plugin(plugin_entry, brief=brief))
        except Exception as e:
            logger.error(f'Error formatting plugin [{plugin_name}]: {e}')
            return _error('FormatError', f'Failed to format plugin details for [{plugin_name}]: {e}')

########## Measurements ##########


@validate_org_id
def format_metrics(org_id: str, metrics_from_measurement, metric_name: str,
                   start_time: str = None, end_time: str = None, aggregation_action: str = None,
                   caches: dict[str:any] = None):
    observed_time = metrics_from_measurement.get('observed_time')
    measurement_id = metrics_from_measurement.get('measurement_id')
    # Use explicit None checks so a legitimate 0 (e.g. 0% loss, 0 rtt) is not treated as missing.
    value = metrics_from_measurement.get('int_val')
    if value is None:
        value = metrics_from_measurement.get('float_val')

    if value is None:
        return None

    if aggregation_action == 'avg' and not measurement_id:
        # for avg case and per_measurement false case, there won't be any measurement_id in the aggregation API response
        return {metric_name: value, }

    res = {
        'measurement ID': measurement_id,
        metric_name: value,
    }

    if start_time and end_time:
        body = {
            'filter': f'measurement.id="{_escape_filter_value(measurement_id)}"'
        }

        warnings = []
        stream_details = None
        if caches:
            stream_details = caches['streams'].get(measurement_id, None)
        if not stream_details:
            stream_res = _safe_enrich(
                warnings,
                'metric_stream_lookup',
                lambda: _metricsservice_get(f'/active-assurance/api/v2/orgs/{org_id}/streams', params=body),
                {'streams': []},
            )
            streams = stream_res.get('streams', [])
            stream_details = streams[0] if streams else None

        stream_id = stream_details.get('id') if stream_details else None

        enc_start = urllib.parse.quote(start_time)
        enc_end = urllib.parse.quote(end_time)

        if aggregation_action in ('max', 'min') and observed_time:
            obs_dt = datetime.strptime(observed_time, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)
            new_start_dt = obs_dt - timedelta(minutes=30)
            new_end_dt = obs_dt + timedelta(minutes=30)

            now = datetime.now(tz=timezone.utc)
            time_difference = now - new_start_dt
            three_days = timedelta(days=3)

            if time_difference > three_days:
                new_start_dt = obs_dt - timedelta(hours=12)
                new_end_dt = obs_dt + timedelta(hours=12)

            updated_start_time_str = new_start_dt.strftime('%Y-%m-%dT%H:%M:%SZ')
            updated_end_time_str = new_end_dt.strftime('%Y-%m-%dT%H:%M:%SZ')

            enc_start = urllib.parse.quote(updated_start_time_str)
            enc_end = urllib.parse.quote(updated_end_time_str)

        if stream_id:
            res[
                'details_url'] = f'{get_full_eop_host()}/measurements/measurements?end_time={enc_end}&id={measurement_id}&start_time={enc_start}&stream_ids={stream_id}'
        if warnings:
            res['_partial'] = sorted(set(warnings))

    if observed_time:
        res['observed time'] = observed_time

    return res


@validate_org_id
def list_streams_for_test_or_monitor(org_id: str, type: str, id: str, plugin_name: str):
    """
    List all the streams for a test or monitor.

    Args:
        org_id (str): The ID of the organization. The mandatory parameter.
        measurement_type (str): The type "monitor" or "test".
        id (str): the monitor Id or test Id.
        plugin_name (str): Name of the plugin.

    Returns:
        A list of Streams for the monitor or test.
    """

    conditions = [
        f'measurement.plugin.name="{_escape_filter_value(plugin_name)}"'
    ]

    if type == 'monitor':
        conditions.append(f'config.metadata.tags.__sys__monitor_id="{_escape_filter_value(id)}"')
    elif type == 'test':
        conditions.append(f'config.metadata.tags.__sys__test_execution_id="{_escape_filter_value(id)}"')
    else:
        return None

    filter = ' AND '.join(conditions)

    body = {
        'filter': filter
    }

    res = _metricsservice_get(f'/active-assurance/api/v2/orgs/{org_id}/streams', params=body)

    return res


@validate_org_id
def get_aggregated_metrics(org_id: str,
                           measurements,
                           start_time: str,
                           end_time: str,
                           metric: str,
                           function: str = None,
                           per_measurement: bool = None,
                           ):
    """
    Retrieves aggregated metrics for a given list of measurements within a specified time range.

    Args:
        org_id: The ID of the organization. The mandatory parameter.
        measurements: A set of measurement IDs to retrieve metrics for.
        start_time: The starting timestamp for the metric aggregation in ISO 8601 format (e.g., "2025-04-22T00:00:00Z").
        end_time: The ending timestamp for the metric aggregation in ISO 8601 format (e.g., "2025-04-23T00:00:00Z").
        metric: The name of the metric to aggregate (e.g., "rtt", "loss").
        function: An optional aggregation function to apply. Supported values depend on the metrics service (e.g., "max", "min", "avg",). Defaults to None, implying avg.
        per_measurement: An optional boolean indicating whether to calculate and return aggregated metrics for each individual measurement. Defaults to None.

    Returns:
        A dictionary containing the aggregated metric results.
    """

    body = {
        "measurement_ids": list(measurements),
        "start_time": start_time,
        "end_time": end_time,
        "metric": metric,
    }

    if function:
        body['function'] = function

    if per_measurement is not None:
        body['per_measurement'] = per_measurement

    logger.debug(
        f'get_aggregated_metrics: /active-assurance/api/v2/orgs/{org_id}/streams/metrics:aggregate {body}')
    res = _metricsservice_post(f'/active-assurance/api/v2/orgs/{org_id}/streams/metrics:aggregate',
                               body=body)
    return res


def _aggregate_chunk_best_effort(
    org_id: str,
    measurement_ids: List[str],
    start_time: str,
    end_time: str,
    metric: str,
    function: str,
    per_measurement: bool,
    failed_measurement_ids: List[str],
    errors: List[str],
    budget: Dict[str, Any],
) -> List[Dict[str, Any]]:
    if not measurement_ids:
        return []

    if budget.get('aborted'):
        failed_measurement_ids.extend(measurement_ids)
        return []

    try:
        res = get_aggregated_metrics(
            org_id=org_id,
            measurements=set(measurement_ids),
            start_time=start_time,
            end_time=end_time,
            metric=metric,
            function=function,
            per_measurement=per_measurement,
        )
        budget['consecutive_failures'] = 0
        return res.get('metrics', [])
    except Exception as ex:
        logger.warning(
            'Best-effort aggregate fallback for metric=%s on %d measurement(s) due to: %s',
            metric,
            len(measurement_ids),
            str(ex),
        )
        errors.append(str(ex))
        budget['consecutive_failures'] = budget.get('consecutive_failures', 0) + 1

        if not _is_data_related_error(ex):
            failed_measurement_ids.extend(measurement_ids)
            budget['aborted'] = True
            return []

        if budget.get('consecutive_failures', 0) >= MAX_AGGREGATE_CONSECUTIVE_FAILURES:
            failed_measurement_ids.extend(measurement_ids)
            budget['aborted'] = True
            return []

        if budget.get('splits_used', 0) >= MAX_AGGREGATE_SPLITS:
            failed_measurement_ids.extend(measurement_ids)
            budget['aborted'] = True
            return []

        if len(measurement_ids) == 1:
            failed_measurement_ids.append(measurement_ids[0])
            return []

    mid = len(measurement_ids) // 2
    budget['splits_used'] = budget.get('splits_used', 0) + 1
    left_metrics = _aggregate_chunk_best_effort(
        org_id=org_id,
        measurement_ids=measurement_ids[:mid],
        start_time=start_time,
        end_time=end_time,
        metric=metric,
        function=function,
        per_measurement=per_measurement,
        failed_measurement_ids=failed_measurement_ids,
        errors=errors,
        budget=budget,
    )
    right_metrics = _aggregate_chunk_best_effort(
        org_id=org_id,
        measurement_ids=measurement_ids[mid:],
        start_time=start_time,
        end_time=end_time,
        metric=metric,
        function=function,
        per_measurement=per_measurement,
        failed_measurement_ids=failed_measurement_ids,
        errors=errors,
        budget=budget,
    )
    return left_metrics + right_metrics


def _aggregate_metrics_best_effort(
    org_id: str,
    measurements,
    start_time: str,
    end_time: str,
    metric: str,
    function: str,
    per_measurement: bool,
) -> Dict[str, Any]:
    measurement_ids = [m for m in list(dict.fromkeys(list(measurements or []))) if m]
    if not measurement_ids:
        return {
            'metrics': [],
            'failed_measurement_ids': [],
            'errors': [],
            'partial': False,
            'fallback_per_measurement': False,
        }

    try:
        res = get_aggregated_metrics(
            org_id=org_id,
            measurements=set(measurement_ids),
            start_time=start_time,
            end_time=end_time,
            metric=metric,
            function=function,
            per_measurement=per_measurement,
        )
        return {
            'metrics': res.get('metrics', []),
            'failed_measurement_ids': [],
            'errors': [],
            'partial': False,
            'fallback_per_measurement': False,
        }
    except Exception as ex:
        logger.warning(
            'Bulk aggregate failed for metric=%s on %d measurement(s); retrying with split fallback: %s',
            metric,
            len(measurement_ids),
            str(ex),
        )

        if not _is_data_related_error(ex):
            return {
                'metrics': [],
                'failed_measurement_ids': measurement_ids,
                'errors': [str(ex)],
                'partial': False,
                'fallback_per_measurement': False,
            }

        bulk_error_message = str(ex)

    failed_measurement_ids: List[str] = []
    errors: List[str] = [bulk_error_message]
    fallback_per_measurement = True
    budget = {
        'splits_used': 0,
        'consecutive_failures': 0,
        'aborted': False,
    }
    metrics = _aggregate_chunk_best_effort(
        org_id=org_id,
        measurement_ids=measurement_ids,
        start_time=start_time,
        end_time=end_time,
        metric=metric,
        function=function,
        per_measurement=fallback_per_measurement,
        failed_measurement_ids=failed_measurement_ids,
        errors=errors,
        budget=budget,
    )

    return {
        'metrics': metrics,
        'failed_measurement_ids': list(dict.fromkeys(failed_measurement_ids)),
        'errors': errors,
        'partial': bool(failed_measurement_ids),
        'fallback_per_measurement': fallback_per_measurement,
    }


@validate_org_id
def list_measurements(org_id: str, plugin_name: str, test_agent_id: str, measurement_type: str = None,
                      caches: dict[str:any] = None) -> dict[str, any]:
    """
    Get a list of Measurements filtered by plugin_name, test_agent_id.

    Args:
        org_id (str): The ID of the organization.
        plugin_name (str): Filter measurements by Plugin Name.
        test_agent_id (str): Filter measurements by Test Agent Id.
        measurement_type (str): Filter measurements by measurement type. It can be "test" or "monitor". If not mentioned both are listed. (optional)

    Returns:
        str: A map of diffferent Measurements and its details with Measurement IDs as the keys.
    """

    if plugin_name and test_agent_id:
        conditions = [
            f'test_agent.id="{_escape_filter_value(test_agent_id)}"',
            f'plugin.name="{_escape_filter_value(plugin_name)}"'
        ]
        filter = ' AND '.join(conditions)
    elif plugin_name:
        filter = f'plugin.name="{_escape_filter_value(plugin_name)}"'
    elif test_agent_id:
        filter = f'test_agent.id="{_escape_filter_value(test_agent_id)}"'

    params = {
        'order_by': 'create_time desc',
        'filter': filter
    }

    res = _get_paginated_response(f'/active-assurance/api/v2/orgs/{org_id}/measurements',
                                  object_name='measurements',
                                  params=params)
    raw_meas: List[Dict[str, Any]] = res.get('measurements', [])
    measurements = {}
    for meas in raw_meas:
        if measurement_type == 'test':
            if 'metadata' in meas and 'tags' in meas['metadata'] and '__sys__test_execution_id' in \
                    meas['metadata']['tags']:
                measurements[meas['id']] = format_measurement(org_id=org_id, measurement_info=meas, caches=caches)
        elif measurement_type == 'monitor':
            if 'metadata' in meas and 'tags' in meas['metadata'] and '__sys__monitor_id' in meas['metadata'][
                'tags']:
                measurements[meas['id']] = format_measurement(org_id=org_id, measurement_info=meas, caches=caches)
        else:
            measurements[meas['id']] = format_measurement(org_id=org_id, measurement_info=meas, caches=caches)

    return measurements


@validate_org_id
def format_measurement(org_id, measurement_info, caches: dict[str:any] = None):
    """
    Get a map of single measurement details.

    Args:
        org_id (str): The ID of the organization.
        measurement_info (str): details of a single measurement as fetched from API.

    Returns:
        str: A map of Measurement with keys being its attributes.
    """
    if not measurement_info:
        return None

    res = {}
    stream_name = ''

    ta_info = measurement_info['test_agent']
    metadata = measurement_info['metadata']

    bind_iface = ta_info.get('bind_iface', None)
    bind_address = ta_info.get('bind_address', None)
    on_device = ta_info.get('on_device', None)
    meta_name = metadata.get('name', None)

    ta_id = ta_info['id']
    test_agent = None
    if caches:
        test_agent = caches['test_agents'].get(ta_id, None)
    if not test_agent:
        test_agents_str = list_test_agents(org_id=org_id, id=ta_id)
        test_agent_list = json.loads(test_agents_str)
        handleErrorFromFunctionCalls(test_agent_list)
        test_agent = test_agent_list[0]

    device_info = test_agent.get('device', None)
    site_info = test_agent.get('site', None)
    if device_info:
        model = device_info.get('model', None)
        dev_name = device_info.get('name', None)
        if model:
            res['model'] = model
        if dev_name:
            stream_name = dev_name
    if site_info and site_info.get('name', None):
        res['site'] = site_info['name']

    if bind_iface:
        stream_name = stream_name + f' {bind_iface}'

    if bind_address:
        stream_name = stream_name + f' {bind_address}'

    if on_device:
        stream_name = stream_name + ' (on device)'

    if meta_name:
        stream_name = stream_name + f' {meta_name}'

    res['stream_name'] = stream_name

    monitor_id = metadata['tags'].get('__sys__monitor_id', None)
    test_exec_id = metadata['tags'].get('__sys__test_execution_id', None)
    measurement_type = 'monitor' if monitor_id else ('test' if test_exec_id else None)

    if measurement_type == 'test':
        test_exec_info = None
        if caches:
            test_exec_info = caches['tests'].get(test_exec_id, None)
        if not test_exec_info:
            test_exec_data = list_tests(org_id=org_id, id=test_exec_id)
            test_exec_list = json.loads(test_exec_data)
            handleErrorFromFunctionCalls(test_exec_list)
            test_exec_info = test_exec_list[0]

        if test_exec_info.get('execution_id') == test_exec_id:
            res['test name'] = test_exec_info['name']
    elif measurement_type == 'monitor':
        monitor_info = None
        if caches:
            monitor_info = caches['monitors'].get(monitor_id, None)
        if not monitor_info:
            monitor_data = list_monitors(org_id=org_id, id=monitor_id)
            monitor_info_list = json.loads(monitor_data)
            handleErrorFromFunctionCalls(monitor_info_list)
            monitor_info = monitor_info_list[0]

        if monitor_info.get('id') == monitor_id:
            res['monitor name'] = monitor_info['name']

    return res


def _derive_plugin_name_from_named_resource(org_id: str, monitor_test_name: str, measurement_type: str) -> tuple[Optional[str], Optional[str]]:
    if not monitor_test_name or not measurement_type:
        return None, None

    if measurement_type == 'monitor':
        resource_data = list_monitors(org_id=org_id, name=monitor_test_name)
    elif measurement_type == 'test':
        resource_data = list_tests(org_id=org_id, name=monitor_test_name)
    else:
        return None, None

    resources = json.loads(resource_data)
    if isinstance(resources, dict) and resources.get('error'):
        return None, _error_from_dict(resources, default_kind='ValidationError', default_message='Resource lookup failed')

    plugins = set()
    for resource in resources:
        for task in resource.get('tasks', []):
            plugin_name = task.get('plugin', {}).get('name')
            if plugin_name:
                plugins.add(plugin_name)

    if len(plugins) == 1:
        return next(iter(plugins)), None
    if not plugins:
        return None, _error('NotFound', f'No plugins found for {measurement_type} `{monitor_test_name}`.')

    return None, _error(
        'ValidationError',
        f'Multiple plugins found for {measurement_type} `{monitor_test_name}`. Provide `plugin_name`.',
        candidates=sorted(plugins),
    )


@aa_tool_safe
@validate_org_id
def active_assurance_list_measurements_with_metrics(org_id: str,
                                                         metric_name: str,
                                                         plugin_name: str,
                                                         aggregation_action: str,
                                                         start_time: str,
                                                         end_time: str,
                                                         site: str,
                                                         test_agent_name: str,
                                                         monitor_test_name: str,
                                                         measurement_type: str,
                                                         per_measurement: bool) -> str:
    """
    Find and summarize measurements along with the maximum, minimum, or average metric values filtered based on the type `test` or `monitor`
    or the name of the "site" or "monitor" or "test". For `max` and `min` aggregation_action, the time of such observation is also provided.
    If `metric_name` is omitted, the response returns candidate metrics to choose from instead of erroring.
    If `plugin_name` is omitted but `monitor_test_name` and `measurement_type` are given, the plugin is derived from that resource.

    Args:
        org_id (str): The ID of the organization.
        metric_name (str): To be retrieved from `metric_name` from function call `active_assurance_list_plugin_schema(org_id=org_id, plugin_name=plugin_name, brief=True)`
        plugin_name (str): Name of the plugin.
        aggregation_action (str): The aggregation function to apply (`max`, `min`, or `avg`). (optional) Default is None.
        start_time (str): The starting time in `YYYY-MM-DDTHH:MM:SSZ` format. Interpret from prompt with reference to current time `active_assurance_get_current_time`. Default is None.
        end_time (str): The ending time in `YYYY-MM-DDTHH:MM:SSZ` format. Interpret from prompt with reference to current time `active_assurance_get_current_time`. Default is None.
        site (str): The name of the site. (optional) Default is None.
        test_agent_name (str): The name of the test `agent`. (optional) Default is None.
        monitor_test_name (str): The name of the `monitor` or `test`. If provided the `measurement_type` field will be changed accordingly (optional) Default is None.
        measurement_type (str): Filter measurements by measurement type. It can be `test` or `monitor`. Needed if `monitor_test_name` field is present. (optional) Default is None.
        per_measurement (bool): True if aggregated result is needed per measurement and False if the result is required across the measurements.

    Returns:
        str: A list of Metrics info with measurement details, monitor/test name, stream name, site, model and its URL in JSON format.
    """

    caches: dict[str:any] = {}
    caches['measurements'] = {}
    caches['monitors'] = {}
    caches['tests'] = {}
    caches['test_agents'] = {}
    caches['streams'] = {}
    metrics = []

    if not plugin_name and monitor_test_name and measurement_type:
        plugin_name, derive_error = _derive_plugin_name_from_named_resource(
            org_id=org_id,
            monitor_test_name=monitor_test_name,
            measurement_type=measurement_type,
        )
        if derive_error:
            return derive_error

    # STRICTNESS: plugin_name is required to select plugin schema and metrics namespace.
    if not plugin_name:
        return _error('ValidationError', "Name of the `plugin_name` has to be specified")

    plugin_details = active_assurance_list_plugin_schema(org_id=org_id, plugin_name=plugin_name, brief=True)
    plugin_details = json.loads(plugin_details)
    if isinstance(plugin_details, dict) and plugin_details.get('error'):
        return _error(
            'ValidationError',
            f"Failed to load plugin metrics for `{plugin_name}`",
            cause=plugin_details,
        )

    if not metric_name:
        return json.dumps({
            'needs_input': 'metric_name',
            'plugin_name': plugin_name,
            'candidates': plugin_details,
            'message': f'Choose one of the available metrics for plugin `{plugin_name}`.',
        })

    # STRICTNESS: metric_name must belong to the selected plugin schema.
    if not any(details["metric_name"] == metric_name for details in plugin_details):
        return _error(
            'ValidationError',
            f"`{metric_name}` is not a metric for plugin `{plugin_name}`, Use any of the following `{plugin_details}`",
        )

    stream_measuremets = []
    test_agent_ids = []

    now = datetime.now(tz=timezone.utc)

    # STRICTNESS: unsupported aggregation values are normalized to avg.
    if not aggregation_action or aggregation_action not in ('max', 'min', 'avg'):
        aggregation_action = 'avg'

    # STRICTNESS: missing end_time defaults to now in UTC.
    if not end_time:
        end_time = now.strftime('%Y-%m-%dT%H:%M:%SZ')

    # STRICTNESS: missing start_time defaults to 71h lookback to preserve existing behavior.
    if not start_time:
        seventy_one_hours_ago = now - timedelta(hours=71)
        start_time = seventy_one_hours_ago.strftime('%Y-%m-%dT%H:%M:%SZ')

    # STRICTNESS: monitor_test_name filter is valid only when measurement_type is explicitly provided.
    if monitor_test_name and measurement_type:
        task_ids = []
        executions = None
        if measurement_type == 'monitor':
            monitors_res = list_monitors(org_id=org_id, name=monitor_test_name)
            executions = json.loads(monitors_res)
            if executions:
                handleErrorFromFunctionCalls(executions)

                plugins_use_map = {}
                for exec in executions:
                    for task in exec['tasks']:
                        plugin_for_exec = task['plugin']['name']
                        plugins_use_map[plugin_for_exec] = plugins_use_map.get(plugin_for_exec, 0) + 1
                        if plugin_name == plugin_for_exec:
                            task_ids.append(exec['id'])
                            caches['monitors'][exec['id']] = exec

                if plugin_name not in plugins_use_map.keys():
                    return _error(
                        'ValidationError',
                        f"For monitor `{monitor_test_name}` only plugins found are {plugins_use_map.keys()}",
                    )
        elif measurement_type == 'test':
            tests_res = list_tests(org_id=org_id, name=monitor_test_name)
            executions = json.loads(tests_res)
            if executions:
                handleErrorFromFunctionCalls(executions)

                plugins_use_map = {}
                for exec in executions:
                    for task in exec.get('tasks', []):
                        plugin_for_exec = task['plugin']['name']
                        plugins_use_map[plugin_for_exec] = plugins_use_map.get(plugin_for_exec, 0) + 1
                        if plugin_name == plugin_for_exec:
                            task_ids.append(exec['execution_id'])
                            caches['tests'][exec['execution_id']] = exec

                if plugin_name not in plugins_use_map.keys():
                    return _error(
                        'ValidationError',
                        f"For test `{monitor_test_name}` only plugins found are {plugins_use_map.keys()}",
                    )

        if task_ids:
            for task_id in task_ids:
                stream_details = list_streams_for_test_or_monitor(org_id=org_id, type=measurement_type, id=task_id,
                                                                  plugin_name=plugin_name)
                for stream in stream_details['streams']:
                    stream_meas = stream.get('measurement')
                    formatted_meas = format_measurement(org_id=org_id, measurement_info=stream_meas, caches=caches)
                    stream_measuremets.append(stream_meas['id'])
                    caches['measurements'][stream_meas['id']] = formatted_meas
                    caches['streams'][stream_meas['id']] = stream

        if not stream_measuremets:
            return _error('ValidationError', f'No streams found for the {measurement_type} {monitor_test_name}')

    elif site or test_agent_name:
        if site:
            test_agents_str = list_test_agents(org_id=org_id, site_name=site)
        else:
            test_agents_str = list_test_agents(org_id=org_id, name=test_agent_name)

        test_agents = json.loads(test_agents_str)
        handleErrorFromFunctionCalls(test_agents)

        for test_agent in test_agents:
            test_agent_ids.append(test_agent['id'])
            caches['test_agents'][test_agent['id']] = test_agent

        if len(test_agent_ids) == 0:
            return _error('ValidationError', f'No test agents found for the {site if site else test_agent_name}')

    measurement_ids = []
    if len(test_agent_ids) > 0:
        # Case when site or test_agent_name is propmted
        for test_agent_id in test_agent_ids:
            measurement_details = list_measurements(org_id=org_id, plugin_name=plugin_name, test_agent_id=test_agent_id,
                                                    measurement_type=measurement_type, caches=caches)
            if len(measurement_details) > 0:
                current_meas_ids = list(measurement_details)
                measurement_ids.extend(current_meas_ids)
                caches['measurements'].update(measurement_details)
    elif len(stream_measuremets) > 0:
        # Case when monitor or test name is provided
        measurement_ids = stream_measuremets
    else:
        measurement_details = list_measurements(org_id=org_id, plugin_name=plugin_name, test_agent_id=None,
                                                measurement_type=measurement_type, caches=None)
        measurement_ids = list(measurement_details)
        caches['measurements'] = measurement_details

    agg_result = _aggregate_metrics_best_effort(
        org_id=org_id,
        measurements=measurement_ids,
        start_time=start_time,
        end_time=end_time,
        metric=metric_name,
        function=aggregation_action,
        per_measurement=per_measurement,
    )
    effective_per_measurement = per_measurement or agg_result.get('fallback_per_measurement', False)

    for meas in agg_result.get('metrics', []):
        formatted_metrics = format_metrics(org_id=org_id, metrics_from_measurement=meas, metric_name=metric_name,
                                           start_time=start_time, end_time=end_time,
                                           aggregation_action=aggregation_action, caches=caches)

        if not formatted_metrics:
            continue

        if not (effective_per_measurement is False and aggregation_action == 'avg'):
            # for avg case and per_measurement false case, there won't be any measurement_id in the aggregation API response
            measurement_id = formatted_metrics.get('measurement ID', None)
            if measurement_id:
                meas_for_metric = caches['measurements'].get(measurement_id, None)
                if meas_for_metric:
                    formatted_metrics.update(meas_for_metric)

        if formatted_metrics:
            metrics.append(formatted_metrics)

    if not metrics:
        if agg_result.get('errors'):
            return _error(
                'UpstreamError',
                f'Failed to aggregate `{metric_name}` for all candidate measurements.',
                failed_measurement_ids=agg_result.get('failed_measurement_ids', []),
                cause=agg_result['errors'][0],
            )
        return _error('NotFound', f'No metrics found with {metric_name} on plugin {plugin_name} with the provided filters.')

    response = {
        'metrics': metrics,
    }
    if agg_result.get('partial'):
        response['_partial'] = ['aggregation_partial']
        failed_ids = agg_result.get('failed_measurement_ids', [])
        if failed_ids:
            response['failed_measurement_ids'] = failed_ids

    if per_measurement is False and agg_result.get('fallback_per_measurement'):
        response['degraded_to_per_measurement'] = True
        response['aggregation_semantics'] = 'per_measurement'

    return f"```json\n{json.dumps(response, indent=2)}\n```"


def handleErrorFromFunctionCalls(jsonDumpObj: Any):
    if jsonDumpObj:
        if isinstance(jsonDumpObj, dict) and 'error' in jsonDumpObj:
            # Propagate the structured error verbatim (surfaced by aa_tool_safe) instead of
            # collapsing it into a generic UnexpectedError.
            raise ToolPropagatedError(_error_from_dict(
                jsonDumpObj,
                default_kind='ValidationError',
                default_message=jsonDumpObj.get('message', 'Operation failed'),
            ))


@aa_tool_safe
def active_assurance_get_current_time() -> str:
    """
    Get current UTC time

    Args:

    Returns:
        str: Current UTC time in json format
    """

    now = datetime.now(tz=timezone.utc)
    return json.dumps(now.strftime('%Y-%m-%dT%H:%M:%SZ'))


@aa_tool_safe
@validate_org_id
def active_assurance_resolve_resource(
    org_id: str,
    resource_type: str,
    id: str = None,
    name: str = None,
) -> str:
    """
    Resolve a measurement, monitor, or test to its exact id and name by id or name (read-only).

    Use this when a later operation (e.g. update or delete) needs an exact resource id
    before another tool call.

    Args:
        org_id (str): The ID of the organization.
        resource_type (str): The resource type to resolve: "measurement", "monitor", or "test".
        id (str): The resource ID to resolve (optional).
        name (str): The resource name to resolve when ID is not provided (optional).

    Returns:
        str: JSON with the resolved `id`, `name`, and `resource_type`, or error information.
    """
    normalized_resource_type, resource_type_error = _validate_resource_type(resource_type)
    if resource_type_error:
        return resource_type_error

    identifier, missing_identifier_error = _require_id_or_name(
        id,
        name,
        message='Either `id` or `name` must be provided.',
    )
    if missing_identifier_error:
        return missing_identifier_error

    resolved = _resolve_active_assurance_resource(
        org_id=org_id,
        resource_type=normalized_resource_type,
        identifier=identifier,
    )
    if resolved.get('error'):
        return _error_from_dict(resolved, default_kind='ValidationError', default_message='Resource resolution failed')

    return json.dumps(resolved)


def _normalize_alert_time_window(time_window: str) -> Optional[str]:
    """Bridge a `Nd` lookback to hours (Go's duration parser has no day unit); pass anything else through."""
    if _is_missing_value(time_window):
        return None
    normalized = time_window.strip().lower()
    day_match = re.fullmatch(r'(\d+)d', normalized)
    if day_match:
        return f'{int(day_match.group(1)) * 24}h'
    return normalized


_DURATION_TOKEN_RE = re.compile(r'(\d+)([hms])')


def _is_positive_duration(duration: str) -> bool:
    """True unless the (day-normalized) h/m/s duration is provably zero or negative."""
    text = duration.strip().lower()
    if text.startswith('-'):
        return False
    tokens = _DURATION_TOKEN_RE.findall(text)
    # Only judge magnitude when the whole string is well-formed tokens; otherwise
    # preserve the prior permissive pass-through to the backend.
    if tokens and ''.join(n + u for n, u in tokens) == text:
        return any(int(n) > 0 for n, _ in tokens)
    return True


def _format_alert_for_list(alert: dict) -> dict:
    formatted = format_alert(alert)
    subject = alert.get('subject') or {}
    # format_alert only surfaces test_agent_id; add the other subject ids so callers can
    # correlate an alert back to whichever monitor/test it was filtered or found on.
    formatted['monitor_id'] = subject.get('monitor_id')
    formatted['test_id'] = subject.get('test_id')
    return {k: v for k, v in formatted.items() if v is not None}


@aa_tool_safe
@validate_org_id
def active_assurance_list_alerts(
    org_id: str,
    min_severity: str = None,
    subject_type: str = None,
    subject: str = None,
    time_window: str = None,
    include_acknowledged: bool = False,
    limit: int = None,
) -> str:
    """
    List Active Assurance alerts (read-only), most severe first.

    Only for alerts raised by Active Assurance tests, monitors or test agents. For device and network alerts use get_alerts_list.

    Use this for open-ended questions like "what's wrong right now", "any critical alerts",
    "alerts on test agent/monitor/test X", or "alerts in the last hour". This only reads
    alert data; it does not change any resource.

    Args:
        org_id (str): The ID of the organization.
        min_severity (str): Only return alerts at or above this severity: "info", "warning",
            "minor", "major", or "critical" (optional). Omitted returns all severities.
        subject_type (str): Narrow results to one subject kind: "test_agent", "monitor", or
            "test" (optional).
        subject (str): The exact id or name of the `subject_type` resource (optional; requires
            `subject_type`). A name is resolved to its id automatically, same as
            `active_assurance_resolve_resource`.
        time_window (str): Relative lookback duration such as "30m", "90m", "1h30m", "24h", or
            "7d" (optional). Omitted returns only currently-active (not yet cleared) alerts.
        include_acknowledged (bool): Include alerts that have already been acknowledged.
            Default False.
        limit (int): Maximum alerts to return (optional, default and cap of MAX_PAA_ALERTS_COUNT).

    Returns:
        str: JSON with `alerts`, `count`, and `severity_summary`, or error information.
    """
    normalized_severity = None
    if not _is_missing_value(min_severity):
        normalized_severity = min_severity.strip().lower()
        if normalized_severity not in ALERT_SEVERITIES:
            return _error(
                'ValidationError',
                f'Invalid min_severity "{min_severity}". Use one of: {", ".join(ALERT_SEVERITIES)}.',
            )

    if not _is_missing_value(subject) and _is_missing_value(subject_type):
        return _error('ValidationError', 'The subject_type field is required when subject is provided.')

    normalized_subject_type = None
    if not _is_missing_value(subject_type):
        normalized_subject_type = subject_type.strip().lower()
        if normalized_subject_type not in ALERT_SUBJECT_TYPES:
            return _error(
                'ValidationError',
                f'Invalid subject_type "{subject_type}". Use one of: {", ".join(ALERT_SUBJECT_TYPES)}.',
            )

    duration = _normalize_alert_time_window(time_window)
    if duration is not None and not _is_positive_duration(duration):
        return _error(
            'ValidationError',
            f'Invalid time_window "{time_window}". Use a positive lookback such as "30m", "1h30m", "24h", or "7d".',
        )

    if limit is not None and limit <= 0:
        return _error('ValidationError', f'Invalid limit "{limit}". It must be a positive integer.')

    params: Dict[str, Any] = {
        'limit': min(limit, MAX_PAA_ALERTS_COUNT) if limit else MAX_PAA_ALERTS_COUNT,
        'sort': '-severity',
    }
    if normalized_severity:
        params['severity'] = f'SEVERITY_{normalized_severity.upper()}'
    if duration:
        params['duration'] = duration
    if include_acknowledged:
        params['include_acked'] = True

    if normalized_subject_type and not _is_missing_value(subject):
        if normalized_subject_type == 'test_agent':
            resolved_subject = _resolve_test_agent(org_id=org_id, identifier=subject)
        else:
            resolved_subject = _resolve_active_assurance_resource(
                org_id=org_id, resource_type=normalized_subject_type, identifier=subject,
            )
        if resolved_subject.get('error'):
            return _error_from_dict(
                resolved_subject, default_kind='ValidationError', default_message='Subject resolution failed',
            )
        subject_key = ALERT_SUBJECT_TYPES[normalized_subject_type]
        params[f'subject[{subject_key}]'] = resolved_subject['id']

    res = _alertmanager_get(f'/alert-manager/api/v1/orgs/{org_id}/alerts', params=params)
    raw_alerts = res.get('results', []) if isinstance(res, dict) else []

    if not raw_alerts:
        return _error('NotFound', 'No alerts found for the given criteria.')

    formatted_alerts = [_format_alert_for_list(alert) for alert in raw_alerts]

    severity_summary: Dict[str, int] = {}
    for formatted in formatted_alerts:
        severity_summary[formatted['severity']] = severity_summary.get(formatted['severity'], 0) + 1

    return json.dumps({
        'alerts': formatted_alerts,
        'count': len(formatted_alerts),
        'severity_summary': severity_summary,
    })


@aa_tool_safe
@validate_org_id
def active_assurance_list_streams(
    org_id: str,
    plugin_name: str = None,
    test_agent_id: str = None,
    monitor_id: str = None,
    test_execution_id: str = None,
    measurement_id: str = None,
) -> str:
    """
    List metric streams filtered by plugin, test agent, monitor, test execution, or measurement id (read-only).

    Use this as a composable primitive when a custom Active Assurance query needs stream-level
    joins before calling `active_assurance_aggregate_metric`.

    Args:
        org_id (str): The ID of the organization.
        plugin_name (str): Optional plugin name filter.
        test_agent_id (str): Optional test agent ID filter.
        monitor_id (str): Optional monitor ID filter.
        test_execution_id (str): Optional test execution ID filter.
        measurement_id (str): Optional measurement ID filter.

    Returns:
        str: JSON list of matching streams, or error information. At least one filter is required.
    """
    conditions = []
    if plugin_name:
        conditions.append(f'measurement.plugin.name="{_escape_filter_value(plugin_name)}"')
    if test_agent_id:
        conditions.append(f'measurement.test_agent.id="{_escape_filter_value(test_agent_id)}"')
    if monitor_id:
        conditions.append(f'config.metadata.tags.__sys__monitor_id="{_escape_filter_value(monitor_id)}"')
    if test_execution_id:
        conditions.append(f'config.metadata.tags.__sys__test_execution_id="{_escape_filter_value(test_execution_id)}"')
    if measurement_id:
        conditions.append(f'measurement.id="{_escape_filter_value(measurement_id)}"')

    if not conditions:
        return _error('ValidationError', 'At least one stream filter must be provided.')

    res = _metricsservice_get(
        f'/active-assurance/api/v2/orgs/{org_id}/streams',
        params={'filter': ' AND '.join(conditions)},
    )

    streams = []
    for stream in res.get('streams', []):
        measurement = stream.get('measurement', {})
        tags = stream.get('config', {}).get('metadata', {}).get('tags', {})
        streams.append({
            'id': stream.get('id'),
            'measurement_id': measurement.get('id'),
            'plugin_name': measurement.get('plugin', {}).get('name'),
            'test_agent_id': measurement.get('test_agent', {}).get('id'),
            'monitor_id': tags.get('__sys__monitor_id'),
            'test_execution_id': tags.get('__sys__test_execution_id'),
            'status': measurement.get('status'),
        })

    if not streams:
        return _error('NotFound', 'No streams found for the provided filters.')

    return json.dumps(streams)


@aa_tool_safe
@validate_org_id
def active_assurance_aggregate_metric(
    org_id: str,
    measurement_ids: List[str],
    metric: str,
    start_time: str = None,
    end_time: str = None,
    function: str = 'avg',
    per_measurement: bool = False,
) -> str:
    """
    Aggregate one metric over one or more measurement ids (read-only).

    Use this primitive after resolving streams/measurements when a custom Active Assurance
    query needs direct metric aggregation instead of `active_assurance_list_measurements_with_metrics`.

    Args:
        org_id (str): The ID of the organization.
        measurement_ids (List[str]): The measurement IDs to aggregate over.
        metric (str): The metric name to aggregate.
        start_time (str): Start timestamp in `YYYY-MM-DDTHH:MM:SSZ` format (optional). Defaults to a 71h lookback.
        end_time (str): End timestamp in `YYYY-MM-DDTHH:MM:SSZ` format (optional). Defaults to now.
        function (str): The aggregation function: "max", "min", or "avg". Defaults to "avg".
        per_measurement (bool): True for a per-measurement aggregate, False for a combined aggregate. Default is False.

    Returns:
        str: JSON with aggregated `metrics`, or error information. Partial results are marked with `_partial`.
    """
    if not measurement_ids:
        return _error('ValidationError', 'At least one measurement_id must be provided.')
    if not metric:
        return _error('ValidationError', 'The `metric` field must be provided.')

    normalized_measurement_ids = measurement_ids
    if isinstance(measurement_ids, str):
        try:
            parsed_ids = json.loads(measurement_ids)
            if isinstance(parsed_ids, list):
                normalized_measurement_ids = parsed_ids
            else:
                normalized_measurement_ids = [measurement_ids]
        except json.JSONDecodeError:
            normalized_measurement_ids = [item.strip() for item in measurement_ids.split(',') if item.strip()]

    now = datetime.now(tz=timezone.utc)
    if not end_time:
        end_time = now.strftime('%Y-%m-%dT%H:%M:%SZ')
    if not start_time:
        start_time = (now - timedelta(hours=71)).strftime('%Y-%m-%dT%H:%M:%SZ')
    if function not in ('max', 'min', 'avg'):
        function = 'avg'

    agg_result = _aggregate_metrics_best_effort(
        org_id=org_id,
        measurements=normalized_measurement_ids,
        start_time=start_time,
        end_time=end_time,
        metric=metric,
        function=function,
        per_measurement=per_measurement,
    )

    if not agg_result.get('metrics') and agg_result.get('errors'):
        return _error(
            'UpstreamError',
            f'Failed to aggregate `{metric}` for all provided measurement_ids.',
            failed_measurement_ids=agg_result.get('failed_measurement_ids', []),
            cause=agg_result['errors'][0],
        )

    result = {
        'metrics': agg_result.get('metrics', []),
    }
    if agg_result.get('partial'):
        result['_partial'] = ['aggregation_partial']
        result['failed_measurement_ids'] = agg_result.get('failed_measurement_ids', [])
        if agg_result.get('fallback_per_measurement'):
            result['degraded_to_per_measurement'] = True

    return json.dumps(result)


def _is_missing_value(value: Any) -> bool:
    return value is None or (isinstance(value, str) and value.strip() == '') or (isinstance(value, list) and len(value) == 0)


def _validate_resource_type(resource_type: str) -> tuple[Optional[str], Optional[str]]:
    normalized_resource_type = (resource_type or '').strip().lower()
    # STRICTNESS: Resource type is restricted to concrete AA resource families.
    if normalized_resource_type not in ('measurement', 'monitor', 'test'):
        return None, _error('ValidationError', 'The resource_type field must be "measurement", "monitor", or "test".')
    return normalized_resource_type, None


def _require_id_or_name(id_value: str, name_value: str, message: str) -> tuple[Optional[str], Optional[str]]:
    # STRICTNESS: Mutating operations must identify exactly one target by id or name.
    if _is_missing_value(id_value) and _is_missing_value(name_value):
        return None, _error('ValidationError', message)
    identifier = id_value if not _is_missing_value(id_value) else name_value
    return identifier, None


def _parse_parameters_json(parameters: Any, required_object_message: str) -> tuple[Optional[dict], Optional[str]]:
    if parameters is None:
        return None, None

    # STRICTNESS: parameters must be valid JSON object input.
    try:
        params_dict = json.loads(parameters) if isinstance(parameters, str) else parameters
    except json.JSONDecodeError as e:
        return None, _error('ValidationError', f'Invalid JSON in parameters: {str(e)}')

    # STRICTNESS: only JSON objects are accepted for parameters payload.
    if params_dict is None:
        params_dict = {}
    if not isinstance(params_dict, dict):
        return None, _error('ValidationError', required_object_message)

    return params_dict, None


def _validate_parameter_action(parameter_action: str, resource_type: str) -> tuple[str, Optional[str]]:
    normalized_action = (parameter_action or 'replace').strip().lower() if not _is_missing_value(parameter_action) else 'replace'
    # STRICTNESS: monitor parameter action is constrained to deterministic merge semantics.
    if resource_type == 'monitor' and normalized_action not in ('replace', 'append', 'remove'):
        return normalized_action, _error('ValidationError', 'parameter_action must be "replace", "append", or "remove".')
    # A measurement targets a single endpoint with no array-mapped task targets, so append/remove has no meaning.
    if resource_type == 'measurement' and normalized_action != 'replace':
        return normalized_action, _error(
            'ValidationError',
            'parameter_action "append"/"remove" is not supported for measurements; only "replace" is allowed. '
            'A measurement targets a single endpoint - pass the full parameter value with parameter_action="replace".',
        )
    return normalized_action, None

def _build_client_config(
    test_agent_id: str,
    on_device: bool = False,
    bind_iface: str = None,
    bind_address: str = None,
    bind_family: str = None,
) -> dict:
    """Build the test-agent client config block shared by measurements, monitors and tests."""
    
    config = {'id': test_agent_id}
    # Only send on_device when true; plugins that don't support it reject the key outright.
    if on_device:
        config['on_device'] = on_device
    if bind_iface:
        config['bind_iface'] = bind_iface
    if bind_address:
        config['bind_address'] = bind_address
    if bind_family:
        config['bind_family'] = bind_family

    return config


def _expand_task_target_entries(task_param_name: str, mapped_items: list[str], mapped_parameters: dict) -> list[dict]:
    """Expand mapped parameters into one or more task target entries."""

    list_lengths = {
        len(value)
        for value in mapped_parameters.values()
        if isinstance(value, list) and len(value) > 1
    }
    if len(list_lengths) > 1:
        raise ValueError(
            f"Task target '{task_param_name}' received conflicting list lengths for {mapped_items}. "
            "Array-valued parameters in the same task target must either have the same number of values or a single value."
        )

    target_count = max(list_lengths) if list_lengths else 1
    task_entries = []

    for index in range(target_count):
        target_parameters = {}
        for item_name in mapped_items:
            if item_name not in mapped_parameters:
                continue

            value = mapped_parameters[item_name]
            if isinstance(value, list):
                target_value = value[0] if len(value) == 1 else value[index]
            else:
                target_value = value

            target_parameters[item_name] = target_value

        if not target_parameters:
            continue

        first_item = mapped_items[0]
        target_name = f"{first_item}={target_parameters[first_item]}" if first_item in target_parameters else task_param_name
        task_entries.append({'name': target_name, 'parameters': target_parameters})

    return task_entries

def _build_task_target_config(parameters: dict = None, task_config: dict = None) -> tuple[dict, dict]:
    """Separate task-target parameters from regular config parameters using plugin task_config mappings."""
    
    if not parameters:
        return {}, {}

    remaining_parameters = parameters.copy()
    task_targets = {}

    for mapping in (task_config or {}).get('parameter_mapping', []):
        task_param_name = mapping.get('task_parameter', {}).get('name')
        mapped_items = mapping.get('plugin_parameter', {}).get('items', [])
        if not task_param_name or not mapped_items:
            continue

        mapped_parameters = {}
        for item_name in mapped_items:
            if item_name in remaining_parameters and not _is_missing_value(remaining_parameters[item_name]):
                mapped_parameters[item_name] = remaining_parameters.pop(item_name)

        if not mapped_parameters:
            continue

        task_targets[task_param_name] = _expand_task_target_entries(
            task_param_name=task_param_name,
            mapped_items=mapped_items,
            mapped_parameters=mapped_parameters,
        )

    return remaining_parameters, task_targets

def _build_measurement_payload(
    plugin_name: str,
    test_agent_id: str,
    measurement_name: str = None,
    duration: str = "0s",
    metrics_interval: int = 5,
    on_device: bool = False,
    bind_iface: str = None,
    bind_address: str = None,
    bind_family: str = None,
    parameters: dict = None,
    requested_status: str = "STATUS_RUNNING"
) -> dict:
    """
    Build the standalone measurement POST payload.
    
    Args:
        plugin_name: The plugin name
        test_agent_id: The ID of the test agent to run the measurement
        measurement_name: Optional human-readable name for the measurement
        duration: Measurement duration, "0s" for continuous (default)
        metrics_interval: Interval in seconds between metric collection (default: 5)
        on_device: Whether the test_agent is running on the device itself (default: False)
        bind_iface: Optional interface name to bind to on test agent
        bind_address: Optional IP address to bind to on test agent
        bind_family: Optional address family to bind to on test agent
        parameters: Plugin-specific config parameters
        requested_status: Initial status, typically "STATUS_RUNNING"
    
    Returns:
        dict: The measurement payload for the API
    """
    payload = {
        "plugin": {"name": plugin_name},
        "duration": duration,
        "metrics_interval": metrics_interval,
        "test_agent": _build_client_config(test_agent_id, on_device, bind_iface, bind_address, bind_family),
        "requested_status": requested_status,
        "metadata": {"tags": {"created_by_askparagon": "true"}},
    }
    
    if measurement_name:
        payload["metadata"]["name"] = measurement_name
    
    if parameters:
        payload["parameters"] = parameters
    
    return payload

def _build_task_payload(
    plugin_name: str,
    client_config: dict,
    config_parameters: dict,
    task_targets: dict,
    evaluation_criteria: list = None,
    server_config: dict = None,
) -> dict:
    """
    Build a single task block used inside monitors and tests.
    
    Args:
        plugin_name: The plugin name for the task
        client_config: The test agent client config dict built by _build_client_config
        config_parameters: The remaining plugin config parameters after extracting task targets
        task_targets: The extracted task target parameters that need to be placed at the top level of task config
        evaluation_criteria: Optional list of evaluation criteria for the task
        server_config: Optional server-side test agent client config, for server_client_role plugins

    Returns:
        dict: The task block for the API
    """

    task = {
        'metadata': {'name': plugin_name},
        'plugin': {'name': plugin_name},
        'config': {'clients': [client_config]},
    }
    if server_config:
        task['config']['server'] = server_config
        task['topology'] = 'TOPOLOGY_SERVER_CLIENT'
    if config_parameters:
        task['config']['parameters'] = config_parameters
    for target_name, target_value in task_targets.items():
        task['config'][target_name] = target_value
    if evaluation_criteria:
        task['evaluation_criteria'] = evaluation_criteria

    return task

def _build_monitor_payload(
    plugin_name: str,
    test_agent_id: str,
    monitor_name: str = None,
    monitor_description: str = None,
    on_device: bool = False,
    bind_iface: str = None,
    bind_address: str = None,
    bind_family: str = None,
    parameters: dict = None,
    task_config: dict = None,
    evaluation_criteria: list = None,
    requested_status: str = "STATUS_RUNNING",
    server_config: dict = None,
) -> dict:
    """Build the monitor POST payload.

    Args:
        plugin_name: The plugin name for the monitor
        test_agent_id: The ID of the test agent to run the monitor
        monitor_name: Optional human-readable name for the monitor
        monitor_description: Optional description for the monitor
        on_device: Whether the test_agent is running on the device itself (default: False)
        bind_iface: Optional interface name to bind to on test agent
        bind_address: Optional IP address to bind to on test agent
        bind_family: Optional address family to bind to on test agent
        parameters: Plugin-specific config parameters
        task_config: Optional task-specific config parameters
        evaluation_criteria: Optional list of evaluation criteria for the task
        requested_status: Initial status, typically "STATUS_RUNNING"
        server_config: Optional server-side test agent client config, for server_client_role plugins

    Returns:
        dict: The monitor payload for the API
    """

    config_parameters, task_targets = _build_task_target_config(parameters, task_config)
    client_config = _build_client_config(test_agent_id, on_device, bind_iface, bind_address, bind_family)
    task = _build_task_payload(plugin_name, client_config, config_parameters, task_targets, evaluation_criteria, server_config)

    payload: dict = {'requested_status': requested_status, 'tasks': [task]}

    metadata = {'tags': {'created_by_askparagon': 'true'}}
    if monitor_name:
        metadata['name'] = monitor_name
    if monitor_description:
        metadata['description'] = monitor_description

    payload['metadata'] = metadata

    return payload

def _build_test_payload(
    plugin_name: str,
    test_agent_id: str,
    test_name: str = None,
    test_description: str = None,
    duration: str = "60s",
    on_device: bool = False,
    bind_iface: str = None,
    bind_address: str = None,
    bind_family: str = None,
    parameters: dict = None,
    task_config: dict = None,
    evaluation_criteria: list = None,
    server_config: dict = None,
) -> dict:
    """
    Build the test POST payload (with a single step).
    
    Args:
        plugin_name: The plugin name for the test task
        test_agent_id: The ID of the test agent to run the test
        test_name: Optional human-readable name for the test
        test_description: Optional description for the test
        duration: Duration for the test step (default: "60s")
        on_device: Whether the test_agent is running on the device itself (default: False)
        bind_iface: Optional interface name to bind to on test agent
        bind_address: Optional IP address to bind to on test agent
        bind_family: Optional address family to bind to on test agent
        parameters: Plugin-specific config parameters
        task_config: Optional task-specific config parameters
        evaluation_criteria: Optional list of evaluation criteria for the task
        server_config: Optional server-side test agent client config, for server_client_role plugins
    
    Returns:
        dict: The test payload for the API
    """
    config_parameters, task_targets = _build_task_target_config(parameters, task_config)
    client_config = _build_client_config(test_agent_id, on_device, bind_iface, bind_address, bind_family)
    task = _build_task_payload(plugin_name, client_config, config_parameters, task_targets, evaluation_criteria, server_config)

    payload: dict = {
        'test_steps': [{
            'metadata': {'name': 'Step 1'},
            'tasks': [task],
            'duration': duration,
        }],
        'max_wait_duration': '60s',
     }

    metadata = {'tags': {'created_by_askparagon': 'true'}}
    if test_name:
        metadata['name'] = test_name
    if test_description:
        metadata['description'] = test_description

    payload['metadata'] = metadata

    return payload


CREATE_RESOURCE_CONFIG = {
    'measurement': {
        'builder': _build_measurement_payload,
        'api_path_template': '/active-assurance/api/v2/orgs/{org_id}/measurements',
        'success_message': 'Measurement created successfully',
        'response_key': 'measurement_id',
        'details_url_template': '/measurements/measurements?id={resource_id}',
    },
    'monitor': {
        'builder': _build_monitor_payload,
        'api_path_template': '/active-assurance/api/v2/orgs/{org_id}/monitors',
        'success_message': 'Monitor created successfully',
        'response_key': 'monitor_id',
        'details_url_template': '/monitors/monitors?id={resource_id}',
    },
    'test': {
        'builder': _build_test_payload,
        'api_path_template': '/active-assurance/api/v2/orgs/{org_id}/tests',
        'success_message': 'Test created successfully',
        'response_key': 'test_id',
        'details_url_template': '/tests/tests?id={resource_id}',
    },
}


def _build_create_resource_artifacts(
    org_id: str,
    resource_type: str,
    plugin_name: str,
    test_agent_id: str,
    measurement_name: str,
    monitor_description: str,
    duration: str,
    metrics_interval: int,
    on_device: bool,
    bind_iface: str,
    bind_address: str,
    bind_family: str,
    params_dict: dict,
    hints: dict,
    server_config: dict = None,
) -> tuple[dict, str, str, str, str]:
    cfg = CREATE_RESOURCE_CONFIG[resource_type]
    common_kwargs = {
        'plugin_name': plugin_name,
        'test_agent_id': test_agent_id,
        'on_device': on_device,
        'bind_iface': bind_iface,
        'bind_address': bind_address,
        'bind_family': bind_family,
        'parameters': params_dict,
    }

    if resource_type == 'measurement':
        payload = cfg['builder'](
            measurement_name=measurement_name,
            duration=duration,
            metrics_interval=metrics_interval,
            **common_kwargs,
        )
    elif resource_type == 'monitor':
        payload = cfg['builder'](
            monitor_name=measurement_name,
            monitor_description=monitor_description,
            task_config=hints.get('task_config', {}),
            evaluation_criteria=hints.get('default_evaluation_criteria', []),
            server_config=server_config,
            **common_kwargs,
        )
    else:
        payload = cfg['builder'](
            test_name=measurement_name,
            test_description=monitor_description,
            duration=duration,
            task_config=hints.get('task_config', {}),
            evaluation_criteria=hints.get('default_evaluation_criteria', []),
            server_config=server_config,
            **common_kwargs,
        )

    return (
        payload,
        cfg['api_path_template'].format(org_id=org_id),
        cfg['success_message'],
        cfg['response_key'],
        f"{get_full_eop_host()}{cfg['details_url_template']}",
    )

def _active_assurance_get_single_plugin_required_params(org_id: str, plugin_name: str) -> dict:
    """
    Get a simplified plugin schema for a single plugin.

    Returns dict in this shape:
    {
        "config": [{"name": "...", "required": true, "default": ...}],
        "bind_rules": [{"name": "...", "required": true, "ipv4_supported": true, "ipv6_supported": false}],
        "task_config": {"parameter_mapping": [...], ...}
        "default_evaluation_criteria": [{"name": "...", "threshold_expression": {"raise_delay_duration": "30s", ...}, ...}, ...]
    }
    """
    if not plugin_name:
        return {'error': 'ValueError', 'message': 'A specific plugin_name must be provided.'}

    try:
        res = _get(f'/active-assurance/api/v2/orgs/{org_id}/plugins', params=None)
    except Exception:
        logger.error('Error in getting plugin schema')
        return {'error': 'APIError', 'message': f'Failed to retrieve config parameters for plugin [{plugin_name}].'}

    plugin_name_lower = plugin_name.lower()
    plugin_entry = None

    for plugin in res.get('plugins', []):
        metadata = plugin.get('metadata', {})
        plugin_id_name = metadata.get('name', '').lower()
        plugin_display_name = metadata.get('display_name', '').lower()

        if plugin_id_name == plugin_name_lower or plugin_display_name == plugin_name_lower:
            plugin_entry = plugin
            break

    if not plugin_entry:
        return {'error': 'NotFound', 'message': f'Plugin [{plugin_name}]not found.'}

    schema = plugin_entry.get('schema', {})

    config_items = []
    for item in schema.get('config', []):
        config_entry = {
            'name': item.get('name'),
            'required': item.get('required', False),
        }
        
        desc = item.get('description', "")
        if desc:
            config_entry['description'] = desc
        
        if 'default' in item:
            config_entry['default'] = item['default']
        config_items.append(config_entry)

    bind_rules_items = []
    for rule_name, rule_value in schema.get('bind_rules', {}).items():
        supported = rule_value.get('supported')
        ipv4_supported = rule_value.get('ipv4_supported')
        ipv6_supported = rule_value.get('ipv6_supported')
        if supported is None:
            supported = any([ipv4_supported, ipv6_supported])

        if supported:
            bind_rule = {
                'name': rule_name,
                'required': rule_value.get('required', False),
            }
            
            if ipv4_supported is not None:
                bind_rule['ipv4_supported'] = ipv4_supported
            if ipv6_supported is not None:
                bind_rule['ipv6_supported'] = ipv6_supported
            
            bind_rules_items.append(bind_rule)

    # Extract default_evaluation_criteria from metrics
    evaluation_criteria = []
    seen_criteria_names = set()
    for metric in schema.get('metrics', []):
        for criteria in metric.get('default_evaluation_criteria', []):
            criteria_name = criteria.get('name')
            if criteria_name and criteria_name not in seen_criteria_names:
                seen_criteria_names.add(criteria_name)
                ec = dict(criteria)
                # Transform duration fields from int seconds to "{n}s" string format
                threshold = ec.get('threshold_expression', {})
                if isinstance(threshold.get('raise_delay_duration'), (int, float)):
                    threshold['raise_delay_duration'] = f"{int(threshold['raise_delay_duration'])}s"
                if isinstance(threshold.get('clear_delay_duration'), (int, float)):
                    threshold['clear_delay_duration'] = f"{int(threshold['clear_delay_duration'])}s"
                evaluation_criteria.append(ec)

    return {
        'config': config_items,
        'bind_rules': bind_rules_items,
        'task_config': schema.get('task_config', {}),
        'default_evaluation_criteria': evaluation_criteria,
        'plugin_name': plugin_entry.get('metadata', {}).get('name'),
        # True for plugins (udp/tcp/voip_client_server, rfc6349) that require a paired server/client topology.
        'server_client_role': schema.get('server_client_role', False),
    }

def _infer_bind_family(bind_rule: Dict[str, Any]) -> Optional[str]:
    ipv4_supported = bind_rule.get('ipv4_supported')
    ipv6_supported = bind_rule.get('ipv6_supported')

    if ipv4_supported and not ipv6_supported:
        return 'ADDRESS_FAMILY_INET'
    if ipv6_supported and not ipv4_supported:
        return 'ADDRESS_FAMILY_INET6'
    if ipv4_supported and ipv6_supported:
        return 'ADDRESS_FAMILY_INET'

    return None

def _resolve_test_agent(org_id: str, identifier: str) -> dict:
    """
    Resolve a test agent by ID or name.
    Returns a dict with basic agent info (id, name, online, device, types)
    or an error dict.
    """
    test_agent_api_path = f'/active-assurance/api/v2/orgs/{org_id}/test_agents'
    
    for filter_expr in (f'id="{_escape_filter_value(identifier)}"', f'metadata.name="{_escape_filter_value(identifier)}"'):
        try:
            agents = _get(test_agent_api_path, params={'filter': filter_expr}).get('test_agents', [])
            if agents:
                break
        except Exception as e:
            logger.error(f'Error resolving test agent with filter [{filter_expr}]: {e}')
            agents = []

    if not agents:
        return {
            'error': 'NotFound',
            'message': f"No test agent found matching '{identifier}'. "
                       f"Use active_assurance_list_test_agents to find valid agents."
        }

    if len(agents) > 1:
        logger.error(f'Multiple test agents found matching "{identifier}". Please specify which one to use.')
        return {
            'error': 'ValidationError',
            'message': f"Multiple test agents found matching '{identifier}'. Please specify which one to use.",
            'matching_agents': [
                {'id': a['id'], 'name': a['metadata']['name'], 'online': a.get('online')}
                for a in agents
            ],
        }

    raw = agents[0]
    logger.info(
        '_resolve_test_agent resolved id=%s name=%s online=%s has_device=%s types=%s',
        raw['id'], raw['metadata']['name'], raw.get('online', False),
        bool(raw.get('device')), raw.get('types', []),
    )
    return {
        'id': raw['id'],
        'name': raw['metadata']['name'],
        'online': raw.get('online', False),
        'device': raw.get('device'),
        'types': raw.get('types', []),
    }


@aa_tool_safe
@validate_org_id
def active_assurance_create_resource(
    org_id: str,
    test_agent_id_filter: str,
    plugin_name: str,
    measurement_name: str = None,
    resource_type: str = "measurement",
    monitor_description: str = None,
    duration: str = "300s",
    metrics_interval: int = 5,
    bind_iface: str = None,
    bind_address: str = None,
    bind_family: str = None,
    parameters: str = None,
    server_test_agent_id_filter: str = None,
    server_bind_iface: str = None,
) -> str:
    """
    Create a new Active Assurance test, monitor, or measurement. To start/stop an existing
    monitor or re-execute/cancel an existing test, use `active_assurance_control_resource` instead.

    Args:
        org_id (str): The ID of the organization.
        test_agent_id_filter (str): The test agent identifier - can be an ID, name, or other identifier. The system will resolve it to a unique test agent. For server-client plugins, this is the client-side test agent.
        plugin_name (str): The plugin name.
        measurement_name (str): Optional human-readable name for this resource.
        resource_type (str): The resource type to create: "measurement", "monitor", or "test". Server-client plugins only support "test" or "monitor" - the platform automatically creates the paired client/server measurements.
        monitor_description (str): Optional description for monitor or test creation.
        duration (str): How long to run, as a non-negative integer number of seconds. Default "300s" for
                       measurements, monitors, and test step duration. Use "0s" for continuous. Format: "300s" with 's' suffix.
        metrics_interval (int): Platform-level metric reporting cadence in seconds. Default is 5. Used for measurements only.
        bind_iface (str): Optional interface name on test agent to bind to.
        bind_address (str): Optional IP address on test agent to bind to.
        bind_family (str): Optional address family to bind to on test agent (e.g., "ADDRESS_FAMILY_INET" for IPv4, "ADDRESS_FAMILY_INET6" for IPv6).
        parameters (str): JSON string with ALL user-specified plugin config values. MUST be included here as key-value pairs. Include every parameter the user mentions. For monitors and tests, target arrays are derived automatically from plugin task_config. For plugins that support multiple targets, pass array values using the plugin parameter name, for example {"host": ["50.60.70.80", "20.0.0.2"]}.
        server_test_agent_id_filter (str): Required only for server-client plugins. The server-side test agent identifier (ID or name).
        server_bind_iface (str): Optional interface name on the server-side test agent to bind to. Defaults to `bind_iface` if omitted.
    
    Returns:
        str: The created resource details (IMPORTANT: id, name, parameters) in JSON format, or error information.
    """

    # STRICTNESS: default resource type is measurement when omitted.
    if _is_missing_value(resource_type):
        resource_type = 'measurement'

    # --- Input validation ---
    resource_type, resource_type_error = _validate_resource_type(resource_type)
    if resource_type_error:
        return resource_type_error

    # Resolve test_agent_id_filter to a unique test agent
    # STRICTNESS: create flow requires target test agent identifier.
    if _is_missing_value(test_agent_id_filter):
        return _error('ValidationError', 'A test agent identifier (ID or name) must be provided.')

    # --- Resolve test agent ---
    resolved_ta = _resolve_test_agent(org_id=org_id, identifier=test_agent_id_filter)
    if resolved_ta.get('error'):
        return _error_from_dict(resolved_ta, default_kind='ValidationError', default_message='Test agent resolution failed')

    test_agent_id = resolved_ta['id']
    test_agent_name = resolved_ta['name']
    
    # --- Normalize & validate duration ---
    if _is_missing_value(duration):
        duration = "300s"
    else:
        duration = str(duration).strip()
        # Accept a bare integer (seconds) or an integer with a trailing 's'; reject float/negative.
        bare_duration = duration[:-1] if duration.endswith('s') else duration
        if not bare_duration.isdigit():
            return _error(
                'ValidationError',
                f'Invalid duration "{duration}". Use a non-negative integer number of seconds, '
                'optionally with a trailing "s" (e.g. "300" or "300s").',
            )
        duration = f"{bare_duration}s"

    # --- Parse parameters ---
    params_dict = {}
    if parameters:
        parsed_params, parse_error = _parse_parameters_json(
            parameters,
            required_object_message='The parameters field must be a JSON object.',
        )
        if parse_error:
            return parse_error
        params_dict = parsed_params

    # Tolerate callers who put bind rules inside `parameters` instead of the dedicated arguments,
    # so that doesn't surface as a false 'missing parameter'.
    if _is_missing_value(bind_iface) and not _is_missing_value(params_dict.get('bind_iface')):
        bind_iface = params_dict.pop('bind_iface')
    if _is_missing_value(bind_address) and not _is_missing_value(params_dict.get('bind_address')):
        bind_address = params_dict.pop('bind_address')
    if _is_missing_value(bind_family) and not _is_missing_value(params_dict.get('bind_family')):
        bind_family = params_dict.pop('bind_family')

    # --- Fetch plugin schema ---
    hints = _active_assurance_get_single_plugin_required_params(org_id=org_id, plugin_name=plugin_name)
    if hints.get('error'):
        return _error_from_dict(hints, default_kind='ValidationError', default_message='Plugin schema resolution failed')

    if hints.get('plugin_name'):
        plugin_name = hints['plugin_name']

    # --- Server-client plugins (udp/tcp/voip_client_server, rfc6349) need a paired server test agent
    # and cannot be created as standalone measurements; only test/monitor produce valid measurement pairs. ---
    server_test_agent = None
    if hints.get('server_client_role'):
        if resource_type == 'measurement':
            return _error(
                'ValidationError',
                f"Plugin '{plugin_name}' only supports server-client Tests/Monitors, not standalone measurements. "
                f"Create it with resource_type='test' or 'monitor' instead - the platform automatically creates "
                f"the paired client/server measurements. Use 'server_test_agent_id_filter' for the server-side agent.",
            )
        if _is_missing_value(server_test_agent_id_filter):
            return _error(
                'ValidationError',
                f"Plugin '{plugin_name}' requires a second test agent to act as the server. "
                f"Provide 'server_test_agent_id_filter' (ID or name); 'test_agent_id_filter' is used as the client.",
                missing_parameters=[{
                    'name': 'server_test_agent_id_filter',
                    'description': 'The server-side test agent identifier (ID or name) for this server-client plugin.',
                }],
            )
        server_test_agent = _resolve_test_agent(org_id=org_id, identifier=server_test_agent_id_filter)
        if server_test_agent.get('error'):
            return _error_from_dict(server_test_agent, default_kind='ValidationError', default_message='Server test agent resolution failed')

    # --- Apply defaults ---
    auto_filled = {}
    skipped = []
    for item in hints.get('config', []):
        param_name = item.get('name')
        if param_name and 'default' in item and _is_missing_value(params_dict.get(param_name)):
            # if user has not provided a value for a parameter, auto-fill it with the plugin's default value (if available).
            params_dict[param_name] = item['default']
            auto_filled[param_name] = item['default']
        elif param_name and not item.get('required', False) and _is_missing_value(params_dict.get(param_name)):
            # if user has not provided a value for an optional (not explicitly required) parameter, we can skip adding it to params_dict.
            skipped.append(param_name)

    # --- Validate user-provided values against plugin min/max constraints ---
    invalid_params = []
    for item in hints.get('config', []):
        param_name = item.get('name')
        value = params_dict.get(param_name)
        if value is None or param_name in auto_filled:
            continue
        if isinstance(value, (int, float)):
            if 'minimum' in item and value < item['minimum']:
                invalid_params.append(
                    f"{param_name}={value} is below minimum {item['minimum']}"
                )
            if 'maximum' in item and value > item['maximum']:
                invalid_params.append(
                    f"{param_name}={value} is above maximum {item['maximum']}"
                )

    if invalid_params:
        return _error('ValidationError', f'Parameter constraint violations: {invalid_params}')

    missing_config = []
    for item in hints.get('config', []):
        param_name = item.get('name')
        if item.get('required') and param_name and _is_missing_value(params_dict.get(param_name)):
            entry = {'name': param_name}
            desc = item.get('description')
            if desc:
                entry['description'] = desc
            missing_config.append(entry)

    # Derive on_device from schema: True if the plugin's bind_rules list it as supported
    on_device = False
    for bind_rule in hints.get('bind_rules', []):
        if bind_rule.get('name') == 'on_device':
            on_device = True
            break

    # Validate TA device is present when on_device is required
    if on_device:
        device_info = resolved_ta.get('device')
        if not device_info or not device_info.get('id'):
            return _error(
                'ValidationError',
                f"Plugin '{plugin_name}' requires on_device=True, but test agent "
                f"'{test_agent_name}' ({test_agent_id}) has no associated device. "
                f"Please choose a test agent with a device.",
            )

    bind_values = {
        'bind_iface': bind_iface,
        'bind_address': bind_address,
        'bind_family': bind_family,
    }

    for bind_rule in hints.get('bind_rules', []):
        if bind_rule.get('name') == 'bind_family' and _is_missing_value(bind_values['bind_family']):
            inferred_bind_family = _infer_bind_family(bind_rule)
            if inferred_bind_family:
                bind_family = inferred_bind_family
                bind_values['bind_family'] = inferred_bind_family

    missing_bind = []
    for bind_rule in hints.get('bind_rules', []):
        bind_name = bind_rule.get('name')
        if not bind_rule.get('required') or not bind_name:
            continue
        # on_device is derived from schema
        if bind_name == 'on_device':
            continue

        bind_value = bind_values.get(bind_name)
        if _is_missing_value(bind_value):
            missing_bind.append(bind_name)

    # --- Check for missing required params ---
    if missing_config or missing_bind:
        missing_params_detail = []
        for param in missing_config:
            missing_params_detail.append(param)
        for bind_name in missing_bind:
            missing_params_detail.append({
                'name': bind_name,
                'description': f"Bind rule for test agent. Pass this via the '{bind_name}' tool argument (not inside `parameters`).",
            })

        missing_names = [p['name'] for p in missing_params_detail]
        return _error(
            'ValidationError',
            f'Missing required parameters for {plugin_name}: {missing_names}. '
            f'Please provide values for these parameters.',
            missing_parameters=missing_params_detail,
        )

    # The platform requires metadata.name on create; a nameless payload is rejected outright.
    if _is_missing_value(measurement_name):
        measurement_name = _default_resource_name(plugin_name, resource_type, test_agent_name, params_dict, hints)

    # Build the paired server-side client_config block for server_client_role plugins.
    server_config = None
    if server_test_agent is not None:
        resolved_server_bind_iface = server_bind_iface if not _is_missing_value(server_bind_iface) else bind_iface
        server_config = _build_client_config(
            server_test_agent['id'], on_device, resolved_server_bind_iface, bind_address, bind_family
        )

    try:
        payload, api_path, success_message, response_key, details_url_template = _build_create_resource_artifacts(
            org_id=org_id,
            resource_type=resource_type,
            plugin_name=plugin_name,
            test_agent_id=test_agent_id,
            measurement_name=measurement_name,
            monitor_description=monitor_description,
            duration=duration,
            metrics_interval=metrics_interval,
            on_device=on_device,
            bind_iface=bind_iface,
            bind_address=bind_address,
            bind_family=bind_family,
            params_dict=params_dict,
            hints=hints,
            server_config=server_config,
        )
    except ValueError as e:
        return _error('ValidationError', str(e))
    
    try:
        logger.info('Creating %s with payload: %s', resource_type, payload)
        result = _post(api_path, body=payload)
        
        # Check if the response indicates an error
        if isinstance(result, dict) and result.get('error'):
            return _error(
                'APIError',
                f"{resource_type.title()} creation failed: {result.get('message', result.get('error'))}",
            )

        resource_id = result.get('id')
        if not resource_id:
            return _error('APIError', f"{resource_type.title()} creation returned unexpected response: {result}")

        # For tests, auto-create a Test Execution to run it
        execution_id = None
        if resource_type == 'test':
            try:
                exec_path = f'/active-assurance/api/v2/orgs/{org_id}/tests/{resource_id}/executions'
                exec_result = _post(exec_path, body={})
                execution_id = exec_result.get('id')
                if execution_id:
                    success_message = 'Test created and execution started successfully'
                else:
                    success_message = 'Test created but execution could not be started'
            except Exception as exec_e:
                logger.error('Failed to create test execution for test %s: %s', resource_id, str(exec_e))
                success_message = f'Test created but execution failed: {str(exec_e)}'

        response = {
            'success': True,
            'message': success_message,
            response_key: resource_id,
            'resource_type': resource_type,
            'test_agent_id': test_agent_id,
            'test_agent_name': test_agent_name,
            'parameters_used': params_dict,
            'details_url': details_url_template.format(resource_id=resource_id)
        }
        if server_test_agent is not None:
            response['server_test_agent_id'] = server_test_agent['id']
            response['server_test_agent_name'] = server_test_agent['name']
        if measurement_name:
            response[f'{resource_type}_name'] = measurement_name

        if resource_type == 'test':
            if execution_id:
                response['execution_id'] = execution_id
                response['execution_url'] = f'{get_full_eop_host()}/tests/tests?execution_id={execution_id}&id={resource_id}'

        if auto_filled:
            response['auto_filled_defaults'] = auto_filled
        if skipped:
            response['skipped_optional_params'] = skipped
            
        return json.dumps(response)
        
    except PaaUpstreamError:
        # Let @aa_tool_safe surface the structured UpstreamError (status + real response body)
        # instead of collapsing it into a generic "non-success status code" message below.
        raise
    except Exception as e:
        logger.error('Failed to create %s: %s', resource_type, str(e))
        return _error('APIError', f"Failed to create {resource_type}: {str(e)}")

def _build_resource_lookup_result(resource_type: str, resource_id: str, resource_name: str) -> dict:
    return {
        'id': resource_id,
        'name': resource_name,
        'resource_type': resource_type,
    }


def _resolve_active_assurance_resource(org_id: str, resource_type: str, identifier: str) -> dict:
    cfg = _get_resource_config(resource_type)
    if not cfg or 'resolve_api_path' not in cfg or 'resolve_object_key' not in cfg or 'resolve_filters' not in cfg:
        return {
            'error': 'ValidationError',
            'message': 'The resource_type field must be "measurement", "monitor", or "test".',
        }

    api_path = cfg['resolve_api_path'].format(org_id=org_id)
    object_key = cfg['resolve_object_key']
    filters = tuple(expr.format(identifier=_escape_filter_value(identifier)) for expr in cfg['resolve_filters'])

    matches_by_id = {}
    for filter_expr in filters:
        try:
            response = _get(api_path, params={'filter': filter_expr, 'limit': MAX_PAA_RESOURCES_COUNT})
            resources = response.get(object_key, [])
            if not resources:
                continue

            for item in resources:
                if resource_type == 'test':
                    test_info = item.get('test', {})
                    resource_id = test_info.get('id')
                    resource_name = test_info.get('metadata', {}).get('name') if resource_id else None
                else:
                    resource_id = item.get('id')
                    resource_name = item.get('metadata', {}).get('name') if resource_id else None

                if not resource_id:
                    continue

                matches_by_id[resource_id] = _build_resource_lookup_result(
                    resource_type=resource_type,
                    resource_id=resource_id,
                    resource_name=resource_name or resource_id,
                )

            if matches_by_id:
                break
        except Exception as e:
            logger.error(f'Error resolving {resource_type} with filter [{filter_expr}]: {e}')

    matches = list(matches_by_id.values())
    if not matches:
        return {
            'error': 'NotFound',
            'message': f"No {resource_type} found matching '{identifier}'.",
        }

    if len(matches) > 1:
        return {
            'error': 'ValidationError',
            'message': f"Multiple {resource_type}s found matching '{identifier}'. Please specify the ID.",
            'matching_resources': matches,
        }

    return matches[0]


@aa_tool_safe
@validate_org_id
def active_assurance_delete_resource(
    org_id: str,
    resource_type: str,
    id: str = None,
    name: str = None,
) -> str:
    """
    Delete an Active Assurance measurement, monitor, or test by ID or name.
    Use an exact id or exact name; if unsure, resolve it first with `active_assurance_resolve_resource` rather than guessing.

    Args:
        org_id (str): The ID of the organization.
        resource_type (str): The resource type to delete: "measurement", "monitor", or "test".
        id (str): The exact resource ID to delete. Preferred when available.
        name (str): The exact resource name to resolve and delete when ID is not provided.

    Returns:
        str: The delete result in JSON format.
    """
    
    normalized_resource_type, resource_type_error = _validate_resource_type(resource_type)
    if resource_type_error:
        return resource_type_error

    identifier, missing_identifier_error = _require_id_or_name(
        id,
        name,
        message='Either `id` or `name` must be provided.',
    )
    if missing_identifier_error:
        return missing_identifier_error

    resolved_resource = _resolve_active_assurance_resource(
        org_id=org_id,
        resource_type=normalized_resource_type,
        identifier=identifier,
    )
    if resolved_resource.get('error'):
        return _error_from_dict(
            resolved_resource,
            default_kind='ValidationError',
            default_message='Resource resolution failed',
        )

    resource_id = resolved_resource['id']
    resource_name = resolved_resource.get('name')
    api_path = f'/active-assurance/api/v2/orgs/{org_id}/{RESOURCE_PATHS[normalized_resource_type]}/{resource_id}'

    try:
        logger.info('Deleting %s with id=%s', normalized_resource_type, resource_id)
        result = _delete(api_path)

        if isinstance(result, dict) and result.get('error'):
            return _error(
                'APIError',
                f"{normalized_resource_type.title()} deletion failed: {result.get('message', result.get('error'))}",
            )

        return json.dumps({
            'success': True,
            'message': f'{normalized_resource_type.title()} deleted successfully',
            'resource_type': normalized_resource_type,
            'deleted_resource_id': resource_id,
            'deleted_resource_name': resource_name,
        })
    except PaaUpstreamError:
        # Let @aa_tool_safe surface the structured UpstreamError (status + real response body)
        # instead of collapsing it into a generic message below.
        raise
    except Exception as e:
        logger.error('Failed to delete %s %s: %s', normalized_resource_type, resource_id, str(e))
        return _error('APIError', f"Failed to delete {normalized_resource_type}: {str(e)}")




def _get_valid_param_names(hints: dict) -> set:
    """Return the set of valid plugin parameter names from a plugin schema hints dict.

    Includes names from ``hints['config']`` and any task-target
    ``plugin_parameter.items`` from ``hints['task_config']``.
    """
    valid = {item['name'] for item in hints.get('config', []) if item.get('name')}
    for mapping in hints.get('task_config', {}).get('parameter_mapping', []):
        for item_name in mapping.get('plugin_parameter', {}).get('items', []):
            valid.add(item_name)
    return valid


def _default_resource_name(plugin_name: str, resource_type: str, test_agent_name: str, params_dict: dict, hints: dict) -> str:
    """Synthesize a readable name when the caller didn't supply one for create.

    Different plugins expose different target params (host/url/server/reflector/...), so the
    target hint is derived from the plugin's own task_config.parameter_mapping rather than a
    hardcoded param name. Plugins without a mapped target (e.g. client/server pairs) just omit it.
    """
    target = ''
    for mapping in hints.get('task_config', {}).get('parameter_mapping', []):
        for item_name in mapping.get('plugin_parameter', {}).get('items', []):
            value = params_dict.get(item_name)
            if isinstance(value, list) and value:
                value = value[0]
            if not _is_missing_value(value):
                target = f' to {value}'
                break
        if target:
            break
    return f'{plugin_name} {resource_type} from {test_agent_name}{target}'

def _get_resource_by_id(org_id: str, resource_type: str, resource_id: str) -> dict:
    """Fetch a single resource by its ID. Returns the raw API object or an error dict."""
    api_path = f'/active-assurance/api/v2/orgs/{org_id}/{RESOURCE_PATHS[resource_type]}/{resource_id}'
    try:
        return _get(api_path, params=None)
    except Exception as e:
        logger.error('Failed to fetch %s %s: %s', resource_type, resource_id, str(e))
        return {
            'error': 'APIError',
            'message': f"Failed to fetch {resource_type} {resource_id}: {str(e)}"
        }


def _get_array_mapped_param_names(task_config: dict) -> set:
    """Return the set of plugin parameter names that are array-mapped via task_config.parameter_mapping."""
    names = set()
    for mapping in (task_config or {}).get('parameter_mapping', []):
        for item_name in mapping.get('plugin_parameter', {}).get('items', []):
            names.add(item_name)
    return names


_VALID_PARAM_KEY_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')


def _validate_param_key_format(params_dict: dict) -> Optional[str]:
    """Reject param keys that aren't plain identifiers before they enter the update_mask CSV."""
    invalid = [k for k in (params_dict or {}) if not _VALID_PARAM_KEY_RE.match(str(k))]
    if invalid:
        return _error(
            'ValidationError',
            f'Invalid parameter key(s) for update: {invalid}. Parameter names must be valid identifiers '
            '(letters, digits, underscore; no commas or dots).',
        )
    return None


def _build_measurement_update_payload(
    new_name: str = None,
    new_description: str = None,
    params_dict: dict = None,
) -> tuple[dict, list[str]]:
    """Build PATCH body and update_mask fields for a measurement update.

    Uses granular ``parameters.*`` update masks so only the specified
    parameters are changed; unmentioned parameters keep their current
    value on the server side.
    """
    body = {}
    update_mask_fields = []

    metadata = {}
    if not _is_missing_value(new_name):
        metadata['name'] = new_name
        update_mask_fields.append('metadata.name')
    if not _is_missing_value(new_description):
        metadata['description'] = new_description
        update_mask_fields.append('metadata.description')
    if metadata:
        body['metadata'] = metadata

    if params_dict:
        body['parameters'] = params_dict
        for key in params_dict:
            update_mask_fields.append(f'parameters.{key}')

    return body, update_mask_fields


def _build_monitor_update_payload(
    current_monitor: dict,
    new_name: str = None,
    new_description: str = None,
    params_dict: dict = None,
    task_config: dict = None,
    parameter_action: str = 'replace',
) -> tuple[dict, list[str]]:
    """Build PATCH body and update_mask fields for a monitor update.

    *parameter_action*: ``"replace"`` (default), ``"append"``, or
    ``"remove"`` — controls array-mapped parameter merging.
    """
    body = {}
    update_mask_fields = []

    metadata = {}
    if not _is_missing_value(new_name):
        metadata['name'] = new_name
        update_mask_fields.append('metadata.name')
    if not _is_missing_value(new_description):
        metadata['description'] = new_description
        update_mask_fields.append('metadata.description')
    if metadata:
        body['metadata'] = metadata

    if params_dict:
        array_mapped_names = _get_array_mapped_param_names(task_config)
        existing_tasks = current_monitor.get('tasks', [])
        updated_tasks = []
        for task in existing_tasks:
            task_copy = json.loads(json.dumps(task))  # deep copy

            existing_params = task_copy.get('config', {}).get('parameters', {})

            # Extract task-target parameter values from the existing task
            # config so they participate in the merge (e.g. hosts[].parameters.host).
            existing_target_keys = []
            for mapping in (task_config or {}).get('parameter_mapping', []):
                task_param_name = mapping.get('task_parameter', {}).get('name')
                mapped_items = mapping.get('plugin_parameter', {}).get('items', [])
                if not task_param_name or not mapped_items:
                    continue
                existing_target_keys.append(task_param_name)
                existing_target_entries = task_copy.get('config', {}).get(task_param_name, [])
                if not existing_target_entries:
                    continue
                # Collect values from the first entry (single-target) or as
                # lists (multi-target) so _expand_task_target_entries can
                # reconstruct them correctly.
                if len(existing_target_entries) == 1:
                    for item_name in mapped_items:
                        val = existing_target_entries[0].get('parameters', {}).get(item_name)
                        if val is not None and item_name not in existing_params:
                            existing_params[item_name] = val
                else:
                    for item_name in mapped_items:
                        vals = [e.get('parameters', {}).get(item_name)
                                for e in existing_target_entries
                                if e.get('parameters', {}).get(item_name) is not None]
                        if vals and item_name not in existing_params:
                            existing_params[item_name] = vals

            if parameter_action == 'append':
                merged_params = {**existing_params}
                for key, new_val in params_dict.items():
                    if key in array_mapped_names:
                        existing_val = existing_params.get(key)
                        existing_list = existing_val if isinstance(existing_val, list) else ([existing_val] if existing_val is not None else [])
                        new_list = new_val if isinstance(new_val, list) else [new_val]
                        combined = list(existing_list)
                        for v in new_list:
                            if v not in combined:
                                combined.append(v)
                        merged_params[key] = combined
                    else:
                        merged_params[key] = new_val
            elif parameter_action == 'remove':
                merged_params = {**existing_params}
                for key, rm_val in params_dict.items():
                    if key in array_mapped_names:
                        existing_val = existing_params.get(key)
                        existing_list = existing_val if isinstance(existing_val, list) else ([existing_val] if existing_val is not None else [])
                        rm_list = rm_val if isinstance(rm_val, list) else [rm_val]
                        remaining = [v for v in existing_list if v not in rm_list]
                        if not remaining:
                            raise ValueError(
                                f"Cannot remove all values for array parameter '{key}'. "
                                f"At least one value must remain. Current: {existing_list}, removing: {rm_list}"
                            )
                        merged_params[key] = remaining if len(remaining) > 1 else remaining[0]
                    else:
                        merged_params[key] = rm_val
            else:
                merged_params = {**existing_params, **params_dict}

            config_parameters, task_targets = _build_task_target_config(
                parameters=merged_params,
                task_config=task_config,
            )

            task_copy.setdefault('config', {})
            # Remove stale task-target keys before writing new ones
            for old_key in existing_target_keys:
                task_copy['config'].pop(old_key, None)
            if config_parameters:
                task_copy['config']['parameters'] = config_parameters
            for target_name, target_value in task_targets.items():
                task_copy['config'][target_name] = target_value

            updated_tasks.append(task_copy)

        body['tasks'] = updated_tasks
        update_mask_fields.append('tasks')

    return body, update_mask_fields


def _build_test_update_payload(
    new_name: str = None,
    new_description: str = None,
) -> tuple[dict, list[str]]:
    """Build PATCH body and update_mask fields for a test update."""
    body = {}
    update_mask_fields = []

    metadata = {}
    if not _is_missing_value(new_name):
        metadata['name'] = new_name
        update_mask_fields.append('metadata.name')
    if not _is_missing_value(new_description):
        metadata['description'] = new_description
        update_mask_fields.append('metadata.description')
    if metadata:
        body['metadata'] = metadata

    return body, update_mask_fields

UPDATE_RESOURCE_BUILDERS = {
    'measurement': _build_measurement_update_payload,
    'monitor': _build_monitor_update_payload,
    'test': _build_test_update_payload,
}


def _build_update_resource_artifacts(
    org_id: str,
    resource_type: str,
    resource_id: str,
    new_name: str,
    new_description: str,
    params_dict: dict,
    parameter_action: str,
) -> tuple[dict, list[str]]:
    if resource_type == 'measurement':
        if params_dict:
            key_format_error = _validate_param_key_format(params_dict)
            if key_format_error:
                raise ValueError(key_format_error)
            current_measurement = _get_resource_by_id(org_id, 'measurement', resource_id)
            if isinstance(current_measurement, dict) and current_measurement.get('error'):
                raise ValueError(_error_from_dict(
                    current_measurement,
                    default_kind='APIError',
                    default_message='Failed to fetch measurement for update',
                ))
            plugin_name = current_measurement.get('plugin', {}).get('name')
            if plugin_name:
                hints = _active_assurance_get_single_plugin_required_params(org_id=org_id, plugin_name=plugin_name)
                if hints.get('error'):
                    raise ValueError(_error_from_dict(
                        hints,
                        default_kind='ValidationError',
                        default_message='Plugin schema resolution failed',
                    ))
                valid_names = _get_valid_param_names(hints)
                invalid_names = [k for k in params_dict if k not in valid_names]
                if invalid_names:
                    raise ValueError(_error(
                        'ValidationError',
                        f'Invalid parameter name(s) for plugin {plugin_name}: {invalid_names}. '
                        f'Valid parameters: {sorted(valid_names)}',
                    ))

        return UPDATE_RESOURCE_BUILDERS['measurement'](
            new_name=new_name,
            new_description=new_description,
            params_dict=params_dict,
        )

    if resource_type == 'monitor':
        current_monitor = None
        task_config = None
        if params_dict:
            current_monitor = _get_resource_by_id(org_id, 'monitor', resource_id)
            if isinstance(current_monitor, dict) and current_monitor.get('error'):
                raise ValueError(_error_from_dict(
                    current_monitor,
                    default_kind='APIError',
                    default_message='Failed to fetch monitor for update',
                ))

            # Each task can use a different plugin/mapping; a single derived task_config can't be
            # safely applied to all of them, so parameter updates target single-task monitors only.
            existing_tasks = current_monitor.get('tasks') or []
            if len(existing_tasks) > 1:
                raise ValueError(_error(
                    'ValidationError',
                    'Parameter updates are not supported for multi-task monitors. '
                    'This monitor has multiple tasks; update its tasks individually in the UI.',
                ))

            first_task = (existing_tasks or [{}])[0]
            plugin_name = first_task.get('plugin', {}).get('name')
            if plugin_name:
                hints = _active_assurance_get_single_plugin_required_params(org_id=org_id, plugin_name=plugin_name)
                if hints.get('error'):
                    raise ValueError(_error_from_dict(
                        hints,
                        default_kind='ValidationError',
                        default_message='Plugin schema resolution failed',
                    ))
                task_config = hints.get('task_config', {})
                valid_names = _get_valid_param_names(hints)
                invalid_names = [k for k in params_dict if k not in valid_names]
                if invalid_names:
                    raise ValueError(_error(
                        'ValidationError',
                        f'Invalid parameter name(s) for plugin {plugin_name}: {invalid_names}. '
                        f'Valid parameters: {sorted(valid_names)}',
                    ))

        return UPDATE_RESOURCE_BUILDERS['monitor'](
            current_monitor=current_monitor or {},
            new_name=new_name,
            new_description=new_description,
            params_dict=params_dict,
            task_config=task_config,
            parameter_action=parameter_action,
        )

    return UPDATE_RESOURCE_BUILDERS['test'](
        new_name=new_name,
        new_description=new_description,
    )


@aa_tool_safe
@validate_org_id
def active_assurance_update_resource(
    org_id: str,
    resource_type: str,
    id: str = None,
    name: str = None,
    new_name: str = None,
    new_description: str = None,
    parameters: str = None,
    parameter_action: str = 'replace',
) -> str:
    """
    Update an existing Active Assurance measurement, monitor, or test.

    Identify the resource by its exact *id* or *name*.  Then supply one
    or more fields to change.  Only the fields you provide are updated;
    everything else is left untouched. If unsure of the exact id/name, resolve it first
    with `active_assurance_resolve_resource` rather than guessing. To start/stop a monitor
    or re-execute/cancel a test, use `active_assurance_control_resource` instead.

    Args:
        org_id (str): The ID of the organization.
        resource_type (str): The resource type to update: "measurement", "monitor", or "test".
        id (str): The exact resource ID. Preferred when available.
        name (str): The exact resource name to resolve when ID is not provided.
        new_name (str): New human-readable name for the resource (optional).
        new_description (str): New description for the resource (optional).
        parameters (str): JSON string with updated plugin config values.
            Applicable to measurements and monitors only (optional).
            Only the parameters you include are changed; others keep their current value.
        parameter_action (str): For monitors: "replace" (default), "append", or "remove"
            for array-mapped parameters (e.g. host). Scalar parameters always overwrite.

    Returns:
        str: The update result in JSON format including the fields that were changed,
             or error information.
    """
    
    # --- Input validation ---
    normalized_resource_type, resource_type_error = _validate_resource_type(resource_type)
    if resource_type_error:
        return resource_type_error

    identifier, missing_identifier_error = _require_id_or_name(
        id,
        name,
        message='Either `id` or `name` must be provided to identify the resource.',
    )
    if missing_identifier_error:
        return missing_identifier_error

    new_name = None if _is_missing_value(new_name) else new_name
    new_description = None if _is_missing_value(new_description) else new_description
    parameters = None if _is_missing_value(parameters) else parameters
    parameter_action, parameter_action_error = _validate_parameter_action(
        parameter_action=parameter_action,
        resource_type=normalized_resource_type,
    )
    if parameter_action_error:
        return parameter_action_error

    params_dict = None
    if parameters is not None:
        parsed_params, parse_error = _parse_parameters_json(
            parameters,
            required_object_message='The parameters field must be a JSON object.',
        )
        if parse_error:
            return parse_error
        params_dict = parsed_params

    if normalized_resource_type == 'test' and params_dict:
        return _error(
            'ValidationError',
            'REJECTED — no changes were applied. '
            'Tests do not support parameter updates. '
            'Remove the "parameters" argument and retry with only metadata fields (new_name, new_description).',
            changes_applied=False,
        )

    has_update = any([
        new_name is not None,
        new_description is not None,
        bool(params_dict),
    ])
    if not has_update:
        return _error('ValidationError', 'No update fields provided. Specify at least one of: new_name, new_description, parameters.')

    resolved = _resolve_active_assurance_resource(
        org_id=org_id,
        resource_type=normalized_resource_type,
        identifier=identifier,
    )
    if resolved.get('error'):
        return _error_from_dict(resolved, default_kind='ValidationError', default_message='Resource resolution failed')

    resource_id = resolved['id']
    resource_name = resolved.get('name')

    try:
        body, update_mask_fields = _build_update_resource_artifacts(
            org_id=org_id,
            resource_type=normalized_resource_type,
            resource_id=resource_id,
            new_name=new_name,
            new_description=new_description,
            params_dict=params_dict,
            parameter_action=parameter_action,
        )
    except ValueError as e:
        error_payload = str(e)
        if error_payload.startswith('{'):
            return error_payload
        return _error('ValidationError', error_payload)
    except Exception as e:
        return _error('ValidationError', f'Failed to build update payload: {str(e)}')

    if not update_mask_fields:
        return _error('ValidationError', 'No updatable fields resolved from the provided inputs.')

    api_path = f'/active-assurance/api/v2/orgs/{org_id}/{RESOURCE_PATHS[normalized_resource_type]}/{resource_id}'
    query_params = {'update_mask': ','.join(update_mask_fields)}

    try:
        logger.info('Updating %s %s with update_mask=%s, body=%s', normalized_resource_type, resource_id, update_mask_fields, body)
        result = _patch(api_path, body=body, params=query_params)

        if isinstance(result, dict) and result.get('error'):
            return _error(
                'APIError',
                f"{normalized_resource_type.title()} update failed: {result.get('message', result.get('error'))}",
            )

        path_name = RESOURCE_PATHS[normalized_resource_type]
        response = {
            'success': True,
            'message': f'{normalized_resource_type.title()} updated successfully',
            'resource_type': normalized_resource_type,
            'resource_id': resource_id,
            'resource_name': resource_name,
            'updated_fields': update_mask_fields,
            'details_url': f'{get_full_eop_host()}/{path_name}/{path_name}?id={resource_id}',
        }

        if new_name is not None:
            response['new_name'] = new_name
        if new_description is not None:
            response['new_description'] = new_description
        if params_dict:
            response['updated_parameters'] = params_dict

        return json.dumps(response)

    except PaaUpstreamError:
        # Let @aa_tool_safe surface the structured UpstreamError (status + real response body)
        # instead of collapsing it into a generic message below.
        raise
    except Exception as e:
        logger.error('Failed to update %s %s: %s', normalized_resource_type, resource_id, str(e))
        return _error('APIError', f"Failed to update {normalized_resource_type}: {str(e)}")


########## Control (start/stop/re-execute/cancel) ##########

MONITOR_STATUS_RUNNING = 'STATUS_RUNNING'
MONITOR_STATUS_STOPPED = 'STATUS_STOPPED'
# STARTING/STOPPING are transient states already converging to the requested target.
MONITOR_RUNNING_STATES = {'STATUS_RUNNING', 'STATUS_STARTING'}
MONITOR_STOPPED_STATES = {'STATUS_STOPPED', 'STATUS_STOPPING'}
TEST_EXECUTION_CANCELLABLE_STATES = {'STATUS_SCHEDULED', 'STATUS_WAITING', 'STATUS_RUNNING'}

# Canonical control actions per resource_type.
CONTROLLABLE_ACTIONS = {
    'monitor': ('start', 'stop'),
    'test': ('reexecute', 'cancel'),
}


def _validate_controllable_resource_type(resource_type: str) -> tuple[Optional[str], Optional[str]]:
    normalized_resource_type = (resource_type or '').strip().lower()
    # STRICTNESS: run-state control only applies to monitor/test; measurements have no
    # analogous start/stop/re-execute primitive.
    if normalized_resource_type not in ('monitor', 'test'):
        return None, _error(
            'ValidationError',
            'The resource_type field must be "monitor" or "test". Measurements do not support '
            'start/stop/re-execute; use active_assurance_update_resource or active_assurance_delete_resource instead.',
        )
    return normalized_resource_type, None


def _validate_control_action(resource_type: str, action: str) -> tuple[Optional[str], Optional[str]]:
    valid_actions = CONTROLLABLE_ACTIONS.get(resource_type, ())
    normalized_action = (action or '').strip().lower()
    if normalized_action not in valid_actions:
        return None, _error(
            'ValidationError',
            f"Invalid action `{action}` for resource_type `{resource_type}`. Use one of: {', '.join(valid_actions)}.",
            invalid_action=action,
            valid_actions=list(valid_actions),
        )
    return normalized_action, None


def _find_cancellable_test_executions(org_id: str, test_id: str) -> List[Dict[str, Any]]:
    """Return every execution of `test_id` still in a cancellable state (a test may have several in flight)."""
    params = {
        'filter': f'test.id="{_escape_filter_value(test_id)}"',
        'order_by': 'execution_start_time desc',
    }
    res = _get(f'/active-assurance/api/v2/orgs/{org_id}/tests/-/executions', params=params)
    executions = res.get('test_executions', [])
    return [execution for execution in executions if execution.get('status') in TEST_EXECUTION_CANCELLABLE_STATES]


def _control_monitor(org_id: str, monitor_id: str, monitor_name: str, action: str) -> str:
    current = _get_resource_by_id(org_id, 'monitor', monitor_id)
    if isinstance(current, dict) and current.get('error'):
        return _error_from_dict(current, default_kind='APIError', default_message='Failed to fetch monitor status')

    current_status = current.get('status')
    target_status = MONITOR_STATUS_RUNNING if action == 'start' else MONITOR_STATUS_STOPPED
    already_in_target = (
        current_status in MONITOR_RUNNING_STATES if action == 'start' else current_status in MONITOR_STOPPED_STATES
    )
    # urlencode the display URL so a backend name containing &/= can't break the query string.
    monitor_query = urllib.parse.urlencode({'id': monitor_id, 'mode': 'monitor_detail', 'name': monitor_name})
    details_url = f'{get_full_eop_host()}/monitors/monitors?{monitor_query}'

    if already_in_target:
        return json.dumps({
            'success': True,
            'message': f'Monitor is already {"running" if action == "start" else "stopped"} (status={current_status}); no change made.',
            'resource_type': 'monitor',
            'resource_id': monitor_id,
            'resource_name': monitor_name,
            'action': action,
            'status': current_status,
            'details_url': details_url,
        })

    api_path = f'/active-assurance/api/v2/orgs/{org_id}/monitors/{monitor_id}'
    try:
        logger.info('Setting monitor %s requested_status=%s', monitor_id, target_status)
        result = _patch(api_path, body={'requested_status': target_status}, params={'update_mask': 'requested_status'})

        if isinstance(result, dict) and result.get('error'):
            return _error('APIError', f"Monitor {action} failed: {result.get('message', result.get('error'))}")

        return json.dumps({
            'success': True,
            'message': f'Monitor {action} requested successfully.',
            'resource_type': 'monitor',
            'resource_id': monitor_id,
            'resource_name': monitor_name,
            'action': action,
            'requested_status': target_status,
            'previous_status': current_status,
            'details_url': details_url,
        })
    except PaaUpstreamError:
        # Let @aa_tool_safe surface the structured UpstreamError (status + real response body)
        # instead of collapsing it into a generic message below.
        raise
    except Exception as e:
        logger.error('Failed to %s monitor %s: %s', action, monitor_id, str(e))
        return _error('APIError', f"Failed to {action} monitor: {str(e)}")


def _control_test(org_id: str, test_id: str, test_name: str, action: str) -> str:
    details_url = f'{get_full_eop_host()}/tests/tests?id={test_id}'

    if action == 'reexecute':
        # Idempotency guard: don't spawn a second concurrent run if one is already in flight.
        try:
            in_progress = _find_cancellable_test_executions(org_id, test_id)
        except Exception as e:
            logger.error('Failed to look up existing executions for test %s: %s', test_id, str(e))
            return _error('APIError', f"Failed to look up existing executions for test: {str(e)}")

        if in_progress:
            latest_execution_id = in_progress[0].get('id')
            return json.dumps({
                'success': True,
                'message': 'A run is already in progress for this test; not starting another. '
                           'Cancel it first if you need a fresh run.',
                'resource_type': 'test',
                'resource_id': test_id,
                'resource_name': test_name,
                'action': action,
                'skipped_new_execution': True,
                'execution_id': latest_execution_id,
                'in_progress_execution_ids': [execution.get('id') for execution in in_progress if execution.get('id')],
                'execution_url': f'{get_full_eop_host()}/tests/tests?execution_id={latest_execution_id}&id={test_id}',
                'details_url': details_url,
            })

        try:
            logger.info('Re-executing test %s', test_id)
            result = _post(f'/active-assurance/api/v2/orgs/{org_id}/tests/{test_id}/executions', body={})

            if isinstance(result, dict) and result.get('error'):
                return _error('APIError', f"Test re-execution failed: {result.get('message', result.get('error'))}")

            execution_id = result.get('id')
            if not execution_id:
                return _error('APIError', f"Test re-execution returned unexpected response: {result}")

            return json.dumps({
                'success': True,
                'message': 'Test execution started successfully.',
                'resource_type': 'test',
                'resource_id': test_id,
                'resource_name': test_name,
                'action': action,
                'execution_id': execution_id,
                'execution_url': f'{get_full_eop_host()}/tests/tests?execution_id={execution_id}&id={test_id}',
                'details_url': details_url,
            })
        except PaaUpstreamError:
            # Let @aa_tool_safe surface the structured UpstreamError (status + real response body)
            # instead of collapsing it into a generic message below.
            raise
        except Exception as e:
            logger.error('Failed to re-execute test %s: %s', test_id, str(e))
            return _error('APIError', f"Failed to re-execute test: {str(e)}")

    # action == 'cancel': cancel every in-flight execution of this test (there may be more than one).
    try:
        cancellable = _find_cancellable_test_executions(org_id, test_id)
    except Exception as e:
        logger.error('Failed to list executions for test %s: %s', test_id, str(e))
        return _error('APIError', f"Failed to look up executions for test: {str(e)}")

    if not cancellable:
        return json.dumps({
            'success': True,
            'message': 'No scheduled, waiting, or running executions found for this test; nothing to cancel.',
            'resource_type': 'test',
            'resource_id': test_id,
            'resource_name': test_name,
            'action': action,
            'cancelled_execution_ids': [],
            'details_url': details_url,
        })

    cancelled_ids = []
    failed_ids = []
    for execution in cancellable:
        execution_id = execution.get('id')
        if not execution_id:
            continue
        try:
            cancel_result = _post(
                f'/active-assurance/api/v2/orgs/{org_id}/tests/{test_id}/executions/{execution_id}:cancel',
                body={},
            )
            if isinstance(cancel_result, dict) and cancel_result.get('error'):
                failed_ids.append(execution_id)
                continue
            cancelled_ids.append(execution_id)
        except Exception as e:
            # Best-effort: one failing cancel shouldn't block cancelling the other in-flight executions.
            logger.warning('Failed to cancel execution %s for test %s: %s', execution_id, test_id, str(e))
            failed_ids.append(execution_id)

    if not cancelled_ids:
        return _error('APIError', f'Failed to cancel execution(s): {failed_ids}')

    response = {
        'success': True,
        'message': f'Cancelled {len(cancelled_ids)} execution(s) for the test.',
        'resource_type': 'test',
        'resource_id': test_id,
        'resource_name': test_name,
        'action': action,
        'cancelled_execution_ids': cancelled_ids,
        'details_url': details_url,
    }
    if failed_ids:
        response['_partial'] = ['cancel_partial']
        response['failed_execution_ids'] = failed_ids

    return json.dumps(response)


@aa_tool_safe
@validate_org_id
def active_assurance_control_resource(
    org_id: str,
    resource_type: str,
    action: str,
    id: str = None,
    name: str = None,
) -> str:
    """
    Change the run state of a single existing Monitor or Test, selected by exact `id` or `name`.

    Run state only: never creates (`active_assurance_create_resource`), edits name/parameters
    (`active_assurance_update_resource`), deletes (`active_assurance_delete_resource`), or acts in
    bulk. If unsure of the exact id/name, resolve it first with `active_assurance_resolve_resource`.

    Choose `action` by matching the user's intent to one action below:
      monitor:
        - "start": begin / resume / enable the monitor.
        - "stop": halt / pause / disable the monitor. (To restart, call "stop" then "start".)
      test:
        - "reexecute": launch a brand-new run of the test (rerun / run again / execute). A no-op
          if a run is already scheduled/waiting/running (cancel it first for a fresh run).
        - "cancel": abort / stop the test's scheduled, waiting, or running executions (all of them).

    Args:
        org_id (str): The ID of the organization.
        resource_type (str): "monitor" or "test".
        action (str): monitor -> "start" | "stop"; test -> "reexecute" | "cancel".
        id (str): The exact resource ID. Preferred when available.
        name (str): The exact resource name, used when `id` is not provided.

    Returns:
        str: The control-action result in JSON format, or error information.
    """
    normalized_resource_type, resource_type_error = _validate_controllable_resource_type(resource_type)
    if resource_type_error:
        return resource_type_error

    canonical_action, action_error = _validate_control_action(normalized_resource_type, action)
    if action_error:
        return action_error

    identifier, missing_identifier_error = _require_id_or_name(
        id,
        name,
        message='Either `id` or `name` must be provided to identify the resource.',
    )
    if missing_identifier_error:
        return missing_identifier_error

    resolved = _resolve_active_assurance_resource(
        org_id=org_id,
        resource_type=normalized_resource_type,
        identifier=identifier,
    )
    if resolved.get('error'):
        return _error_from_dict(resolved, default_kind='ValidationError', default_message='Resource resolution failed')

    resource_id = resolved['id']
    resource_name = resolved.get('name')

    if normalized_resource_type == 'monitor':
        return _control_monitor(org_id, resource_id, resource_name, canonical_action)

    return _control_test(org_id, resource_id, resource_name, canonical_action)
