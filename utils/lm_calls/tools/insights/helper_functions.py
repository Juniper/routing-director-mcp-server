import sys
from typing import Dict
import requests
import time
import threading

from utils.lm_calls.paragon.constants import (con, X_FROM, INSIGHTS_API_SERVER, INSIGHTS_CUSTOM_HB_TOKEN)
from utils.lm_calls.connection.client_connection import get_user_session

# Lock for thread-safety
metadata_lock = threading.Lock()

# Define constants
METADATA_EXPIRATION_SECONDS = 3600
global_metadata = {}

def _user_session_request_kwargs(headers: Dict = None) -> Dict:
    """Build request headers and cookies for the current end-user session."""
    request_headers = dict(headers or {})
    request_kwargs = {"headers": request_headers}
    user_session = get_user_session()

    if user_session is None:
        return request_kwargs

    cookies = {}
    if user_session.sessionid:
        cookies["sessionid"] = user_session.sessionid
    if user_session.csrftoken:
        cookies["csrftoken"] = user_session.csrftoken
        request_headers.setdefault("X-CSRFToken", user_session.csrftoken)
    if cookies:
        request_kwargs["cookies"] = cookies

    return request_kwargs

def _get_data_from_vm(url: str, method: str, data: Dict = None) -> Dict:
    """
    Helper function to interact with VictoriaMetrics API.

    Args:
        url (str): API endpoint.
        method (str): HTTP method (GET, POST, etc.).
        data (Dict): Data to send with the request.

    Returns:
        Dict: Response from the API.
    """
    headers = {
        'Content-Type': 'application/x-www-form-urlencoded',
    }
    request_kwargs = _user_session_request_kwargs(headers)
    try:
        if method.upper() == "GET":
            res = con.request(url=url, method="GET", params=data, **request_kwargs)
        elif method.upper() == "POST":
            res = con.request(url=url, method="POST", data=data, **request_kwargs)
        elif method.upper() == "PUT":
            res = con.request(url=url, method="PUT", data=data, **request_kwargs)
        elif method.upper() == "DELETE":
            res = con.request(url=url, method="DELETE", data=data, **request_kwargs)
        else:
            raise ValueError(f"Unsupported HTTP method: {method}")

        res.raise_for_status()
    except requests.exceptions.RequestException as exp:
        print(f"Failed to get data from VM: {exp}", file=sys.stderr)
        return {"error": f"Failed to get data from VM: {exp}"}
    else:
        return res.json()
    
    
def _get_metadata(org_id: str, topic_name: str, rule_name: str) -> dict:
    """
        Fetch metadata for a specific rule from the API.

        Args:
            org_id (str): The organization ID.
            topic_name (str): The topic name of the rule.
            rule_name (str): The rule name.

        Returns:
        dict: The metadata response from the API or an error message.
    """
    global global_metadata
    org_key = org_id if topic_name.startswith("custom") else "default_rules"
    topic_rule_name = f"{topic_name}/{rule_name}"

    if org_key in global_metadata and topic_rule_name in global_metadata[org_key].get("metadata", {}):
        rule_metadata = global_metadata[org_key]["metadata"][topic_rule_name]
        last_updated = rule_metadata.get("last_updated", 0)
        if time.time() - last_updated <= METADATA_EXPIRATION_SECONDS:  # Use existing metadata if not older than an hour
            return rule_metadata["data"]

    # Construct the endpoint
    endpoint = f"{INSIGHTS_API_SERVER}api/v2/org/{org_id}/topic/{topic_name}/rule/{rule_name}/metadata/"

    try:
        # Make the GET request
        headers = {"X-FROM": X_FROM}
        # For custom KPI's use user namespace
        if topic_name == "custom":
            headers["x-hb-token"] = INSIGHTS_CUSTOM_HB_TOKEN
        response = requests.get(endpoint, **_user_session_request_kwargs(headers))
        response.raise_for_status()  # Raise an exception for HTTP errors

        # Update global_metadata safely
        if org_key not in global_metadata:
            global_metadata[org_key] = {"metadata": {}}
        global_metadata[org_key]["metadata"][topic_rule_name] = {
            "last_updated": time.time(),
            "data": response.json()
        }

        # Return the JSON response
        return response.json()
    except requests.exceptions.RequestException as e:
        print(f"Error fetching metadata from {endpoint}: {e}")
        return {"error": str(e)}