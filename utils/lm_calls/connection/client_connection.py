import os
import sys
import functools
import json
import time
import threading
import contextlib
import contextvars
from dataclasses import dataclass
from datetime import datetime, timedelta
import requests
import logging
import httpx

logger = logging.getLogger(__name__)
USE_EXTERNAL_API = os.getenv("USE_EXTERNAL_API", "false").lower() == "true"

# Per-request Routing Director client. Stored in a contextvar so each query
# (and each org_id) gets its own client, isolated across threads/async tasks.
_con_context = contextvars.ContextVar("routing_director_con", default=None)


@dataclass
class UserSession:
    """End-user credentials forwarded by the public WS proxy.

    When present, outbound tool calls target the public-facing API and are
    authenticated as this user (via the session cookie + CSRF token) rather
    than as a service account.
    """
    sessionid: str = ""
    csrftoken: str = ""


# Per-request end-user session. Populated at the API boundary from the
# X-Session-Id / X-Csrf-Token headers and read when the Routing Director
# client is created for the request.
_user_session_context = contextvars.ContextVar("user_session", default=None)


def set_user_session(session):
    """Store the per-request end-user session in the current context."""
    _user_session_context.set(session)
    return session


def get_user_session():
    """Return the per-request end-user session, or ``None`` if unset."""
    return _user_session_context.get()

def _external_base_url():
    """Public-facing API base URL, derived from ``PAPI_URL``.

    Ensures a scheme is present (defaults to https) and strips any trailing
    slash so relative request paths can be appended directly.
    """
    # Imported lazily to avoid import cycles at module load time.
    from utils.lm_calls.paragon.constants import PAPI_URL

    host = (PAPI_URL or "").rstrip("/")
    if host and not (host.startswith("http://") or host.startswith("https://")):
        host = f"http://{host}"
    return host


def set_con(con):
    """Store the per-request Routing Director client in the current context."""
    _con_context.set(con)
    return con


def get_con():
    """Return the per-request Routing Director client, or ``None`` if unset."""
    return _con_context.get()


@contextlib.contextmanager
def use_con(con):
    """
    Scope a per-request Routing Director client to the current context.

    Sets ``con`` on entry and, on exit, resets the contextvar to its previous
    value (using the ``Token`` returned by ``set``) and closes the client if it
    exposes a ``close()`` method. This prevents the contextvar from holding a
    dangling reference to the client and ensures any underlying session/socket
    (e.g. ``SyncHttpxClient``) is released deterministically rather than relying
    on garbage collection.

    Clients that set ``shared = True`` (e.g. the process-wide external
    ``SyncHttpxClient`` singleton) are *not* closed here, since they are reused
    across requests; only the contextvar reference is dropped.
    """
    token = _con_context.set(con)
    try:
        yield con
    finally:
        _con_context.reset(token)
        if not getattr(con, "shared", False):
            close = getattr(con, "close", None)
            if callable(close):
                try:
                    close()
                except Exception as ex:  # pragma: no cover - best-effort cleanup
                    logger.warning("Error closing Routing Director client: %s", ex)


class BaseClient:
    # Whether a single instance is reused across requests. Per-request clients
    # leave this False so ``use_con`` closes them on exit; shared singletons
    # (external ``SyncHttpxClient``) set it True to survive for reuse.
    shared = False

    def request(self, **kwargs):
        raise NotImplementedError


class InternalSyncClient(BaseClient):
    """Per-request Routing Director client.

    The end-user session (when available) is always carried by the client, but
    it does **not** decide internal vs external — that is derived per call from
    the request URL, so tools can be migrated to the public API one at a time:

    * relative URL (e.g. ``/api/v1/orgs/...``) -> **external**: resolved against
      the public API base (``PAPI_URL``) with the user's session cookie / CSRF
      token attached, so the call is authenticated as the end user.
    * absolute URL (e.g. ``http://papi-internal/internal/orgs/...``) ->
      **internal**: issued as-is (the tool supplies its own headers, e.g.
      ``X-FROM``); the user session is not attached.
    """

    def __init__(self, org_id, auth=None):
        self.org_id = org_id
        self.auth = auth
        self.base_url = _external_base_url()

    def request(self, **kwargs):
        url = kwargs.get("url", "")

        # Absolute URL -> internal endpoint: pass through untouched.
        if not url.startswith("/"):
            return requests.request(**kwargs)

        # Relative URL -> public endpoint: resolve against the public base and
        # attach the end-user's session credentials.
        kwargs["url"] = f"{self.base_url}{url}"

        if self.auth is not None:
            cookies = dict(kwargs.get("cookies") or {})
            if self.auth.sessionid:
                cookies.setdefault("sessionid", self.auth.sessionid)
            if self.auth.csrftoken:
                cookies.setdefault("csrftoken", self.auth.csrftoken)
            kwargs["cookies"] = cookies

            headers = dict(kwargs.get("headers") or {})
            if self.auth.csrftoken:
                headers.setdefault("X-CSRFToken", self.auth.csrftoken)
            kwargs["headers"] = headers

        # Public endpoint may present a self-signed/internal cert.
        kwargs.setdefault("verify", False)  # nosec B501
        return requests.request(**kwargs)

    def close(self):
        """No persistent resources to release."""
        return None


def reAuth(func):
    """
    Decorator that re-authenticates before a request when cookies are locally
    expired, and retries once on 401/403 to recover from server-side idle
    session invalidation.
    """
    @functools.wraps(func)
    def wrapper(self, *args, **kwargs):
        if self.is_expired():
            self.authenticate()
        resp = func(self, *args, **kwargs)
        if resp.status_code in (401, 403):
            logger.info(
                "Received %s; session may have been invalidated server-side. "
                "Re-authenticating and retrying.",
                resp.status_code,
            )
            self.cookies.clear()
            if self.authenticate():
                resp = func(self, *args, **kwargs)
        return resp
    return wrapper


class HttpxClient:
    """Shared logic for sync and async httpx clients."""

    def _load_config(self, config_path):
        with open(config_path) as f:
            config = json.load(f)
        self.base_url = config["http_url"].rstrip("/")
        self.auth_type = config["auth"]["type"]

        if self.auth_type == "basic":
            self.username = config["auth"]["username"]
            self.password = config["auth"]["password"]
            self.auth_token = None
        elif self.auth_type == "token":
            self.auth_token = config["auth"]["token"]
            self.username = None
            self.password = None
        else:
            raise ValueError(f"Unsupported auth type: {self.auth_type}. Supported types: 'basic', 'token'")

        self.org_id = config.get("org_id", "")
        self.cookies = dict()
        self.token = None
        self.token_expiry = 0

    def _get_headers(self):
        headers = {}
        if self.auth_type == "basic":
            if "csrftoken" in self.cookies:
                headers["X-csrftoken"] = self.cookies["csrftoken"].value
        elif self.auth_type == "token":
            if self.token:
                headers["Authorization"] = f"Token {self.token}"
        return headers

    def _get_cookies(self):
        return {name: cookie.value for name, cookie in self.cookies.items()}

    def is_expired(self):
        if self.auth_type == "basic":
            compare_time = datetime.now() + timedelta(minutes=15)
            for name, cookie in self.cookies.items():
                if cookie.is_expired(now=compare_time.timestamp()):
                    logger.info("Cookie %s is expired.", name)
                    return True
        return False

    def _process_auth_response(self, resp):
        for cookie in resp.cookies.jar:
            if cookie.name in ["sessionid", "csrftoken"]:
                self.cookies[cookie.name] = cookie
                logger.debug("Received cookie: %s", cookie.name)
        logger.info("Password-based authentication successful")

    def _build_request(self, request):
        new_headers = dict(request.headers)
        if self.auth_type == "basic":
            cookies = self._get_cookies()
            if "cookie" not in new_headers:
                new_headers["cookie"] = "; ".join([f"{k}={v}" for k, v in cookies.items()])
        new_headers.update(self._get_headers())
        # Build through the session so the request has the session's type
        # (httpx for the sync client, httpx2 for the async client) and its
        # timeout.
        return self.session.build_request(
            method=request.method,
            url=request.url,
            headers=new_headers,
            content=request.content,
        )

    def _prepare_request_kwargs(self, kwargs):
        if self.auth_type == "basic":
            cookies = self._get_cookies()
            if kwargs.get("cookies") is None:
                kwargs["cookies"] = cookies
            else:
                kwargs["cookies"].update(cookies)

        extra_headers = self._get_headers()
        if kwargs.get("headers") is None:
            kwargs["headers"] = {}
        kwargs["headers"].update(extra_headers)
        # Join with a single slash; skip already-absolute URLs.
        url = kwargs["url"]
        if isinstance(url, str) and not url.startswith(("http://", "https://")):
            kwargs["url"] = f"{self.base_url}/{url.lstrip('/')}"
        return kwargs


class SyncHttpxClient(HttpxClient, BaseClient):
    """
    Process-wide, ``config_path``-keyed singleton used for the *external* case.

    All external requests target the same Routing Director (same config / org),
    so a single authenticated ``httpx`` session is created once and reused. This
    avoids paying a login round-trip on every request. The instance is shared
    across threads, so the auth-refresh path is guarded by a lock.
    """

    shared = True
    _instances = {}
    _instances_lock = threading.Lock()

    def __new__(cls, config_path):
        with cls._instances_lock:
            inst = cls._instances.get(config_path)
            if inst is None:
                inst = super().__new__(cls)
                inst._initialized = False
                inst._init_lock = threading.Lock()
                inst._auth_lock = threading.Lock()
                cls._instances[config_path] = inst
            return inst

    def __init__(self, config_path):
        # Fast path: instance already built and authenticated by another caller.
        if self._initialized:
            return
        # Double-checked locking so only one thread loads config + logs in.
        with self._init_lock:
            if self._initialized:
                return
            self._load_config(config_path)
            logger.info("Initializing SyncHttpxClient for %s with %s authentication", self.base_url, self.auth_type)
            # coverity[BAD_CERT_VERIFICATION]
            self.session = httpx.Client(base_url=self.base_url, timeout=60.0, verify=False)  # nosec B501
            self.authenticate()
            self._initialized = True

    def __enter__(self):
        if self.session is None:
            # coverity[BAD_CERT_VERIFICATION]
            self.session = httpx.Client(base_url=self.base_url, timeout=60.0, verify=False)  # nosec B501
        self.authenticate()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        # Intentionally a no-op: this is a reused singleton. Use ``shutdown()``
        # for explicit, process-level teardown instead of closing per-``with``.
        return None

    def authenticate(self):
        with self._auth_lock:
            # Another thread may have refreshed the session while we waited.
            if self.auth_type == "token" and self.token:
                return True
            if self.auth_type == "basic" and self.cookies and not self.is_expired():
                return True
            if self.auth_type == "basic":
                body = {"email": self.username, "password": self.password}
                logger.info("Authenticating with Routing Director at %s using password", self.base_url)
                try:
                    resp = self.session.post(f"{self.base_url}/api/v1/login", json=body)
                    resp.raise_for_status()
                except httpx.RequestError as e:
                    logger.error("Failed to connect to Routing Director: %s", e)
                    return False
                except httpx.HTTPStatusError as e:
                    logger.error("Failed to authenticate: %s", e)
                    logger.error("Response: %s", e.response.text)
                    return False
                self._process_auth_response(resp)
            elif self.auth_type == "token":
                logger.info("Using token-based authentication for %s", self.base_url)
                self.token = self.auth_token
                logger.info("Token-based authentication configured")
            else:
                logger.error("Unsupported auth type: %s", self.auth_type)
                raise NotImplementedError(f"Auth type '{self.auth_type}' is not supported.")
            return True

    def get_token(self):
        if not self.token or time.time() >= self.token_expiry:
            logger.info("Token missing or expired, re-authenticating")
            self.authenticate()
        return self.token

    @reAuth
    def request(self, **kwargs):
        kwargs = self._prepare_request_kwargs(kwargs)
        return self.session.request(**kwargs)

    def close(self):
        """
        No-op for the shared singleton: the session is reused across requests,
        so per-request callers must not close it. Use ``shutdown()`` for
        explicit, process-level teardown.
        """
        return None

    @classmethod
    def shutdown(cls):
        """Close all singleton sessions and clear the registry (process exit)."""
        with cls._instances_lock:
            for inst in cls._instances.values():
                if getattr(inst, "session", None):
                    inst.session.close()
                    inst.session = None
            cls._instances.clear()


def _import_httpx2():
    """Import ``httpx2`` on first use.

    FastMCP 4 speaks ``httpx2``, so the async client injected into it must use
    ``httpx2`` too: its requests, responses and errors are different classes
    from the ``httpx`` ones (an ``except httpx.RequestError`` does not catch an
    ``httpx2.RequestError``). ``httpx2`` is only installed with the MCP server,
    and the LLM app also imports this module, so it must not be imported at
    the top of the file.
    """
    import httpx2
    return httpx2


class AsyncHttpxClient(HttpxClient):
    """Routing Director client injected into FastMCP's OpenAPI tools (``httpx2``)."""

    _instance = None

    def __new__(cls, config_path):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, config_path):
        if self._initialized:
            return
        self._load_config(config_path)
        self.session = None
        self._initialized = True

    def _new_session(self):
        # coverity[BAD_CERT_VERIFICATION]
        return _import_httpx2().AsyncClient(base_url=self.base_url, timeout=60.0, verify=False)  # nosec B501

    @property
    def headers(self):
        """Default headers, mirroring the ``httpx2.AsyncClient`` interface.

        Per-request auth headers/cookies are applied in ``_build_request``, so
        this surfaces the underlying session's headers when a session exists
        and an empty mapping otherwise.
        """
        if self.session is not None:
            return self.session.headers
        return _import_httpx2().Headers()

    def build_request(self, method, url, **kwargs):
        """Mirror ``httpx2.AsyncClient.build_request``.

        FastMCP 4 (``OpenAPITool.run``) builds every OpenAPI tool request with
        ``client.build_request(...)`` and then passes it to ``client.send``.
        The session may not exist yet (it is created and authenticated in
        ``send``), so build a plain request here; ``send`` rebuilds it through
        the session with the auth headers/cookies.
        """
        return _import_httpx2().Request(method, url, **kwargs)

    async def __aenter__(self):
        if self.session is None:
            self.session = self._new_session()
        await self.authenticate()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.aclose()
            self.session = None

    async def authenticate(self):
        httpx2 = _import_httpx2()
        if self.auth_type == "basic":
            body = {"email": self.username, "password": self.password}
            logger.info("Authenticating with Routing Director at %s using password", self.base_url)
            try:
                resp = await self.session.post(f"{self.base_url}/api/v1/login", json=body)
                resp.raise_for_status()
            except httpx2.RequestError as e:
                logger.error("Failed to connect to Routing Director: %s", e)
                return False
            except httpx2.HTTPStatusError as e:
                logger.error("Failed to authenticate: %s", e)
                logger.error("Response: %s", e.response.text)
                return False
            self._process_auth_response(resp)
        elif self.auth_type == "token":
            logger.info("Using token-based authentication for %s", self.base_url)
            self.token = self.auth_token
            logger.info("Token-based authentication configured")
        else:
            logger.error("Unsupported auth type: %s", self.auth_type)
            raise NotImplementedError(f"Auth type '{self.auth_type}' is not supported.")
        return True

    async def request(self, **kwargs):
        if self.is_expired():
            await self.authenticate()
        original_kwargs = dict(kwargs)
        prepared = self._prepare_request_kwargs(kwargs)
        resp = await self.session.request(**prepared)
        if resp.status_code in (401, 403):
            logger.info(
                "Received %s; session may have been invalidated server-side. "
                "Re-authenticating and retrying.",
                resp.status_code,
            )
            self.cookies.clear()
            if await self.authenticate():
                prepared = self._prepare_request_kwargs(original_kwargs)
                resp = await self.session.request(**prepared)
        return resp

    async def verify_authentication(self):
        """
        Validate credentials up-front (e.g. at MCP server startup).

        Opens a temporary session, attempts to authenticate, and then resets the
        session so the real session is created later within the server's own
        event loop. Returns True only when authentication succeeds.
        """
        self.session = self._new_session()
        try:
            authenticated = await self.authenticate()
        finally:
            await self.session.aclose()
            self.session = None
            self.cookies = dict()
            self.token = None
            self.token_expiry = 0
        return authenticated

    async def send(self, request, **kwargs):
        """Send a prepared request."""
        if self.session is None:
            self.session = self._new_session()
            await self.authenticate()

        if self.is_expired():
            await self.authenticate()

        resp = await self.session.send(self._build_request(request), **kwargs)
        if resp.status_code in (401, 403):
            logger.info(
                "Received %s; session may have been invalidated server-side. "
                "Re-authenticating and retrying.",
                resp.status_code,
            )
            self.cookies.clear()
            if await self.authenticate():
                resp = await self.session.send(self._build_request(request), **kwargs)
        return resp


# Used by LLM Connector
def create_routing_director_client(org_id):
    # Relative URLs use the public API with the caller's session; absolute URLs
    # continue to target internal endpoints directly.
    config_path = os.getenv("MCP_CONFIG", "NO_CONFIG")
    if USE_EXTERNAL_API:
        # Used by mcp custom tools
        return SyncHttpxClient(config_path=config_path)
    return InternalSyncClient(org_id=org_id, auth=get_user_session())


# Used by MCP openapi spec tools
def create_routing_director_async_client():
    config_path = os.getenv("MCP_CONFIG", "NO_CONFIG")
    if USE_EXTERNAL_API:
        return AsyncHttpxClient(config_path=config_path)
    logger.debug("Cannot create AsyncHttpxClient because USE_EXTERNAL_API is false. Exiting")
    return None

