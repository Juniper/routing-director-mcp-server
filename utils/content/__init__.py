"""Content shipped with the product and shared by the MCP server and the LLM connector.

Only paths live here. Do not import LLM-connector or MCP code: this package
is shipped in the MCP package (mcp_setup/setup.py).

- SKILLS_DIR: one folder per skill, each with a SKILL.md (Agent Skills format).
- RESOURCES_DIR: files that do not belong to one skill (only if really needed).
"""

from pathlib import Path

CONTENT_DIR = Path(__file__).resolve().parent
SKILLS_DIR = CONTENT_DIR / "skills"
RESOURCES_DIR = CONTENT_DIR / "resources"
