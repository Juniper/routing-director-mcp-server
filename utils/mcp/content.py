from pathlib import Path

from fastmcp import FastMCP
from fastmcp.server.providers.skills import SkillsDirectoryProvider
from fastmcp.skills.extension import SkillsExtension

from utils.content import SKILLS_DIR


def add_content(server: FastMCP, skills_dir: Path = SKILLS_DIR, skills_discovery: bool = True) -> None:
    """Serve the shipped skills (utils/content/skills/) to MCP clients.

    Way A, all clients: each skill is a resource skill://<name>/SKILL.md (plus
    skill://<name>/_manifest), so users can attach it to a chat.

    Way B, new clients (``skills_discovery``): the experimental MCP Skills
    extension (``skills/list``, ``skills/get``), so clients find and load the
    skills by themselves. It refuses server-level transforms, so filters must
    be set on providers (see ``expose_only_tools_with_tags``).

    With ``skills_discovery=False`` the server behaves as before Way B: the
    skills are only resources, served without the experimental code path.
    Tests pass their own ``skills_dir``.
    """
    skills = SkillsDirectoryProvider(roots=skills_dir, experimental_skills=skills_discovery)
    # The extension reads the skill files through this provider: never remove it while Way B is on.
    server.add_provider(skills)
    if skills_discovery:
        server.add_extension(SkillsExtension(providers=[skills]))
