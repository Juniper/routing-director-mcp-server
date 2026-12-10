import os
import sys
from setuptools import find_packages, setup
from setuptools.command.sdist import sdist
import shutil

# Files that must sit at the root of the sdist so it can be installed. They are
# only copied into the archive; code that the server imports must go in
# `packages` or `py_modules` below, or `pip install` will not install it.
files_copy = {
    "RoutingDirectorMCP.py": "RoutingDirectorMCP.py",
    "utils/lm_calls/paragon/constants.py": "utils/lm_calls/paragon/constants.py",
    "utils/lm_calls/agent_directives.py": "utils/lm_calls/agent_directives.py",
    "utils/lm_calls/tools/HPE_Graphik_A4.dotx": "utils/lm_calls/tools/HPE_Graphik_A4.dotx",
    "requirements.txt": "requirements.txt",
    "setup.py": "setup.py",
    "README.md": "README.md",
}

# Single modules to ship and install. Use this (instead of adding a whole
# package to `packages` below) when a directory mixes MCP code with
# LLM-connector code that must NOT leak into the MCP package. A dotted name
# installs only that module (plus its package's __init__.py, if any).
py_modules = [
    "RoutingDirectorMCP",
    "utils.lm_calls.agent_directives",
    "utils.lm_calls.paragon.constants",
    "utils.lm_calls.tools.insights.helper_functions",
]

version = "v2.11.0"

class CustomBuildCommand(sdist):
    def run(self):
        dist_name = self.distribution.get_fullname()
        for src, dest in files_copy.items():
            dest = os.path.join(dist_name, dest)
            print("----", src, dest)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy(src, dest)
        # Run the standard install
        super().run()

def get_requirements():
    """
    Get list of requirements by reading requirements
    """
    reqs = []
    with open('requirements.txt') as fob:
        for line in fob.readlines():
            line = line.strip()
            if line and \
                    not line.startswith('#') and \
                    not line.startswith('--'):
                reqs.append(line)
    return reqs

setup(
    name="RoutingDirectorMCP",
    version=version,
    package_dir={'': './'},
    install_requires=get_requirements(),
    packages=[
        "utils.lm_calls.tools",
        "utils.lm_calls.tools.assets",
        "utils.lm_calls.tools.ems",
        "utils.lm_calls.tools.observability",
        "utils.lm_calls.tools.network_optimization",
        "utils.lm_calls.tools.trust",
        "utils.lm_calls.tools.active_assurance",
        "utils.lm_calls.tools.routing_intelligence",
        "utils.mcp",
        "utils.mcp.tools",
        "utils.content",
        "utils.lm_calls.connection",
    ],
    py_modules=py_modules,
    cmdclass={
        'sdist': CustomBuildCommand,
    },
    package_data={
        '': ['*.txt'],
        # Word template used by the security report tool (trust).
        'utils.lm_calls.tools': ['HPE_Graphik_A4.dotx'],
        # Shipped skills and shared resources (not .py files, so not added by `packages`).
        'utils.content': ['skills/**/*', 'resources/**/*'],
    },
)
