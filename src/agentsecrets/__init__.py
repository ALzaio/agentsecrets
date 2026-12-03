"""agentsecrets: Context-aware secret scanner for coding agent config files."""

__version__ = "0.2.0"

from .decider import filter_findings_with_decider
from .finder import AGENT_CONFIG_PATTERNS, SKIP_DIRS, find_agent_files, is_agent_config_path
from .git_scan import scan_git_history
from .parse import ExtractedItem, extract_items, split_shell_commands
from .rules import (
    Finding,
    FindingFeatures,
    is_placeholder,
    mask_secret,
    scan_content,
    scan_directory,
    sha256_secret,
)
from .sarif import findings_to_sarif, format_findings_sarif

__all__ = [
    "__version__",
    "AGENT_CONFIG_PATTERNS",
    "SKIP_DIRS",
    "ExtractedItem",
    "Finding",
    "FindingFeatures",
    "extract_items",
    "filter_findings_with_decider",
    "find_agent_files",
    "findings_to_sarif",
    "format_findings_sarif",
    "is_agent_config_path",
    "is_placeholder",
    "mask_secret",
    "scan_content",
    "scan_directory",
    "scan_git_history",
    "sha256_secret",
    "split_shell_commands",
]
