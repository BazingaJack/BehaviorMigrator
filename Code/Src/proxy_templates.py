"""Exact runtime templates for source-free forwarding contracts."""
import re

TEMPLATES = {
    "eip1167": ("363d3d373d3d3d363d73", "5af43d82803e903d91602b57fd5bf3"),
    "vyper_forwarder_51": ("366000600037611000600036600073", "5af4602c57600080fd5b6110006000f3"),
}

def identify_proxy(runtime):
    if not isinstance(runtime, str):
        return None
    code = runtime.removeprefix("0x").lower()
    for name, (prefix, suffix) in TEMPLATES.items():
        if re.fullmatch(prefix + r"[0-9a-f]{40}" + suffix, code):
            return name
    return None
