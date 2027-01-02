"""Verify provider fields without printing the user's configuration or any values."""
from pathlib import Path
import sys
import tomllib

def matches():
    actual, expected = (tomllib.loads(Path(x).read_text()) for x in sys.argv[1:])
    key = "secretmask-chatgpt"
    return (actual.get("forced_login_method") == expected["forced_login_method"] == "chatgpt" and
            actual.get("model_provider") == expected["model_provider"] == key and
            actual.get("model_providers", {}).get(key) == expected["model_providers"][key])

try:
    ok = matches()
except (AttributeError, KeyError, OSError, ValueError, TypeError):
    ok = False
if not ok:
    sys.exit('Saved Codex configuration differs. No changes made. Check forced_login_method = "chatgpt" '
             'and the provider in ~/.local/share/secretmask-preview/provider.toml.')
