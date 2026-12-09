"""Static guard: the package must never gain a way to send or destroy mail.

If one of these tests fails, someone added a capability this project exists to
prevent. Do not relax the test; remove the capability.
"""

import ast
from pathlib import Path

SRC = Path(__file__).parent.parent / "src" / "draftbox_mcp"

FORBIDDEN_IMPORTS = {"smtplib", "aiosmtplib", "smtpd", "aiosmtpd", "subprocess", "requests", "httpx", "urllib"}
# IMAPClient methods that modify or remove existing mail or folders.
FORBIDDEN_CALLS = {
    "add_flags",
    "remove_flags",
    "set_flags",
    "add_gmail_labels",
    "set_gmail_labels",
    "remove_gmail_labels",
    "delete_messages",
    "undelete_messages",
    "expunge",
    "uid_expunge",
    "copy",
    "move",
    "create_folder",
    "delete_folder",
    "rename_folder",
    "subscribe_folder",
    "unsubscribe_folder",
    "multiappend",
    "send_message",
    "sendmail",
    "_imap",
}


def _modules():
    for path in sorted(SRC.rglob("*.py")):
        yield path, ast.parse(path.read_text(), filename=str(path))


def test_no_forbidden_imports():
    for path, tree in _modules():
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module.split(".")[0]]
            bad = FORBIDDEN_IMPORTS.intersection(names)
            assert not bad, f"{path.name} imports {bad}"


def test_no_forbidden_imap_calls():
    for path, tree in _modules():
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_CALLS:
                raise AssertionError(f"{path.name}:{node.lineno} uses .{node.attr}")


def test_only_one_append_call_site():
    calls = []
    for path, tree in _modules():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "append":
                target = node.func.value
                if isinstance(target, ast.Name) and target.id == "client":
                    calls.append(f"{path.name}:{node.lineno}")
    assert len(calls) == 1, calls


def test_folders_only_opened_readonly():
    for path, tree in _modules():
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "select_folder"
            ):
                kw = {k.arg: k.value for k in node.keywords}
                assert "readonly" in kw and isinstance(kw["readonly"], ast.Constant) and kw["readonly"].value is True, (
                    f"{path.name}:{node.lineno} select_folder without readonly=True"
                )


def test_bodies_fetched_with_peek():
    """A non-PEEK ``BODY[`` may only appear as a response key looked up via _find_key."""
    tree = ast.parse((SRC / "imap.py").read_text())
    allowed_nodes = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "_find_key":
            allowed_nodes.update(id(a) for a in node.args)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            value = node.value.decode() if isinstance(node.value, bytes) else node.value
            if "BODY[" in value.replace("BODY.PEEK[", "") and "RFC822" not in value:
                assert id(node) in allowed_nodes, f"imap.py:{node.lineno} non-PEEK body fetch {value!r}"
