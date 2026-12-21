"""Static guard: the package must never gain a way to send or destroy mail.

If one of these tests fails, someone added a capability this project exists to
prevent. Do not relax the test; remove the capability.
"""

import ast
from pathlib import Path

SRC = Path(__file__).parent.parent / "src" / "draftbox_mcp"

FORBIDDEN_IMPORTS = {"smtplib", "aiosmtplib", "smtpd", "aiosmtpd", "subprocess", "requests", "httpx", "urllib"}
# IMAPClient methods that must never be used anywhere.
FORBIDDEN_CALLS = {
    "set_flags",
    "add_gmail_labels",
    "set_gmail_labels",
    "remove_gmail_labels",
    "delete_messages",
    "undelete_messages",
    "expunge",
    "delete_folder",
    "rename_folder",
    "unsubscribe_folder",
    "multiappend",
    "send_message",
    "sendmail",
    "_imap",
}
# Write methods allowed only inside the named functions (opt-in organize feature).
RESTRICTED_CALLS = {
    "create_folder": {"create_mailbox"},
    "subscribe_folder": {"create_mailbox"},
    "move": {"move_messages"},
    "copy": {"move_messages"},
    "add_flags": {"move_messages", "set_keyword"},
    "remove_flags": {"set_keyword"},
    "uid_expunge": {"move_messages"},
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


def _functions(tree):
    """Yield (function_name, node) for every node, attributed to its innermost function."""

    def visit(node, func):
        for child in ast.iter_child_nodes(node):
            name = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else func
            yield name, child
            yield from visit(child, name)

    yield from visit(tree, None)


def test_no_forbidden_imap_calls():
    for path, tree in _modules():
        for func, node in _functions(tree):
            if isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_CALLS:
                raise AssertionError(f"{path.name}:{node.lineno} uses .{node.attr}")
            if isinstance(node, ast.Attribute) and node.attr in RESTRICTED_CALLS:
                assert func in RESTRICTED_CALLS[node.attr], (
                    f"{path.name}:{node.lineno} uses .{node.attr} outside {RESTRICTED_CALLS[node.attr]}"
                )


def test_deleted_flag_only_used_for_move_fallback():
    for path, tree in _modules():
        for func, node in _functions(tree):
            if (
                func == "move_messages"
                and isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_flags"
            ):
                flags = node.args[1]
                assert isinstance(flags, ast.List) and [getattr(e, "id", None) for e in flags.elts] == ["DELETED"], (
                    f"{path.name}:{node.lineno} add_flags may only set DELETED"
                )


def test_keyword_store_is_allowlist_only():
    tree = ast.parse((SRC / "imap.py").read_text())
    method = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "set_keyword")
    calls = [
        n
        for n in ast.walk(method)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr in {"add_flags", "remove_flags"}
    ]
    assert {n.func.attr for n in calls} == {"add_flags", "remove_flags"} and len(calls) == 2
    for call in calls:
        assert isinstance(call.args[1], ast.List) and len(call.args[1].elts) == 1
        encoded = call.args[1].elts[0]
        assert isinstance(encoded, ast.Call) and isinstance(encoded.func, ast.Attribute)
        assert encoded.func.attr == "encode" and isinstance(encoded.func.value, ast.Name)
        assert encoded.func.value.id == "keyword" and encoded.args[0].value == "ascii"
    allowlist_check = next(
        node.lineno
        for node in ast.walk(method)
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id == "keyword"
    )
    select_call = next(
        node.lineno
        for node in ast.walk(method)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "select_folder"
    )
    assert allowlist_check < select_call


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
    """Read-write select is allowed only inside move_messages."""
    for path, tree in _modules():
        for func, node in _functions(tree):
            is_call = isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            if is_call and node.func.attr == "select_folder":
                ro = {k.arg: k.value for k in node.keywords}.get("readonly")
                assert isinstance(ro, ast.Constant), f"{path.name}:{node.lineno} readonly must be a literal"
                assert ro.value is True or func in {"move_messages", "set_keyword"}, (
                    f"{path.name}:{node.lineno} read-write select_folder outside an explicitly guarded write operation"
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


def test_attachment_and_link_paths_only_peek():
    """read_message and read_attachment (issue #13) may only call fetch_raw on the store,
    and fetch_raw may only fetch with BODY.PEEK (never sets \\Seen)."""
    server = ast.parse((SRC / "server.py").read_text())
    for node in ast.walk(server):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in (
            "read_message",
            "read_attachment",
        ):
            used = {
                n.func.attr
                for n in ast.walk(node)
                if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Attribute)
                and isinstance(n.func.value, ast.Name)
                and n.func.value.id == "store"
            }
            assert used <= {"fetch_raw"}, (node.name, used)
    imap = ast.parse((SRC / "imap.py").read_text())
    fetch_raw = next(n for n in ast.walk(imap) if isinstance(n, ast.FunctionDef) and n.name == "fetch_raw")
    # Keys used to read the response (_find_key(..., b"BODY[]")) are not fetch items.
    lookups = {
        id(c)
        for call in ast.walk(fetch_raw)
        if isinstance(call, ast.Call) and getattr(call.func, "id", "") == "_find_key"
        for c in ast.walk(call)
    }
    strings = [
        n.value
        for n in ast.walk(fetch_raw)
        if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)) and id(n) not in lookups
    ]
    fetches = [s for s in strings if (b"BODY" if isinstance(s, bytes) else "BODY") in s]
    assert fetches and all((b"BODY.PEEK" if isinstance(s, bytes) else "BODY.PEEK") in s for s in fetches)
