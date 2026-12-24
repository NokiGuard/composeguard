"""Load compose YAML the way Compose reads it, safely.

Built on PyYAML's SafeLoader: it can only ever produce plain data, never
arbitrary Python objects. The differences from ``yaml.safe_load`` are:

- ``!reset`` / ``!override`` (Compose's own merge tags) are understood;
- duplicate mapping keys are rejected, as Compose does, instead of silently
  keeping the last one;
- ``<<`` merge expansion is bounded, so nested merges can't be used as a bomb;
- YAML 1.1 base-60 numbers and dates stay strings (``22:22`` is a port);
- multiple documents are merged, later ones overriding earlier ones;
- ``extends:`` within the same file is applied;
- ``${VAR:-default}`` is replaced by its default.

Every failure is raised as ValueError.
"""

from __future__ import annotations

from typing import Any

import yaml
from yaml.constructor import ConstructorError
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from composeguard.checks._values import resolve_defaults

# Upper bound on mapping entries copied while expanding '<<' or merging
# documents. Real files need a few thousand at most.
MAX_MERGED_ENTRIES = 100_000

_MERGE_TAG = "tag:yaml.org,2002:merge"
_VALUE_TAG = "tag:yaml.org,2002:value"
_STR_TAG = "tag:yaml.org,2002:str"

# Fields where a later document replaces the earlier list instead of appending.
_REPLACED_LISTS = frozenset({"command", "entrypoint", "test"})
# Fields that may be written as a KEY=value list or as a mapping.
_KEYED_FIELDS = frozenset({"environment", "args", "labels", "sysctls"})


class _Reset:
    """Marks a value tagged !reset: the key is removed."""


class _Override:
    """Wraps a value tagged !override: it replaces, rather than merges."""

    def __init__(self, value: object) -> None:
        self.value = value


_RESET = _Reset()


class _Budget:
    def __init__(self, limit: int) -> None:
        self._left = limit

    def spend(self, amount: int) -> None:
        self._left -= amount
        if self._left < 0:
            raise ValueError("YAML merges expand to too many entries.")


class _ComposeLoader(yaml.SafeLoader):
    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self.budget = _Budget(MAX_MERGED_ENTRIES)

    def flatten_mapping(self, node: MappingNode) -> None:
        """Expand '<<' keys, charging every copied entry to the budget."""
        merged: list[tuple[Node, Node]] = []
        own: list[tuple[Node, Node]] = []
        for key_node, value_node in node.value:
            if key_node.tag != _MERGE_TAG:
                if key_node.tag == _VALUE_TAG:
                    key_node.tag = _STR_TAG
                own.append((key_node, value_node))
                continue
            sources = value_node.value if isinstance(value_node, SequenceNode) else [value_node]
            # Reversed: the first mapping in the list wins, and later pairs win here.
            for source in reversed(sources):
                if not isinstance(source, MappingNode):
                    raise ConstructorError(
                        None,
                        None,
                        "'<<' expects a mapping or a list of mappings",
                        source.start_mark,
                    )
                self.flatten_mapping(source)
                self.budget.spend(len(source.value))
                merged.extend(source.value)
        if len(own) != len(node.value):
            node.value = merged + own


def _construct_int(loader: _ComposeLoader, node: ScalarNode) -> object:
    raw = loader.construct_scalar(node)
    return raw if ":" in raw else loader.construct_yaml_int(node)


def _construct_float(loader: _ComposeLoader, node: ScalarNode) -> object:
    raw = loader.construct_scalar(node)
    return raw if ":" in raw else loader.construct_yaml_float(node)


def _construct_timestamp(loader: _ComposeLoader, node: ScalarNode) -> object:
    return loader.construct_scalar(node)


def _construct_reset(_loader: _ComposeLoader, _node: Node) -> _Reset:
    return _RESET


def _construct_override(loader: Any, node: Node) -> _Override:
    # `loader` is Any: the PyYAML stubs leave resolve/construct_object untyped.
    # Rebuild the node under the tag it would have had without !override.
    plain: Node
    if isinstance(node, ScalarNode):
        implicit = (node.style is None, node.style is not None)
        tag = loader.resolve(ScalarNode, node.value, implicit)
        plain = ScalarNode(tag, node.value, node.start_mark, node.end_mark, node.style)
    elif isinstance(node, SequenceNode):
        tag = loader.resolve(SequenceNode, None, True)
        plain = SequenceNode(tag, list(node.value), node.start_mark, node.end_mark)
    else:
        tag = loader.resolve(MappingNode, None, True)
        plain = MappingNode(tag, list(node.value), node.start_mark, node.end_mark)
    return _Override(loader.construct_object(plain, deep=True))


_ComposeLoader.add_constructor("tag:yaml.org,2002:int", _construct_int)
_ComposeLoader.add_constructor("tag:yaml.org,2002:float", _construct_float)
_ComposeLoader.add_constructor("tag:yaml.org,2002:timestamp", _construct_timestamp)
_ComposeLoader.add_constructor("!reset", _construct_reset)
_ComposeLoader.add_constructor("!override", _construct_override)


def _reject_duplicate_keys(root: Node) -> None:
    """Walk the node graph once per node (aliases are shared, so this is linear)."""
    seen: set[int] = set()
    stack = [root]
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, SequenceNode):
            stack.extend(node.value)
        elif isinstance(node, MappingNode):
            keys: set[tuple[str, str]] = set()
            for key_node, value_node in node.value:
                stack.append(value_node)
                if not isinstance(key_node, ScalarNode):
                    continue
                key = (key_node.tag, key_node.value)
                if key in keys:
                    raise ConstructorError(
                        None, None, f"duplicate key {key_node.value!r}", key_node.start_mark
                    )
                keys.add(key)


def _as_mapping(value: object) -> object:
    """KEY=value list -> mapping; anything else is returned unchanged."""
    if not isinstance(value, list) or not all(isinstance(i, str) for i in value):
        return value
    pairs = (item.partition("=") for item in value)
    return {key: val if sep else None for key, sep, val in pairs}


def _volume_target(volume: object) -> str | None:
    if isinstance(volume, dict):
        target = volume.get("target")
    elif isinstance(volume, str):
        parts = resolve_defaults(volume).split(":")
        target = parts[1] if len(parts) > 1 else parts[0]
    else:
        target = None
    return target if isinstance(target, str) else None


class _Merger:
    """Merge one mapping over another, approximating Compose.

    Lists are appended, except that a volume replaces an earlier one with the
    same target. Compose de-duplicates a few more lists; keeping both entries
    here can only over-report.
    """

    def __init__(self, budget: _Budget) -> None:
        self._budget = budget
        # Aliased subtrees meet again and again; each pair is merged once. The
        # inputs are stored too: an id() is only unique while its object lives.
        self._memo: dict[
            tuple[int, int], tuple[dict[Any, Any], dict[Any, Any], dict[Any, Any]]
        ] = {}

    def merge(self, base: dict[Any, Any], over: dict[Any, Any]) -> dict[Any, Any]:
        memo_key = (id(base), id(over))
        if memo_key in self._memo:
            return self._memo[memo_key][2]
        self._budget.spend(len(base) + len(over))
        out = dict(base)
        self._memo[memo_key] = (base, over, out)
        for key, value in over.items():
            if value is _RESET:
                out.pop(key, None)
            elif key in out:
                out[key] = self._merge_value(key, out[key], value)
            else:
                out[key] = value
        return out

    def _merge_value(self, key: object, old: object, new: object) -> object:
        if isinstance(new, _Override):
            return new
        if isinstance(old, _Override):
            old = old.value
        if new is None:
            return old
        if key in _KEYED_FIELDS:
            old, new = _as_mapping(old), _as_mapping(new)
        if isinstance(old, dict) and isinstance(new, dict):
            return self.merge(old, new)
        if isinstance(old, list) and isinstance(new, list) and key not in _REPLACED_LISTS:
            self._budget.spend(len(old) + len(new))
            if key == "volumes":
                replaced = {_volume_target(v) for v in new} - {None}
                old = [v for v in old if _volume_target(v) not in replaced]
            return old + new
        return new


def _local_base(service: object) -> str | None:
    """Name of the same-file service this one extends, if any."""
    extends = service.get("extends") if isinstance(service, dict) else None
    if isinstance(extends, dict) and "file" not in extends:
        extends = extends.get("service")
    return extends if isinstance(extends, str) else None


def _apply_extends(services: dict[Any, Any], merger: _Merger) -> dict[Any, Any]:
    """Return services with same-file `extends:` merged in."""
    done: dict[Any, Any] = {}

    def resolve(name: Any, chain: tuple[Any, ...]) -> Any:
        if name in done:
            return done[name]
        service = services[name]
        base = _local_base(service)
        if base is not None:
            if base in chain or base == name:
                raise ValueError(f"Service {base!r} extends itself.")
            if base not in services:
                raise ValueError(f"Service {name!r} extends {base!r}, which doesn't exist.")
            parent = resolve(base, (*chain, name))
            if isinstance(parent, dict):
                service = merger.merge(parent, service)
        done[name] = service
        return service

    return {name: resolve(name, ()) for name in services}


def _finalize(root: object) -> None:
    """Drop !reset keys, unwrap !override and resolve ${VAR:-default}, in place.

    Each container is visited once, however many aliases point at it.
    """
    resolved: dict[str, str] = {}

    def leaf(value: object) -> object:
        while isinstance(value, _Override):
            value = value.value
        if isinstance(value, str):
            if value not in resolved:
                resolved[value] = resolve_defaults(value)
            return resolved[value]
        return value

    seen: set[int] = set()
    stack = [root]
    while stack:
        node = stack.pop()
        if not isinstance(node, dict | list) or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, dict):
            for key in [k for k, v in node.items() if v is _RESET]:
                del node[key]
            for key, value in node.items():
                node[key] = leaf(value)
            stack.extend(node.values())
        else:
            node[:] = [leaf(v) for v in node if v is not _RESET]
            stack.extend(node)


def _describe(exc: yaml.YAMLError) -> str:
    mark = getattr(exc, "problem_mark", None)
    problem = getattr(exc, "problem", None)
    if mark is not None and problem:
        return f"{problem} (line {mark.line + 1}, column {mark.column + 1})"
    return str(exc)


def load_compose(text: str) -> dict[str, Any]:
    """Parse compose YAML into one plain mapping ({} when there is no content)."""
    data: dict[str, Any] = {}
    try:
        loader: Any = _ComposeLoader(text)  # Any: construct_document is untyped in the stubs
        merger = _Merger(loader.budget)
        while loader.check_node():
            node = loader.get_node()
            if node is None:
                continue
            _reject_duplicate_keys(node)
            document = loader.construct_document(node)
            if document is None:
                continue
            if not isinstance(document, dict):
                raise ValueError("Compose root must be a mapping.")
            data = merger.merge(data, document) if data else document
        if isinstance(data.get("services"), dict):
            data = {**data, "services": _apply_extends(data["services"], merger)}
        _finalize(data)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML: {_describe(exc)}") from exc
    except RecursionError as exc:
        # The composer recurses per nesting level; a 1 MiB file of '[' blows
        # the stack before the size cap can help.
        raise ValueError("YAML nesting too deep.") from exc
    except (ArithmeticError, AttributeError, LookupError, TypeError) as exc:
        # PyYAML's scalar constructors leak these on malformed tagged values,
        # e.g. `!!bool maybe` (KeyError) or `!!int ""` (IndexError).
        raise ValueError(f"Invalid YAML: malformed value ({type(exc).__name__}).") from exc
    return data
