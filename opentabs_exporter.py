"""OpenTabs TypeScript + Zod Plugin Exporter.

Generates a standalone OpenTabs plugin npm package matching the verified
opentabs-dev/opentabs SDK conventions:
- package.json with opentabs-plugin-* naming, opentabs manifest, @opentabs-dev/plugin-sdk & zod
- tsconfig.json with strict + noImplicitOverride + NodeNext ESM
- src/index.ts extending OpenTabsPlugin (override readonly displayName, urlPatterns, tools, isReady)
- src/tools/<tool-kebab>.ts using defineTool(), fetchJSON/postJSON/putJSON/patchJSON/deleteJSON,
  buildQueryString, stripUndefined, ToolError, and JSON-Schema-safe Zod schemas
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from forge_store import DEFAULT_DB_PATH, EndpointRecord, ForgeStore
from sniffer_core import S, kind, optional

_TS_IDENT_BAD = re.compile(r"[^a-zA-Z0-9_]")


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "web-app"


def _camel_case(snake: str) -> str:
    parts = [p for p in re.split(r"[^a-zA-Z0-9]+", snake) if p]
    if not parts:
        return "runTool"
    first = parts[0].lower()
    rest = [p.capitalize() for p in parts[1:]]
    out = first + "".join(rest)
    return f"tool{out}" if out[0].isdigit() else out


def _pascal_case(text: str) -> str:
    parts = [p for p in re.split(r"[^a-zA-Z0-9]+", text) if p]
    return "".join(p.capitalize() for p in parts) or "WebApp"


def _safe_prop_key(k: str) -> str:
    if re.match(r"^[a-zA-Z_$][a-zA-Z0-9_$]*$", k):
        return k
    return json.dumps(k)


def _derive_tool_name(ep: EndpointRecord, used: set[str]) -> str:
    verb_map = {
        "GET": "get",
        "POST": "create",
        "PUT": "update",
        "PATCH": "patch",
        "DELETE": "delete",
    }
    verb = verb_map.get(ep.method, ep.method.lower())
    segs = [s for s in ep.path_template.split("/") if s]
    tokens: list[str] = [verb]
    for s in segs:
        if s.lower() in ("api", "v1", "v2", "v3", "rest"):
            continue
        if s.startswith("{") and s.endswith("}"):
            param = s[1:-1]
            tokens.append("by_" + param)
        else:
            clean = _TS_IDENT_BAD.sub("_", s.lower()).strip("_")
            if clean:
                tokens.append(clean)
    base = "_".join(tokens) or f"{verb}_root"
    base = re.sub(r"_+", "_", base)[:48].strip("_")
    name = base
    idx = 2
    while name in used:
        name = f"{base}_{idx}"
        idx += 1
    used.add(name)
    return name


def _pick_icon(method: str) -> str:
    return {
        "GET": "search",
        "POST": "plus-circle",
        "PUT": "edit",
        "PATCH": "edit-3",
        "DELETE": "trash-2",
    }.get(method, "wrench")


def s_to_zod(s: S | None, *, indent: int = 0, max_depth: int = 5) -> str:
    """Convert a sniffer_core.S accumulator into serialization-safe Zod TypeScript code.

    Strictly avoids .transform(), .pipe(), and .preprocess() per OpenTabs Zod schema rules.
    """
    if s is None or s.n == 0 or max_depth <= 0:
        return "z.unknown()"

    ts, nullable = kind(s)
    pad = " " * indent
    inner_pad = " " * (indent + 2)

    def _wrap_null(expr: str) -> str:
        return f"{expr}.nullable()" if nullable else expr

    if not ts:
        return "z.null()"

    if len(ts) == 1:
        t = next(iter(ts))
        if t == "bool":
            return _wrap_null("z.boolean()")
        if t == "int":
            return _wrap_null("z.number().int()")
        if t == "num":
            return _wrap_null("z.number()")
        if t == "str":
            if len(s.vals) <= 8 and s.n >= 10 and s.vals:
                lits = ", ".join(json.dumps(v) for v in sorted(s.vals))
                return _wrap_null(f"z.enum([{lits}])")
            expr = "z.string()"
            if s.fmt:
                top, c = s.fmt.most_common(1)[0]
                tot = sum(s.fmt.values())
                if tot > 0 and c / tot >= 0.95:
                    if top == "uuid":
                        expr = "z.string().uuid()"
                    elif top == "email":
                        expr = "z.string().email()"
                    elif top == "url":
                        expr = "z.string().url()"
                    elif top == "datetime":
                        expr = "z.string().datetime()"
            return _wrap_null(expr)

        if t == "arr":
            elem_code = s_to_zod(s.elem, indent=indent, max_depth=max_depth - 1) if s.elem else "z.unknown()"
            return _wrap_null(f"z.array({elem_code})")

        if t == "obj":
            if not s.fields:
                return _wrap_null("z.record(z.string(), z.unknown())")
            # Guard against map-like objects with high key cardinality
            if len(s.fields) > 30:
                return _wrap_null("z.record(z.string(), z.unknown())")
            lines = ["z.object({"]
            for k, child in sorted(s.fields.items()):
                cz = s_to_zod(child, indent=indent + 2, max_depth=max_depth - 1)
                if optional(s, k):
                    cz += ".optional()"
                lines.append(f"{inner_pad}{_safe_prop_key(k)}: {cz},")
            lines.append(f"{pad}}})")
            return _wrap_null("\n".join(lines))

    # Multi-type union
    simple_map = {
        "str": "z.string()",
        "int": "z.number().int()",
        "num": "z.number()",
        "bool": "z.boolean()",
    }
    if ts.issubset(simple_map.keys()):
        members = ", ".join(simple_map[t] for t in sorted(ts))
        return _wrap_null(f"z.union([{members}])")
    return _wrap_null("z.unknown()")


def _render_tool_file(ep: EndpointRecord, tool_name: str) -> str:
    camel = _camel_case(tool_name)
    display_name = " ".join(w.capitalize() for w in tool_name.split("_"))
    path_params = ep.path_params()
    has_query = ep.query_schema is not None and bool(ep.query_schema.fields)
    has_body = ep.method in ("POST", "PUT", "PATCH") and ep.req_body_schema is not None

    # Build input Zod fields
    input_fields: list[str] = []
    for p in path_params:
        input_fields.append(
            f"    {p}: z.string().min(1).describe({json.dumps(f'Path parameter {p}')}),"
        )
    if has_query and ep.query_schema is not None:
        for qk, qchild in sorted(ep.query_schema.fields.items()):
            qz = s_to_zod(qchild, indent=4, max_depth=2)
            if not qz.endswith(".optional()"):
                qz += ".optional()"
            input_fields.append(
                f"    {_safe_prop_key(qk)}: {qz}.describe({json.dumps(f'Query parameter {qk}')}),"
            )
    if has_body:
        body_z = s_to_zod(ep.req_body_schema, indent=4, max_depth=4)
        input_fields.append(
            f"    body: {body_z}.describe('JSON request body'),"
        )

    input_schema_code = (
        "z.object({})"
        if not input_fields
        else "z.object({\n" + "\n".join(input_fields) + "\n  })"
    )

    # OpenTabs requires output to be z.object(...); wrap non-object roots in { data: ... }
    res_is_obj = (
        ep.res_schema is not None
        and kind(ep.res_schema)[0] == {"obj"}
        and not kind(ep.res_schema)[1]
        and bool(ep.res_schema.fields)
        and len(ep.res_schema.fields) <= 30
    )
    if res_is_obj:
        output_schema_code = s_to_zod(ep.res_schema, indent=2, max_depth=5)
    else:
        inner = s_to_zod(ep.res_schema, indent=4, max_depth=5)
        output_schema_code = f"z.object({{\n    data: {inner},\n  }})"

    # Choose verified OpenTabs SDK fetch helper
    helper_map = {
        "GET": "fetchJSON",
        "POST": "postJSON",
        "PUT": "putJSON",
        "PATCH": "patchJSON",
        "DELETE": "deleteJSON",
    }
    fetch_fn = helper_map.get(ep.method, "fetchJSON")
    sdk_imports = ["defineTool", fetch_fn, "ToolError"]
    if has_query:
        sdk_imports.append("buildQueryString")
    if has_body:
        sdk_imports.append("stripUndefined")

    # Build path expression
    ts_path = ep.path_template
    for p in path_params:
        ts_path = ts_path.replace(
            "{" + p + "}", "${encodeURIComponent(String(params." + p + "))}"
        )

    handle_lines: list[str] = []
    if has_query and ep.query_schema is not None:
        q_keys = sorted(ep.query_schema.fields.keys())
        q_pairs = ", ".join(
            f"{_safe_prop_key(k)}: params.{k}" if re.match(r"^[a-zA-Z_$][a-zA-Z0-9_$]*$", k)
            else f"{json.dumps(k)}: params[{json.dumps(k)}]"
            for k in q_keys
        )
        handle_lines.append(f"    const qs = buildQueryString({{ {q_pairs} }});")
        handle_lines.append(f"    const url = `{ts_path}${{qs ? `?${{qs}}` : ''}}`;")
    else:
        handle_lines.append(f"    const url = `{ts_path}`;")

    if ep.method in ("POST", "PUT", "PATCH"):
        if has_body:
            handle_lines.append(
                f"    const raw = await {fetch_fn}<Record<string, unknown>>(url, stripUndefined(params.body as Record<string, unknown>));"
            )
        else:
            handle_lines.append(
                f"    const raw = await {fetch_fn}<Record<string, unknown>>(url, {{}});"
            )
    else:
        handle_lines.append(f"    const raw = await {fetch_fn}<Record<string, unknown>>(url);")

    handle_lines.append("    if (raw === undefined || raw === null) {")
    handle_lines.append("      throw ToolError.internal('Empty JSON response returned by endpoint');")
    handle_lines.append("    }")
    if res_is_obj:
        handle_lines.append("    return raw as any;")
    else:
        handle_lines.append("    return { data: raw } as any;")

    handle_sig = "async params => {" if input_fields else "async () => {"
    desc = f"{ep.method} {ep.path_template} on {ep.host} (compiled from {ep.hit_count} samples)."

    return (
        f"import {{ {', '.join(sdk_imports)} }} from '@opentabs-dev/plugin-sdk';\n"
        f"import {{ z }} from 'zod';\n\n"
        f"export const {camel} = defineTool({{\n"
        f"  name: {json.dumps(tool_name)},\n"
        f"  displayName: {json.dumps(display_name)},\n"
        f"  description: {json.dumps(desc)},\n"
        f"  icon: {json.dumps(_pick_icon(ep.method))},\n"
        f"  group: {json.dumps(ep.host)},\n"
        f"  input: {input_schema_code},\n"
        f"  output: {output_schema_code},\n"
        f"  handle: {handle_sig}\n"
        + "\n".join(handle_lines)
        + "\n  },\n});\n"
    )


def export_opentabs_plugin(
    *,
    db_path: str | Path = DEFAULT_DB_PATH,
    host: str | None = None,
    output_dir: str | Path = "./opentabs-export",
    plugin_name: str | None = None,
    include_mutations: bool = False,
) -> dict[str, Any]:
    """Export compiled endpoints from forge.db into a buildable OpenTabs plugin project."""
    store = ForgeStore(db_path)
    endpoints = store.list_endpoints(host=host, limit=200)
    if not include_mutations:
        endpoints = [ep for ep in endpoints if ep.method == "GET"]

    if not endpoints:
        raise ValueError(
            "Khong co endpoint phu hop trong forge.db de export. "
            "Hay chay `compile <file.har>` truoc hoac them --include-mutations."
        )

    hosts = sorted({ep.host.split(":")[0] for ep in endpoints})
    primary_host = host.split(":")[0] if host else hosts[0]
    slug = _slugify(plugin_name or primary_host.replace(".", "-"))
    display_name = _pascal_case(slug)
    class_name = f"{display_name}Plugin"

    pkg_dir = Path(output_dir) / f"opentabs-plugin-{slug}"
    tools_dir = pkg_dir / "src" / "tools"
    tools_dir.mkdir(parents=True, exist_ok=True)

    url_patterns = [f"*://*.{h}/*" if not h.startswith("www.") else f"*://{h}/*" for h in hosts]
    # Also include exact host pattern when no wildcard subdomain matches root
    for h in hosts:
        exact = f"*://{h}/*"
        if exact not in url_patterns:
            url_patterns.append(exact)

    used_names: set[str] = set()
    tool_entries: list[tuple[str, str, str]] = []  # (tool_name, camel_ident, file_kebab)

    for ep in endpoints:
        tname = _derive_tool_name(ep, used_names)
        camel = _camel_case(tname)
        kebab = tname.replace("_", "-")
        code = _render_tool_file(ep, tname)
        (tools_dir / f"{kebab}.ts").write_text(code, encoding="utf-8")
        tool_entries.append((tname, camel, kebab))

    # Write src/index.ts (strictly following OpenTabs noImplicitOverride + NodeNext .js imports)
    imports_block = "\n".join(
        f"import {{ {camel} }} from './tools/{kebab}.js';"
        for _, camel, kebab in tool_entries
    )
    tools_list = ", ".join(camel for _, camel, _ in tool_entries)
    index_ts = (
        "import { OpenTabsPlugin, type ToolDefinition } from '@opentabs-dev/plugin-sdk';\n"
        f"{imports_block}\n\n"
        f"class {class_name} extends OpenTabsPlugin {{\n"
        f"  readonly name = {json.dumps(slug)};\n"
        f"  readonly description = {json.dumps(f'Auto-compiled OpenTabs plugin for {primary_host}')};\n"
        f"  override readonly displayName = {json.dumps(display_name)};\n"
        f"  readonly urlPatterns = {json.dumps(url_patterns)};\n"
        f"  readonly tools: ToolDefinition[] = [{tools_list}];\n\n"
        "  async isReady(): Promise<boolean> {\n"
        "    // Update this check with a logged-in DOM selector or cookie check if needed.\n"
        "    return document.readyState === 'complete' || document.readyState === 'interactive';\n"
        "  }\n"
        "}\n\n"
        f"export default new {class_name}();\n"
    )
    (pkg_dir / "src" / "index.ts").write_text(index_ts, encoding="utf-8")

    # Write package.json matching OpenTabs auto-discovery convention
    package_json = {
        "name": f"opentabs-plugin-{slug}",
        "version": "0.1.0",
        "private": True,
        "type": "module",
        "main": "dist/adapter.iife.js",
        "keywords": ["opentabs-plugin"],
        "scripts": {
            "build": "tsc && opentabs-plugin build",
            "dev": "tsc --watch & opentabs-plugin build --watch",
            "type-check": "tsc --noEmit",
        },
        "dependencies": {
            "@opentabs-dev/plugin-sdk": "latest",
            "zod": "^3.24.0",
        },
        "devDependencies": {
            "@opentabs-dev/plugin-tools": "latest",
            "typescript": "^5.7.0",
        },
        "opentabs": {
            "displayName": display_name,
            "description": f"Auto-compiled OpenTabs plugin for {primary_host}",
            "urlPatterns": url_patterns,
        },
    }
    (pkg_dir / "package.json").write_text(
        json.dumps(package_json, indent=2) + "\n", encoding="utf-8"
    )

    # Write tsconfig.json matching OpenTabs strict + noImplicitOverride + NodeNext
    tsconfig = {
        "compilerOptions": {
            "target": "ES2022",
            "module": "NodeNext",
            "moduleResolution": "NodeNext",
            "strict": True,
            "noImplicitOverride": True,
            "esModuleInterop": True,
            "skipLibCheck": True,
            "outDir": "dist",
            "rootDir": "src",
        },
        "include": ["src/**/*.ts"],
    }
    (pkg_dir / "tsconfig.json").write_text(
        json.dumps(tsconfig, indent=2) + "\n", encoding="utf-8"
    )

    readme = (
        f"# opentabs-plugin-{slug}\n\n"
        f"Auto-compiled from `forge.db` for `{primary_host}` ({len(tool_entries)} tools).\n\n"
        "## Build & Register with OpenTabs\n\n"
        "```bash\n"
        f"cd opentabs-plugin-{slug}\n"
        "npm install\n"
        "npm run build\n"
        "opentabs status\n"
        "```\n"
    )
    (pkg_dir / "README.md").write_text(readme, encoding="utf-8")

    return {
        "plugin_dir": str(pkg_dir.resolve()),
        "package_name": f"opentabs-plugin-{slug}",
        "hosts": hosts,
        "tools_exported": [t[0] for t in tool_entries],
        "count": len(tool_entries),
    }