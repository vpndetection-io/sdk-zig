#!/bin/bash

# Checks the hand-written response model against the pinned OpenAPI spec.
#
# Nothing generates this client, so the model is kept in step by hand and this is
# what catches a spec that moved: a property added, one removed, or one whose
# optionality changed. Run it after scripts/download-spec.sh, and edit the file it
# names until it passes.
#
# Every schema an answer this client reads refers to, however deeply, is checked
# against the struct PAIRS names for it, or is named in EXCEPTIONS with why no
# struct holds it. One in neither fails: a member nobody declares is dropped with
# every test green. The account operations under /api/v1/iam/ are deliberately
# left out, since this client calls none of them.
#
# Optionality is read the way the model spells it: a Zig field with a default is
# optional, one without is required, and a nullable property has to be an
# optional type, with a default or without, since it still has to parse when it
# arrives as null. The one exception is a member the spec requires that keeps a
# default, so a caller can still write the struct out: it counts as required here
# only while a `.required = true` row in src/strict.zig makes the decoder refuse
# an answer without it.

set -euo pipefail

cd "$(dirname "$0")/.."

SPEC="${SPEC:-spec/openapi.yaml}"

# The comparison is indentation-driven rather than a YAML parse, so it needs no
# dependency beyond python. Schema names sit at four spaces, their keys at six,
# property names at eight, and a property's own keys at ten.
python3 - "$SPEC" <<'PY'
import re
import sys

spec_path = sys.argv[1]

# <spec schema>: (<zig struct>, <file>). `LookupResponse` is `Answer` in the
# model, and a token answer is read into a private struct under its wire names.
PAIRS = {
    "LookupResponse": ("Answer", "src/lookup.zig"),
    "TokenResponse": ("WireTokenResponse", "src/oauth.zig"),
}
for schema in (
    "VpnDetail", "ClassDetail", "ProxyDetail", "IspproxyDetail", "PubproxyDetail", "Location", "Asn",
    "UserAgentVerdict", "BotDetail", "CarrierDetail", "SatelliteDetail", "SshDetail", "SmtpDetail",
    "WebDetail", "DnsResolverDetail", "BitTorrentDetail", "Company", "AbuseContact",
):
    PAIRS[schema] = (schema, "src/lookup.zig")
for schema in (
    "Database", "DatabaseVersion", "DatabaseFormatSize", "DatabaseMetadata", "DatabaseMetadataColumn",
    "DbChecksums", "Download",
):
    PAIRS[schema] = (schema, "src/database.zig")
for schema in ("Entitlement", "EntitlementApikey", "EntitlementPlan", "EntitlementUsage"):
    PAIRS[schema] = (schema, "src/entitlement.zig")
for schema in ("OauthMetadata", "DeviceAuthorization", "ClientRegistration"):
    PAIRS[schema] = (schema, "src/oauth.zig")

# Reached from an answer and held by no struct, each for the reason given.
EXCEPTIONS = {
    "DatabaseFormat": "a response enum, read as a string",
    "Standing": "a response enum, read as a string",
    "BatchLookupResponse": "read as its two maps, each entry by hand (src/client.zig)",
    "BatchLookupError": "a batch entry's failure, read by hand (src/client.zig)",
}

# The answers the client reads are the 2xx responses of every path but these.
SKIPPED_PATHS = ("/api/v1/iam/",)


# The lines of each component in `section` (schemas, responses), by name.
def components(lines, section):
    found, inside, name = {}, False, None
    for line in lines:
        if re.match(rf"^  {section}:", line):
            inside = True
            continue
        if inside and re.match(r"^  \S", line):
            inside = False
        if not inside:
            continue
        top = re.match(r"^    ([A-Za-z0-9_]+):", line)
        if top:
            name = top.group(1)
            found[name] = []
        elif name:
            found[name].append(line)
    return found


# Every schema the 2xx responses refer to, directly or through other schemas.
def answered_schemas(lines):
    shared = {section: components(lines, section) for section in ("schemas", "responses")}
    queue, inside, path, status = [], False, "", ""
    for line in lines:
        if re.match(r"^[a-z]", line):
            inside = line.startswith("paths:")
            continue
        if not inside:
            continue
        if re.match(r"^  \S", line):
            path, status = line.strip().rstrip(":"), ""
            continue
        code = re.match(r"^        '?(\d{3}|default)'?:", line)
        if code:
            status = code.group(1)
        elif re.match(r"^      \S", line):
            status = ""
        if status.startswith("2") and not path.startswith(SKIPPED_PATHS):
            queue += re.findall(r"#/components/(schemas|responses)/([A-Za-z0-9_]+)", line)
    reached = []
    while queue:
        section, name = queue.pop(0)
        if (section, name) in reached:
            continue
        reached.append((section, name))
        for line in shared[section].get(name, []):
            queue += re.findall(r"#/components/(schemas|responses)/([A-Za-z0-9_]+)", line)
    return [name for section, name in reached if section == "schemas"]


def spec_members(lines, schema):
    members, required, nullable = set(), set(), set()
    inside, mode, current = False, None, None
    for line in lines:
        if line.rstrip() == f"    {schema}:":
            inside = True
            continue
        if not inside:
            continue
        if re.match(r"^    [A-Za-z]", line):
            break
        if line.startswith("      required:"):
            mode = "required"
            continue
        if line.startswith("      properties:"):
            mode = "properties"
            continue
        if re.match(r"^      [a-z]", line):
            mode = None
        if mode == "required" and line.startswith("        - "):
            required.add(line.split()[1])
        elif mode == "properties":
            name = re.match(r"^        ([a-z0-9_]+(?::[a-z0-9_]+)?):", line)
            if name:
                current = name.group(1)
                members.add(current)
            elif line.startswith("          nullable: true") and current:
                nullable.add(current)
    return {
        (name, "nullable" if name in nullable else "required" if name in required else "optional")
        for name in members
    }


# (<file>, <struct>, <member>) for every member src/strict.zig's table requires
# on the wire though its struct gives it a default.
def wire_required():
    rows = set()
    for line in open("src/strict.zig"):
        row = re.match(r'^\s*\.\{ \.T = ([a-z_]+)\.([A-Za-z]+), \.name = "([a-z0-9_]+)",(.*)\},', line)
        if row and ".required = true" in row.group(4):
            rows.add((f"src/{row.group(1)}.zig", row.group(2), row.group(3)))
    return rows


def model_members(lines, struct, schema, model_path):
    members = set()
    inside = False
    for line in lines:
        if re.match(rf"^(pub )?const {struct} = struct \{{$", line.rstrip()):
            inside = True
            continue
        if not inside:
            continue
        if line.startswith("};"):
            break
        field = re.match(r'^    (@"[^"]+"|[a-z0-9_]+): (\??)', line)
        if field:
            name, optional_type, defaulted = field.group(1).strip('@"'), field.group(2) == "?", " = " in line
            if defaulted and (model_path, struct, name) in required_on_wire:
                defaulted = False
            members.add((name, model_kind(schema, name, optional_type, defaulted)))
    return members


# The model's side in the spec's words, so the two sets compare directly. A
# nullable member needs an optional type and no particular default.
def model_kind(schema, name, optional_type, defaulted):
    if optional_type and spec_kinds.get((schema, name)) == "nullable":
        return "nullable"
    return "optional" if defaulted else "required"


def render(members):
    return sorted(f"{name}{'' if kind == 'optional' else ' ' + kind}" for name, kind in members)


spec = open(spec_path).readlines()
required_on_wire = wire_required()
models = {}
spec_kinds = {}
for schema in PAIRS:
    for name, kind in spec_members(spec, schema):
        spec_kinds[(schema, name)] = kind
failed = False
answered = answered_schemas([line.rstrip("\n") for line in spec])
if not answered:
    print(f"  FAIL no answer found in {spec_path}", file=sys.stderr)
    failed = True
for schema in answered:
    if schema not in PAIRS and schema not in EXCEPTIONS:
        print(f"  FAIL {schema}: an answer holds it, and PAIRS and EXCEPTIONS do not name it", file=sys.stderr)
        failed = True
for schema, (struct, model_path) in PAIRS.items():
    if model_path not in models:
        models[model_path] = open(model_path).readlines()
    want, got = spec_members(spec, schema), model_members(models[model_path], struct, schema, model_path)
    if not want:
        print(f"  FAIL {schema} -> {struct}: no such schema in {spec_path}", file=sys.stderr)
        failed = True
        continue
    if want == got:
        print(f"  ok   {schema} -> {struct} ({len(want)} members)")
        continue
    failed = True
    print(f"  FAIL {schema} -> {struct}", file=sys.stderr)
    print("       'required' means the model field has no default, 'nullable' an optional type", file=sys.stderr)
    for member in sorted(set(render(want)) - set(render(got))):
        print(f"       spec only:  {member}", file=sys.stderr)
    for member in sorted(set(render(got)) - set(render(want))):
        print(f"       model only: {member}", file=sys.stderr)

if failed:
    print(f"==> DRIFT between {spec_path} and the model", file=sys.stderr)
    sys.exit(1)
print(f"==> the model matches {spec_path} across {len(PAIRS)} schemas")
PY
