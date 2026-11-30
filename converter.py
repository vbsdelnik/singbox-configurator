#!/usr/bin/env python3
"""Build a sing-box config from VLESS share links using a JSONC template."""

import argparse
import base64
import binascii
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import unicodedata
import uuid
from contextlib import ExitStack
from datetime import datetime, timezone
from itertools import chain
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qsl, unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

LIMIT = 4 * 1024 * 1024
FINGERPRINTS = ("chrome", "firefox", "edge", "safari", "360", "qq",
                "ios", "android", "random", "randomized")
TEMPLATE = Path(__file__).with_name("template.jsonc")
TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*[\s\S]*?\*/|[,\[\]{}]|[^"\s/,\[\]{}]+|\S')
MARKER = re.compile(r"(?:/\*+|//)\s*(@ParserSTART|@ParserEND)\s*(?:\*/)?$")
SLOT = "@VLESS@"
PROBE = "__sing_box_converter_marker__"


class ConversionError(Exception):
    """An error whose message is safe to print."""


def strict_json(source):
    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            raise ConversionError("Template contains a duplicate JSON key.")
        return result

    def reject_constant(_):
        raise ConversionError("Template contains a non-JSON number.")

    tokens = [match.group() for match in TOKEN.finditer(source)
              if not match.group().startswith(("//", "/*"))]
    cleaned = " ".join(token for index, token in enumerate(tokens)
                       if not (token == "," and index and tokens[index - 1] not in ("[", "{", ",")
                               and tokens[index + 1:index + 2] in (["]"], ["}"])))
    try:
        return json.loads(cleaned, object_pairs_hook=pairs, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise ConversionError("Invalid JSONC template.") from None


def read_template(source):
    markers = [(MARKER.fullmatch(match.group())[1], match)
               for match in TOKEN.finditer(source) if MARKER.fullmatch(match.group())]
    if [name for name, _ in markers] != ["@ParserSTART", "@ParserEND"]:
        raise ConversionError("Template needs one ordered @ParserSTART/@ParserEND pair.")
    start, end = (match for _, match in markers)
    body = source[start.end():end.start()]
    block = strict_json("[" + body + "]")
    tokens = [match.group() for match in TOKEN.finditer(body)
              if not match.group().startswith(("//", "/*"))]
    separator = "," if tokens[-1:] == [","] else ""
    probe = strict_json(source[:start.start()] + json.dumps({PROBE: True})
                        + separator + source[end.end():])
    config = strict_json(source)
    if not isinstance(config, dict) or not isinstance(probe, dict):
        raise ConversionError("Template must be a JSON object.")
    outbounds = config.get("outbounds")
    located = probe.get("outbounds")
    marker = {PROBE: True}
    if not isinstance(outbounds, list) or not isinstance(located, list) or located.count(marker) != 1:
        raise ConversionError("Parser markers must enclose whole entries in outbounds.")
    index = located.index(marker)
    before, after = located[:index], located[index + 1:]
    if before + block + after != outbounds:
        raise ConversionError("Parser markers must enclose whole entries in outbounds.")
    return config, before, block, after


def decode_base64(value):
    raw = value.encode("ascii")
    if b"=" not in raw:
        raw += b"=" * (-len(raw) % 4)
    return base64.b64decode(raw, altchars=b"-_", validate=True)


def subscription_lines(data):
    try:
        source = data.decode("utf-8-sig").strip()
        if not re.search(r"(?im)^\s*[a-z][a-z0-9+.-]*://", source):
            source = decode_base64("".join(source.split())).decode("utf-8-sig")
    except (UnicodeError, ValueError, binascii.Error):
        raise ConversionError("Expected a plain-text or Base64 subscription.") from None
    return [line.strip() for line in source.splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def checked_url(value, allow_http):
    try:
        url = urlsplit(value)
        if (url.scheme in ({"https", "http"} if allow_http else {"https"})
                and url.hostname and url.username is None and url.password is None
                and not url.fragment and not any(ord(c) < 33 or ord(c) == 127 for c in value)):
            return
    except ValueError:
        pass
    raise ConversionError("Invalid subscription URL. HTTPS is required unless --allow-http is set.")


class SubscriptionRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        checked_url(newurl, False)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def read_limited(stream):
    data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ConversionError("Input exceeds the 4 MiB limit.")
    return data


def fetch_subscription(url, allow_http):
    checked_url(url, allow_http)
    request = Request(url, headers={"Accept": "text/plain", "User-Agent": "sing-box-converter/1"})
    try:
        with build_opener(SubscriptionRedirect()).open(request, timeout=15) as response:
            return read_limited(response)
    except HTTPError as error:
        error.close()
        raise ConversionError(f"Subscription download failed (HTTP {error.code}).") from None
    except (OSError, ValueError):
        raise ConversionError("Subscription download failed.") from None


def parse_vless(uri):
    try:
        if re.search(r"%(?![0-9a-fA-F]{2})", uri) or any(ord(c) < 32 for c in uri):
            raise ValueError
        url = urlsplit(uri)
        if (url.scheme != "vless" or url.password is not None or url.path not in ("", "/")
                or not url.hostname or not url.port or not url.username
                or re.search(r"[\s%/\\@]", url.hostname)):
            raise ValueError
        server = url.hostname.encode("idna").decode("ascii")
        port = url.port
        account = str(uuid.UUID(unquote(url.username, errors="strict")))
        pairs = parse_qsl(url.query, keep_blank_values=True, errors="strict", max_num_fields=100)
        params = dict(pairs)
        if any(ord(c) < 32 or ord(c) == 127 for key, value in pairs for c in key + value):
            raise ValueError
        label = unquote(url.fragment, errors="strict")
    except (ValueError, UnicodeError):
        raise ConversionError("Invalid VLESS URI, UUID, host, port or escaping.") from None
    if len(params) != len(pairs):
        raise ConversionError("VLESS query contains a duplicate parameter.")
    if params.get("encryption", "none") not in ("", "none"):
        raise ConversionError("Unsupported VLESS encryption.")
    if any(params.get(key) for key in ("pqv", "mldsa65Verify", "testseed", "ech", "pcs", "cs",
                                       "pinSHA256", "vcn", "fm")):
        raise ConversionError("Unsupported VLESS verification, TLS or masking options.")
    flow = params.get("flow", "")
    transport = params.get("type") or "tcp"
    security = params.get("security") or "none"
    if flow not in ("", "xtls-rprx-vision"):
        raise ConversionError("Unsupported VLESS flow.")
    if flow and (transport not in ("raw", "tcp") or security not in ("tls", "reality")):
        raise ConversionError("Vision requires raw TCP with TLS or REALITY.")
    node = {"type": "vless", "server": server, "server_port": port, "uuid": account}
    if flow:
        node["flow"] = flow
    add_tls(node, params, security)
    add_transport(node, params, transport)
    label = "".join(c for c in label if not unicodedata.category(c).startswith("C")).strip()[:80]
    return label or "VLESS", node


def add_tls(node, params, security):
    if security not in ("none", "tls", "reality"):
        raise ConversionError("Unsupported VLESS security mode.")
    if params.get("allowInsecure", "").lower() not in ("", "0", "false"):
        raise ConversionError("TLS certificate verification cannot be disabled by a link.")
    if security == "none":
        return
    tls = {"enabled": True}
    if params.get("sni"):
        tls["server_name"] = params["sni"]
    if params.get("alpn"):
        tls["alpn"] = [part.strip() for part in params["alpn"].split(",") if part.strip()]
    if params.get("fp") or security == "reality":
        fingerprint = params.get("fp") or "chrome"
        if fingerprint not in FINGERPRINTS:
            raise ConversionError("Unsupported uTLS fingerprint.")
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    if security == "reality":
        key, short_id = params.get("pbk", ""), params.get("sid", "")
        try:
            decoded = decode_base64(key)
        except (UnicodeError, ValueError, binascii.Error):
            raise ConversionError("Invalid REALITY public key.") from None
        if len(decoded) != 32:
            raise ConversionError("REALITY requires a 32-byte public key.")
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", short_id):
            raise ConversionError("Invalid REALITY short ID.")
        if not params.get("sni"):
            raise ConversionError("REALITY requires SNI.")
        tls["reality"] = {
            "enabled": True,
            "public_key": base64.urlsafe_b64encode(decoded).decode().rstrip("="),
            "short_id": short_id.lower(),
        }
    node["tls"] = tls


def add_transport(node, params, transport):
    if transport in ("tcp", "raw"):
        if params.get("headerType", "") not in ("", "none"):
            raise ConversionError("Unsupported TCP header mode.")
        return
    if transport not in ("ws", "grpc", "http", "h2", "httpupgrade"):
        raise ConversionError("Unsupported VLESS transport.")
    if transport == "grpc":
        if params.get("mode") not in (None, "", "gun") or params.get("multiMode") not in (None, "", "false", "0") or params.get("authority"):
            raise ConversionError("Unsupported gRPC mode or authority.")
        node["transport"] = {"type": "grpc", "service_name": params.get("serviceName", "")}
        return
    options = {"type": "http" if transport == "h2" else transport,
               "path": params.get("path") or "/"}
    host = params.get("host")
    if host:
        if options["type"] == "http":
            options["host"] = [part.strip() for part in host.split(",") if part.strip()]
        elif transport == "httpupgrade":
            options["host"] = host
        else:
            options["headers"] = {"Host": host}
    if transport == "ws" and "?ed=" in options["path"]:
        path, early_data = options["path"].rsplit("?ed=", 1)
        if not re.fullmatch(r"[0-9]{1,5}", early_data) or int(early_data) > 65535:
            raise ConversionError("Invalid WebSocket early data size.")
        options.update(path=path or "/", max_early_data=int(early_data),
                       early_data_header_name="Sec-WebSocket-Protocol")
    node["transport"] = options


def build_config(template, links):
    config, before, block, after = read_template(template)
    endpoints = config.get("endpoints", [])
    if not isinstance(endpoints, list):
        raise ConversionError("Template endpoints must be an array.")
    reserved, old_nodes = set(), {SLOT}
    for item, dynamic in chain(((item, True) for item in block),
                               ((item, False) for item in before + after + endpoints)):
        if not isinstance(item, dict) or not isinstance(item.get("tag"), str) or not item["tag"]:
            raise ConversionError("Each template outbound or endpoint needs a tag.")
        tag = item["tag"]
        if tag in reserved or tag in old_nodes:
            raise ConversionError("Template contains duplicate or reserved tags.")
        if dynamic and item.get("type") == "vless":
            old_nodes.add(tag)
        else:
            reserved.add(tag)

    nodes, tags, seen = [], [], set()
    used = reserved | old_nodes
    for location, link in links:
        try:
            label, node = parse_vless(link)
        except ConversionError as error:
            raise ConversionError(f"{location}: {error}") from None
        identity = json.dumps(node, sort_keys=True)
        if identity in seen:
            continue
        seen.add(identity)
        tag, suffix = label, 2
        while tag in used:
            tag = f"{label} ({suffix})"
            suffix += 1
        used.add(tag)
        tags.append(tag)
        nodes.append({"tag": tag, **node})
    if not nodes:
        raise ConversionError("No VLESS nodes found.")

    valid_tags = reserved | set(tags)
    groups = []
    for item in block:
        kind = item.get("type")
        if kind == "vless":
            continue
        if kind not in ("urltest", "selector"):
            raise ConversionError("Parser region supports VLESS, selector and urltest entries.")
        members = item.get("outbounds")
        if not isinstance(members, list) or not all(isinstance(tag, str) for tag in members):
            raise ConversionError("Template group outbounds must be an array of tags.")
        expanded = [node_tag for member in members
                    for node_tag in (tags if member in old_nodes else [member])]
        group = {**item, "outbounds": list(dict.fromkeys(expanded))}
        if not expanded or item["tag"] in expanded or not set(expanded) <= valid_tags:
            raise ConversionError("Template group contains an invalid outbound reference.")
        if kind == "selector" and "default" in item:
            default = item["default"]
            if not isinstance(default, str):
                raise ConversionError("Template selector default must be a tag.")
            group["default"] = tags[0] if default in old_nodes else default
            if group["default"] not in expanded:
                raise ConversionError("Template selector default must be a group member.")
        groups.append(group)

    config["outbounds"] = before + nodes + groups + after
    clash = config.get("experimental", {})
    clash = clash.get("clash_api", {}) if isinstance(clash, dict) else {}
    if isinstance(clash, dict) and clash.get("external_controller") and not clash.get("secret"):
        clash["secret"] = secrets.token_urlsafe(24)
    return config, len(nodes)


def save_or_check_config(config, destination, checker):
    # Only actual writes need staging on the same filesystem as the output.
    staging_dir = None if checker else destination.parent
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=".sing-box-",
                                     suffix=".json", dir=staging_dir, delete=False) as stream:
        staged = Path(stream.name)
    try:
        with staged.open("w", encoding="utf-8") as stream:
            json.dump(config, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
        if not checker:
            staged.replace(destination)
            return
        workdir = destination.parent if destination.parent.is_dir() else Path.cwd()
        try:
            result = subprocess.run([checker, "check", "-c", str(staged.absolute())],
                                    cwd=workdir, timeout=30,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired):
            raise ConversionError("Could not run sing-box check.") from None
        if result.returncode:
            raise ConversionError("sing-box check rejected the configuration.") from None
    finally:
        staged.unlink(missing_ok=True)


def report_check_result(passed, total):
    print(f"sing-box check: {passed} of {total} configuration(s) passed. No output files written.",
          file=sys.stderr)
    if passed == total:
        print("Run the same command without --check to save the output.", file=sys.stderr)


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default message can contain entire secret-bearing arguments.
        super().error("Invalid or missing arguments. Run with --help.")


def load_input(name):
    if name == "-":
        return read_limited(sys.stdin.buffer)
    with Path(name).open("rb") as stream:
        return read_limited(stream)


def input_files(source, template_path):
    if source.is_dir():
        files = sorted(path for path in source.iterdir()
                       if not path.name.startswith(".") and not path.is_symlink()
                       and path.is_file() and path.resolve() != template_path.resolve())
    else:
        files = [source] if source.is_file() else []
    if not files:
        raise ConversionError("No input files found.")
    return files


def override_fingerprint(links, fingerprint):
    if fingerprint is None:
        return links
    result = []
    for location, uri in links:
        try:
            url = urlsplit(uri)
            params = parse_qsl(url.query, keep_blank_values=True, max_num_fields=100)
        except ValueError:
            raise ConversionError(f"{location}: Invalid VLESS URI.") from None
        if dict(params).get("security") in ("tls", "reality"):
            base, separator, fragment = uri.partition("#")
            address, _, query = base.partition("?")
            parameters = [("fp=" + fingerprint) if unquote(part.split("=", 1)[0]) == "fp"
                          else part for part in query.split("&") if part]
            if not any(key == "fp" for key, _ in params):
                parameters.append("fp=" + fingerprint)
            uri = address + "?" + "&".join(parameters) + (separator + fragment if separator else "")
        result.append((location, uri))
    return result


def vless_entries(data, source):
    entries = subscription_lines(data)
    links = [(f"Input {source}, entry {index}", link)
             for index, link in enumerate(entries, 1) if link.lower().startswith("vless:")]
    return links, len(entries) - len(links)


def fetch_url_file(path, allow_http):
    url = load_input(str(path)).decode("utf-8-sig").strip()
    return fetch_subscription(url, allow_http)


def write_links(links, destination):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=".subscription-",
                                     dir=destination.parent, delete=False) as stream:
        staged = Path(stream.name)
    try:
        with staged.open("w", encoding="utf-8") as stream:
            stream.writelines(link + "\n" for _, link in links)
        staged.replace(destination)
    finally:
        staged.unlink(missing_ok=True)


def process_files(files, output_dir, template_path, template, checker, subscription, allow_http, audit, fingerprint=None):
    destinations = [output_dir / (path.name if subscription else path.stem + ".json") for path in files]
    names = {unicodedata.normalize("NFC", path.name).casefold() for path in destinations}
    if len(names) != len(destinations):
        raise ConversionError("Multiple input files would produce the same output filename.")
    protected = {path.resolve() for path in [template_path, *files]}
    if any(path.resolve() in protected for path in destinations):
        raise ConversionError("Output must differ from template and input files.")

    if not checker:
        output_dir.mkdir(exist_ok=True)
    completed = 0
    for index, (path, destination) in enumerate(zip(files, destinations), 1):
        try:
            data = fetch_url_file(path, allow_http) if subscription else load_input(str(path))
            links, skipped = vless_entries(data, index)
            if skipped and not subscription:
                raise ConversionError("Expected a file containing VLESS URIs.")
            links = override_fingerprint(links, fingerprint)
            config, _ = build_config(template, links)
            if subscription and not checker:
                write_links(links, destination)
            else:
                save_or_check_config(config, destination, checker)
        except ConversionError as error:
            audit(f"input {index}: {error}")
            print(f"Error in input file {index}: {error}", file=sys.stderr)
        except (OSError, UnicodeError, ValueError, RuntimeError):
            audit(f"input {index}: read or write failed")
            print(f"Error in input file {index}: could not read input or write configuration.",
                  file=sys.stderr)
        else:
            completed += 1
    audit(f"completed {completed} of {len(files)} input(s)")
    if checker:
        report_check_result(completed, len(files))
    else:
        result = "VLESS list(s)" if subscription else "configuration(s)"
        print(f"Saved {completed} of {len(files)} {result} in {output_dir.name}/.", file=sys.stderr)
    return int(completed != len(files))


def publish_batch(outputs, audit):
    with ExitStack() as cleanup:
        staged = []
        for destination, content in outputs:
            if not destination.parent.exists():
                destination.parent.mkdir()
                cleanup.callback(remove_empty_directory, destination.parent)
            with tempfile.NamedTemporaryFile(prefix=".converter-", dir=destination.parent,
                                             delete=False) as stream:
                temporary = Path(stream.name)
                cleanup.callback(temporary.unlink, missing_ok=True)
                stream.write(content)
            backup = None
            if destination.exists():
                with tempfile.NamedTemporaryFile(prefix=".converter-", dir=destination.parent,
                                                 delete=False) as stream:
                    backup = Path(stream.name)
                # Keep backups private. Restore file contents and mode on rollback.
                cleanup.callback(backup.unlink, missing_ok=True)
                shutil.copyfile(destination, backup)
            staged.append((temporary, destination, backup,
                           destination.stat().st_mode if backup else None))

        published = []
        try:
            for temporary, destination, backup, mode in staged:
                published.append((destination, backup, mode))
                temporary.replace(destination)
        except (OSError, KeyboardInterrupt):
            failed = 0
            for destination, backup, mode in reversed(published):
                try:
                    if backup is None:
                        destination.unlink(missing_ok=True)
                    else:
                        backup.replace(destination)
                        destination.chmod(mode)
                except OSError:
                    failed += 1
            if failed:
                # Leave the remaining staged files and backups available for recovery.
                cleanup.pop_all()
                audit(f"rollback incomplete for {failed} output(s); recovery files retained")
                raise ConversionError("Rollback incomplete. Recovery files were retained.") from None
            audit(f"rolled back {len(published)} output(s)")
            raise


def remove_empty_directory(path):
    try:
        path.rmdir()
    except OSError:
        pass


def write_subscription_json(files, template_path, template, checker, allow_http, audit, fingerprint=None):
    links_dir = Path("vless-links").absolute()
    json_dir = Path("json").absolute()
    pairs = [(links_dir / path.name, json_dir / (path.stem + ".json")) for path in files]
    protected = {path.resolve() for path in [template_path, *files]}
    targets = set()
    for destination in chain.from_iterable(pairs):
        resolved = destination.resolve()
        key = unicodedata.normalize("NFC", str(resolved)).casefold()
        if key in targets or resolved in protected:
            raise ConversionError("Conflicting input or output filenames.")
        if destination.is_symlink() or (destination.exists() and not destination.is_file()):
            raise ConversionError("Output destination must be a regular file.")
        targets.add(key)

    outputs = []
    audit(f"preparing {len(files)} subscription(s)")
    for index, (path, (links_path, json_path)) in enumerate(zip(files, pairs), 1):
        try:
            data = fetch_url_file(path, allow_http)
            audit(f"subscription {index}: downloaded")
            links, _ = vless_entries(data, index)
            links = override_fingerprint(links, fingerprint)
            config, count = build_config(template, links)
            if checker:
                save_or_check_config(config, json_path, checker)
            else:
                outputs.extend([
                    (links_path, "".join(link + "\n" for _, link in links).encode("utf-8")),
                    (json_path, (json.dumps(config, ensure_ascii=False, indent=2, allow_nan=False)
                                 + "\n").encode("utf-8")),
                ])
            audit(f"subscription {index}: {'validated' if checker else 'converted'} ({count} node(s))")
        except ConversionError as error:
            raise ConversionError(f"Subscription {index}: {error}") from None

    if checker:
        report_check_result(len(files), len(files))
    else:
        audit(f"publishing {len(outputs)} output(s)")
        publish_batch(outputs, audit)
        print(f"Saved {len(files)} VLESS list(s) and {len(files)} JSON configuration(s).", file=sys.stderr)
    return 0


def main(argv=None):
    try:
        with open("converter.log", "a", encoding="utf-8",
                  opener=lambda path, flags: os.open(path, flags, 0o600)) as journal:
            operation = uuid.uuid4().hex[:12]

            def audit(message):
                timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
                journal.write(f"{timestamp} [{operation}] {message}\n")
                journal.flush()

            audit("started")
            try:
                result = run(argv, audit)
            except SystemExit as error:
                audit(f"finished with exit code {error.code}")
                raise
            except KeyboardInterrupt:
                audit("interrupted")
                print("Error: operation interrupted.", file=sys.stderr)
                return 130
            audit(f"finished with exit code {result}")
            return result
    except OSError:
        print("Error: could not write converter.log.", file=sys.stderr)
        return 1


def run(argv, audit):
    parser = SafeParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("-t", "--template", type=Path, default=TEMPLATE, metavar="PATH",
                        help="Use the specified JSONC template.")
    parser.add_argument("-o", "--output", type=Path, metavar="PATH",
                        help="Combine sources into one JSON file at PATH.")
    parser.add_argument("-l", "--vless", action="extend", nargs="+", default=[], metavar="URI",
                        help="Read one or more space-separated VLESS links. Use with -o.")
    parser.add_argument("-s", "--subscription", action="append", default=[], metavar="PATH",
                        help="Fetch subscriptions from a single file or all files in a directory, "
                             "writing the resulting VLESS links to vless-links/<input_filename>. "
                             "Use -o to combine subscriptions into one JSON file.")
    parser.add_argument("-u", "--url", dest="subscription_url", action="extend", nargs="+",
                        default=[], metavar="URL",
                        help="Read one or more space-separated subscription URLs. Use with -o.")
    parser.add_argument("-i", "--input", action="append", default=[], metavar="PATH",
                        help="Convert VLESS links from a single file or all files in a directory, "
                             "writing one JSON per input file to json/<input_filename>.json. "
                             "Use -o to combine input files or stdin (-) into one JSON file.")
    parser.add_argument("-c", "--check", metavar="SING_BOX",
                        help="Validate with sing-box without saving output.")
    parser.add_argument("-a", "--allow-http", action="store_true",
                        help="Allow direct HTTP requests to subscription URLs.")
    parser.add_argument("-w", "--write-json", action="store_true",
                        help="With --subscription, save both VLESS links and JSON as one operation.")
    parser.add_argument("-F", "--fingerprint", choices=FINGERPRINTS, metavar="NAME",
                        help="Override the TLS/REALITY fingerprint in JSON and saved VLESS links.")
    args = parser.parse_args(argv)
    # Keep accepting raw URLs supplied through the older --subscription syntax.
    subscription_paths = []
    for value in args.subscription:
        if value.lower().startswith(("https://", "http://")):
            args.subscription_url.append(value)
        else:
            subscription_paths.append(value)
    if not (args.vless or args.subscription_url or subscription_paths or args.input) or args.input.count("-") > 1:
        parser.error("")
    if args.output is None and (len(args.input + subscription_paths) != 1 or "-" in args.input
                                or args.vless or args.subscription_url):
        parser.error("")
    if args.write_json and (len(subscription_paths) != 1 or args.output is not None):
        parser.error("")
    mode = ("subscription transaction" if args.write_json else "combined JSON" if args.output
            else "subscription refresh" if subscription_paths else "file conversion")
    audit(f"mode: {mode}; dry run: {bool(args.check)}")
    with ExitStack() as cleanup:
        if not args.check:
            lock = Path(".converter.lock")
            try:
                lock.mkdir()
            except OSError:
                audit("could not acquire write lock")
                print("Error: could not acquire .converter.lock.", file=sys.stderr)
                return 1
            cleanup.callback(lock.rmdir)
        return execute(args, subscription_paths, audit)


def execute(args, subscription_paths, audit):
    try:
        template = load_input(str(args.template)).decode("utf-8-sig")
        checker = args.check
        if checker and "/" in checker:
            checker = str(Path(checker).absolute())
        subscription_files = [file for name in subscription_paths
                              for file in input_files(Path(name), args.template)]
        if args.write_json:
            return write_subscription_json(subscription_files, args.template, template, checker,
                                           args.allow_http, audit, args.fingerprint)
        if args.output is None:
            files = subscription_files or input_files(Path(args.input[0]), args.template)
            output_dir = Path("vless-links" if subscription_files else "json").absolute()
            return process_files(files, output_dir, args.template, template, checker,
                                 bool(subscription_files), args.allow_http, audit, args.fingerprint)

        destination = args.output.absolute()
        input_paths = [args.template, *subscription_files, *(Path(name) for name in args.input if name != "-")]
        if any(destination.resolve() == path.resolve() for path in [*input_paths, Path("converter.log")]):
            raise ConversionError("Output must differ from template and input files.")
        links = [(f"VLESS argument {i}", link.strip()) for i, link in enumerate(args.vless, 1)]
        payloads = (load_input(name) for name in args.input)
        subscriptions = (fetch_subscription(url, args.allow_http)
                         for url in args.subscription_url)
        local_subscriptions = (fetch_url_file(path, args.allow_http) for path in subscription_files)
        skipped = 0
        for source, data in enumerate(chain(payloads, subscriptions, local_subscriptions), 1):
            entries, ignored = vless_entries(data, source)
            links.extend(entries)
            skipped += ignored
        links = override_fingerprint(links, args.fingerprint)
        config, count = build_config(template, links)
        save_or_check_config(config, destination, checker)
    except ConversionError as error:
        audit(f"error: {error}")
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except (OSError, UnicodeError, ValueError, RuntimeError):
        audit("error: could not read inputs or write the configuration")
        print("Error: could not read inputs or write the configuration.", file=sys.stderr)
        return 1
    if checker:
        report_check_result(1, 1)
    else:
        print(f"Saved configuration with {count} VLESS node(s).", file=sys.stderr)
    if skipped:
        print(f"Skipped {skipped} non-VLESS subscription entries.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
