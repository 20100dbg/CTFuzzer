#!/usr/bin/env python3
import argparse
import os
import re
import string
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup, Comment
from Levenshtein import ratio
import requests
import urllib3
import shlex
import subprocess


_CLEAN_TARGET_RE = re.compile(r"^[A-Za-z0-9._~:/@-]+$")

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
IGNORE_HEADERS = {"date", "etag", "connection", "content-length", "content-type", "keep-alive"}
URL_ATTRS: dict[str, tuple[str, ...]] = {
    "a": ("href",),
    "area": ("href",),
    "link": ("href",),
    "img": ("src", "data-src"),
    "script": ("src",),
    "iframe": ("src",),
    "source": ("src",),
    "video": ("src", "poster"),
    "audio": ("src",),
    "embed": ("src",),
    "object": ("data",),
    "form": ("action",),
    "base": ("href",),
}

JS_URL_REGEX = re.compile(
    r"""(?:"|'|`)((?:https?://[^\s"'`<>]+|\.{0,2}/[A-Za-z0-9_./?=&%-]+))(?:"|'|`)"""
)

s = requests.Session()

def load(filename):
    if not filename:
        return []

    if os.path.exists(filename):
        with open(filename) as f:
            return [x.strip() for x in f if x.strip()]
    return filename.split(",")


def is_url_from_same_domain(url, allowed):
    host = urlsplit(url).hostname
    if not host:
        return False

    host = host.lower()

    for entry in allowed:
        target = entry.strip().lower().lstrip(".")
        if not target:
            continue

        if host == target or host.endswith(f".{target}"):
            return True

    return False

def extract_urls_from_script(txt, js_hints):
    quoted_matches = sorted(set(JS_URL_REGEX.findall(txt)))

    hint_lines: list[str] = []
    for line in txt.splitlines():
        line_stripped = line.strip()
        if not line_stripped or len(line_stripped) > 300:
            continue
        if any(hint in line_stripped for hint in js_hints):
            hint_lines.append(line_stripped)

    return {
        "urls_and_paths": quoted_matches,
        "hint_lines": hint_lines,
    }

IGNORE_EXT = {"css","jpg","jpeg","png","gif","webp","svg","ico","woff","woff2","ttf","eot","mp4","webm","mp3","wav","pdf","zip","tar","gz"}
SCRIPT_EXT = {"js", "mjs", "cjs"}
TEXT_EXT = {"txt", "json", "xml", "map", "csv"}


def get_url_ext(url: str) -> str:
    path = urlsplit(url).path
    _, ext = os.path.splitext(path)
    return ext.lstrip(".").lower()


def is_ignored_file(url: str) -> bool:
    return get_url_ext(url) in IGNORE_EXT


def is_script_or_text_response(url: str, res) -> bool:
    ext = get_url_ext(url)
    if ext in SCRIPT_EXT or ext in TEXT_EXT:
        return True

    content_type = (res.headers.get("Content-Type") or "").lower()
    if "html" in content_type or "xhtml" in content_type:
        return False

    return any(
        token in content_type
        for token in ("javascript", "ecmascript", "text/plain", "application/json")
    )


def discover_urls_and_dirs(url, allowed_domains, js_hints):
    queue: list[str] = [url]
    queued_or_visited: set[str] = {url}
    visited: set[str] = set()
    all_urls: list[str] = []
    possible_urls = {}
    comments = []
    #hints: list[str] = []

    while queue:
        current_url = queue.pop(0)
        if current_url in visited:
            continue
        visited.add(current_url)

        if is_ignored_file(current_url):
            continue

        res = http_request("GET", current_url)
        if res is None or not res.text:
            continue

        if is_script_or_text_response(current_url, res):
            res_obj = extract_urls_from_script(res.text, js_hints)
            resolved_js_urls = [
                urljoin(current_url, candidate)
                for candidate in res_obj.get("urls_and_paths", [])
            ]
            filtered_js_urls = [
                u for u in resolved_js_urls if is_url_from_same_domain(u, allowed_domains)
            ]

            all_urls = merge_lists(all_urls, filtered_js_urls)
            #possible_urls = merge_lists(possible_urls, res_obj.get("hint_lines", []))
            
            if res_obj["hint_lines"]:
                possible_urls[current_url] = res_obj["hint_lines"]
            continue

        raw_extracted = extract_urls_from_page(res.text, base_url=current_url)
        extracted_urls = [
            item["url"]
            for item in raw_extracted
            if item["raw"] != "/" and is_url_from_same_domain(item["url"], allowed_domains)
        ]

        comments = extract_html_comments(res.text)

        # Keep full URLs for downstream checks (forms, comments, methods, fuzzing)
        all_urls = merge_lists(all_urls, extracted_urls)

        for next_url in all_urls:
            if next_url not in queued_or_visited and not is_ignored_file(next_url):
                queued_or_visited.add(next_url)
                queue.append(next_url)

    return sorted(all_urls), possible_urls, comments


def extract_urls_from_page(
    html: str,
    base_url: str,
    *,
    tag_attrs: dict[str, tuple[str, ...]] = URL_ATTRS,
    deduplicate: bool = True,
) -> list[dict[str, str]]:
    """Extract and resolve URLs from HTML elements into full URLs."""
    soup = BeautifulSoup(html, "html.parser")

    # Respect <base href="..."> if present on the page.
    base_tag = soup.find("base", href=True)
    effective_base = urljoin(base_url, base_tag["href"].strip()) if base_tag else base_url

    results: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    for tag_name, attrs in tag_attrs.items():
        for tag in soup.find_all(tag_name):
            for attr in attrs:
                raw_val = tag.get(attr)
                if not raw_val:
                    continue

                # Handle list values (e.g., BeautifulSoup multi-valued attributes).
                candidates = raw_val if isinstance(raw_val, list) else [raw_val]
                for item in candidates:
                    cleaned = item.strip()
                    if not cleaned or cleaned.startswith(("#", "javascript:", "mailto:", "tel:")):
                        continue

                    resolved = urljoin(effective_base, cleaned)
                    entry = {
                        "tag": tag_name,
                        "attr": attr,
                        "raw": cleaned,
                        "url": resolved,
                    }

                    key = (tag_name, attr, resolved)
                    if deduplicate:
                        if key in seen:
                            continue
                        seen.add(key)

                    results.append(entry)

            # Also parse srcset ("url 1x, url 2x" or "url 800w") on tags that support it.
            if tag.has_attr("srcset"):
                for part in tag["srcset"].split(","):
                    candidate = part.strip().split()
                    if not candidate:
                        continue
                    raw_src = candidate[0].strip()
                    if not raw_src:
                        continue
                    resolved = urljoin(effective_base, raw_src)
                    key = (tag_name, "srcset", resolved)
                    if deduplicate and key in seen:
                        continue
                    if deduplicate:
                        seen.add(key)
                    results.append({
                        "tag": tag_name,
                        "attr": "srcset",
                        "raw": raw_src,
                        "url": resolved,
                    })

    return results


def extract_html_comments(html: str) -> list[str]:
    """Extract HTML comments from raw HTML markup."""
    soup = BeautifulSoup(html, "html.parser")

    comments: list[str] = []
    for node in soup.find_all(string=lambda text: isinstance(text, Comment)):
        comment_text = str(node).strip()
        if comment_text:
            comments.append(comment_text)

    return list(set(comments))


def get_root_urls(urls):
    tmp_urls = []
    for url in urls:
        u = urlsplit(url)
        tmp_urls.append(f"{u.scheme}://{u.netloc}/")
    return list(set(tmp_urls))

def extract_hosts(urls):
    tmp_urls = []
    for url in urls:
        u = urlsplit(url)
        tmp_urls.append(u.netloc.split(":")[0])
    return list(set(tmp_urls))


def get_parent_dirs(urls):
    tmp_urls = []
    for url in urls:
        u = urlsplit(url)
        tmp_urls.append(f"{u.scheme}://{u.netloc}{os.path.dirname(u.path).rstrip('/')}/")
    return list(set(tmp_urls))


def get_recon_headers(url):
    res = http_request("GET", url)
    if not res:
        return []

    interesting_headers = ['server', 'set-cookie']

    found_headers = []

    for header in res.headers:
        if header.lower() in interesting_headers or header.lower()[0:2] == "x-":
            found_headers.append(f"{header}: {res.headers[header]}")

    return found_headers


def http_request(method, url, **kwargs):
    try:
        res = s.request(method, url, timeout=2, allow_redirects=False, verify=False, **kwargs)
        time.sleep(delay)
        return res
    except requests.RequestException as err:
        return None


def diff_strings(ref: str, cur: str) -> str:
    ref_lines = ref.splitlines()
    cur_lines = cur.splitlines()

    result = []
    i = j = 0

    while i < len(ref_lines) and j < len(cur_lines):
        if ref_lines[i] == cur_lines[j]:
            i += 1
            j += 1
        elif cur_lines[j] in ref_lines[i + 1 :]:
            # A line from ref was removed.
            result.append(f"- {ref_lines[i]}")
            i += 1
        elif ref_lines[i] in cur_lines[j + 1 :]:
            # A line was added in cur.
            result.append(f"+ {cur_lines[j]}")
            j += 1
        else:
            # Line was modified in place.
            result.append(f"- {ref_lines[i]}")
            result.append(f"+ {cur_lines[j]}")
            i += 1
            j += 1

    while i < len(ref_lines):
        result.append(f"- {ref_lines[i]}")
        i += 1

    while j < len(cur_lines):
        result.append(f"+ {cur_lines[j]}")
        j += 1

    return "\n".join(result) + ("\n" if result else "")


def compare_responses(reference_res, res):
    result = ""
    if reference_res.status_code != res.status_code:
        result += f"{reference_res.status_code} => {res.status_code}\n"

    if reference_res.text != res.text:
        result += f"Content changed (len {len(reference_res.text)} => {len(res.text)})\n"

    headers1 = reference_res.headers
    headers2 = res.headers

    all_headers = set(headers1.keys()) | set(headers2.keys())

    for header in sorted(all_headers):
        if header.lower() in IGNORE_HEADERS:
            continue

        value1 = headers1.get(header)
        value2 = headers2.get(header)

        if value1 is None:
            result += f"Header added   {header}: {value2}\n"
        elif value2 is None:
            result += f"Header deleted {header}: {value1}\n"
        elif value1 != value2:
            result += f"Header changed {header}: {value1} => {value2}\n"

    if reference_res.text != res.text and res.text:
        percent = ratio(reference_res.text, res.text) * 100

        if percent > 75:
            result += f"\nBEGIN DIFF\n{diff_strings(reference_res.text, res.text)}\nEND DIFF\n"
        else:
            if len(res.text) < 500:
                result += f"\nBEGIN CONTENT\n{res.text}\nEND CONTENT\n"
            else:
                result += f"\nContent length: {len(res.text)}\nDiff percentage: {percent:.2f}\n"

    return result


def probe_http_methods(url):

    results = []        
    reference_res = http_request("GET", url)

    if not reference_res:
        return None

    for method in ["HEAD", "POST", "TRACE", "OPTIONS", "PUT", "PATCH", "DELETE", "AAAA"]:
        res = http_request(method, url)
        if res:
            result = compare_responses(reference_res, res)
            if result:
                results.append(f"{method} {url}\n{result}")
            else:
                results.append(f"[-] {method}: nothing found")
        else:
            results.append(f"[-] {method}: couldn't connect")

    return results


def extract_urls_from_robots(robots_text: str, base_url: str) -> tuple[list[str], list[str]]:
    urls: list[str] = []
    comments: list[str] = []

    for line in robots_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        if stripped.startswith("#"):
            comments.append(stripped[1:].strip())
            continue

        if ":" not in stripped:
            continue

        key, value = stripped.split(":", 1)
        key_lower = key.strip().lower()
        target = value.strip()

        if "user-agent" in key_lower:
            continue

        if "sitemap" in key_lower:
            comments.append(stripped)
            continue

        if target == "/":
            continue

        if target and _CLEAN_TARGET_RE.match(target):
            urls.append(urljoin(base_url, target))

    return sorted(urls), comments


def compare_lists(list_a, list_b):
    set_a = set(list_a)
    set_b = set(list_b)

    added = set_b - set_a
    #deleted = set_a - set_b
    #duplicate = set_a & set_b

    return added


def merge_lists(list_a, list_b):
    tmp = list(list_a) + list(list_b)
    return list(set(tmp))


def ask_yn(prompt: str, default: bool = True) -> bool:
    suffix = " (Y/n) [Y]: " if default else " (y/N) [N]: "

    while True:
        choice = input(f"{prompt}{suffix}").strip().lower()
        if not choice:
            return default
        if choice in {"y", "yes"}:
            return True
        if choice in {"n", "no"}:
            return False
        print("Please enter 'y' or 'n'.")

def prompt_or_default(prompt: str, default: str, interactive: bool) -> str:
    if not interactive:
        return default
    return input(f"{prompt} [{default}]: ").strip() or default

def emit(message: str = "", *, to_console: bool = True) -> None:
    if to_console or out_file is None:
        print(message)
    if out_file is not None:
        out_file.write(f"{message}\n")
        out_file.flush()


def normalize_target_url(url: str) -> str:
    parts = urlsplit(url.strip())
    if not parts.scheme or not parts.netloc:
        return url.strip()

    path = parts.path if parts.path else "/"
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def fix_urls(urls: list[str]) -> list[str]:
    return [normalize_target_url(u) for u in urls]


def get_ffuf_output(p):
    if args.output:
        return f"-of md -o ffuf_{p}_{args.output}"
    return ""


def run_tool(cmd: list[str], *, output_file=None, ignore_stderr: bool = False) -> None:
    try:
        proc = subprocess.run(
            cmd,
            text=True,
            stderr=subprocess.DEVNULL if ignore_stderr else subprocess.PIPE,
        )
    except FileNotFoundError:
        emit(f"[-] Binary not found: {cmd[0]}")
        return

    if proc.stdout:
        emit(proc.stdout.rstrip())
        if output_file is not None:
            output_file.write(proc.stdout)
            output_file.flush()

    if proc.stderr and not ignore_stderr:
        emit(f"[!] stderr: {proc.stderr.strip()}")


parser = argparse.ArgumentParser()
parser.add_argument("url", nargs="?", help="Target URL or file of URLs")
parser.add_argument("-u", "--urls", help="Target URL or file of URLs")
parser.add_argument("-d", "--delay", type=int, default=100, help="Delay in ms between two requests")
parser.add_argument("-a", "--add", action="store_true", help="Add found URLs to following scans")
parser.add_argument("-f", "--filter", help="Save output to a text file")
parser.add_argument("-o", "--output", help="Save output to a text file")
parser.add_argument("-i", "--interactive", help="Ask for confirmation before each scan")
args = parser.parse_args()

param_value = "whoami;dir;id;ls"

out_file = open(args.output, "w", encoding="utf-8") if args.output else None

urls = args.urls or args.url
if not urls:
    parser.error("Provide a target URL/file positionally or via -u/--urls.")

urls = load(urls)
urls = fix_urls(urls)
root_urls = get_root_urls(urls)
allowed_hosts = extract_hosts(urls)
parent_dirs = get_parent_dirs(urls)

js_hints = load("js_hints.txt")

delay = args.delay / 1000
default_ffuf_opts = f"-t 2 -p {delay} -H 'User-Agent: Mozilla/5.0'"


emit(f"Loaded {len(urls)} URLs")

if not args.interactive or ask_yn("\nAnalyze robots.txt"):
    nb_found = 0

    for url in root_urls:
        res = http_request("GET", urljoin(url, "robots.txt"))

        if res and res.text:
            nb_found += 1

            robots_urls, comments = extract_urls_from_robots(res.text, base_url=url)
            added = compare_lists(urls, robots_urls)

            emit(f"\n[*] {url}")
            emit(f"Found {len(robots_urls)} URLs, {len(added)} new")
            emit("\n".join(robots_urls))


            if args.add:
                urls = merge_lists(urls, robots_urls)
                root_urls = get_root_urls(urls)
                allowed_hosts = extract_hosts(urls)

            
            if comments:
                comments_text = "\n".join(comments)
                emit(f"\nComments: \n{comments_text}\n")


    if nb_found > 0:
        root_urls = get_root_urls(urls)
    else:
        emit("[-] No robots.txt file found")


if not args.interactive or ask_yn("\nAnalyze sitemap.xml"):
    nb_found = 0

    for url in root_urls:
        full_url = urljoin(url, "sitemap.xml")
        res = http_request("GET", full_url)

        if res and res.text:
            nb_found += 1

            emit(f"\n[*] {full_url}")
            emit(res.text)

    if nb_found == 0:
        emit("[-] No sitemap.xml file found")


if not args.interactive or ask_yn("\nSearch URLs recursively"):
    
    for url in root_urls:

        found_urls, possible_urls, comments = discover_urls_and_dirs(url, allowed_hosts, js_hints)
        
        if found_urls:
            added = compare_lists(urls, found_urls)
        
            emit(f"\n[*] {url}")
            emit(f"Found {len(found_urls)} URLs, {len(added)} new")
            emit("\n".join(found_urls))
            emit()

            if possible_urls:
                for p_url in possible_urls:
                    emit(f"\n[*] {p_url}")
                    emit("\n".join(possible_urls[p_url]))
            
            if comments:
                emit(f"\n{comments}")


            if args.add:
                urls = merge_lists(urls, found_urls)
                root_urls = get_root_urls(urls)
                allowed_hosts = extract_hosts(urls)


if not args.interactive or ask_yn("\nRun whatweb on root URLs"):
    
    for url in root_urls:
        found_headers = get_recon_headers(url)

        if found_headers:
            emit(f"[*] {url}")
            emit("\n".join(found_headers))
            emit()

        cmd = ["whatweb", url]
        emit(shlex.join(cmd))
        run_tool(cmd, output_file=out_file)



if not args.interactive or ask_yn("\nTest HTTP methods"):

    for url in urls:
        result = probe_http_methods(url)

        if result:
            emit(f"\n[*] Target: {url}\n")
            emit("\n".join(result))


if not args.interactive or ask_yn("\nTest parameters"):
    
    wordlist = prompt_or_default("Wordlist", "burp-parameter-names.txt", args.interactive)
    filters = prompt_or_default("ffuf filters", default_ffuf_opts, args.interactive)

    for url in urls:
        cmd = [
            "ffuf",
            "-u", f"{url}?&FUZZ={param_value}",
            "-d", f"FUZZ={param_value}",
            "-w", wordlist,
            *shlex.split(filters),
            "-ac",
        ]
        if args.output:
            cmd.extend(["-of", "md", "-o", get_ffuf_output("params")])

        emit(shlex.join(cmd))
        run_tool(cmd, output_file=out_file, ignore_stderr=True)


if not args.interactive or ask_yn("\nDirectory bruteforcing"):

    wordlist = prompt_or_default("Wordlist", "web_best.txt", args.interactive)
    filters = prompt_or_default("ffuf filters", default_ffuf_opts, args.interactive)
    
    for url in parent_dirs:
        cmd = f"ffuf -u {url}FUZZ -w {wordlist} {filters} -ac {get_ffuf_output("dir")} 2>/dev/null"

        emit(shlex.join(cmd))
        run_tool(cmd, output_file=out_file, ignore_stderr=True)

emit()
emit("All done.")


# test method one by one
