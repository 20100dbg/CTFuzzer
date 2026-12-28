#!/usr/bin/env python3
import argparse
import logging
import os
import re
import requests
import shlex
import subprocess
import time
import urllib3
from bs4 import BeautifulSoup, Comment
from Levenshtein import ratio
from simple_term_menu import TerminalMenu
from urllib.parse import urljoin, urlsplit, urlunsplit
from enum import Enum

logging.addLevelName(15, "VERBOSE")
logger = logging.getLogger("ctfuzzer")

def setup_logging(verbose_level, output_path=None):
    logger.handlers.clear()
    logger.setLevel(verbose_level)

    formatter = logging.Formatter("%(message)s")

    # Console handler (respects verbosity)
    console = logging.StreamHandler()
    console.setLevel(verbose_level)
    console.setFormatter(formatter)
    logger.addHandler(console)

    # Optional file handler (captures everything, or match console level if preferred)
    if output_path:
        file_handler = logging.FileHandler(output_path, mode="w", encoding="utf-8")
        file_handler.setLevel(verbose_level)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)


_CLEAN_TARGET_RE = re.compile(r"^[A-Za-z0-9._~:/@-]+$")
LOC_RE = re.compile(r"<loc\b[^>]*>(.*?)</loc>", re.IGNORECASE | re.DOTALL)

#JS_URL_REGEX = re.compile(r"""(?:"|'|`)((?:https?://[^\s"'`<>]+|\.{0,2}/[A-Za-z0-9_./?=&%-]+))(?:"|'|`)""")
JS_URL_REGEX = re.compile(r"""["'`]((?:https?://[^\s"'`<>]+|\.{0,2}/[A-Za-z0-9_./?=&%-]+))["'`]""")

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

IGNORE_EXT = {"css","jpg","jpeg","png","gif","webp","svg","ico","woff","woff2","ttf","eot","mp4","webm","mp3","wav","pdf","zip","tar","gz"}
SCRIPT_EXT = {"js", "mjs", "cjs"}
TEXT_EXT = {"txt", "json", "xml", "map", "csv"}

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

s = requests.Session()
delay = 0.1

def load_file(filename):
    if os.path.exists(filename):
        with open(filename) as f:
            return [x.strip() for x in f if x.strip()]
    else:
        raise FileNotFoundError(f"{filename} was not found")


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


def get_url_ext(url: str) -> str:
    path = urlsplit(url).path
    _, ext = os.path.splitext(path)
    return ext.lstrip(".").lower()



def is_script_or_text_response(url: str, res) -> bool:
    ext = get_url_ext(url)
    if not ext or ext in SCRIPT_EXT or ext in TEXT_EXT:
        return True

    content_type = (res.headers.get("Content-Type") or "").lower()
    if "html" in content_type or "xhtml" in content_type:
        return False

    return any(
        token in content_type
        for token in ("javascript", "ecmascript", "text/plain", "application/json")
    )


def discover_urls_and_dirs(url, allowed_hosts, js_hints):
    queue: list[str] = [url]
    queued_or_visited: set[str] = {url}
    visited: set[str] = set()
    discovered_urls: set[str] = set()
    possible_urls = {}
    comments = {}
    non_domain_urls = []

    def is_ignored_file(url: str) -> bool:
        return get_url_ext(url) in IGNORE_EXT

    def enqueue(candidates) -> None:
        for candidate in candidates:
            if candidate not in queued_or_visited and not is_ignored_file(candidate):
                queued_or_visited.add(candidate)
                queue.append(candidate)

    while queue:
        current_url = queue.pop(0)
        if current_url in visited:
            continue
        visited.add(current_url)

        if is_ignored_file(current_url):
            continue

        err, res = http_request("GET", current_url)
        if err or not res.text:
            continue


        # Always scan response text for embedded URLs/paths (catches fetch("/interesting/url")
        # in inline <script> tags as well as standalone .js / JSON / text responses).
        res_obj = extract_urls_from_script(res.text, js_hints)
        resolved_js_urls = [
            urljoin(current_url, candidate)
            for candidate in res_obj.get("urls_and_paths", [])
        ]
        filtered_js_urls = []

        for u in resolved_js_urls:
            if is_url_from_same_domain(u, allowed_hosts):
                filtered_js_urls.append(u)
            else:
                non_domain_urls.append(u)

        discovered_urls.update(filtered_js_urls)
        enqueue(filtered_js_urls)

        if res_obj["hint_lines"]:
            possible_urls[current_url] = res_obj["hint_lines"]

        # Only run HTML tag/comment extraction when it's not clearly a script/data file.
        if not is_script_or_text_response(current_url, res):
            raw_extracted = extract_urls_from_page(res.text, base_url=current_url)
            extracted_urls = []

            for item in raw_extracted:
                if item["raw"] != "/":
                    if is_url_from_same_domain(item["url"], allowed_hosts):
                        extracted_urls.append(item["url"])
                    else:
                        non_domain_urls.append(item["url"])

            discovered_urls.update(extracted_urls)
            enqueue(extracted_urls)

            extracted_comments = extract_html_comments(res.text)
            if extracted_comments:
                comments[current_url] = extracted_comments

    non_domain_urls = list(set(non_domain_urls))

    return discovered_urls, non_domain_urls, possible_urls, comments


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
    err, res = http_request("GET", url)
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

        logger.debug("%s %s", res.request.method, res.request.url)
        logger.debug("%s", '\n'.join([f"{key}: {res.request.headers[key]}" for key in res.request.headers]))
        if res.request.body:
            logger.debug("%s", res.request.body.decode())
        logger.debug("")
        logger.debug("%s %s", res.raw.version_string, res.status_code)
        logger.debug("%s", '\n'.join([f"{key}: {res.headers[key]}" for key in res.headers]))
        logger.debug("%r", res.content.decode())

        return None, res
    except requests.RequestException as err:
        return err, None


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
    err, reference_res = http_request("GET", url)

    if not reference_res:
        return None

    basic_methods = ["HEAD", "POST", "TRACE", "OPTIONS"]
    more_methods = ["PUT", "PATCH", "DELETE", "AAAA"]

    for method in basic_methods + more_methods:
        err, res = http_request(method, url)
        if res:
            result = compare_responses(reference_res, res)
            if result:
                results.append(f"{method} {url}\n{result}")
            else:
                results.append(f"[-] {method}: nothing found")
        else:
            results.append(f"[-] {method}: couldn't connect")

    return results


def extract_urls_from_sitemap(txt):
    urls = [m.strip() for m in LOC_RE.findall(txt) if m.strip()]
    return urls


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

    return list(added)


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


def normalize_target_url(url: str) -> str:
    parts = urlsplit(url.strip())
    if not parts.scheme or not parts.netloc:
        return url.strip()

    path = parts.path if parts.path else "/"
    return urlunsplit((parts.scheme, parts.netloc, path, parts.query, ""))


def fix_urls(urls: list[str]) -> list[str]:
    return [normalize_target_url(u) for u in urls]


def item_in_array(needles, haystack):
    for n in needles:
        if n in haystack:
            return True
    return False


def run_tool(cmd: list[str], *, ignore_stderr: bool = False) -> None:
    try:
        proc = subprocess.run(
            cmd,
            text=True,
            stderr=subprocess.DEVNULL if ignore_stderr else subprocess.PIPE,
        )
    except FileNotFoundError:
        logger.error(f"[-] Binary not found: {cmd[0]}")
        return

    if proc.stdout:
        logger.info(proc.stdout.rstrip())

    if proc.stderr and not ignore_stderr:
        logger.error(f"[!] stderr: {proc.stderr.strip()}")


def remove_items(items, array):
    excluded = set(items)
    return [item for item in array if item not in excluded]


def main():

    VALID_MODES = {"all", "headers", "params", "robots", "scan_url", "whatweb", "crawl", "dir_fuzz"}
    VERBOSE_LEVEL = {0: logging.INFO, 1: 15, 2: logging.DEBUG}

    parser = argparse.ArgumentParser()
    parser.add_argument("url", nargs="?", help="Target URL or file of URLs")
    parser.add_argument("-u", "--urls", help="Target URL or file of URLs")
    parser.add_argument("-d", "--delay", type=float, default=100, help="Delay in ms between two requests")
    parser.add_argument("-o", "--output", help="Save output to a text file")
    parser.add_argument("-m", "--mode", default="all", help=f"Available modes: {','.join(VALID_MODES)}")
    parser.add_argument("-i", "--interactive", action="store_true", help="Ask for confirmation before each scan")
    parser.add_argument('-v', '--verbose', action='count', default=0)
    args = parser.parse_args()

    global delay
    delay = args.delay / 1000

    level_key = min(args.verbose, max(VERBOSE_LEVEL))
    verbose = VERBOSE_LEVEL[level_key]

    setup_logging(verbose, args.output)

    default_ffuf_opts = f"-t 10 -p {delay} -H 'User-Agent: Mozilla/5.0'"

    enabled_modes = args.mode.split(',')
    for mode in enabled_modes:
        if mode not in VALID_MODES:
            print(f"[-] Invalid mode: {mode}")
            return

    if args.url:
        urls_to_scan = [args.url]
    
    elif args.urls:
        urls_to_scan = load_file(args.urls)

    else:
        parser.error("Provide a target URL/file positionally or via -u/--urls.")

    urls_to_scan = fix_urls(urls_to_scan)

    js_hints = load_file("wordlists/js_hints.txt")

    urls_scanned = []

    while True:

        found_urls = []
        root_urls_to_scan = get_root_urls(urls_to_scan)
        root_urls_to_scan = remove_items(urls_scanned, root_urls_to_scan)
        allowed_hosts = extract_hosts(urls_to_scan)
        parent_dirs = get_parent_dirs(urls_to_scan)
        parent_dirs = remove_items(urls_scanned, parent_dirs)

        logger.info(f"Loaded {len(urls_to_scan)} URLs")

        if item_in_array(["all", "whatweb"], enabled_modes) and \
            (not args.interactive or ask_yn("\nRun whatweb")):

            for url in parent_dirs:
                logger.info(f"[*] Running whatweb on {url}")
                cmd = ["whatweb", url]
                #logger.info(shlex.join(cmd))
                run_tool(cmd)
                logger.info("")


        if item_in_array(["all", "headers"], enabled_modes) and \
            (not args.interactive or ask_yn("\nProbe HTTP headers")):

            for url in urls_to_scan:
                found_headers = get_recon_headers(url)

                if found_headers:
                    logger.info(f"[*] HTTP headers on {url}")
                    logger.info("\n".join(found_headers))


        if item_in_array(["all", "headers"], enabled_modes) and \
            (not args.interactive or ask_yn("\nTest HTTP methods")):

            for url in urls_to_scan:
                result = probe_http_methods(url)

                if result:
                    logger.info(f"\n[*] Probing HTTP methods on {url}\n")
                    logger.info("\n".join(result))


        if item_in_array(["all", "params"], enabled_modes) and \
            (not args.interactive or ask_yn("\nTest parameters")):
            
            wordlist = prompt_or_default("Wordlist", "wordlists/arjun_params.txt", args.interactive)
            filters = prompt_or_default("ffuf filters", default_ffuf_opts, args.interactive)

            for url in urls_to_scan:
                logger.info(f"\n[*] Testing parameters on {url}")

                sep = "&" if "?" in url else "?"
                cmd = ["ffuf", "-u", f"{url}{sep}PARAM=VALUE", "-d", f"PARAM=VALUE", "-w", f"{wordlist}:PARAM", "-w", "wordlists/param_values.txt:VALUE", *shlex.split(filters), "-ac"]
                if args.output:
                    cmd.extend(["-of", "md", "-o", f"ffuf_params_{args.output}"])

                logger.info(shlex.join(cmd) + "\n")
                run_tool(cmd, ignore_stderr=True)
                logger.info("")


        if item_in_array(["all", "robots"], enabled_modes) and \
            (not args.interactive or ask_yn("\nAnalyze robots.txt")):

            nb_found = 0

            for url in root_urls_to_scan:

                full_url = urljoin(url, "robots.txt")
                err, res = http_request("GET", full_url)

                if res and res.text:
                    nb_found += 1

                    robots_urls, comments = extract_urls_from_robots(res.text, base_url=url)
                    added = compare_lists(urls_to_scan, robots_urls)
                    added_checked = [tmp_url for tmp_url in added if is_url_from_same_domain(tmp_url, allowed_hosts)]

                    if added_checked:
                        found_urls = merge_lists(found_urls, added_checked)

                        if len(added_checked) < len(added):
                            logger.info("Some urls are not on the same host/domain")

                    logger.info(f"\n[*] {full_url}")
                    logger.info(f"Found {len(robots_urls)} URLs, {len(added_checked)} new\n")
                    logger.info("\n".join(robots_urls) + "\n")

                    if comments:
                        logger.info(f"Comments: \n{'\n'.join(comments)}\n")

            if nb_found == 0:
                logger.warning("[-] No robots.txt file found")


        if item_in_array(["all", "robots"], enabled_modes) and \
            (not args.interactive or ask_yn("\nAnalyze sitemap.xml")):

            nb_found = 0

            for url in root_urls_to_scan:

                full_url = urljoin(url, "sitemap.xml")
                err, res = http_request("GET", full_url)

                if res and res.text:
                    nb_found += 1
                    sitemap_urls = extract_urls_from_sitemap(res.text)
                    added = compare_lists(urls_to_scan, sitemap_urls)
                    added_checked = [tmp_url for tmp_url in added if is_url_from_same_domain(tmp_url, allowed_hosts)]

                    if added:
                        logger.info(f"\n[*] {full_url}")
                        logger.info(f"Found {len(sitemap_urls)} URLs, {len(added)} total new, {len(added_checked)} in allowed host/domain\n")
                        if added_checked:
                            logger.info("\n".join(added_checked) + "\n")
                            found_urls = merge_lists(found_urls, added_checked)

                    else:
                        logger.warning("[-] Got sitemap.xml but found no URL in it")

            if nb_found == 0:
                logger.warning("[-] No sitemap.xml file found")


        if item_in_array(["all", "crawl"], enabled_modes) and \
            (not args.interactive or ask_yn("\nSearch URLs recursively")):
            
            for url in urls_to_scan:

                in_page_urls, non_demain_urls, possible_urls, comments = discover_urls_and_dirs(url, allowed_hosts, js_hints)
                
                if in_page_urls:
                    logger.info(f"[*] Extracting URLs on {url}")
                    added = compare_lists(urls_to_scan, in_page_urls)
                
                    logger.info(f"Found {len(in_page_urls)} URLs, {len(added)} new\n")
                    logger.info("\n".join(in_page_urls) + "\n")

                    found_urls = merge_lists(found_urls, added)

                if possible_urls:
                    for p_url in possible_urls:
                        logger.info(f"[*] Possible urls on {p_url}")
                        logger.info("\n".join(possible_urls[p_url]) + "\n")

                if comments:
                    for c_url in comments:
                        logger.info(f"[*] Comments on {c_url}")
                        logger.info("\n".join(comments[c_url]) + "\n")


        if item_in_array(["all", "dir_fuzz"], enabled_modes) and \
            (not args.interactive or ask_yn("\nDirectory bruteforcing")):

            wordlist = prompt_or_default("Wordlist", "wordlists/web_best.txt", args.interactive)
            filters = prompt_or_default("ffuf filters", default_ffuf_opts, args.interactive)
            
            for url in parent_dirs:
                logger.info(f"\n[*] Directory fuzzing on {url}")

                cmd = ["ffuf", "-u", f"{url}FUZZ", "-w", wordlist, *shlex.split(filters), "-ac"]
                if args.output:
                    cmd.extend(["-of", "md", "-o", f"ffuf_directory_{args.output}"])

                logger.info(shlex.join(cmd) + "\n")
                run_tool(cmd, ignore_stderr=True)
                logger.info("")


        urls_scanned = merge_lists(urls_scanned, urls_to_scan)

        found_urls.sort()

        logger.info(f"Done scanning {len(urls_to_scan)} URLs, found {len(found_urls)} new URLs")
        logger.info(f"URLs scanned so far:")
        logger.info('\n'.join(urls_scanned) + "\n")

        logger.info(f"URLs found:")
        logger.info('\n'.join(found_urls) + "\n")
        urls_to_scan = []

        if args.interactive and ask_yn("Keep scanning ?"):

            ADD_CUSTOM_LABEL = "[+] Add custom URLs"
            found_urls = sorted([url for url in found_urls if url not in urls_scanned])
            logger.info(f"\nFound {len(found_urls)} URLs, select any URL you want to scan")

            terminal_menu = TerminalMenu(found_urls + [ADD_CUSTOM_LABEL],
                multi_select=True,
                show_multi_select_hint=True,
            )
            custom_idx = len(found_urls)
            menu_entry_indices = terminal_menu.show()


            if menu_entry_indices:
                urls_to_scan = [
                    found_urls[idx]
                    for idx in menu_entry_indices
                    if idx != custom_idx and 0 <= idx < len(found_urls)
                ]

                if custom_idx in menu_entry_indices:
                    input_urls = []
                    while True:
                        url = input("Type url (empty to end): ").strip()
                        if not url:
                            break
                        input_urls.append(url)

                    if input_urls:
                        urls_to_scan = merge_lists(urls_to_scan, fix_urls(input_urls))

        elif not args.interactive:
            break

        if not urls_to_scan:
            logger.info("All done.")
            break


if __name__ == "__main__":
    main()
