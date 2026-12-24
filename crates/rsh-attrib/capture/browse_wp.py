#!/usr/bin/env python3
"""Uses a WordPress site with a real browser, as a visitor and then as its administrator.

Usage: python3 -I browse_wp.py <chrome> <url> <relay port> <label file> <user> <password> \
       <scratch dir>

The browser (headless Chrome, driven over its DevTools protocol) reaches the site's name at
the relay on the loopback interface and no other host. The script writes the name of what it
is doing into the label file: `visitor`, `comment`, `lost-password`, `login`, `admin`,
`logout`.
"""
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import zlib

chrome, site, port, label_file, user, password, scratch = sys.argv[1:8]
host = urllib.parse.urlsplit(site).hostname


class Page:
    """One tab, over its DevTools websocket."""

    def __init__(self, url):
        parts = urllib.parse.urlsplit(url)
        self.sock = socket.create_connection((parts.hostname, parts.port), timeout=60)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {parts.path} HTTP/1.1\r\nHost: {parts.netloc}\r\n"
                           "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
                          .encode())
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            self.buf += self.sock.recv(4096)
        self.buf = self.buf.split(b"\r\n\r\n", 1)[1]
        self.next_id = 0
        self.loaded = 0

    def read(self, n):
        while len(self.buf) < n:
            data = self.sock.recv(65536)
            if not data:
                raise OSError("the browser closed the connection")
            self.buf += data
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def frame(self, opcode, data):
        mask = os.urandom(4)
        n = len(data)
        head = bytes([0x80 | opcode])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack(">Q", n)
        self.sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def message(self):
        data = b""
        while True:
            first, second = self.read(2)
            n = second & 0x7F
            if n == 126:
                n = struct.unpack(">H", self.read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self.read(8))[0]
            payload = self.read(n)
            opcode = first & 0x0F
            if opcode == 9:
                self.frame(10, payload)
                continue
            if opcode == 8:
                raise OSError("the browser closed the websocket")
            data += payload
            if first & 0x80:
                msg = json.loads(data)
                data = b""
                if msg.get("method") == "Page.loadEventFired":
                    self.loaded += 1
                # A confirmation or a "leave the page?" box would stop everything.
                if msg.get("method") == "Page.javascriptDialogOpening":
                    self.send("Page.handleJavaScriptDialog", accept=True)
                    continue
                return msg

    def send(self, method, **params):
        self.next_id += 1
        self.frame(1, json.dumps({"id": self.next_id, "method": method,
                                  "params": params}).encode())
        return self.next_id

    def call(self, method, **params):
        wanted = self.send(method, **params)
        while True:
            msg = self.message()
            if msg.get("id") == wanted:
                return msg.get("result", {})

    def idle(self, seconds):
        """Keeps reading events: the page goes on loading and polling meanwhile."""
        end = time.time() + seconds
        self.sock.settimeout(0.2)
        while time.time() < end:
            try:
                self.message()
            except (TimeoutError, socket.timeout):
                pass
        self.sock.settimeout(60)

    def wait_load(self, before, seconds=40):
        end = time.time() + seconds
        self.sock.settimeout(0.5)
        while self.loaded <= before and time.time() < end:
            try:
                self.message()
            except (TimeoutError, socket.timeout):
                pass
        self.sock.settimeout(60)
        self.idle(2.5)

    def go(self, url):
        before = self.loaded
        self.call("Page.navigate", url=url)
        self.wait_load(before)

    def js(self, expression):
        return self.call("Runtime.evaluate", expression=expression,
                         returnByValue=True).get("result", {}).get("value")

    def click(self, selector, wait=True):
        before = self.loaded
        found = self.js(f"(()=>{{const e=document.querySelector({json.dumps(selector)});"
                        "if(!e)return false;e.click();return true;})()")
        if found and wait:
            self.wait_load(before)
        else:
            self.idle(2)
        print(f"  click {selector}: {found}")
        return found

    def fill(self, selector, value):
        return self.js(f"(()=>{{const e=document.querySelector({json.dumps(selector)});"
                       f"if(!e)return false;e.focus();e.value={json.dumps(value)};"
                       "e.dispatchEvent(new Event('input',{bubbles:true}));"
                       "e.dispatchEvent(new Event('change',{bubbles:true}));return true;})()")

    def links(self):
        found = self.js("[...document.querySelectorAll('a[href]')].map(a=>a.href)") or []
        return [u.split("#")[0] for u in found
                if urllib.parse.urlsplit(u).hostname == host]


def phase(name):
    with open(label_file, "w", encoding="utf-8") as fh:
        fh.write(name)
    print(name)


def png(path):
    """A small picture to upload."""
    def chunk(kind, data):
        return (struct.pack(">I", len(data)) + kind + data
                + struct.pack(">I", zlib.crc32(kind + data)))
    rows = b"".join(b"\x00" + b"".join(bytes((x * 4 % 256, y * 4 % 256, 128))
                                      for x in range(64)) for y in range(48))
    with open(path, "wb") as fh:
        fh.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 48, 8, 2, 0, 0, 0))
                 + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def visit(page, start, limit, seen):
    """Opens `start` and what is linked, as far as `limit` pages."""
    queue, done = list(start), 0
    while queue and done < limit:
        url = queue.pop(0)
        if url in seen or any(w in url for w in ("logout", "action=", "_wpnonce", "export")):
            continue
        seen.add(url)
        page.go(url)
        done += 1
        queue.extend(u for u in page.links() if u not in seen)
    print(f"  {done} pages")


def admin(page, path):
    page.go(f"{site}/wp-admin/{path}")


def main():
    profile = os.path.join(scratch, "chrome-profile")
    os.makedirs(profile, exist_ok=True)
    picture = os.path.join(scratch, "warehouse.png")
    png(picture)
    args = [chrome, "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
            "--ignore-certificate-errors", "--no-proxy-server", "--no-first-run",
            "--disable-background-networking", "--disable-component-update", "--disable-sync",
            "--disable-default-apps", "--metrics-recording-only", "--window-size=1366,900",
            f"--host-resolver-rules=MAP {host} 127.0.0.1:{port}, MAP * ~NOTFOUND",
            f"--user-data-dir={profile}", "--remote-debugging-port=0", "about:blank"]
    browser = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        active = os.path.join(profile, "DevToolsActivePort")
        for _ in range(100):
            if os.path.exists(active):
                break
            time.sleep(0.2)
        with open(active, encoding="utf-8") as fh:
            debug = int(fh.readline())
        targets = json.load(urllib.request.build_opener(urllib.request.ProxyHandler({}))
                            .open(f"http://127.0.0.1:{debug}/json/list"))
        page = Page(next(t for t in targets if t["type"] == "page")["webSocketDebuggerUrl"])
        page.call("Page.enable")
        page.call("Runtime.enable")
        page.call("DOM.enable")
        session(page, picture)
    finally:
        browser.terminate()
        browser.wait(timeout=20)


def session(page, picture):
    seen = set()
    phase("visitor")
    visit(page, [f"{site}/"], 25, seen)
    for url in (f"{site}/?s=coffee", f"{site}/feed/", f"{site}/robots.txt",
                f"{site}/wp-sitemap.xml", f"{site}/wp-json/", f"{site}/wp-json/wp/v2/posts"):
        page.go(url)

    phase("comment")
    page.go(f"{site}/")
    for link in page.links():
        page.go(link)
        if page.js("!!document.querySelector('#commentform #comment')"):
            break
    page.fill("#comment", "Do you ship the Sencha to Ireland as well?")
    page.fill("#author", "Sean")
    page.fill("#email", "sean@example.org")
    page.click("#commentform #submit")

    phase("lost-password")
    page.go(f"{site}/wp-login.php?action=lostpassword")
    page.fill("#user_login", "jsmith")
    page.click("#wp-submit")

    phase("login")
    page.go(f"{site}/wp-login.php")
    page.fill("#user_login", user)
    page.fill("#user_pass", "not-the-password")
    page.click("#wp-submit")
    page.fill("#user_login", user)
    page.fill("#user_pass", password)
    page.click("#wp-submit")
    page.click("#correct-admin-email, input[name=correct-admin-email]")

    phase("admin")
    admin(page, "")
    page.idle(20)
    admin(page, "edit.php")
    edits = [u for u in page.links() if "post.php?post=" in u and "action=edit" in u][:4]
    for url in edits:
        page.go(url)
    page.fill("#title", "Spring offers for trade customers")
    page.click("#save-post, #publish")
    admin(page, "post-new.php")
    page.fill("#title", "Autumn price list")
    page.js("(()=>{const t=document.querySelector('#content');if(t)t.value="
            "'<p>Prices <strong>hold</strong> until December. It\\'s the same list as before.</p>';})()")
    page.idle(3)
    page.click("#save-post, button.editor-post-save-draft")
    page.click("#publish, button.editor-post-publish-button__button")
    # The plain upload form of the browser, then the library that shows the picture.
    admin(page, "media-new.php?browser-uploader")
    node = page.call("DOM.getDocument", depth=-1, pierce=True)["root"]["nodeId"]
    chosen = page.call("DOM.querySelector", nodeId=node,
                       selector="input[name=async-upload]").get("nodeId")
    if chosen:
        page.call("DOM.setFileInputFiles", files=[picture], nodeId=chosen)
        page.click("#html-upload")
    print(f"  upload form: {bool(chosen)}")
    admin(page, "upload.php?mode=grid")
    page.click(".attachment .thumbnail, li.attachment", wait=False)
    page.click("button.media-modal-close", wait=False)
    admin(page, "upload.php?mode=list")
    edits = [u for u in page.links() if "post.php?post=" in u and "action=edit" in u][:2]
    for url in edits:
        page.go(url)
    # The picture itself and its sizes, as a visitor's browser fetches them.
    media = page.js("[...document.querySelectorAll('img[src*=\\'/uploads/\\']')]"
                    ".map(i=>i.src)") or []
    media += [u.replace("-150x150", "").replace("-60x60", "") for u in media]
    print(f"  media files: {len(media)}")
    for url in dict.fromkeys(media):
        page.go(url)
    for path in ("edit-comments.php", "edit.php?post_type=page", "post-new.php?post_type=page",
                 "edit-tags.php?taxonomy=category", "plugins.php", "plugin-install.php",
                 "themes.php", "users.php", "user-new.php", "tools.php", "site-health.php",
                 "nav-menus.php", "widgets.php", "options-writing.php",
                 "options-reading.php", "options-discussion.php", "options-media.php",
                 "options-permalink.php", "admin.php?page=wpcf7", "admin.php?page=wpseo_dashboard",
                 "update-core.php", "customize.php"):
        admin(page, path)
    admin(page, "profile.php")
    page.click("#submit")
    admin(page, "options-general.php")
    page.click("#submit")
    admin(page, "edit.php?s=price&post_type=post")

    phase("logout")
    admin(page, "")
    out = page.js("(document.querySelector('#wp-admin-bar-logout a')||{}).href")
    if out:
        page.go(out)
    page.go(f"{site}/")


main()
