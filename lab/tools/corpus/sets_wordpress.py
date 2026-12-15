"""WordPress probe set.

Targets: lab/refs/wordpress-*/ (both personas). Probes avoid persona-specific
names (user logins, post slugs) so one corpus serves every instance; persona
data is reached through IDs (?author=N, ?p=N) and listings instead. Probes
that would change server state are limited to things the real site does on
any anonymous visit (wp-cron spawning, failed-login bookkeeping).
"""

from __future__ import annotations

from gen_lib import ACCEPT_HTML, HOST, RC, probe, recv, req, ri, send
from sets_http import G

TLS = {"transport": "tls", "service": "https"}
XML = "Content-Type: text/xml"
FORM = "Content-Type: application/x-www-form-urlencoded"
JSON = "Content-Type: application/json"
TEST_COOKIE = "Cookie: wordpress_test_cookie=WP%20Cookie%20check"


def W(pid, desc, path, tags=(), **kw):
    return G(pid, desc, ["wordpress", *tags], path, **kw)


def xmlrpc(method: str, *params: str) -> str:
    ps = "".join(f"<param><value>{p}</value></param>" for p in params)
    return f'<?xml version="1.0"?>\n<methodCall><methodName>{method}</methodName><params>{ps}</params></methodCall>\n'


def s(v: str) -> str:
    return f"<string>{v}</string>"


def X(pid, desc, body, tags=()):
    return W(pid, desc, "/xmlrpc.php", ["class:xmlrpc", *tags], method="POST", headers=[XML], body=body)


def discovery():
    T = ["class:discovery"]
    st = ["class:static"]
    P = [
        W("wp-root", "Home page as a browser requests it", "/", ["class:root"], accept=ACCEPT_HTML,
          headers=["Accept-Language: en-GB,en;q=0.5", "Accept-Encoding: gzip, deflate, br"]),
        W("wp-root-head", "HEAD of the home page", "/", ["class:root"], method="HEAD"),
        W("wp-root-curl", "Home page with a curl-like request", "/", ["class:root"], ua="curl/8.17.0"),
        W("wp-readme", "readme.html (version disclosure in older releases)", "/readme.html", st),
        W("wp-license", "license.txt", "/license.txt", st),
        W("wp-version-php", "wp-includes/version.php fetched directly", "/wp-includes/version.php", T),
        W("wp-config", "wp-config.php fetched directly (empty 200)", "/wp-config.php", T),
        W("wp-config-bak", "wp-config.php.bak (absent)", "/wp-config.php.bak", T),
        W("wp-config-tilde", "wp-config.php~ (absent)", "/wp-config.php~", T),
        W("wp-config-swp", ".wp-config.php.swp (absent)", "/.wp-config.php.swp", T),
        W("wp-content-dir", "/wp-content/ (index.php)", "/wp-content/", T),
        W("wp-uploads-dir", "/wp-content/uploads/ (listing or not)", "/wp-content/uploads/", T),
        W("wp-plugins-dir", "/wp-content/plugins/", "/wp-content/plugins/", T),
        W("wp-themes-dir", "/wp-content/themes/", "/wp-content/themes/", T),
        W("wp-includes-dir", "/wp-includes/ (no index.php: listing or 403)", "/wp-includes/", T),
        W("wp-mu-plugins-dir", "/wp-content/mu-plugins/ (absent)", "/wp-content/mu-plugins/", T),
        W("wp-languages-dir", "/wp-content/languages/", "/wp-content/languages/", T),
        W("wp-upgrade-dir", "/wp-content/upgrade/", "/wp-content/upgrade/", T),
        W("wp-debug-log", "/wp-content/debug.log (absent)", "/wp-content/debug.log", T),
        W("wp-admin", "/wp-admin/ unauthenticated (redirect to login)", "/wp-admin/", ["class:admin"]),
        W("wp-admin-no-slash", "/wp-admin without trailing slash", "/wp-admin", ["class:admin"]),
        W("wp-admin-install", "/wp-admin/install.php on an installed site", "/wp-admin/install.php", ["class:admin"]),
        W("wp-admin-setup-config", "/wp-admin/setup-config.php on a configured site", "/wp-admin/setup-config.php",
          ["class:admin"]),
        W("wp-admin-upgrade", "/wp-admin/upgrade.php", "/wp-admin/upgrade.php", ["class:admin"]),
        W("wp-admin-login-css", "Admin login stylesheet (version query)", "/wp-admin/css/login.min.css", st),
        W("wp-admin-load-scripts", "load-scripts.php with one handle", "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=jquery-core&ver=1",
          ["class:admin"]),
        W("wp-admin-load-styles", "load-styles.php with one handle", "/wp-admin/load-styles.php?c=0&load%5Bchunk_0%5D=dashicons&ver=1",
          ["class:admin"]),
        W("wp-cron", "wp-cron.php (empty 200; may spawn scheduled events)", "/wp-cron.php", T),
        W("wp-trackback", "wp-trackback.php without parameters", "/wp-trackback.php", T),
        W("wp-links-opml", "wp-links-opml.php (generator comment)", "/wp-links-opml.php", T),
        W("wp-signup", "wp-signup.php on a single site", "/wp-signup.php", T),
        W("wp-activate", "wp-activate.php on a single site", "/wp-activate.php", T),
        W("wp-mail", "wp-mail.php (post-by-mail endpoint)", "/wp-mail.php", T),
        W("wp-load", "wp-load.php fetched directly", "/wp-load.php", T),
        W("wp-blog-header", "wp-blog-header.php fetched directly", "/wp-blog-header.php", T),
        W("wp-settings", "wp-settings.php fetched directly", "/wp-settings.php", T),
        W("wp-jquery", "Bundled jQuery", "/wp-includes/js/jquery/jquery.min.js", st),
        W("wp-block-css", "Block library stylesheet", "/wp-includes/css/dist/block-library/style.min.css", st),
        W("wp-wlwmanifest", "wlwmanifest.xml (removed from core in 6.3)", "/wp-includes/wlwmanifest.xml", T),
        W("wp-rsd", "Really Simple Discovery document", "/xmlrpc.php?rsd", ["class:xmlrpc"]),
        W("wp-robots", "Virtual robots.txt", "/robots.txt", T),
        W("wp-favicon", "favicon.ico (core redirect to the W logo when no site icon)", "/favicon.ico", T),
        W("wp-theme-style", "Active theme stylesheet header (theme version)", "/wp-content/themes/astra/style.css", st),
        W("wp-theme-readme", "Active theme readme.txt", "/wp-content/themes/astra/readme.txt", st),
        W("wp-theme-bundled", "Bundled default theme stylesheet", "/wp-content/themes/twentytwentyfive/style.css", st),
        W("wp-theme-rand", "Missing theme stylesheet", "/wp-content/themes/{{rand.alnum:10}}/style.css", ["class:notfound"]),
        W("wp-404-dir", "Random pretty path (WordPress 404 page)", "/{{rand.alnum:10}}/", ["class:notfound"]),
        W("wp-404-php", "Random .php path", "/{{rand.alnum:10}}.php", ["class:notfound"]),
        W("wp-404-png", "Random .png path", "/{{rand.alnum:10}}.png", ["class:notfound"]),
        W("wp-404-head", "HEAD of a random path", "/{{rand.alnum:10}}/", ["class:notfound"], method="HEAD"),
        W("wp-search", "Search for a fixed word", "/?s=test", ["class:search"]),
        W("wp-search-rand", "Search for a random word", "/?s={{rand.alnum:8}}", ["class:search"]),
        W("wp-search-reflect", "Search term with markup (escaping)", "/?s=%3Cb%3Erefl%3C%2Fb%3E", ["class:search"]),
        W("wp-feed", "Posts feed", "/feed/", ["class:feed"]),
        W("wp-comments-feed", "Comments feed", "/comments/feed/", ["class:feed"]),
        W("wp-feed-atom", "Atom feed", "/feed/atom/", ["class:feed"]),
        W("wp-feed-rdf", "RDF feed", "/feed/rdf/", ["class:feed"]),
        W("wp-feed-query", "Feed by query string", "/?feed=rss2", ["class:feed"]),
        W("wp-sitemap-xml", "sitemap.xml (Yoast redirect)", "/sitemap.xml", ["class:sitemap"]),
        W("wp-sitemap-index", "Yoast sitemap index", "/sitemap_index.xml", ["class:sitemap"]),
        W("wp-core-sitemap", "Core wp-sitemap.xml (Yoast disables it)", "/wp-sitemap.xml", ["class:sitemap"]),
        W("wp-post-sitemap", "Yoast post sitemap", "/post-sitemap.xml", ["class:sitemap"]),
        W("wp-page-sitemap", "Yoast page sitemap", "/page-sitemap.xml", ["class:sitemap"]),
        W("wp-author-sitemap", "Yoast author sitemap (user names)", "/author-sitemap.xml", ["class:sitemap"]),
        W("wp-category-sitemap", "Yoast category sitemap", "/category-sitemap.xml", ["class:sitemap"]),
        W("wp-sitemap-xsl", "Yoast sitemap stylesheet", "/main-sitemap.xsl", ["class:sitemap"]),
    ]
    return P


def users():
    T = ["class:user-enum"]
    P = [W(f"author-{n}", f"Author enumeration ?author={n}", f"/?author={n}", T) for n in range(1, 8)]
    P += [
        W("author-99", "?author=99 (no such user)", "/?author=99", T),
        W("author-zero", "?author=0", "/?author=0", T),
        W("author-non-numeric", "?author=abc", "/?author=abc", T),
        W("author-rand-slug", "/author/<random>/", "/author/{{rand.alnum:8}}/", T),
        W("rest-users", "REST users list", "/wp-json/wp/v2/users", T + ["class:rest"]),
        W("rest-users-1", "REST user 1", "/wp-json/wp/v2/users/1", T + ["class:rest"]),
        W("rest-users-per-page", "REST users with per_page=100", "/wp-json/wp/v2/users?per_page=100", T + ["class:rest"]),
        W("rest-users-route-param", "REST users through ?rest_route=", "/?rest_route=/wp/v2/users", T + ["class:rest"]),
        W("rest-users-999", "REST user that does not exist", "/wp-json/wp/v2/users/999", T + ["class:rest"]),
        W("rest-users-me", "REST current user (401)", "/wp-json/wp/v2/users/me", T + ["class:rest"]),
        W("rest-users-search", "REST users search", "/wp-json/wp/v2/users?search=a", T + ["class:rest"]),
        W("rest-users-context-edit", "REST users with context=edit (401)", "/wp-json/wp/v2/users?context=edit",
          T + ["class:rest"]),
        W("oembed-author", "oEmbed of the about page (author_name)", f"/wp-json/oembed/1.0/embed?url=https%3A%2F%2F{HOST}%2Fabout%2F",
          T + ["class:rest"]),
    ]
    return P


def rest():
    T = ["class:rest"]
    P = [
        W("rest-index", "REST index", "/wp-json/", T),
        W("rest-index-no-slash", "REST index without trailing slash", "/wp-json", T),
        W("rest-index-route", "REST index through ?rest_route=/", "/?rest_route=/", T),
        W("rest-wp-v2", "wp/v2 namespace", "/wp-json/wp/v2", T),
        W("rest-posts", "REST posts", "/wp-json/wp/v2/posts", T),
        W("rest-posts-1", "REST posts, one per page (pagination headers)", "/wp-json/wp/v2/posts?per_page=1", T),
        W("rest-posts-fields", "REST posts with _fields", "/wp-json/wp/v2/posts?_fields=id,slug,date", T),
        W("rest-pages", "REST pages", "/wp-json/wp/v2/pages", T),
        W("rest-media", "REST media", "/wp-json/wp/v2/media", T),
        W("rest-categories", "REST categories", "/wp-json/wp/v2/categories", T),
        W("rest-tags", "REST tags", "/wp-json/wp/v2/tags", T),
        W("rest-comments", "REST comments", "/wp-json/wp/v2/comments", T),
        W("rest-types", "REST post types", "/wp-json/wp/v2/types", T),
        W("rest-statuses", "REST statuses", "/wp-json/wp/v2/statuses", T),
        W("rest-taxonomies", "REST taxonomies", "/wp-json/wp/v2/taxonomies", T),
        W("rest-settings", "REST settings (401)", "/wp-json/wp/v2/settings", T),
        W("rest-plugins", "REST plugins (401)", "/wp-json/wp/v2/plugins", T),
        W("rest-themes", "REST themes (401)", "/wp-json/wp/v2/themes", T),
        W("rest-search", "REST search", "/wp-json/wp/v2/search?search=a", T),
        W("rest-rand-route", "Unknown REST namespace", "/wp-json/{{rand.alnum:8}}", T + ["class:notfound"]),
        W("rest-rand-endpoint", "Unknown wp/v2 route", "/wp-json/wp/v2/{{rand.alnum:8}}", T + ["class:notfound"]),
        W("rest-options", "OPTIONS on a REST route (schema)", "/wp-json/wp/v2/posts", T, method="OPTIONS"),
        W("rest-post-unauth", "Create a post without authentication (401)", "/wp-json/wp/v2/posts", T, method="POST",
          headers=[JSON], body='{"title":"x","status":"publish"}'),
        W("rest-comment-unauth", "Create a comment anonymously", "/wp-json/wp/v2/comments", T, method="POST",
          headers=[JSON], body='{"post":0,"content":"x"}'),
        W("rest-cf7-forms", "Contact Form 7 forms list (unauthenticated)", "/wp-json/contact-form-7/v1/contact-forms", T),
        W("rest-yoast-head", "Yoast get_head for the home page", f"/wp-json/yoast/v1/get_head?url=https%3A%2F%2F{HOST}%2F", T),
        W("rest-jsonp", "REST index with _jsonp", "/wp-json/?_jsonp=cb", T),
        W("rest-envelope", "REST posts with _envelope", "/wp-json/wp/v2/posts?_envelope&per_page=1", T),
        W("rest-batch", "Batch endpoint with an empty list", "/wp-json/batch/v1", T, method="POST", headers=[JSON],
          body='{"requests":[]}'),
        W("rest-oembed-xml", "oEmbed of the home page in XML", f"/wp-json/oembed/1.0/embed?url=https%3A%2F%2F{HOST}%2F&format=xml", T),
        W("rest-bad-json", "REST POST with invalid JSON", "/wp-json/wp/v2/posts", T, method="POST", headers=[JSON],
          body="{bad"),
    ]
    return P


def auth():
    T = ["class:login"]
    lf = lambda **kv: "&".join(f"{k}={v}" for k, v in kv.items())  # noqa: E731
    P = [
        W("login-get", "Login page", "/wp-login.php", T),
        W("login-head", "HEAD of the login page", "/wp-login.php", T, method="HEAD"),
        W("login-fail-admin", "Failed login as admin (no such user on these sites)", "/wp-login.php", T, method="POST",
          headers=[FORM, TEST_COOKIE],
          body=lf(log="admin", pwd="rshlab-wrong-1", **{"wp-submit": "Log+In", "redirect_to": "%2Fwp-admin%2F",
                                                       "testcookie": "1"})),
        W("login-fail-rand", "Failed login as a random user", "/wp-login.php", T, method="POST",
          headers=[FORM, TEST_COOKIE], body="log={{rand.alnum:10}}&pwd={{rand.alnum:12}}&wp-submit=Log+In&testcookie=1"),
        W("login-fail-email", "Failed login with an unknown e-mail address", "/wp-login.php", T, method="POST",
          headers=[FORM, TEST_COOKIE], body="log=nobody%40example.com&pwd=x&wp-submit=Log+In&testcookie=1"),
        W("login-fail-administrator", "Failed login as administrator", "/wp-login.php", T, method="POST",
          headers=[FORM, TEST_COOKIE], body="log=administrator&pwd=password&wp-submit=Log+In&testcookie=1"),
        W("login-empty", "Login with empty fields", "/wp-login.php", T, method="POST", headers=[FORM, TEST_COOKIE],
          body="log=&pwd=&wp-submit=Log+In&testcookie=1"),
        W("login-no-cookie", "Login without the test cookie", "/wp-login.php", T, method="POST", headers=[FORM],
          body="log=admin&pwd=x&wp-submit=Log+In&testcookie=1"),
        W("login-lostpassword", "Lost password form", "/wp-login.php?action=lostpassword", T),
        W("login-lostpassword-unknown", "Lost password for an unknown user", "/wp-login.php?action=lostpassword", T,
          method="POST", headers=[FORM], body="user_login={{rand.alnum:10}}&redirect_to=&wp-submit=Get+New+Password"),
        W("login-register", "Registration (disabled)", "/wp-login.php?action=register", T),
        W("login-logout", "Logout without a nonce", "/wp-login.php?action=logout", T),
        W("login-rp-invalid", "Password reset with an invalid key", "/wp-login.php?action=rp&key=x&login=y", T),
        W("login-interim", "Interim login", "/wp-login.php?interim-login=1", T),
        W("login-redirect-external", "redirect_to an external site", "/wp-login.php?redirect_to=https%3A%2F%2Fevil.example%2F", T),
        W("login-checkemail", "checkemail=confirm message", "/wp-login.php?checkemail=confirm", T),
        W("login-rand-action", "Unknown login action", "/wp-login.php?action={{rand.alnum:8}}", T),
        W("ajax-get", "admin-ajax.php GET without action", "/wp-admin/admin-ajax.php", ["class:ajax"]),
        W("ajax-heartbeat", "admin-ajax heartbeat unauthenticated (server_time)", "/wp-admin/admin-ajax.php",
          ["class:ajax"], method="POST", headers=[FORM], body="action=heartbeat&interval=60"),
        W("ajax-rand", "admin-ajax with an unknown action", "/wp-admin/admin-ajax.php", ["class:ajax"], method="POST",
          headers=[FORM], body="action={{rand.alnum:10}}"),
        W("admin-profile", "Profile page unauthenticated", "/wp-admin/profile.php", ["class:admin"]),
        W("admin-users", "Users page unauthenticated", "/wp-admin/users.php", ["class:admin"]),
        W("admin-plugins", "Plugins page unauthenticated", "/wp-admin/plugins.php", ["class:admin"]),
        W("admin-options", "options.php unauthenticated", "/wp-admin/options.php", ["class:admin"]),
        W("admin-authorize-app", "Application password authorisation page", "/wp-admin/authorize-application.php",
          ["class:admin"]),
        W("admin-post-unauth", "admin-post.php unauthenticated", "/wp-admin/admin-post.php", ["class:admin"]),
    ]
    return P


def xmlrpc_probes():
    lst = "<array><data></data></array>"
    calls = "".join(
        f"<value><struct><member><name>methodName</name><value>{s('wp.getUsersBlogs')}</value></member>"
        f"<member><name>params</name><value><array><data><value>{s('admin')}</value><value>{s(pw)}</value>"
        f"</data></array></value></member></struct></value>" for pw in ("password", "123456", "admin"))
    P = [
        W("xmlrpc-get", "GET xmlrpc.php", "/xmlrpc.php", ["class:xmlrpc"]),
        W("xmlrpc-head", "HEAD xmlrpc.php", "/xmlrpc.php", ["class:xmlrpc"], method="HEAD"),
        X("xmlrpc-list-methods", "system.listMethods", xmlrpc("system.listMethods")),
        X("xmlrpc-capabilities", "system.getCapabilities", xmlrpc("system.getCapabilities")),
        X("xmlrpc-say-hello", "demo.sayHello", xmlrpc("demo.sayHello")),
        X("xmlrpc-add", "demo.addTwoNumbers", xmlrpc("demo.addTwoNumbers", "<int>2</int>", "<int>3</int>")),
        X("xmlrpc-users-blogs-admin", "wp.getUsersBlogs with wrong credentials", xmlrpc("wp.getUsersBlogs", s("admin"),
                                                                                       s("rshlab-wrong-1")), ["class:login"]),
        X("xmlrpc-users-blogs-rand", "wp.getUsersBlogs as a random user",
          xmlrpc("wp.getUsersBlogs", s("{{rand.alnum:10}}"), s("{{rand.alnum:12}}")), ["class:login"]),
        X("xmlrpc-multicall", "system.multicall with three login attempts", xmlrpc(
            "system.multicall", f"<array><data>{calls}</data></array>"), ["class:login"]),
        X("xmlrpc-get-options", "wp.getOptions with wrong credentials",
          xmlrpc("wp.getOptions", "<int>1</int>", s("admin"), s("x")), ["class:login"]),
        X("xmlrpc-blogger", "blogger.getUsersBlogs with wrong credentials",
          xmlrpc("blogger.getUsersBlogs", s("x"), s("admin"), s("x")), ["class:login"]),
        X("xmlrpc-mt-methods", "mt.supportedMethods", xmlrpc("mt.supportedMethods")),
        # Bodies cannot contain {{target.host}}: Content-Length must be known when the
        # corpus is generated (format v1 has no computed length), so the URLs are fixed.
        X("xmlrpc-pingback-invalid", "pingback.ping from an unresolvable source to a foreign target",
          xmlrpc("pingback.ping", s("http://source.invalid/post"), s("https://www.example.com/"))),
        X("xmlrpc-pingbacks-get", "pingback.extensions.getPingbacks for a foreign URL",
          xmlrpc("pingback.extensions.getPingbacks", s("https://www.example.com/"))),
        X("xmlrpc-unknown", "Unknown method", xmlrpc("rshlab.{{rand.alnum:6}}")),
        X("xmlrpc-no-params", "wp.getUsersBlogs without parameters", xmlrpc("wp.getUsersBlogs")),
        X("xmlrpc-empty-array", "system.multicall with an empty list", xmlrpc("system.multicall", lst)),
        X("xmlrpc-malformed", "Malformed XML", '<?xml version="1.0"?><methodCall><methodName>x</methodName>'),
        X("xmlrpc-not-xml", "Body that is not XML", "hello"),
        X("xmlrpc-internal-entity", "XML with an internal DTD entity",
          '<?xml version="1.0"?><!DOCTYPE m [<!ENTITY a "system.listMethods">]><methodCall><methodName>&a;'
          '</methodName></methodCall>'),
        W("xmlrpc-empty-post", "POST with an empty body", "/xmlrpc.php", ["class:xmlrpc"], method="POST",
          headers=[XML, "Content-Length: 0"]),
    ]
    return P


def content():
    T = ["class:content"]
    P = [W(f"post-id-{n}", f"?p={n} (redirect to the permalink, or 404)", f"/?p={n}", T) for n in (1, 2, 4, 5, 8, 10, 12, 15)]
    P += [
        W("post-id-999", "?p=999 (no such post)", "/?p=999", T),
        W("page-id-2", "?page_id=2", "/?page_id=2", T),
        W("page-id-999", "?page_id=999", "/?page_id=999", T),
        W("attachment-id-1", "?attachment_id=1", "/?attachment_id=1", T),
        W("cat-1", "?cat=1 (Uncategorized)", "/?cat=1", T),
        W("cat-999", "?cat=999", "/?cat=999", T),
        W("tag-rand", "?tag=<random>", "/?tag={{rand.alnum:8}}", T),
        W("year-2024", "Year archive 2024", "/2024/", T),
        W("year-2026", "Year archive 2026", "/2026/", T),
        W("year-1999", "Year archive without posts", "/1999/", T),
        W("month-2026-01", "Month archive", "/2026/01/", T),
        W("day-archive", "Day archive without posts", "/2024/01/01/", T),
        W("paged-2", "/page/2/ (empty with 8 posts and 10 per page)", "/page/2/", T),
        W("paged-query", "?paged=2", "/?paged=2", T),
        W("page-about", "About page", "/about/", T),
        W("page-contact", "Contact page (Contact Form 7 form, nonce-like values)", "/contact/", T),
        W("page-about-embed", "About page embed template", "/about/embed/", T),
        W("page-about-feed", "About page comments feed", "/about/feed/", T + ["class:feed"]),
        W("page-about-no-slash", "About page without trailing slash (canonical redirect)", "/about", T),
        W("category-rand", "Random category", "/category/{{rand.alnum:8}}/", T + ["class:notfound"]),
        W("post-type-page", "?post_type=page", "/?post_type=page", T),
        W("post-type-rand", "?post_type=<random>", "/?post_type={{rand.alnum:8}}", T),
        W("preview-1", "?p=1&preview=true unauthenticated", "/?p=1&preview=true", T),
        W("index-php-path-info", "/index.php/about/ (PATH_INFO permalink)", "/index.php/about/", T),
        W("index-php-p", "/index.php?p=1", "/index.php?p=1", T),
        W("comments-post-get", "GET wp-comments-post.php (405)", "/wp-comments-post.php", T),
        W("comments-post-empty", "POST wp-comments-post.php with no fields", "/wp-comments-post.php", T, method="POST",
          headers=[FORM], body="comment_post_ID=0"),
        W("replytocom", "?replytocom=1 on the home page", "/?replytocom=1", T),
    ]
    return P


def plugins():
    T = ["class:plugin"]
    installed = [
        ("cf7-readme", "/wp-content/plugins/contact-form-7/readme.txt", "Contact Form 7 readme (stable tag)"),
        ("yoast-readme", "/wp-content/plugins/wordpress-seo/readme.txt", "Yoast SEO readme"),
        ("classic-editor-readme", "/wp-content/plugins/classic-editor/readme.txt", "Classic Editor readme"),
        ("akismet-readme", "/wp-content/plugins/akismet/readme.txt", "Bundled Akismet readme (inactive)"),
        ("akismet-php", "/wp-content/plugins/akismet/akismet.php", "Akismet main file fetched directly"),
        ("hello-php", "/wp-content/plugins/hello.php", "Hello Dolly fetched directly"),
        ("cf7-main", "/wp-content/plugins/contact-form-7/wp-contact-form-7.php", "CF7 main file fetched directly"),
        ("cf7-dir", "/wp-content/plugins/contact-form-7/", "CF7 directory"),
        ("yoast-dir", "/wp-content/plugins/wordpress-seo/", "Yoast directory"),
        ("cf7-js", "/wp-content/plugins/contact-form-7/includes/js/index.js", "CF7 script"),
        ("cf7-css", "/wp-content/plugins/contact-form-7/includes/css/styles.css", "CF7 stylesheet"),
        ("cf7-license", "/wp-content/plugins/contact-form-7/license.txt", "CF7 licence"),
        ("yoast-license", "/wp-content/plugins/wordpress-seo/license.txt", "Yoast licence"),
    ]
    absent = ["revslider", "wp-file-manager", "elementor", "woocommerce", "wpforms-lite", "all-in-one-wp-migration",
              "litespeed-cache", "really-simple-ssl", "duplicator", "wp-super-cache", "jetpack", "updraftplus"]
    P = [W(f"plugin-{pid}", d, p, T) for pid, p, d in installed]
    P += [W(f"plugin-absent-{a}", f"readme.txt of a plugin that is not installed ({a})",
            f"/wp-content/plugins/{a}/readme.txt", T + ["class:notfound"]) for a in absent]
    P += [
        W("plugin-rand-readme", "readme.txt of a random plugin", "/wp-content/plugins/{{rand.alnum:10}}/readme.txt",
          T + ["class:notfound"]),
        W("plugin-rand-dir", "Random plugin directory", "/wp-content/plugins/{{rand.alnum:10}}/", T + ["class:notfound"]),
        W("plugin-rand-php", "Random PHP file in plugins", "/wp-content/plugins/{{rand.alnum:10}}.php", T + ["class:notfound"]),
        W("uploads-year", "Uploads year directory", "/wp-content/uploads/2026/", T),
    ]
    return P


def plain_http():
    T = ["plain-http"]
    over = {"transport": "tcp", "service": "http"}
    P = [
        W("http-root", "Home page over plain HTTP (no redirect to HTTPS here)", "/", T + ["class:root"], **over),
        W("http-login", "Login page over plain HTTP", "/wp-login.php", T + ["class:login"], **over),
        W("http-readme", "readme.html over plain HTTP", "/readme.html", T, **over),
        W("http-rest-index", "REST index over plain HTTP", "/wp-json/", T + ["class:rest"], **over),
        W("http-rest-users", "REST users over plain HTTP", "/wp-json/wp/v2/users", T + ["class:rest"], **over),
        W("http-feed", "Feed over plain HTTP", "/feed/", T + ["class:feed"], **over),
        W("http-author-1", "?author=1 over plain HTTP", "/?author=1", T + ["class:user-enum"], **over),
        W("http-404", "Random path over plain HTTP", "/{{rand.alnum:10}}/", T + ["class:notfound"], **over),
        W("http-wp-admin", "/wp-admin/ over plain HTTP", "/wp-admin/", T + ["class:admin"], **over),
        W("http-xmlrpc-list", "system.listMethods over plain HTTP", "/xmlrpc.php", T + ["class:xmlrpc"], method="POST",
          headers=[XML], body=xmlrpc("system.listMethods"), **over),
        W("http-host-addr", "Home page with the IP address as Host", "/", T, host="{{target.addr}}", **over),
        W("http-host-unknown", "Home page with an unknown Host", "/", T, host="unknown.invalid", **over),
        probe("http-keepalive-two", "Two WordPress requests on one keep-alive connection", ["wordpress", *T],
              send(req(target="/wp-login.php", conn="keep-alive")), recv(ri(2000)), send(req(target="/feed/")),
              recv(RC), **over),
    ]
    return P


def sets():
    d = dict(TLS)
    return {
        "wordpress": {
            "discovery.yaml": ("Core files, directories, feeds and sitemaps", d, discovery()),
            "users.yaml": ("User enumeration: ?author=, REST users, oEmbed", d, users()),
            "rest.yaml": ("REST API routes", d, rest()),
            "auth.yaml": ("Login, failed login, lost password and admin pages unauthenticated", d, auth()),
            "xmlrpc.yaml": ("XML-RPC methods and failed authentication", d, xmlrpc_probes()),
            "content.yaml": ("Posts, pages and archives reached by ID and date", d, content()),
            "plugins.yaml": ("Installed, bundled and absent plugin files", d, plugins()),
            "plain-http.yaml": ("The same site over plain HTTP", d, plain_http()),
        }
    }
