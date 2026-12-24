<?php
// Runs as root before anything is served: checks the site description (SITE, JSON) and the list
// of vuln packs (SITE_VULNS) and writes what the start needs into the state directory: the
// normalised description, wp-config.php with fresh salts and database password, the SQL that
// creates the database user, the plugins to install and the Apache sites. An error ends the
// twin with a message naming the field, never its value (the values are honey passwords).
declare(strict_types=1);

// The vuln packs: advisory => plugin directories it installs and activates.
const PACKS = [
    'CVE-2020-25213' => ['wp-file-manager'],
    'CVE-2023-32243' => ['elementor', 'essential-addons-for-elementor-lite'],
    'CVE-2024-10924' => ['really-simple-ssl'],
    'CVE-2024-28000' => ['litespeed-cache'],
];
// Plugins without a known flaw in their pinned version, selectable by the description.
const STOCK = ['classic-editor', 'contact-form-7', 'wordpress-seo'];
const DIST = '/usr/share/wordpress-dist';

function fail(string $message): never
{
    fwrite(STDERR, "site: $message\n");
    exit(1);
}

function field(array $a, string $key, string $where, int $max, ?string $default = null): string
{
    $v = $a[$key] ?? $default;
    if (!is_string($v) || strlen($v) > $max || str_contains($v, "\0") || ($default === null && $v === '')) {
        fail("$where.$key: expected a string of 1 to $max bytes");
    }
    return $v;
}

function matching(array $a, string $key, string $where, string $pattern, ?string $default = null): string
{
    $v = field($a, $key, $where, 4096, $default);
    if (!preg_match($pattern, $v)) {
        fail("$where.$key: not in the expected form");
    }
    return $v;
}

/** A time of the calendar, as `2019-03-12 08:10:00`. */
function moment(array $a, string $key, string $where, ?string $default = null): string
{
    $v = field($a, $key, $where, 19, $default);
    $t = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $v, new DateTimeZone('UTC'));
    if ($t === false || $t->format('Y-m-d H:i:s') !== $v) {
        fail("$where.$key: not a date and time as YYYY-MM-DD HH:MM:SS");
    }
    return $v;
}

function items(array $a, string $key, int $max): array
{
    $v = $a[$key] ?? [];
    if (!is_array($v) || !array_is_list($v) || count($v) > $max) {
        fail("$key: expected a list of at most $max entries");
    }
    foreach ($v as $i => $item) {
        if (!is_array($item)) {
            fail("{$key}[$i]: expected an object");
        }
    }
    return $v;
}

const SLUG = '/^[a-z0-9][a-z0-9-]{0,99}$/';
const LOGIN = '/^[A-Za-z0-9_.@-]{1,60}$/';

function person(array $u, string $where, string $since): array
{
    $email = field($u, 'email', $where, 100);
    if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
        fail("$where.email: not an address");
    }
    $login = matching($u, 'login', $where, LOGIN);
    $password = field($u, 'password', $where, 200);
    // WordPress trims what is typed at its login form: such a password would open nothing.
    if ($password !== trim($password)) {
        fail("$where.password: begins or ends with white space");
    }
    return [
        'login' => $login,
        'password' => $password,
        'email' => $email,
        'name' => field($u, 'name', $where, 100, $login),
        'role' => matching($u, 'role', $where, '/^(administrator|editor|author|contributor|subscriber)$/', 'subscriber'),
        'registered' => moment($u, 'registered', $where, $since),
    ];
}

function post(array $p, string $where, array $logins): array
{
    $author = field($p, 'author', $where, 60);
    if (!isset($logins[$author])) {
        fail("$where.author: no such user");
    }
    $tags = $p['tags'] ?? [];
    if (!is_array($tags) || count($tags) > 20 || array_filter($tags, fn ($t) => !is_string($t) || strlen($t) > 100)) {
        fail("$where.tags: expected a list of names");
    }
    return [
        'date' => moment($p, 'date', $where),
        'author' => $author,
        'slug' => matching($p, 'slug', $where, SLUG),
        'title' => field($p, 'title', $where, 200),
        'content' => field($p, 'content', $where, 65536, ''),
        'category' => isset($p['category']) ? matching($p, 'category', $where, SLUG) : null,
        'tags' => array_values($tags),
    ];
}

$state = $argv[1] ?? fail('no state directory');

$packs = preg_split('/\s+/', (string) file_get_contents("$state/vulns"), -1, PREG_SPLIT_NO_EMPTY);
foreach ($packs as $pack) {
    if (!isset(PACKS[$pack])) {
        fail('SITE_VULNS: unknown pack; known are ' . implode(' ', array_keys(PACKS)));
    }
}

$raw = (string) file_get_contents("$state/site.json");
if ($raw === '') {
    fail('SITE is not set: the twin has no site to serve');
}
$in = json_decode($raw, true, 16);
if (!is_array($in)) {
    fail('SITE: not a JSON object');
}

$url = matching($in, 'url', 'SITE', '#^https?://[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9-]{1,63}){0,10}(:\d{1,5})?$#');
$parts = parse_url($url);
$host = $parts['host'];
$installed = moment($in, 'installed', 'SITE', '2020-01-06 09:00:00');
$delay = $in['update_delay_days'] ?? 3;
if (!is_int($delay) || $delay < 0 || $delay > 3650) {
    fail('SITE.update_delay_days: expected a number from 0 to 3650');
}
$timezone = field($in, 'timezone', 'SITE', 64, 'UTC');
if (!in_array($timezone, DateTimeZone::listIdentifiers(), true)) {
    fail('SITE.timezone: unknown');
}
$site = [
    'url' => $url,
    'host' => $host,
    'front_tls' => (bool) ($in['front_tls'] ?? ($parts['scheme'] === 'https')),
    'title' => field($in, 'title', 'SITE', 200),
    'tagline' => field($in, 'tagline', 'SITE', 200, ''),
    'timezone' => $timezone,
    'date_format' => field($in, 'date_format', 'SITE', 32, 'F j, Y'),
    'time_format' => field($in, 'time_format', 'SITE', 32, 'g:i a'),
    'week_starts' => max(0, min(6, (int) ($in['week_starts'] ?? 1))),
    'table_prefix' => matching($in, 'table_prefix', 'SITE', '/^[A-Za-z0-9_]{1,16}$/', 'wp_'),
    'installed' => $installed,
];
if (!is_array($in['admin'] ?? null)) {
    fail('SITE.admin: expected an object');
}
$site['admin'] = ['role' => 'administrator'] + person(['role' => 'administrator'] + $in['admin'], 'admin', $installed);

$logins = [$site['admin']['login'] => true];
$site['users'] = [];
foreach (items($in, 'users', 200) as $i => $u) {
    $user = person($u, "users[$i]", $installed);
    if (isset($logins[$user['login']])) {
        fail("users[$i].login: used twice");
    }
    $logins[$user['login']] = true;
    $site['users'][] = $user;
}
$site['categories'] = [];
foreach (items($in, 'categories', 50) as $i => $c) {
    $site['categories'][] = [
        'slug' => matching($c, 'slug', "categories[$i]", SLUG),
        'name' => field($c, 'name', "categories[$i]", 100),
    ];
}
$site['posts'] = [];
foreach (items($in, 'posts', 200) as $i => $p) {
    $site['posts'][] = post($p, "posts[$i]", $logins);
}
$site['pages'] = [];
foreach (items($in, 'pages', 50) as $i => $p) {
    $site['pages'][] = post($p, "pages[$i]", $logins);
}
$site['comments'] = [];
foreach (items($in, 'comments', 500) as $i => $c) {
    $site['comments'][] = [
        'post' => matching($c, 'post', "comments[$i]", SLUG),
        'date' => moment($c, 'date', "comments[$i]"),
        'author' => field($c, 'author', "comments[$i]", 100),
        'email' => field($c, 'email', "comments[$i]", 100, ''),
        'content' => field($c, 'content', "comments[$i]", 4096),
    ];
}
$site['uploads'] = [];
foreach (items($in, 'uploads', 100) as $i => $u) {
    // Relative to wp-content/uploads; no dot segment, no leading slash, no script for PHP.
    $path = matching($u, 'path', "uploads[$i]", '#^([A-Za-z0-9_][A-Za-z0-9_-]{0,80}/){0,4}[A-Za-z0-9_][A-Za-z0-9_-]{0,80}(\.[A-Za-z0-9_-]{1,80}){0,2}$#');
    if (preg_match('/\.(php\d?|phtml|phar|phps)($|\.)/i', $path)) {
        fail("uploads[$i].path: a script");
    }
    if (isset($u['base64'])) {
        $content = base64_decode(field($u, 'base64', "uploads[$i]", 262144), true);
        if ($content === false) {
            fail("uploads[$i].base64: not base64");
        }
    } else {
        $content = field($u, 'text', "uploads[$i]", 262144, '');
    }
    $site['uploads'][] = [
        'path' => $path,
        'title' => field($u, 'title', "uploads[$i]", 200, pathinfo($path, PATHINFO_FILENAME)),
        'date' => moment($u, 'date', "uploads[$i]", $installed),
        'base64' => base64_encode($content),
    ];
}
$account = $in['account_page'] ?? [];
if (!is_array($account)) {
    fail('SITE.account_page: expected an object');
}
$site['account_page'] = [
    'slug' => matching($account, 'slug', 'account_page', SLUG, 'my-account'),
    'title' => field($account, 'title', 'account_page', 200, 'My account'),
];

$stock = $in['plugins'] ?? [];
if (!is_array($stock) || array_filter($stock, fn ($p) => !in_array($p, STOCK, true))) {
    fail('SITE.plugins: known are ' . implode(' ', STOCK));
}
$plugins = array_values($stock);
foreach ($packs as $pack) {
    $plugins = array_merge($plugins, PACKS[$pack]);
}
$site['plugins'] = array_values(array_unique($plugins));
$site['packs'] = array_values(array_unique($packs));

$tls = $in['tls'] ?? null;
if ($tls !== null) {
    if (!is_array($tls) || openssl_x509_read((string) ($tls['certificate'] ?? '')) === false
        || openssl_pkey_get_private((string) ($tls['key'] ?? '')) === false) {
        fail('SITE.tls: expected certificate and key in PEM');
    }
    file_put_contents("$state/tls.crt", $tls['certificate']);
    file_put_contents("$state/tls.key", $tls['key']);
}

// --- when the site installed each release ---------------------------------------------------
// What a server shows of a plugin's or theme's files is when they were put there: days after
// the release appeared, and not before the site itself. It follows from the release (the time
// the build gave its files) and the description alone, so every twin of a site shows the same.
$since = (new DateTimeImmutable($installed, new DateTimeZone($timezone)))->getTimestamp();
$times = '';
foreach ([...array_map(fn ($p) => "plugins/$p", $site['plugins']), 'themes/astra'] as $path) {
    $released = filemtime(DIST . "/$path") ?: fail("$path is not in the image");
    // Each at its own hour, within half a day.
    $spread = hexdec(substr(hash('sha256', "$host/$path"), 0, 7)) % 43200;
    $at = max($released, min(time(), max($released + $delay * 86400, $since) + $spread));
    $times .= "$at $path\n";
}

// --- what the start reads -----------------------------------------------------------------
file_put_contents("$state/persona.json", json_encode($site, JSON_THROW_ON_ERROR));
file_put_contents("$state/host", $host);
file_put_contents("$state/times", $times);
file_put_contents("$state/plugins", implode('', array_map(fn ($p) => "$p\n", $site['plugins'])));

$password = bin2hex(random_bytes(20));
file_put_contents("$state/db.sql",
    "CREATE DATABASE wordpress CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"
    . "CREATE USER 'wordpress'@'localhost' IDENTIFIED BY '$password';\n"
    . "GRANT ALL PRIVILEGES ON wordpress.* TO 'wordpress'@'localhost';\n");

$config = (string) file_get_contents(DIST . '/core/wp-config-sample.php');
$config = str_replace(
    ['database_name_here', 'username_here', 'password_here'],
    ['wordpress', 'wordpress', $password],
    $config,
);
$alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_ []{}<>~`+=,.;:/?|';
$config = preg_replace_callback('/put your unique phrase here/', function () use ($alphabet) {
    $salt = '';
    for ($i = 0; $i < 64; $i++) {
        $salt .= $alphabet[random_int(0, strlen($alphabet) - 1)];
    }
    return $salt;
}, $config, -1, $salts);
$config = str_replace("\$table_prefix = 'wp_';", "\$table_prefix = '{$site['table_prefix']}';", $config, $prefixes);
// Scheduled and automatic update traffic would look like an intruder's in the fake internet.
$custom = "define( 'DISABLE_WP_CRON', true );\ndefine( 'AUTOMATIC_UPDATER_DISABLED', true );\n\n";
$config = str_replace("/* That's all, stop editing!", $custom . "/* That's all, stop editing!", $config, $markers);
if ($salts !== 8 || $prefixes !== 1 || $markers !== 1) {
    fail('wp-config-sample.php is not the expected one');
}
file_put_contents("$state/wp-config.php", $config);

// --- Apache ---------------------------------------------------------------------------------
$admin = $site['admin']['email'];
$common = "\tServerAdmin $admin\n\tDocumentRoot /var/www/html\n\t<Directory /var/www/html>\n\t\tAllowOverride All\n\t</Directory>\n"
    . "\tErrorLog \${APACHE_LOG_DIR}/error.log\n\tCustomLog \${APACHE_LOG_DIR}/access.log combined\n";
// With the TLS ended in front of the twin (the farm), port 80 receives the requests of an HTTPS
// visitor: the site answers as https and does not redirect.
$front = $site['front_tls'] ? "\tServerName https://$host:443\n\tSetEnv HTTPS on\n" : "\tServerName $host\n";
file_put_contents("$state/vhost.conf",
    "<VirtualHost *:80>\n$front$common</VirtualHost>\n\n"
    . "<VirtualHost *:443>\n\tServerName $host\n\tSSLEngine on\n"
    . "\tSSLCertificateFile /etc/ssl/private/site.crt\n\tSSLCertificateKeyFile /etc/ssl/private/site.key\n"
    . "$common</VirtualHost>\n\n"
    . "Listen 127.0.0.1:81\n<VirtualHost 127.0.0.1:81>\n\tServerName localhost\n"
    . "\tDocumentRoot /usr/local/share/site-health\n\tAlias /healthz /usr/local/share/site-health/healthz.php\n"
    . "\t<Directory /usr/local/share/site-health>\n\t\tAllowOverride None\n\t\tRequire all granted\n\t</Directory>\n"
    . "\tCustomLog /dev/null common\n</VirtualHost>\n");
