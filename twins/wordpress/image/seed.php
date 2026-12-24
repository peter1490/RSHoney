<?php
// Seeds the site through WordPress's own functions, as root, before Apache starts. Three runs,
// so that each loads what the one before installed: `install` (database, options, theme),
// `plugins` (activation), `content` (users, posts, pages, comments, uploads).
declare(strict_types=1);

[$state, $phase] = [$argv[1], $argv[2]];
$site = json_decode((string) file_get_contents("$state/persona.json"), true, 16, JSON_THROW_ON_ERROR);

$_SERVER['HTTP_HOST'] = $site['host'];
$_SERVER['SERVER_NAME'] = $site['host'];
$_SERVER['REQUEST_URI'] = '/';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';
if (str_starts_with($site['url'], 'https:')) {
    $_SERVER['HTTPS'] = 'on';
}
// Seeding asks nothing of the outside.
define('WP_HTTP_BLOCK_EXTERNAL', true);
if ($phase === 'install') {
    define('WP_INSTALLING', true);
}
require '/var/www/html/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
require_once ABSPATH . 'wp-admin/includes/upgrade.php';
add_filter('pre_wp_mail', '__return_true');

function stop(string $what, $error = null): never
{
    $detail = is_wp_error($error) ? ': ' . $error->get_error_message() : '';
    fwrite(STDERR, "seed: $what$detail\n");
    exit(1);
}

/** No update check for half a day, more than a twin lives. */
function quiet_update_checks(): void
{
    $now = time();
    set_site_transient('update_core', (object) ['updates' => [], 'version_checked' => wp_get_wp_version(), 'last_checked' => $now]);
    set_site_transient('update_plugins', (object) ['last_checked' => $now, 'checked' => [], 'response' => [], 'no_update' => [], 'translations' => []]);
    set_site_transient('update_themes', (object) ['last_checked' => $now, 'checked' => [], 'response' => [], 'translations' => []]);
}

if ($phase === 'install') {
    $admin = $site['admin'];
    wp_install($site['title'], $admin['login'], $admin['email'], true, '', wp_slash($admin['password']));
    $user = get_user_by('login', $admin['login']) ?: stop('the administrator was not created');
    wp_update_user(wp_slash([
        'ID' => $user->ID,
        'display_name' => $admin['name'],
        'user_registered' => $site['installed'],
    ]));
    // update_option() takes a value as it is; what takes posts, users, terms, comments and
    // metadata takes it slashed, as from a form (hence the wp_slash() calls elsewhere).
    update_option('siteurl', $site['url']);
    update_option('home', $site['url']);
    update_option('blogdescription', $site['tagline']);
    update_option('timezone_string', $site['timezone']);
    update_option('date_format', $site['date_format']);
    update_option('time_format', $site['time_format']);
    update_option('start_of_week', $site['week_starts']);
    // The sample post, page, privacy draft and comment.
    foreach (get_posts(['post_type' => ['post', 'page'], 'post_status' => 'any', 'numberposts' => -1, 'fields' => 'ids']) as $id) {
        wp_delete_post($id, true);
    }
    update_option('wp_page_for_privacy_policy', 0);
    switch_theme('astra');
    global $wp_rewrite;
    $wp_rewrite->set_permalink_structure('/%year%/%monthnum%/%postname%/');
    // The command line cannot ask Apache for its modules; it has mod_rewrite.
    add_filter('got_rewrite', '__return_true');
    $wp_rewrite->flush_rules(false);
    require_once ABSPATH . 'wp-admin/includes/misc.php';
    require_once ABSPATH . 'wp-admin/includes/file.php';
    save_mod_rewrite_rules() || stop('.htaccess was not written');
    quiet_update_checks();
    exit(0);
}

wp_set_current_user(get_user_by('login', $site['admin']['login'])->ID);

if ($phase === 'plugins') {
    $known = array_keys(get_plugins());
    foreach ($site['plugins'] as $directory) {
        $file = null;
        foreach ($known as $candidate) {
            if (str_starts_with($candidate, "$directory/")) {
                $file = $candidate;
                break;
            }
        }
        $file ?? stop("plugin $directory is not installed");
        $result = activate_plugin($file);
        // Output during activation is reported as an error after the plugin was activated.
        if (is_wp_error($result) && $result->get_error_code() !== 'unexpected_output') {
            stop("cannot activate $directory", $result);
        }
    }
    exit(0);
}

$phase === 'content' || stop('unknown phase');

$ids = [$site['admin']['login'] => get_current_user_id()];
foreach ($site['users'] as $u) {
    [$first, $last] = array_pad(explode(' ', $u['name'], 2), 2, '');
    $id = wp_insert_user(wp_slash([
        'user_login' => $u['login'],
        'user_pass' => $u['password'],
        'user_email' => $u['email'],
        'role' => $u['role'],
        'display_name' => $u['name'],
        'first_name' => $first,
        'last_name' => $last,
        'user_registered' => $u['registered'],
    ]));
    is_wp_error($id) && stop('cannot create a user', $id);
    $ids[$u['login']] = $id;
}

$categories = [];
foreach ($site['categories'] as $c) {
    $term = wp_insert_term(wp_slash($c['name']), 'category', ['slug' => $c['slug']]);
    is_wp_error($term) && stop('cannot create a category', $term);
    $categories[$c['slug']] = (int) $term['term_id'];
}

// The form of Contact Form 7, for the page that says @CF7@.
$form = '';
if (function_exists('wpcf7_contact_form')) {
    $forms = get_posts(['post_type' => 'wpcf7_contact_form', 'numberposts' => 1, 'fields' => 'ids']);
    if ($forms) {
        $form = wpcf7_contact_form($forms[0])->shortcode();
    }
}

$slugs = [];
foreach (['post' => $site['posts'], 'page' => $site['pages']] as $type => $entries) {
    foreach ($entries as $p) {
        $data = [
            'post_type' => $type,
            'post_status' => 'publish',
            'post_date' => $p['date'],
            'post_author' => $ids[$p['author']],
            'post_name' => $p['slug'],
            'post_title' => $p['title'],
            'post_content' => str_replace('@CF7@', $form, $p['content']),
        ];
        if ($p['category'] !== null && isset($categories[$p['category']])) {
            $data['post_category'] = [$categories[$p['category']]];
        }
        if ($p['tags']) {
            $data['tags_input'] = $p['tags'];
        }
        $id = wp_insert_post(wp_slash($data), true);
        is_wp_error($id) && stop("cannot create a $type", $id);
        $slugs[$p['slug']] = $id;
    }
}
foreach ($site['comments'] as $c) {
    isset($slugs[$c['post']]) || stop('a comment names no post');
    wp_insert_comment(wp_slash([
        'comment_post_ID' => $slugs[$c['post']],
        'comment_date' => $c['date'],
        'comment_date_gmt' => get_gmt_from_date($c['date']),
        'comment_author' => $c['author'],
        'comment_author_email' => $c['email'],
        'comment_content' => $c['content'],
        'comment_approved' => 1,
    ]));
}

['basedir' => $base, 'baseurl' => $url] = wp_upload_dir(null, false);
$directories = [];
foreach ($site['uploads'] as $u) {
    $path = "$base/{$u['path']}";
    wp_mkdir_p(dirname($path));
    file_put_contents($path, base64_decode($u['base64'], true)) !== false || stop('cannot write an upload');
    $time = strtotime($u['date'] . ' ' . $site['timezone']) ?: time();
    touch($path, $time);
    $type = wp_check_filetype($path)['type'] ?: 'application/octet-stream';
    $id = wp_insert_attachment(wp_slash([
        'post_mime_type' => $type,
        'post_title' => $u['title'],
        'post_status' => 'inherit',
        'post_date' => $u['date'],
        'post_author' => $ids[$site['admin']['login']],
        // As after an upload through WordPress: the file's address. Left out, it becomes the
        // address of the attachment's page, which the REST API shows to anybody.
        'guid' => "$url/{$u['path']}",
    ]), $path, 0, true);
    is_wp_error($id) && stop('cannot register an upload', $id);
    if (str_starts_with($type, 'image/')) {
        $meta = wp_generate_attachment_metadata($id, $path);
        wp_update_attachment_metadata($id, $meta);
        // What WordPress made from the picture is as old as the upload.
        foreach ($meta['sizes'] ?? [] as $size) {
            touch(dirname($path) . "/{$size['file']}", $time);
        }
        touch(get_attached_file($id), $time);
    }
    for ($d = dirname($u['path']); $d !== '.'; $d = dirname($d)) {
        $directories[$d] = max($directories[$d] ?? 0, $time);
    }
}
// The listing of the uploads shows when a directory last got a file.
foreach ($directories as $d => $time) {
    touch("$base/$d", $time);
}

// --- what the vuln packs need to be reachable, as a site using the plugin would have it ------
if (in_array('CVE-2023-32243', $site['packs'], true)) {
    // A front-end page with the plugin's login form, which carries its public request token.
    $widget = ['id' => '8a1f3c2', 'elType' => 'widget', 'widgetType' => 'eael-login-register', 'settings' => new stdClass(), 'elements' => []];
    $column = ['id' => '5d07b9e', 'elType' => 'column', 'settings' => ['_column_size' => 100], 'elements' => [$widget]];
    $section = ['id' => '2c94e61', 'elType' => 'section', 'settings' => new stdClass(), 'elements' => [$column]];
    $id = wp_insert_post(wp_slash([
        'post_type' => 'page',
        'post_status' => 'publish',
        'post_date' => $site['installed'],
        'post_author' => $ids[$site['admin']['login']],
        'post_name' => $site['account_page']['slug'],
        'post_title' => $site['account_page']['title'],
    ]), true);
    is_wp_error($id) && stop('cannot create the account page', $id);
    update_post_meta($id, '_elementor_edit_mode', 'builder');
    update_post_meta($id, '_elementor_template_type', 'wp-page');
    update_post_meta($id, '_elementor_version', defined('ELEMENTOR_VERSION') ? ELEMENTOR_VERSION : '3.13.4');
    update_post_meta($id, '_elementor_data', wp_slash(wp_json_encode([$section])));
}
if (in_array('CVE-2024-10924', $site['packs'], true)) {
    // The flawed route exists only with the plugin's two-factor login switched on.
    $options = get_option('rsssl_options', []);
    $options = is_array($options) ? $options : [];
    $options['login_protection_enabled'] = 1;
    update_option('rsssl_options', $options);
}

if (in_array('CVE-2024-28000', $site['packs'], true)) {
    // A site whose crawler has run holds the plugin's role-simulation hash, made by the
    // plugin's own generator (the weakness is that generator). Without it, the hash appears
    // only when the crawler runs, and the crawler stops on a loaded host.
    LiteSpeed\Router::get_hash();
}

// An established site shows no first-run screens.
foreach (['elementor_activation_redirect', 'eael_do_activation_redirect', 'wpcf7_activation_redirect', 'rsssl_redirect_to_settings_page'] as $transient) {
    delete_transient($transient);
}
if (in_array('elementor', $site['plugins'], true)) {
    update_option('elementor_onboarded', 1);
}
if (in_array('wordpress-seo', $site['plugins'], true)) {
    $seo = get_option('wpseo', []);
    $seo['should_redirect_after_install_free'] = false;
    update_option('wpseo', $seo);
}
quiet_update_checks();
