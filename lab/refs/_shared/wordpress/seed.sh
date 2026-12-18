#!/bin/bash
# Installs the pinned WordPress core release and seeds one persona with WP-CLI.
# Deterministic: fixed salts (derived from the persona name), fixed dates for
# users, posts, pages and comments, plugins and theme from pinned archives.
# Values WordPress or a plugin stamps with "now" (option timestamps, cron
# schedule, the Contact Form 7 default form) still vary between bring-ups.
#
# Inputs: WP_CORE_ARCHIVE (file in /rshlab/cache), RSHLAB_PERSONA (file in
# /rshlab/personas/<name>.sh), WP_SERVER_NAME.
set -euo pipefail
CACHE=/rshlab/cache
DOCROOT=/var/www/html
export WP_CLI_CACHE_DIR=/tmp/wp-cli-cache WP_CLI_DISABLE_AUTO_CHECK_UPDATE=1 HOME=/tmp
# apache_modules: [mod_rewrite], so "wp rewrite structure --hard" writes .htaccess
export WP_CLI_CONFIG_PATH=/var/www/wp-cli.yml
PHAR="$CACHE/wp-cli-3.0.1.phar"
wp() { runuser -u www-data -- php -d memory_limit=512M "$PHAR" --path="$DOCROOT" --quiet "$@"; }
wpv() { runuser -u www-data -- php -d memory_limit=512M "$PHAR" --path="$DOCROOT" "$@"; }

echo "seed: core $WP_CORE_ARCHIVE, persona $RSHLAB_PERSONA" >&2

# --- core files -------------------------------------------------------------
rm -rf /tmp/wp && mkdir -p /tmp/wp
tar -xzf "$CACHE/$WP_CORE_ARCHIVE" -C /tmp/wp
cp -a /tmp/wp/wordpress/. "$DOCROOT/"
rm -rf /tmp/wp
chown -R www-data:www-data "$DOCROOT"

# --- database ---------------------------------------------------------------
mariadb <<'SQL'
CREATE DATABASE IF NOT EXISTS wordpress CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'wordpress'@'localhost' IDENTIFIED BY 'wp-lab-db-2026';
GRANT ALL PRIVILEGES ON wordpress.* TO 'wordpress'@'localhost';
FLUSH PRIVILEGES;
SQL

# --- persona data (defines the variables and calls below) -------------------
users=() ; posts=() ; pages=() ; comments=() ; categories=()
user()     { users+=("$1"); }
category() { categories+=("$1|$2"); }
post()     { posts+=("$1"); }
page()     { pages+=("$1"); }
comment()  { comments+=("$1"); }
# shellcheck source=/dev/null
source "/rshlab/personas/$RSHLAB_PERSONA.sh"

# --- wp-config.php ----------------------------------------------------------
wp config create --dbname=wordpress --dbuser=wordpress --dbpass='wp-lab-db-2026' \
  --dbhost=localhost --dbprefix="$WP_TABLE_PREFIX" --skip-salts --skip-check
for k in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do
  v="$(printf '%s' "rshlab-$RSHLAB_PERSONA-$k" | sha512sum | cut -c1-64)"
  wp config set "$k" "$v"
done

# --- install ------------------------------------------------------------------
wp core install --url="$WP_URL" --title="$WP_TITLE" --admin_user="$WP_ADMIN_USER" \
  --admin_password="$WP_ADMIN_PASSWORD" --admin_email="$WP_ADMIN_EMAIL" --skip-email
wp user update 1 --display_name="$WP_ADMIN_DISPLAY" --user_registered="$WP_INSTALL_DATE"
wp option update blogdescription "$WP_TAGLINE"
wp option update timezone_string "$WP_TIMEZONE"
wp option update date_format "$WP_DATE_FORMAT"
wp option update time_format "$WP_TIME_FORMAT"
wp option update start_of_week "$WP_START_OF_WEEK"
wp rewrite structure '/%year%/%monthnum%/%postname%/' --hard

# Remove the sample content ("Hello world!", "Sample Page", privacy draft, comment).
ids="$(wpv post list --post_type=post,page --post_status=any --format=ids)"
# shellcheck disable=SC2086  # one id per word
[[ -n "$ids" ]] && wp post delete $ids --force
cids="$(wpv comment list --format=ids)"
# shellcheck disable=SC2086  # one id per word
[[ -n "$cids" ]] && wp comment delete $cids --force

# --- theme and plugins (bundled Akismet and Hello Dolly stay inactive) -------
wp theme install "$CACHE/$WP_THEME_ARCHIVE" --activate
for z in "${WP_PLUGIN_ARCHIVES[@]}"; do wp plugin install "$CACHE/$z" --activate; done

# --- people, taxonomy, content ------------------------------------------------
for u in "${users[@]}"; do
  IFS='|' read -r login role display first last email registered password <<<"$u"
  wp user create "$login" "$email" --role="$role" --display_name="$display" \
    --first_name="$first" --last_name="$last" --user_registered="$registered" \
    --user_pass="$password"
done
for c in "${categories[@]}"; do
  IFS='|' read -r slug name <<<"$c"
  wp term create category "$name" --slug="$slug"
done
uid() { wpv user get "$1" --field=ID; }
catid() { wpv term get category "$1" --by=slug --field=term_id; }
for p in "${posts[@]}"; do
  IFS='|' read -r date author cat tags title content <<<"$p"
  wp post create --post_type=post --post_status=publish --post_date="$date" \
    --post_author="$(uid "$author")" --post_category="$(catid "$cat")" \
    --tags_input="$tags" --post_title="$title" --post_content="$content"
done
cf7="$(wpv post list --post_type=wpcf7_contact_form --field=ID --posts_per_page=1 2>/dev/null || true)"
for p in "${pages[@]}"; do
  IFS='|' read -r date author slug title content <<<"$p"
  content="${content//@CF7@/[contact-form-7 id=\"$cf7\" title=\"Contact form 1\"]}"
  wp post create --post_type=page --post_status=publish --post_date="$date" \
    --post_author="$(uid "$author")" --post_name="$slug" --post_title="$title" \
    --post_content="$content"
done
for c in "${comments[@]}"; do
  IFS='|' read -r slug date author email text <<<"$c"
  pid="$(wpv post list --post_type=post --name="$slug" --field=ID)"
  wp comment create --comment_post_ID="$pid" --comment_date="$date" \
    --comment_author="$author" --comment_author_email="$email" \
    --comment_content="$text" --comment_approved=1
done

echo "seed: done ($(wpv core version))" >&2
