# Persona B (kestrel) for the WordPress references. Sourced by seed.sh.
# Same structure as northwind.sh (same counts of users, posts, pages and
# comments); every identity-bearing value differs, most of them in length too.
WP_URL="https://www.kestrel.test"
WP_TITLE="Kestrel Analytics Insights"
WP_TAGLINE="Notes from the Kestrel data team"
WP_ADMIN_USER="kestrel-admin"
WP_ADMIN_DISPLAY="Kestrel IT"
WP_ADMIN_PASSWORD="Kestrel#Lab-2026"
WP_ADMIN_EMAIL="it-ops@kestrel.test"
WP_INSTALL_DATE="2020-05-04 09:45:00"
WP_TIMEZONE="Europe/Paris"
WP_DATE_FORMAT="d/m/Y"
WP_TIME_FORMAT="H:i"
WP_START_OF_WEEK=1
WP_TABLE_PREFIX="wp_"
WP_THEME_ARCHIVE="astra.4.14.4.zip"
WP_PLUGIN_ARCHIVES=(contact-form-7.6.2.6.zip wordpress-seo.29.1.zip classic-editor.1.7.0.zip)

user "amartin|editor|Alice Martin|Alice|Martin|alice.martin@kestrel.test|2020-05-04 10:00:00|Kestrel2020!"
user "tnguyen|author|Thanh Nguyen|Thanh|Nguyen|thanh.nguyen@kestrel.test|2020-05-04 10:05:00|azerty123"
user "jdubois|author|Julien Dubois|Julien|Dubois|julien.dubois@kestrel.test|2022-09-12 08:30:00|Lyon69003!"
user "lpetit|contributor|Léa Petit|Léa|Petit|lea.petit@kestrel.test|2025-02-17 14:20:00|Soleil2025"
user "sbernard|subscriber|Sophie Bernard|Sophie|Bernard|sophie.bernard@kestrel.test|2023-01-09 16:45:00|bernard-2023"

category product "Product"
category data-science "Data science"
category case-studies "Case studies"
category company "Company"

post "2020-06-15 09:00:00|amartin|company|launch|Hello from Kestrel Analytics|We build telemetry and reporting tools for logistics operators. This blog is where our team shares what we learn."
post "2020-10-02 13:25:00|tnguyen|data-science|forecasting|Forecasting cold-chain failures|Compressor failures leave a signature in temperature logs hours before the alarm fires."
post "2021-03-22 10:40:00|amartin|product|release|Fleet Insight 2.0 is out|Fleet Insight 2.0 adds route replay, driver scorecards and a new export API."
post "2022-11-08 15:10:00|jdubois|case-studies|retail|How a regional grocer cut spoilage by 18 percent|A twelve-store grocer connected its reefer trucks to Cold Chain Monitor in six weeks."
post "2023-05-30 08:15:00|tnguyen|data-science|anomaly-detection|Anomaly detection on temperature logs|Seasonal baselines beat fixed thresholds: fewer false alarms, earlier warnings."
post "2024-09-17 17:55:00|jdubois|product|api|Our public API, explained|Every dashboard figure is available through the REST API with the same filters."
post "2025-04-03 11:20:00|amartin|company|lyon|We moved to Lyon Part-Dieu|The whole team now works from our new office next to Part-Dieu station."
post "2026-01-12 09:35:00|tnguyen|product|release|Cold Chain Monitor 3|Version 3 brings probe health scores and alert routing by site."

page "2020-06-15 08:30:00|amartin|about|About Kestrel|Kestrel Analytics SAS is a Lyon-based software company founded in 2020."
page "2020-06-15 08:35:00|amartin|contact|Contact us|Write to us or call +33 4 72 00 18 64. @CF7@"

comment "forecasting-cold-chain-failures|2020-10-05 18:02:00|Marc Leroy|marc.leroy@example.net|Which sampling rate do you need for this to work?"
comment "our-public-api-explained|2024-09-19 07:41:00|Nadia Haddad|nadia@example.org|Is there a sandbox environment for testing?"
