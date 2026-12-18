# Persona A (northwind) for the WordPress references. Sourced by seed.sh.
# user: login|role|display name|first|last|email|registered (UTC)|password
# post: date (site time)|author|category slug|tags|title|content
# page: date|author|slug|title|content    comment: post slug|date|author|email|text
WP_URL="https://www.northwind-trading.example"
WP_TITLE="Northwind Trading"
WP_TAGLINE="Wholesale coffee, tea and dry goods since 1998"
WP_ADMIN_USER="nwt_admin"
WP_ADMIN_DISPLAY="Northwind Web Team"
WP_ADMIN_PASSWORD="Northwind-WP-2026!"
WP_ADMIN_EMAIL="webmaster@northwind-trading.example"
WP_INSTALL_DATE="2019-03-12 08:10:00"
WP_TIMEZONE="Europe/London"
WP_DATE_FORMAT="j F Y"
WP_TIME_FORMAT="g:i a"
WP_START_OF_WEEK=1
WP_TABLE_PREFIX="wp_"
WP_THEME_ARCHIVE="astra.4.14.4.zip"
WP_PLUGIN_ARCHIVES=(contact-form-7.6.2.6.zip wordpress-seo.29.1.zip classic-editor.1.7.0.zip)

user "jsmith|editor|John Smith|John|Smith|john.smith@northwind-trading.example|2019-03-12 08:20:00|Northwind2026!"
user "mlopez|author|Maria Lopez|Maria|Lopez|maria.lopez@northwind-trading.example|2021-01-18 09:30:00|Welcome123"
user "dpatel|author|Dev Patel|Dev|Patel|dev.patel@northwind-trading.example|2019-03-12 08:25:00|P@ssw0rd-IT"
user "ewright|contributor|Emma Wright|Emma|Wright|emma.wright@northwind-trading.example|2024-06-03 11:00:00|Summer2024"
user "newsletter|subscriber|Newsletter|News|Letter|newsletter@northwind-trading.example|2022-02-01 10:00:00|newsletter-2022"

category news "News"
category coffee "Coffee"
category tea "Tea"
category logistics "Logistics"

post "2019-04-02 10:15:00|jsmith|news|website,launch|Welcome to our new website|Our trade customers can now browse the full catalogue and download price lists online."
post "2020-11-17 14:40:00|jsmith|coffee|brazil,harvest|Brazilian harvest update|The Minas Gerais harvest closed two weeks early this year. Arabica Supremo stock is secured until next autumn."
post "2021-06-08 09:05:00|mlopez|tea|assam,darjeeling|First flush teas now in stock|Darjeeling and Assam first flush lots arrived at the warehouse this morning."
post "2022-09-21 16:20:00|dpatel|logistics|warehouse|Our new warehouse in Tilbury|We have moved dispatch to a 4,000 square metre site next to the port of Tilbury."
post "2023-03-14 08:50:00|mlopez|coffee|pricing|Spring price list|The spring price list is available from the downloads page. Prices hold until the end of June."
post "2024-01-30 12:00:00|jsmith|news|trade-show|Meet us at the London Coffee Festival|Visit stand C42 to taste this season's single-origin lots."
post "2025-07-07 07:45:00|dpatel|logistics|delivery|Next-day delivery across the UK|Orders placed before 2 pm now ship the same day to every mainland UK address."
post "2026-02-24 11:30:00|mlopez|tea|sencha,japan|Sencha from Shizuoka|A new direct-trade partnership brings us first-harvest sencha from Shizuoka."

page "2019-04-02 10:00:00|jsmith|about|About us|Northwind Trading supplies cafes, hotels and independent grocers from London since 1998."
page "2019-04-02 10:05:00|jsmith|contact|Contact|Call +44 20 7946 0321 or use the form below. @CF7@"

comment "brazilian-harvest-update|2020-11-18 09:12:00|Oliver Grant|oliver.grant@example.net|Good to hear. Will the 2kg bags be back too?"
comment "meet-us-at-the-london-coffee-festival|2024-02-01 15:03:00|Priya Shah|priya@example.org|See you there, we will bring the team."
