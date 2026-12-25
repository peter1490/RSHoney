<?php
// Health endpoint, served on 127.0.0.1:81 only: 200 "ok" when PHP runs, WordPress's
// configuration loads and the database answers with the site's address, else 503.
header( 'Content-Type: text/plain' );
header( 'Cache-Control: no-store' );
ini_set( 'display_errors', '0' );
define( 'SHORTINIT', true );
$answer = false;
if ( is_readable( '/var/www/html/wp-load.php' ) ) {
	require '/var/www/html/wp-load.php';
	$wpdb->suppress_errors();
	$answer = (bool) $wpdb->get_var( "SELECT option_value FROM {$wpdb->options} WHERE option_name = 'siteurl'" );
}
http_response_code( $answer ? 200 : 503 );
echo $answer ? "ok\n" : "unavailable\n";
