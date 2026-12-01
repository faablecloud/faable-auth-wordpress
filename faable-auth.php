<?php
/**
 * Plugin Name:       Faable Auth
 * Plugin URI:        https://github.com/faablecloud/faable-auth-wordpress
 * Description:       Sign in to WordPress with Faable Auth (OpenID Connect). Replaces the password login, syncs roles on every login and accepts Faable machine-to-machine tokens on the REST API.
 * Version:           1.5.2
 * Requires at least: 6.4
 * Requires PHP:      8.1
 * Author:            Faable
 * Author URI:        https://faable.com
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       faable-auth
 * Domain Path:       /languages
 *
 * @package FaableAuth
 */

defined( 'ABSPATH' ) || exit;

// Loaded twice (e.g. as a regular plugin AND required by a host's
// must-use loader): the first copy wins.
if ( defined( 'FAABLE_AUTH_VERSION' ) ) {
	return;
}

define( 'FAABLE_AUTH_VERSION', '1.5.2' );
define( 'FAABLE_AUTH_FILE', __FILE__ );
// Where this build is distributed from: 'github' (its releases) or 'wporg',
// which bin/build-zip.sh --wporg sets.
define( 'FAABLE_AUTH_DISTRIBUTION', 'github' );

foreach ( array( 'Jwt', 'Pkce', 'RoleMapper', 'BreakGlass', 'Crypto', 'Config', 'Oidc', 'LoginLink', 'Login', 'Backchannel', 'Recheck', 'CookieSync', 'UserSync', 'UserEnumeration', 'Rest', 'Admin' ) as $faable_auth_class ) {
	require_once __DIR__ . '/src/' . $faable_auth_class . '.php';
}
unset( $faable_auth_class );

// Nothing here needs an activation hook: the plugin also works when a host
// loads it as a must-use plugin, where activation never runs.
// Translations: a wordpress.org language pack wins (WP_LANG_DIR/plugins);
// otherwise the ones shipped in languages/. In wp-content/plugins WordPress
// finds those by itself (Domain Path); this is for Faable hosting, where the
// plugin runs from outside it (a must-use loader) and nothing would look in
// languages/. The e2e covers the first case only.
add_action(
	'init',
	static function () {
		if ( is_textdomain_loaded( 'faable-auth' ) ) {
			return;
		}
		$locale = determine_locale();
		if ( load_textdomain( 'faable-auth', WP_LANG_DIR . '/plugins/faable-auth-' . $locale . '.mo', $locale ) ) {
			return;
		}
		load_textdomain( 'faable-auth', __DIR__ . '/languages/faable-auth-' . $locale . '.mo', $locale );
	},
	1
);

add_action(
	'plugins_loaded',
	static function () {
		FaableAuth\Login::init();
		FaableAuth\Backchannel::init();
		FaableAuth\Recheck::init();
		FaableAuth\CookieSync::init();
		FaableAuth\UserSync::init();
		FaableAuth\UserEnumeration::init();
		FaableAuth\Rest::init();
		if ( is_admin() ) {
			FaableAuth\Admin::init();
		}
		// wporg:strip-start — the wordpress.org build leaves this out (bin/build-zip.sh --wporg).
		if ( 'github' === FAABLE_AUTH_DISTRIBUTION && is_readable( __DIR__ . '/src/Updater.php' ) ) {
			require_once __DIR__ . '/src/Updater.php';
			FaableAuth\Updater::init();
		}
		// wporg:strip-end
	}
);

if ( defined( 'WP_CLI' ) && WP_CLI ) {
	require_once __DIR__ . '/src/Cli.php';
	WP_CLI::add_command( 'faable-auth', 'FaableAuth\\Cli' );
}
