<?php
/**
 * Keeps the two WordPress session cookies on the same session.
 *
 * WordPress signs a user in with two cookies: the auth cookie (path
 * /wp-admin, what wp-admin and admin-ajax read) and `logged_in` (path /,
 * what the front end reads, and what front-end nonces are made from).
 * wp_set_auth_cookie() issues both for one session token at sign-in, and
 * nothing keeps them in step afterwards. When `logged_in` goes missing, or
 * points at another session (one since ended by the role re-check, a
 * back-channel logout or a sign-out elsewhere), wp-admin still works but a
 * front-end editor (Elementor, Breakdance) renders as user 0 while its ajax
 * runs as the real user: every save fails its nonce check ("Failed security
 * check").
 *
 * On an admin request (wp-admin, admin-ajax, admin-post) whose auth cookie is
 * valid, if `logged_in` is missing or belongs to another session, both are
 * issued again for the session the auth cookie carries. The session token is
 * the same, so no session is created and the session's own expiry still
 * applies. Only for Faable users, like the rest of the plugin's session
 * handling. Backlog §597, reported in r/ProWordPress (01-12-2026).
 *
 * @package FaableAuth
 */

namespace FaableAuth;

defined( 'ABSPATH' ) || exit;

/**
 * Cookie re-sync.
 */
final class CookieSync {

	/**
	 * Register hooks.
	 */
	public static function init(): void {
		if ( ! Config::is_configured() ) {
			return;
		}
		add_action( 'admin_init', array( __CLASS__, 'maybe_resync' ), 1 );
	}

	/**
	 * Why `logged_in` must be issued again, or '' when it matches. Pure, for
	 * the unit tests.
	 *
	 * @param array|false $auth      wp_parse_auth_cookie() of the auth cookie (already valid).
	 * @param array|false $logged_in wp_parse_auth_cookie() of `logged_in`.
	 * @param int         $now       Now.
	 * @return string '' | 'missing' | 'other-user' | 'other-session' | 'expired'
	 */
	public static function reason( $auth, $logged_in, int $now ): string {
		if ( ! is_array( $auth ) || empty( $auth['token'] ) ) {
			return ''; // Nothing to sync from.
		}
		if ( ! is_array( $logged_in ) || empty( $logged_in['token'] ) ) {
			return 'missing';
		}
		if ( (string) $logged_in['username'] !== (string) $auth['username'] ) {
			return 'other-user';
		}
		if ( ! hash_equals( (string) $auth['token'], (string) $logged_in['token'] ) ) {
			return 'other-session';
		}
		if ( (int) $logged_in['expiration'] < $now ) {
			return 'expired';
		}
		return '';
	}

	/**
	 * On an admin request: issue both cookies again when `logged_in` drifted.
	 */
	public static function maybe_resync(): void {
		if ( wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) || headers_sent() ) {
			return;
		}
		$user_id = get_current_user_id();
		if ( ! $user_id || '' === (string) get_user_meta( $user_id, Login::META_SUB, true ) ) {
			return; // Signed out, or a local user (break glass, a service user).
		}
		$scheme = is_ssl() ? 'secure_auth' : 'auth';
		// The cookie WordPress signed this request in with (wp_validate_auth_cookie() with no scheme).
		if ( wp_validate_auth_cookie( '', $scheme ) !== $user_id ) {
			return; // Signed in some other way (an Application Password, a filter).
		}
		$auth      = wp_parse_auth_cookie( '', $scheme );
		$logged_in = wp_parse_auth_cookie( '', 'logged_in' );
		$reason    = self::reason( $auth, $logged_in, time() );
		// Same session and in date: a bad signature is the only thing left.
		if ( '' === $reason && wp_validate_auth_cookie( '', 'logged_in' ) !== $user_id ) {
			$reason = 'invalid';
		}
		if ( '' === $reason ) {
			return;
		}
		// So the rest of this request (wp_get_session_token(), nonces) sees the new one too.
		$capture = static function ( $cookie ) {
			$_COOKIE[ LOGGED_IN_COOKIE ] = $cookie;
		};
		add_action( 'set_logged_in_cookie', $capture );
		// The same session token: no new session, and its expiry still applies.
		wp_set_auth_cookie( $user_id, false, is_ssl(), $auth['token'] );
		remove_action( 'set_logged_in_cookie', $capture );
		error_log( sprintf( 'faable-auth: logged_in cookie re-issued for user %d (%s)', $user_id, $reason ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log
		do_action( 'faable_auth_cookies_resynced', $user_id, $reason );
	}
}
