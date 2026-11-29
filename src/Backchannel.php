<?php
/**
 * OpenID Connect Back-Channel Logout 1.0: Faable Auth tells the site, server
 * to server, that a sign-in session ended (the user signed out of another
 * site of the tenant, an admin revoked the session, the password changed),
 * and the site ends the WordPress sessions that came from it.
 *
 * Endpoint: POST <wp-login.php>?faable-auth=backchannel-logout with a
 * form-encoded `logout_token` (§2.5). Same contract as the login callback:
 * it lives where wp-login.php is, so it works without pretty permalinks or
 * the REST API, and Connect registers it as the client's
 * `backchannel_logout_uri`.
 *
 * The token (§2.4, §2.6): signed by the tenant (its JWKS), `iss` = the
 * tenant, `aud` = this site's client, not expired, with `iat`, `jti`, the
 * back-channel `events` member, `sub` and/or `sid`, and NO `nonce` (so an ID
 * token can never be replayed as one). A `jti` is accepted once.
 *
 * Which sessions: each WordPress session started by a Faable login carries
 * the login's `sid` (attach_session_information). A token with `sid` ends
 * those sessions; one with only `sub` ends every session of the user linked
 * to it. Sessions started before 1.3.0 carry no `sid`: they end with a
 * `sub`-only token, or when they expire.
 *
 * @package FaableAuth
 */

namespace FaableAuth;

defined( 'ABSPATH' ) || exit;

/**
 * Back-channel logout.
 */
final class Backchannel {

	const EVENT       = 'http://schemas.openid.net/event/backchannel-logout';
	const SESSION_SID = 'faable_sid';
	/** A token older than this is refused even if not expired (seconds). */
	const MAX_AGE = 600;
	/** How long a used `jti` is remembered (> MAX_AGE + Jwt::LEEWAY). */
	const JTI_TTL = 900;

	/** The `sid` of the login being completed, for the session it creates. */
	private static ?string $pending_sid = null;

	/**
	 * Register hooks.
	 */
	public static function init(): void {
		add_filter( 'attach_session_information', array( __CLASS__, 'attach_sid' ), 10, 2 );
	}

	/**
	 * The endpoint (what Connect registers as `backchannel_logout_uri`).
	 */
	public static function url(): string {
		return add_query_arg( 'faable-auth', 'backchannel-logout', wp_login_url() );
	}

	/**
	 * Run `$fn` (which sets the auth cookie) so that the WordPress session it
	 * creates records the Faable session `sid`.
	 *
	 * @param string|null $sid The ID token's `sid`.
	 * @param callable    $fn  Creates the session.
	 */
	public static function with_sid( ?string $sid, callable $fn ): void {
		self::$pending_sid = ( is_string( $sid ) && '' !== $sid ) ? $sid : null;
		try {
			$fn();
		} finally {
			self::$pending_sid = null;
		}
	}

	/**
	 * Filter: attach the pending `sid` to a new session.
	 *
	 * @param array $session Session data.
	 * @param int   $user_id User.
	 */
	public static function attach_sid( $session, $user_id ) {
		unset( $user_id );
		if ( null !== self::$pending_sid && is_array( $session ) ) {
			$session[ self::SESSION_SID ] = self::$pending_sid;
		}
		return $session;
	}

	/**
	 * The checks of §2.6 that come after the signature, iss, aud and exp
	 * (Jwt::verify). Pure, for the unit tests.
	 *
	 * @param array $claims Verified payload.
	 * @param int   $now    Current time.
	 * @return string|null The reason to refuse, or null.
	 */
	public static function problem( array $claims, int $now ): ?string {
		if ( array_key_exists( 'nonce', $claims ) ) {
			return 'nonce present';
		}
		$events = $claims['events'] ?? null;
		if ( ! is_array( $events ) || ! array_key_exists( self::EVENT, $events ) ) {
			return 'missing back-channel logout event';
		}
		$sub = $claims['sub'] ?? null;
		$sid = $claims['sid'] ?? null;
		$has_sub = is_string( $sub ) && '' !== $sub;
		$has_sid = is_string( $sid ) && '' !== $sid;
		if ( ! $has_sub && ! $has_sid ) {
			return 'neither sub nor sid';
		}
		if ( ! isset( $claims['iat'] ) || ! is_numeric( $claims['iat'] ) ) {
			return 'missing iat';
		}
		if ( (int) $claims['iat'] < $now - self::MAX_AGE ) {
			return 'too old';
		}
		if ( ! isset( $claims['jti'] ) || ! is_string( $claims['jti'] ) || '' === $claims['jti'] ) {
			return 'missing jti';
		}
		return null;
	}

	/**
	 * The sessions that survive a logout of `$sid`: those whose `sid` is
	 * another one (or none). Pure, for the unit tests.
	 *
	 * @param array  $sessions verifier => session data (WP_User_Meta_Session_Tokens).
	 * @param string $sid      Faable session id.
	 * @return array
	 */
	public static function without_sid( array $sessions, string $sid ): array {
		return array_filter(
			$sessions,
			static fn( $s ) => ! is_array( $s ) || ( $s[ self::SESSION_SID ] ?? null ) !== $sid
		);
	}

	/**
	 * Handle the POST from Faable Auth. Never returns.
	 */
	public static function handle(): void {
		nocache_headers();
		header( 'Cache-Control: no-store' );
		if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) {
			header( 'Allow: POST' );
			self::reply( 405, 'invalid_request', 'POST only' );
		}
		if ( ! Config::is_configured() ) {
			self::reply( 400, 'invalid_request', 'not connected to Faable Auth' );
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- server-to-server; the signed token is the proof.
		$token = isset( $_POST['logout_token'] ) ? trim( (string) wp_unslash( $_POST['logout_token'] ) ) : '';
		if ( '' === $token ) {
			self::reply( 400, 'invalid_request', 'missing logout_token' );
		}
		$claims = Oidc::configured()->verify( $token, array( 'aud' => Config::get( 'FAABLE_AUTH_CLIENT_ID' ) ) );
		if ( is_wp_error( $claims ) ) {
			self::reply( 400, 'invalid_request', $claims->get_error_message() );
		}
		$problem = self::problem( $claims, time() );
		if ( null !== $problem ) {
			self::reply( 400, 'invalid_request', $problem );
		}
		$jti_key = 'faable_auth_bcl_' . md5( (string) $claims['iss'] . '|' . $claims['jti'] );
		if ( false !== get_transient( $jti_key ) ) {
			self::reply( 400, 'invalid_request', 'logout_token already used' );
		}
		set_transient( $jti_key, 1, self::JTI_TTL );

		$sub   = isset( $claims['sub'] ) && is_string( $claims['sub'] ) ? $claims['sub'] : '';
		$sid   = isset( $claims['sid'] ) && is_string( $claims['sid'] ) ? $claims['sid'] : '';
		$ended = 0;
		if ( '' !== $sub ) {
			$user = Login::linked_user( $sub, Config::domain() );
			if ( $user ) {
				$ended = self::end_sessions( $user->ID, $sid );
			}
		} else {
			$ended = self::end_sid_everywhere( $sid );
		}
		do_action( 'faable_auth_backchannel_logout', $sub, $sid, $ended );
		status_header( 200 );
		header( 'Content-Type: application/json' );
		echo wp_json_encode( array( 'ended' => $ended ) );
		exit;
	}

	/**
	 * End a user's sessions: those of `$sid`, or all of them when there is
	 * no `sid`. With a session manager other than core's (a plugin's), all
	 * of them: better too many than one left open.
	 *
	 * @param int    $user_id User.
	 * @param string $sid     Faable session id ('' = all).
	 * @return int Sessions ended.
	 */
	public static function end_sessions( int $user_id, string $sid ): int {
		$manager = \WP_Session_Tokens::get_instance( $user_id );
		if ( '' === $sid || ! ( $manager instanceof \WP_User_Meta_Session_Tokens ) ) {
			$before = count( $manager->get_all() );
			$manager->destroy_all();
			return $before;
		}
		$sessions = get_user_meta( $user_id, 'session_tokens', true );
		if ( ! is_array( $sessions ) ) {
			return 0;
		}
		$kept = self::without_sid( $sessions, $sid );
		$gone = count( $sessions ) - count( $kept );
		if ( $gone > 0 ) {
			if ( $kept ) {
				update_user_meta( $user_id, 'session_tokens', $kept );
			} else {
				delete_user_meta( $user_id, 'session_tokens' );
			}
		}
		return $gone;
	}

	/**
	 * A token with `sid` and no `sub`: the users whose sessions carry it.
	 *
	 * @param string $sid Faable session id.
	 * @return int Sessions ended.
	 */
	private static function end_sid_everywhere( string $sid ): int {
		$users = get_users(
			array(
				'meta_key'     => 'session_tokens', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
				'meta_value'   => '"' . $sid . '"', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value
				'meta_compare' => 'LIKE',
				'fields'       => 'ID',
				'number'       => 20,
			)
		);
		$ended = 0;
		foreach ( $users as $id ) {
			$ended += self::end_sessions( (int) $id, $sid );
		}
		return $ended;
	}

	/**
	 * Answer and stop (§2.8: 200 on success, 400 with an error otherwise).
	 *
	 * @param int    $status      HTTP status.
	 * @param string $error       Error code.
	 * @param string $description Why.
	 */
	private static function reply( int $status, string $error, string $description ): void {
		status_header( $status );
		header( 'Content-Type: application/json' );
		echo wp_json_encode(
			array(
				'error'             => $error,
				'error_description' => $description,
			)
		);
		exit;
	}
}
