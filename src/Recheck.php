<?php
/**
 * Periodic role re-check: a role taken away in Faable Auth ends the open
 * WordPress session within minutes, not when the auth cookie expires (48 h by
 * default). Removing a role emits no event the site could hear, so the site
 * asks: every few minutes, on a request with a Faable session, it reads the
 * user's roles again the same way the login does (Management API,
 * `read:rolemembers`, the M2M token cached for its lifetime).
 *
 *   Still mapped to the same role   → nothing.
 *   Mapped to another role          → that role, at once (a downgrade too).
 *   No mapped role any more         → no role and every session ended, as the
 *                                     login does; this request goes on logged out.
 *   Roles unreadable (IdP down…)    → nobody is thrown out; retried in a minute.
 *
 * FAABLE_AUTH_ROLE_RECHECK_MINUTES (env or constant) sets the interval:
 * default 15, 0 turns it off. FAABLE_AUTH_SESSION_HOURS, if set, is how long
 * a Faable sign-in lasts (WordPress's own default otherwise: 48 h, 14 days
 * with "remember me", which the Faable login never sets).
 *
 * @package FaableAuth
 */

namespace FaableAuth;

defined( 'ABSPATH' ) || exit;

/**
 * Role re-check.
 */
final class Recheck {

	const META_CHECKED     = 'faable_auth_roles_checked';
	const DEFAULT_MINUTES  = 15;
	/** After a failed read, the next try (seconds). */
	const RETRY            = 60;
	/** A page waits this long for Faable Auth at most (seconds). */
	const TIMEOUT          = 3;

	/**
	 * Register hooks.
	 */
	public static function init(): void {
		if ( ! Config::is_configured() ) {
			return;
		}
		add_action( 'init', array( __CLASS__, 'maybe_check' ), 20 );
		add_filter( 'auth_cookie_expiration', array( __CLASS__, 'session_length' ), 99, 2 );
	}

	/**
	 * The interval in seconds (0 = off).
	 */
	public static function interval(): int {
		$v = Config::external( 'FAABLE_AUTH_ROLE_RECHECK_MINUTES' );
		$minutes = ( null !== $v && is_numeric( $v ) ) ? (int) $v : self::DEFAULT_MINUTES;
		return (int) apply_filters( 'faable_auth_role_recheck_interval', max( 0, $minutes ) * MINUTE_IN_SECONDS );
	}

	/**
	 * Whether a check is due. Pure, for the unit tests.
	 *
	 * @param int $last     Last check (unix time, 0 = never).
	 * @param int $now      Now.
	 * @param int $interval Seconds (0 = off).
	 */
	public static function due( int $last, int $now, int $interval ): bool {
		if ( $interval <= 0 ) {
			return false;
		}
		// A clock that went back, or a mark from the future: check.
		return $last <= 0 || $last > $now || $now - $last >= $interval;
	}

	/**
	 * What to do with the role read now. Pure, for the unit tests.
	 *
	 * @param string|null $wp_role  Role the Faable roles map to now (null/'' = none).
	 * @param string[]    $current  The user's WordPress roles.
	 * @return string 'end' | 'set' | 'keep'
	 */
	public static function decision( ?string $wp_role, array $current ): string {
		if ( null === $wp_role || '' === $wp_role ) {
			return 'end';
		}
		return ( array( $wp_role ) === array_values( $current ) ) ? 'keep' : 'set';
	}

	/**
	 * Mark the roles as just read (the login read them).
	 *
	 * @param int $user_id User.
	 */
	public static function mark( int $user_id ): void {
		update_user_meta( $user_id, self::META_CHECKED, time() );
	}

	/**
	 * On a request with a Faable session: re-read the roles when due.
	 */
	public static function maybe_check(): void {
		if ( wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}
		$user_id = get_current_user_id();
		if ( ! $user_id ) {
			return;
		}
		$sub = (string) get_user_meta( $user_id, Login::META_SUB, true );
		if ( '' === $sub ) {
			return; // A local user (break glass, a service user): not Faable's.
		}
		$interval = self::interval();
		$now      = time();
		if ( ! self::due( (int) get_user_meta( $user_id, self::META_CHECKED, true ), $now, $interval ) ) {
			return;
		}
		// Claimed before the call: the requests that arrive meanwhile do not ask too.
		update_user_meta( $user_id, self::META_CHECKED, $now );

		$roles = Oidc::configured()->user_roles( $sub, self::TIMEOUT );
		if ( is_wp_error( $roles ) ) {
			// Fail open here (the login fails closed): an outage of Faable
			// Auth must not sign out every editor. Try again soon.
			update_user_meta( $user_id, self::META_CHECKED, $now - $interval + self::RETRY );
			return;
		}
		$user    = get_user_by( 'id', $user_id );
		$wp_role = RoleMapper::resolve( $roles, Config::role_map(), array_keys( wp_roles()->get_names() ) );
		$wp_role = apply_filters( 'faable_auth_wp_role', $wp_role, array( 'sub' => $sub ), $roles );

		switch ( self::decision( is_string( $wp_role ) ? $wp_role : null, (array) $user->roles ) ) {
			case 'end':
				UserSync::quietly(
					static function () use ( $user ) {
						$user->set_role( '' );
					}
				);
				\WP_Session_Tokens::get_instance( $user_id )->destroy_all();
				wp_clear_auth_cookie();
				wp_set_current_user( 0 );
				do_action( 'faable_auth_role_revoked', $user, $roles );
				break;
			case 'set':
				UserSync::quietly(
					static function () use ( $user, $wp_role ) {
						$user->set_role( $wp_role );
					}
				);
				do_action( 'faable_auth_role_changed', $user, $wp_role, $roles );
				break;
		}
	}

	/**
	 * Filter: how long a Faable sign-in lasts, when FAABLE_AUTH_SESSION_HOURS
	 * is set. Local users keep WordPress's default.
	 *
	 * @param int $length  Seconds.
	 * @param int $user_id User.
	 */
	public static function session_length( $length, $user_id ) {
		$hours = Config::external( 'FAABLE_AUTH_SESSION_HOURS' );
		if ( null === $hours || ! is_numeric( $hours ) || (float) $hours <= 0 ) {
			return $length;
		}
		if ( '' === (string) get_user_meta( (int) $user_id, Login::META_SUB, true ) ) {
			return $length;
		}
		return (int) round( (float) $hours * HOUR_IN_SECONDS );
	}
}
