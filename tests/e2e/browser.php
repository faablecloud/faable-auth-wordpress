<?php
/**
 * End-to-end driver: plays the browser (and the operator, through wp-cli)
 * against a real WordPress with the plugin and the fake tenant in idp.php.
 * Run by tests/e2e/run.sh; not meant to be run by hand.
 *
 * @package FaableAuth
 */

const WP  = 'http://wp.test';
const IDP = 'http://idp.test:8080';

$fails = 0;
$count = 0;
function check( string $name, bool $ok, string $detail = '' ): void {
	global $fails, $count;
	$count++;
	if ( ! $ok ) {
		$fails++;
	}
	echo ( $ok ? '  ok   ' : '  FAIL ' ) . $name . ( ! $ok && $detail ? "  -- $detail" : '' ) . "\n";
}

/** A browser: a cookie jar and no automatic redirects. */
final class Browser {
	private string $jar;
	public function __construct() {
		$this->jar = tempnam( sys_get_temp_dir(), 'jar' );
	}
	/** @return array{status:int, location:string, body:string} */
	public function req( string $method, string $url, ?array $post = null, array $headers = array() ): array {
		$ch = curl_init( $url );
		curl_setopt_array(
			$ch,
			array(
				CURLOPT_RETURNTRANSFER => true,
				CURLOPT_HEADER         => true,
				CURLOPT_COOKIEJAR      => $this->jar,
				CURLOPT_COOKIEFILE     => $this->jar,
				CURLOPT_CUSTOMREQUEST  => $method,
				CURLOPT_HTTPHEADER     => $headers,
			)
		);
		if ( null !== $post ) {
			curl_setopt( $ch, CURLOPT_POSTFIELDS, http_build_query( $post ) );
		}
		$raw  = (string) curl_exec( $ch );
		$hlen = curl_getinfo( $ch, CURLINFO_HEADER_SIZE );
		$head = substr( $raw, 0, $hlen );
		preg_match( '/^Location:\s*(\S+)/mi', $head, $m );
		return array( 'status' => (int) curl_getinfo( $ch, CURLINFO_RESPONSE_CODE ), 'location' => $m[1] ?? '', 'body' => substr( $raw, $hlen ) );
	}
	public function get( string $url, array $headers = array() ): array {
		return $this->req( 'GET', $url, null, $headers );
	}
	public function post( string $url, array $data ): array {
		return $this->req( 'POST', $url, $data );
	}
	/** The value of the first cookie whose name starts with $prefix ('' if none). */
	public function cookie( string $prefix ): string {
		foreach ( (array) file( $this->jar, FILE_IGNORE_NEW_LINES ) as $line ) {
			$f = explode( "\t", $line );
			if ( 7 === count( $f ) && str_starts_with( $f[5], $prefix ) ) {
				return $f[6];
			}
		}
		return '';
	}
	/** Remove the cookies whose name starts with $prefix, or give them $value. */
	public function set_cookie( string $prefix, ?string $value ): void {
		$out = array();
		foreach ( (array) file( $this->jar, FILE_IGNORE_NEW_LINES ) as $line ) {
			$f = explode( "\t", $line );
			if ( 7 === count( $f ) && str_starts_with( $f[5], $prefix ) ) {
				if ( null === $value ) {
					continue;
				}
				$f[6] = $value;
				$line = implode( "\t", $f );
			}
			$out[] = $line;
		}
		file_put_contents( $this->jar, implode( "\n", $out ) . "\n" );
	}
	/** Follow redirects, returning every hop. */
	public function follow( string $url, int $max = 8 ): array {
		$hops = array();
		for ( $i = 0; $i < $max; $i++ ) {
			$r      = $this->get( $url );
			$hops[] = array( 'url' => $url ) + $r;
			if ( $r['status'] < 300 || $r['status'] >= 400 || '' === $r['location'] ) {
				break;
			}
			$url = $r['location'];
		}
		return $hops;
	}
}

function q( string $url ): array {
	parse_str( (string) parse_url( $url, PHP_URL_QUERY ), $out );
	return $out;
}
function idp( string $path ): array {
	return json_decode( (string) file_get_contents( IDP . $path ), true ) ?? array();
}
function wp_cli( string $args ): string {
	return trim( (string) shell_exec( 'wp --path=/var/www/html --allow-root ' . $args . ' 2>&1' ) );
}
function faable_login( Browser $b, string $who, string $redirect = '' ): array {
	idp( '/test/next-user?u=' . $who );
	return $b->follow( WP . '/wp-login.php?faable-auth=start' . ( $redirect ? '&redirect_to=' . rawurlencode( $redirect ) : '' ) );
}

echo "Before connecting\n";
$admin = new Browser();
$r     = $admin->get( WP . '/wp-login.php' );
check( 'native login form while not configured', 200 === $r['status'] && str_contains( $r['body'], 'name="pwd"' ) );
$r = $admin->post( WP . '/wp-login.php', array( 'log' => 'admin', 'pwd' => 'admin-pw', 'testcookie' => '1', 'redirect_to' => WP . '/wp-admin/' ) );
check( 'admin logs in with password', 302 === $r['status'] && str_contains( $r['location'], '/wp-admin' ), $r['status'] . ' ' . $r['location'] );

$r = $admin->get( WP . '/wp-admin/index.php' );
check( 'not connected: the dashboard shows a Configure notice', str_contains( $r['body'], 'faable-auth-configure' ) && str_contains( $r['body'], 'options-general.php?page=faable-auth' ) );

echo "Settings page and Connect with Faable\n";
$r = $admin->get( WP . '/wp-admin/options-general.php?page=faable-auth' );
check( 'settings page renders', 200 === $r['status'] && str_contains( $r['body'], 'Connect with Faable' ) && str_contains( $r['body'], 'wp-login.php?faable-auth=callback' ) );
check( 'settings page documents emergency access', str_contains( $r['body'], 'FAABLE_AUTH_BREAK_GLASS' ) && str_contains( $r['body'], 'wp faable-auth login-link' ) );
preg_match( '/name="action" value="faable_auth_connect".*?name="_wpnonce" value="([^"]+)"/s', $r['body'], $m );
$r = $admin->post( WP . '/wp-admin/admin-post.php', array( 'action' => 'faable_auth_connect', '_wpnonce' => $m[1] ?? '' ) );
$c = q( $r['location'] );
check( 'Connect redirects to the dashboard', 302 === $r['status'] && str_starts_with( $r['location'], IDP . '/connect/wordpress?' ), $r['location'] );
check( 'Connect sends site_url, return_to, state, S256 challenge', 'http://wp.test' === ( $c['site_url'] ?? '' ) && WP . '/wp-admin/admin-post.php?action=faable_auth_connect_return' === ( $c['return_to'] ?? '' ) && 43 === strlen( $c['state'] ?? '' ) && 43 === strlen( $c['code_challenge'] ?? '' ) && 'S256' === ( $c['code_challenge_method'] ?? '' ), json_encode( $c ) );
check( 'Connect marks the visit as coming from the plugin (campaign parameters, self-hosted)', 'wordpress-plugin' === ( $c['utm_source'] ?? '' ) && 'plugin' === ( $c['utm_medium'] ?? '' ) && 'connect' === ( $c['utm_campaign'] ?? '' ) && 'self-hosted' === ( $c['utm_content'] ?? '' ), json_encode( $c ) );
check( 'Connect says which plugin version asks (the dashboard offers role prefixes from 1.2.0)', preg_match( '/^\d+\.\d+\.\d+/', $c['plugin_version'] ?? '' ) && version_compare( $c['plugin_version'], '1.2.0', '>=' ), json_encode( $c ) );
$hops = $admin->follow( $r['location'] );
$last = end( $hops );
check( 'handoff exchanged and stored', str_contains( $last['body'], 'Connected.' ) && str_contains( $last['body'], 'client_wp' ), substr( strip_tags( $last['body'] ), 0, 300 ) );
check( 'secret never shown on the page', ! str_contains( $last['body'], 'secret_wp_123' ) );
$opt = wp_cli( 'option get faable_auth_settings --format=json' );
check( 'secret stored encrypted', str_contains( $opt, '"client_secret_enc":"fa1:' ) && ! str_contains( $opt, 'secret_wp_123' ) );
$replay = $admin->get( $hops[1]['url'] ?? WP );
$replay = $admin->get( WP . '/wp-admin/options-general.php?page=faable-auth' );
check( 'replayed handoff return is refused', str_contains( $replay['body'], 'expired or was started by someone else' ) );

echo "Test sign-in before only Faable is accepted\n";
$r = ( new Browser() )->get( WP . '/wp-login.php' );
check( 'just connected: both logins (native form and Faable button)', str_contains( $r['body'], 'Log in with Faable' ) && str_contains( $r['body'], 'name="pwd"' ) );
$r = $admin->get( WP . '/wp-admin/index.php' );
check( '... and a Test sign-in notice', str_contains( $r['body'], 'faable-auth-untested' ) );
$test_url = function () use ( $admin ): string {
	$r = $admin->get( WP . '/wp-admin/options-general.php?page=faable-auth' );
	preg_match( '/name="action" value="faable_auth_test".*?name="_wpnonce" value="([^"]+)"/s', $r['body'], $m );
	$r = $admin->post( WP . '/wp-admin/admin-post.php', array( 'action' => 'faable_auth_test', '_wpnonce' => $m[1] ?? '' ) );
	return $r['location'];
};
// A test by someone who is not an administrator proves nothing.
$u = $test_url();
check( 'Test sign-in starts a Faable login with a test token', str_contains( $u, 'faable-auth=start' ) && str_contains( $u, 'faable-auth-test=' ), $u );
idp( '/test/next-user?u=alice' );
$hops = ( new Browser() )->follow( $u );
$last = end( $hops );
check( 'a test as an editor: explained, and the native login stays on', 200 === $last['status'] && str_contains( $last['body'], 'not an administrator' ), substr( strip_tags( $last['body'] ), 0, 300 ) );
check( '... still both logins', str_contains( ( new Browser() )->get( WP . '/wp-login.php' )['body'], 'name="pwd"' ) );
// A made-up token is a normal login.
idp( '/test/next-user?u=admin' );
( new Browser() )->follow( WP . '/wp-login.php?faable-auth=start&faable-auth-test=forged' );
check( 'a forged test token does not switch anything', str_contains( ( new Browser() )->get( WP . '/wp-login.php' )['body'], 'name="pwd"' ) );
// The administrator: only Faable from now on.
$u = $test_url();
idp( '/test/next-user?u=admin' );
$tester = new Browser();
$hops   = $tester->follow( $u );
$last   = end( $hops );
check( 'a test as the administrator lands on the settings page', 200 === $last['status'] && str_contains( $last['url'], 'page=faable-auth' ) && str_contains( $last['body'], 'Sign-in with Faable works' ), $last['url'] . ' ' . substr( strip_tags( $last['body'] ), 0, 200 ) );
check( '... and the Test sign-in box is gone', ! str_contains( $last['body'], 'faable_auth_test' ) );
check( '... the test token is single use', 1 === preg_match( '/faable-auth-test=([^&]+)/', $u, $tm ) && str_contains( wp_cli( "eval 'var_dump( get_transient( \"faable_auth_test_\" . md5( rawurldecode( \"" . $tm[1] . "\" ) ) ) );'" ), 'bool(false)' ) );

echo "Faable-only login\n";
$anon = new Browser();
$r    = $anon->get( WP . '/wp-login.php' );
check( 'login page has only the Faable button', str_contains( $r['body'], 'Log in with Faable' ) && ! str_contains( $r['body'], 'name="pwd"' ) );
$r = $anon->post( WP . '/wp-login.php', array( 'log' => 'admin', 'pwd' => 'admin-pw', 'testcookie' => '1' ) );
check( 'password POST does not log in', 200 === $r['status'] && ! str_contains( implode( ',', array( $r['location'] ) ), 'wp-admin' ) );
$r = $anon->get( WP . '/wp-admin/' );
check( '... and wp-admin still redirects to login', 302 === $r['status'] && str_contains( $r['location'], 'wp-login.php' ) );
$r = $anon->get( WP . '/wp-login.php?action=lostpassword' );
check( 'lost password replaced by Faable page', str_contains( $r['body'], 'Log in with Faable' ) && ! str_contains( $r['body'], 'user_login' ) );
$r = $anon->get( WP . '/wp-login.php?action=register' );
check( 'register replaced by Faable page', str_contains( $r['body'], 'Log in with Faable' ) );

$alice = new Browser();
$hops  = faable_login( $alice, 'alice', WP . '/wp-admin/profile.php' );
$auth  = q( $hops[1]['url'] ?? '' );
check( 'start redirects to the tenant /authorize', str_starts_with( $hops[0]['location'], IDP . '/authorize?' ) );
check( 'authorize: code + S256 PKCE + state + nonce', 'code' === ( $auth['response_type'] ?? '' ) && 'S256' === ( $auth['code_challenge_method'] ?? '' ) && ! empty( $auth['state'] ) && ! empty( $auth['nonce'] ) && 'openid profile email' === ( $auth['scope'] ?? '' ) );
check( 'authorize: redirect_uri is the contract one', WP . '/wp-login.php?faable-auth=callback' === ( $auth['redirect_uri'] ?? '' ), $auth['redirect_uri'] ?? '' );
$cb = $hops[2] ?? array( 'status' => 0, 'location' => '' );
check( 'callback logs in and lands on redirect_to', 302 === $cb['status'] && WP . '/wp-admin/profile.php' === $cb['location'], $cb['status'] . ' ' . $cb['location'] . ' ' . substr( strip_tags( $cb['body'] ?? '' ), 0, 200 ) );
$r = $alice->get( WP . '/wp-admin/profile.php' );
check( 'alice is logged in', 200 === $r['status'] && str_contains( $r['body'], 'alice@example.com' ) );
check( 'profile shows no password fields', ! str_contains( $r['body'], 'id="pass1"' ) );
check( 'alice is an editor', 'editor' === wp_cli( 'user get alice --field=roles' ) );
check( 'alice has no usable local password', '*faable-auth*' === wp_cli( 'user get alice --field=user_pass' ) );
check( 'alice is linked to her Faable sub', 'user_alice' === wp_cli( 'user meta get alice faable_auth_sub' ) );

$replay = $alice->get( $hops[2]['url'] );
check( 'replayed callback is refused', 400 === $replay['status'] && str_contains( $replay['body'], 'took too long or was started in another browser' ) );

$mallory = new Browser();
idp( '/test/next-user?u=alice' );
$start   = $mallory->get( WP . '/wp-login.php?faable-auth=start' );
$atk     = $mallory->get( $start['location'] );
$victim  = new Browser();
$r       = $victim->get( $atk['location'] );
check( 'callback from another browser is refused (login CSRF)', 400 === $r['status'] && ! str_contains( $r['location'], 'wp-admin' ) );

echo "Roles\n";
$bob  = new Browser();
$hops = faable_login( $bob, 'bob' );
$last = end( $hops );
check( 'user without a mapped role is refused with an explanation', 403 === $last['status'] && str_contains( $last['body'], 'has no access to this site' ) );
check( '... and gets no account', str_contains( wp_cli( 'user get bob@example.com --field=ID' ), 'Error' ) );

$carol = new Browser();
$hops  = faable_login( $carol, 'carol' );
$last = end( $hops );
check( 'a user whose only role is unmapped gets no account', 403 === $last['status'] && str_contains( wp_cli( 'user get carol@example.com --field=ID' ), 'Error' ) );

$adm = new Browser();
faable_login( $adm, 'admin' );
check( 'existing WP admin linked by verified email, not duplicated', 'user_admin' === wp_cli( 'user meta get 1 faable_auth_sub' ) && '1' === wp_cli( 'user list --search=admin@example.com --field=ID' ) );

idp( '/test/set-roles?u=alice&r=author' );
faable_login( new Browser(), 'alice' );
check( 're-sync: alice demoted to author on next login', 'author' === wp_cli( 'user get alice --field=roles' ) );
idp( '/test/set-roles?u=alice&r=' );
$hops = faable_login( new Browser(), 'alice' );
check( 're-sync: alice loses every role and is refused', 403 === end( $hops )['status'] && '' === wp_cli( 'user get alice --field=roles' ) );
$r = $alice->get( WP . '/wp-admin/profile.php' );
check( "... and her open session is gone", 302 === $r['status'] );
idp( '/test/set-roles?u=alice&r=editor' );
check( 'management token cached: one client_credentials for all logins', 1 === ( idp( '/test/cc-count' )['count'] ?? 0 ), json_encode( idp( '/test/cc-count' ) ) );

echo "Password back doors\n";
$x = new Browser();
$r = $x->req( 'POST', WP . '/xmlrpc.php', null, array( 'Content-Type: text/xml' ) );
$xml = '<?xml version="1.0"?><methodCall><methodName>wp.getUsersBlogs</methodName><params><param><value>admin</value></param><param><value>admin-pw</value></param></params></methodCall>';
$ch  = curl_init( WP . '/xmlrpc.php' );
curl_setopt_array( $ch, array( CURLOPT_POST => true, CURLOPT_POSTFIELDS => $xml, CURLOPT_RETURNTRANSFER => true ) );
$out = (string) curl_exec( $ch );
check( 'XML-RPC refuses authenticated calls', str_contains( $out, 'faultCode' ) && ! str_contains( $out, 'blogid' ) );
$r = $x->get( WP . '/wp-json/wp/v2/users/me', array( 'Authorization: Basic ' . base64_encode( 'admin:admin-pw' ) ) );
check( 'REST Basic auth with the password refused', 401 === $r['status'] );
$r = $x->get( WP . '/wp-json/' );
check( 'Application Passwords not advertised', ! str_contains( $r['body'], 'authorize-application.php' ) );

echo "REST with M2M tokens\n";
wp_cli( 'user create headless headless@example.com --role=editor' );
wp_cli( 'option patch insert faable_auth_settings rest_audience https://wp.example.com/api' );
wp_cli( 'option patch insert faable_auth_settings rest_user headless' );
$tok = idp( '/test/m2m?client=client_next&aud=' . rawurlencode( 'https://wp.example.com/api' ) )['access_token'];
$r   = $x->get( WP . '/wp-json/wp/v2/users/me?context=edit', array( 'Authorization: Bearer ' . $tok ) );
check( 'M2M token authenticates as the configured user', 200 === $r['status'] && 'headless' === ( json_decode( $r['body'], true )['username'] ?? '' ), $r['status'] . ' ' . substr( $r['body'], 0, 200 ) );
$r = $x->get( WP . '/wp-json/wp/v2/posts?status=draft', array( 'Authorization: Bearer ' . $tok ) );
check( '... with that user\'s capabilities (drafts readable)', 200 === $r['status'] );
$bad = idp( '/test/m2m?client=client_next&aud=' . rawurlencode( 'https://other.api' ) )['access_token'];
$r   = $x->get( WP . '/wp-json/wp/v2/users/me', array( 'Authorization: Bearer ' . $bad ) );
check( 'token for another audience is 401', 401 === $r['status'] );
$r = $x->get( WP . '/wp-json/wp/v2/users/me', array( 'Authorization: Bearer ' . substr( $tok, 0, -4 ) . 'AAAA' ) );
check( 'tampered token is 401', 401 === $r['status'] );
wp_cli( 'option patch insert faable_auth_settings rest_clients client_other' );
$r = $x->get( WP . '/wp-json/wp/v2/users/me', array( 'Authorization: Bearer ' . $tok ) );
check( 'client not in the allow-list is 403', 403 === $r['status'] );
wp_cli( 'option patch update faable_auth_settings rest_clients client_next' );
wp_cli( 'option patch insert faable_auth_settings rest_scope wp:write' );
$r = $x->get( WP . '/wp-json/wp/v2/users/me', array( 'Authorization: Bearer ' . $tok ) );
check( 'token without the required scope is 403', 403 === $r['status'] );
wp_cli( 'option patch update faable_auth_settings rest_scope wp:read' );
$r = $x->get( WP . '/wp-json/wp/v2/users/me', array( 'Authorization: Bearer ' . $tok ) );
check( 'token with the required permission is 200', 200 === $r['status'] );

echo "Emergency access\n";
$link = wp_cli( 'faable-auth login-link admin' );
check( 'login-link prints a URL', str_starts_with( $link, WP . '/wp-login.php?faable-auth=link' ), $link );
$e = new Browser();
$r = $e->get( $link );
check( 'link GET only shows a confirmation (previewers do not burn it)', 200 === $r['status'] && str_contains( $r['body'], 'Emergency login as admin' ) );
$p = q( $link );
$r = $e->post( WP . '/wp-login.php', array( 'faable-auth' => 'link', 'u' => $p['u'], 't' => $p['t'] ) );
check( 'link POST logs in', 302 === $r['status'] && str_contains( $r['location'], '/wp-admin' ) );
check( '... as admin', 200 === $e->get( WP . '/wp-admin/options-general.php' )['status'] );
$r = ( new Browser() )->post( WP . '/wp-login.php', array( 'faable-auth' => 'link', 'u' => $p['u'], 't' => $p['t'] ) );
check( 'link works once', 403 === $r['status'] );

echo '    ' . wp_cli( 'config set FAABLE_AUTH_BREAK_GLASS true --raw' ) . "\n";
sleep( 3 ); // opcache revalidates wp-config.php every 2 s in the official image.
$bg = new Browser();
$r  = $bg->get( WP . '/wp-login.php' );
check( 'break glass: password form is back, with the Faable button', str_contains( $r['body'], 'name="pwd"' ) && str_contains( $r['body'], 'Log in with Faable' ) && str_contains( $r['body'], 'Emergency access is on' ) );
$r = $bg->post( WP . '/wp-login.php', array( 'log' => 'admin', 'pwd' => 'admin-pw', 'testcookie' => '1', 'redirect_to' => WP . '/wp-admin/' ) );
check( 'break glass: admin logs in with password', 302 === $r['status'] && str_contains( $r['location'], '/wp-admin' ), $r['status'] );
wp_cli( 'config delete FAABLE_AUTH_BREAK_GLASS' );
sleep( 3 );
$r = ( new Browser() )->get( WP . '/wp-login.php' );
check( 'break glass off again: Faable only', ! str_contains( $r['body'], 'name="pwd"' ) );

echo "Env configuration (Faable hosting)\n";
$st = trim( (string) shell_exec( 'FAABLE_AUTH_DOMAIN=http://idp.test:8080 FAABLE_AUTH_CLIENT_ID=client_env FAABLE_AUTH_CLIENT_SECRET=s wp --path=/var/www/html --allow-root faable-auth status --format=json 2>&1' ) );
check( 'env vars win over settings', str_contains( $st, '"value":"client_env","source":"env\/constant"' ) && ! str_contains( $st, '"s"' ), $st );

echo "Managed mode (Faable hosting)\n";
// What the overlay does: the connection in constants/env + FAABLE_AUTH_MANAGED.
// A stale option from a former manual connection must be ignored.
wp_cli( 'option patch update faable_auth_settings client_id client_stale' );
wp_cli( "config set FAABLE_AUTH_DOMAIN 'http://idp.test:8080'" );
wp_cli( 'config set FAABLE_AUTH_CLIENT_ID client_wp' );
wp_cli( 'config set FAABLE_AUTH_CLIENT_SECRET secret_wp_123' );
wp_cli( 'config set FAABLE_AUTH_MANAGED true --raw' );
wp_cli( 'config set FAABLE_AUTH_PROJECT_ID project_6a8ebd6160324d4631c12edc' );
wp_cli( 'config set FAABLE_AUTH_ACCOUNT_ID account_6aab075db8185a5d3bd64caf' );
wp_cli( 'option patch update faable_auth_settings account_id account_000000000000000000000bad' );
sleep( 3 );
$st = wp_cli( 'faable-auth status --format=json' );
check( 'status says managed, client from constants', str_contains( $st, 'yes (Faable hosting)' ) && str_contains( $st, '"value":"client_wp","source":"env\/constant"' ), $st );
$r = $e->get( WP . '/wp-admin/options-general.php?page=faable-auth' );
check( 'settings page says Managed by Faable', 200 === $r['status'] && str_contains( $r['body'], 'Managed by Faable' ) && str_contains( $r['body'], 'this site signs in with Faable Auth.' ), substr( strip_tags( $r['body'] ), 0, 300 ) );
check( '... with no Connect or Disconnect', ! str_contains( $r['body'], 'value="faable_auth_connect"' ) && ! str_contains( $r['body'], 'value="faable_auth_disconnect"' ) );
check( '... and the connection read-only (no domain/client/secret inputs)', ! str_contains( $r['body'], 'name="faable_auth[domain]"' ) && ! str_contains( $r['body'], 'name="faable_auth[client_id]"' ) && ! str_contains( $r['body'], 'name="faable_auth[client_secret]"' ) && str_contains( $r['body'], 'client_wp' ) && ! str_contains( $r['body'], 'client_stale' ) );
check( '... with the tenant link from the platform env, not the stale option', str_contains( $r['body'], 'href="https://dashboard.faable.com/auth/project_6a8ebd6160324d4631c12edc/account/account_6aab075db8185a5d3bd64caf?utm_source=wordpress-plugin&#038;utm_medium=plugin&#038;utm_campaign=manage&#038;utm_content=faable-hosting"' ) && ! str_contains( $r['body'], 'account_000000000000000000000bad' ) && str_contains( $r['body'], 'Manage users and roles in Faable' ) );
check( '... and the documentation link', str_contains( $r['body'], 'href="https://faable.com/docs/auth/integrations/wordpress?utm_source=wordpress-plugin&#038;utm_medium=plugin&#038;utm_campaign=docs&#038;utm_content=faable-hosting"' ) );
check( '... the role map stays editable', (bool) preg_match( '/<textarea name="faable_auth\[role_map\]"[^>]*>/', $r['body'], $ta ) && ! str_contains( $ta[0] ?? '', 'readonly' ) );
preg_match( '/name="action" value="faable_auth_save".*?name="_wpnonce" value="([^"]+)"/s', $r['body'], $m );
$r = $e->post( WP . '/wp-admin/admin-post.php', array( 'action' => 'faable_auth_save', '_wpnonce' => $m[1] ?? '', 'faable_auth' => array( 'domain' => 'https://evil.example', 'client_id' => 'client_evil', 'client_secret' => 'evil', 'role_map' => "editor = editor\nstaff = author" ) ) );
$opt = wp_cli( 'option get faable_auth_settings --format=json' );
check( 'save ignores domain/client/secret but keeps the role map', 302 === $r['status'] && ! str_contains( $opt, 'client_evil' ) && ! str_contains( $opt, 'evil.example' ) && str_contains( $opt, 'staff = author' ), $r['status'] . ' ' . $opt );
$r = ( new Browser() )->get( WP . '/wp-login.php' );
check( 'managed: Faable-only login', str_contains( $r['body'], 'Log in with Faable' ) && ! str_contains( $r['body'], 'name="pwd"' ) );
check( 'the login button carries the Faable emblem on a white disc', (bool) preg_match( '/<a [^>]*faable-auth-button[^>]*><span class="faable-auth-emblem-disc"[^>]*background:#fff[^>]*><img class="faable-auth-emblem" src="data:image\/png;base64,[A-Za-z0-9+\/=]{100,}"/', $r['body'] ) );
$hops = faable_login( new Browser(), 'alice' );
check( 'managed: alice signs in through the platform client', 302 === ( $hops[2]['status'] ?? 0 ) && str_contains( $hops[2]['location'] ?? '', '/wp-admin' ), json_encode( array_map( static fn( $h ) => $h['status'] . ' ' . $h['location'], $hops ) ) );
$alice_id = trim( wp_cli( 'user get alice --field=ID' ) );
$r        = $e->get( WP . '/wp-admin/user-edit.php?user_id=' . $alice_id );
check( 'profile: alice is Managed by Faable Auth', str_contains( $r['body'], 'Managed by Faable Auth' ) );
check( '... with her page in the Faable dashboard', str_contains( $r['body'], 'href="https://dashboard.faable.com/auth/project_6a8ebd6160324d4631c12edc/account/account_6aab075db8185a5d3bd64caf/user/user_alice?utm_source=wordpress-plugin&#038;utm_medium=plugin&#038;utm_campaign=user&#038;utm_content=faable-hosting"' ) );

echo "\nLocal users with Application Passwords\n";
// Listed first: a listed user is never pushed to Faable Auth (UserSync).
wp_cli( "config set FAABLE_AUTH_APP_PASSWORD_USERS 'svc,alice'" );
wp_cli( 'user create svc svc@example.com --role=editor' );
sleep( 3 );
$svc_pw   = wp_cli( 'user application-password create svc front --porcelain' );
$alice_pw = wp_cli( 'user application-password create alice front --porcelain' );
$rest     = static fn( string $u, string $p ) => ( new Browser() )->get( WP . '/wp-json/wp/v2/users/me?context=edit', array( 'Authorization: Basic ' . base64_encode( "$u:$p" ) ) );
$r        = $rest( 'svc', $svc_pw );
check( 'listed local user: the REST API accepts its Application Password', 200 === $r['status'] && str_contains( $r['body'], '"username":"svc"' ), $r['status'] . ' ' . substr( $r['body'], 0, 200 ) . ' pw=' . strlen( $svc_pw ) );
$r = $rest( 'alice', $alice_pw );
check( 'listed but a Faable user: refused', 401 === $r['status'] || ! str_contains( $r['body'], '"username":"alice"' ), $r['status'] . ' ' . substr( $r['body'], 0, 200 ) );
// The REST API does not list users to anonymous visitors (UserEnumeration).
foreach ( array( '/wp-json/wp/v2/users', '/?rest_route=/wp/v2/users', '/wp-json/wp/v2/Users', '/wp-json/wp/v2/users/1', '/wp-json/wp/v2/users/' ) as $u ) {
	$r = ( new Browser() )->get( WP . $u );
	check( "anonymous $u: 401", 401 === $r['status'] && ! str_contains( $r['body'], '"slug"' ), $r['status'] . ' ' . substr( $r['body'], 0, 120 ) );
}
$r = ( new Browser() )->get( WP . '/wp-json/wp/v2/users', array( 'Authorization: Basic ' . base64_encode( "svc:$svc_pw" ) ) );
check( 'with an Application Password: the users list as WordPress has it', 200 === $r['status'] && str_contains( $r['body'], '"slug"' ), $r['status'] . ' ' . substr( $r['body'], 0, 120 ) );
$r = ( new Browser() )->get( WP . '/wp-json/wp/v2/posts' );
check( 'anonymous posts: still public', 200 === $r['status'], (string) $r['status'] );

$r = ( new Browser() )->post( WP . '/wp-login.php', array( 'log' => 'svc', 'pwd' => $svc_pw, 'testcookie' => '1', 'redirect_to' => WP . '/wp-admin/' ) );
check( 'the Application Password does not log in to wp-admin', ! ( 302 === $r['status'] && str_contains( $r['location'], '/wp-admin' ) ), $r['status'] . ' ' . $r['location'] );
$r = $e->get( WP . '/wp-admin/user-edit.php?user_id=' . trim( wp_cli( 'user get svc --field=ID' ) ) );
check( 'profile: svc is a Local service user', str_contains( $r['body'], 'Local service user' ) && ! str_contains( $r['body'], 'Managed by Faable Auth' ) );
$r = $e->get( WP . '/wp-admin/users.php' );
check( 'users list: Sign-in column', str_contains( $r['body'], 'Service (Application Password)' ) && str_contains( $r['body'], '>Faable Auth<' ) );
wp_cli( 'config delete FAABLE_AUTH_APP_PASSWORD_USERS' );

// --- Roles for this site only (several WordPress sites on one tenant). The
// platform sets FAABLE_AUTH_ROLE_PREFIX as it does the connection.
echo "Roles for this site only\n";
$saved_map = wp_cli( 'option pluck faable_auth_settings role_map' );
wp_cli( "eval 'FaableAuth\\Config::save( array( \"role_map\" => \"\" ) );'" );
wp_cli( 'config set FAABLE_AUTH_ROLE_PREFIX blog' );
sleep( 3 ); // opcache: Apache sees the new wp-config.php after revalidate_freq.
idp( '/test/set-roles?u=alice&r=editor' );
$hops = faable_login( new Browser(), 'alice' );
check( 'prefixed site: a tenant editor without the prefix is refused', 403 === end( $hops )['status'], (string) end( $hops )['status'] );
check( '... and told which roles give access here (the prefixed ones)', str_contains( end( $hops )['body'], 'blog:administrator' ) && str_contains( end( $hops )['body'], 'blog:editor' ) );
idp( '/test/set-roles?u=alice&r=' . rawurlencode( 'shop:administrator' ) );
$hops = faable_login( new Browser(), 'alice' );
check( '... and so is an administrator of another site of the tenant', 403 === end( $hops )['status'] );
idp( '/test/set-roles?u=alice&r=' . rawurlencode( 'blog:editor' ) );
faable_login( new Browser(), 'alice' );
check( '... while blog:editor is an editor here', 'editor' === wp_cli( 'user get alice --field=roles' ) );
wp_cli( 'user create fern fern@example.com --role=author' );
$fern = wp_cli( 'user meta get fern faable_auth_sub' );
$mg   = idp( '/test/mgmt' );
check( 'UserSync gives the prefixed role, so the other sites of the tenant gain nothing', in_array( 'blog:author', $mg['roles'], true ) && array( 'blog:author' ) === ( $mg['grants'][ $fern ] ?? null ), json_encode( $mg['grants'][ $fern ] ?? null ) );
$r = $e->get( WP . '/wp-admin/options-general.php?page=faable-auth' );
check( 'settings page: the prefix read-only and the map it gives', str_contains( $r['body'], 'id="fa-role-prefix"' ) && preg_match( '/id="fa-role-prefix"[^>]*value="blog"[^>]*readonly/', $r['body'] ) && str_contains( $r['body'], 'blog:editor = editor' ) );
wp_cli( 'config delete FAABLE_AUTH_ROLE_PREFIX' );
sleep( 3 );
wp_cli( 'option patch update faable_auth_settings role_map ' . escapeshellarg( $saved_map ) );
idp( '/test/set-roles?u=alice&r=editor' );
sleep( 3 );
$r = $rest( 'svc', $svc_pw );
check( 'not listed: the same Application Password is refused', 401 === $r['status'], $r['status'] . ' ' . substr( $r['body'], 0, 200 ) );

// --- Users made in WordPress go to Faable Auth (UserSync).
check( 'a Faable login is not pushed back to Faable', empty( idp( '/test/mgmt' )['grants']['user_alice'] ?? array() ) );
$r = $e->get( WP . '/wp-admin/user-new.php' );
preg_match( '/name="_wpnonce_create-user" value="([^"]+)"/', $r['body'], $m );
$dora_pw = 'Dora-pässwörd-' . bin2hex( random_bytes( 4 ) );
$e->post(
	WP . '/wp-admin/user-new.php',
	array(
		'action'                 => 'createuser',
		'_wpnonce_create-user'   => $m[1] ?? '',
		'user_login'             => 'dora',
		'email'                  => 'dora@example.com',
		'first_name'             => 'Dora',
		'pass1'                  => $dora_pw,
		'pass2'                  => $dora_pw,
		'pw_weak'                => 'on',
		'role'                   => 'author',
		'createuser'             => 'Add New User',
	)
);
$dora_sub = wp_cli( 'user meta get dora faable_auth_sub' );
$mg       = idp( '/test/mgmt' );
$imported = array_values( array_filter( $mg['users'], fn( $u ) => 'dora@example.com' === $u['email'] ) )[0] ?? array();
check( 'Add New User: created in Faable Auth and linked', str_starts_with( $dora_sub, 'user_' ) && ( $imported['sub'] ?? '' ) === $dora_sub, $dora_sub . ' ' . json_encode( $mg['users'] ) );
$h = (string) ( $imported['password_hash'] ?? '' );
check( '... with its WordPress hash, which verifies the password typed in wp-admin', str_starts_with( $h, '$wp$2y$' ) && password_verify( base64_encode( hash_hmac( 'sha384', $dora_pw, 'wp-sha384', true ) ), substr( $h, 3 ) ) );
// This site's role map is { editor: editor, staff: author }: author is `staff` in Faable.
check( '... and its role: the mapped Faable role (staff) created in the tenant and assigned', in_array( 'staff', $mg['roles'], true ) && array( 'staff' ) === ( $mg['grants'][ $dora_sub ] ?? null ), json_encode( $mg ) );
$r = $e->get( WP . '/wp-admin/user-edit.php?user_id=' . wp_cli( 'user get dora --field=ID' ) );
check( '... its profile says Managed by Faable Auth', str_contains( $r['body'], 'Managed by Faable Auth' ) && ! str_contains( $r['body'], 'Could not sync' ) );

wp_cli( 'user set-role dora editor' );
check( 'role changed in WordPress: the same change in Faable Auth', array( 'editor' ) === ( idp( '/test/mgmt' )['grants'][ $dora_sub ] ?? null ), json_encode( idp( '/test/mgmt' )['grants'] ) );

wp_cli( 'user create bob2 bob@example.com --role=editor' );
$mg = idp( '/test/mgmt' );
check( 'an email the tenant has: linked, not created again', 'user_bob' === wp_cli( 'user meta get bob2 faable_auth_sub' ) && ! in_array( 'bob@example.com', array_column( $mg['users'], 'email' ), true ) );
check( '... and given the role', in_array( 'editor', $mg['grants']['user_bob'] ?? array(), true ) );

// Two tenant roles named `editor`; dora holds the newer one too.
idp( '/test/dup-role?name=editor' );
idp( '/test/grant?sub=' . rawurlencode( $dora_sub ) . '&role=editor~2' );
wp_cli( 'user delete dora --yes' );
check( 'deleted in WordPress: its mapped roles go in Faable Auth, the user stays', array() === ( idp( '/test/mgmt' )['grants'][ $dora_sub ] ?? null ) && in_array( $dora_sub, array_column( idp( '/test/mgmt' )['users'], 'sub' ), true ) );

// A client without the write scopes: WordPress still works, the user is flagged.
idp( '/test/read-only-client' );
wp_cli( 'transient delete --all' );
wp_cli( 'user create erin erin@example.com --role=author' );
$erin = wp_cli( 'user get erin --field=ID' );
check( 'without the write scopes: the WordPress user is still created', ctype_digit( $erin ) && '' === wp_cli( 'user meta get erin faable_auth_sub' ) );
$r = $e->get( WP . '/wp-admin/user-edit.php?user_id=' . $erin );
check( '... its profile says the sync failed, with a retry button', str_contains( $r['body'], 'Could not sync this user to Faable Auth' ) && str_contains( $r['body'], 'management_scope_not_allowed' ) && str_contains( $r['body'], 'Sync to Faable Auth' ) );
check( '... and the users list says so', str_contains( $e->get( WP . '/wp-admin/users.php' )['body'], 'sync failed' ) );
idp( '/test/read-only-client?off=1' );
preg_match( '#href="([^"]*action=faable_auth_push_user[^"]*)"#', $r['body'], $m );
$e->get( html_entity_decode( $m[1] ?? '' ) );
check( 'Sync to Faable Auth: linked once the scopes are there', str_starts_with( wp_cli( 'user meta get erin faable_auth_sub' ), 'user_' ) && '' === wp_cli( 'user meta get erin faable_auth_sync_error' ) );
wp_cli( 'config set FAABLE_AUTH_APP_PASSWORD_USERS svc' );
check( 'wp faable-auth push-users skips local service users', str_contains( wp_cli( 'faable-auth push-users erin svc' ), 'skip  svc' ) && '' === wp_cli( 'user meta get svc faable_auth_sub' ) );
wp_cli( 'config delete FAABLE_AUTH_APP_PASSWORD_USERS' );

// Managed but the platform's client id missing: never fall back to the option.
wp_cli( 'config delete FAABLE_AUTH_CLIENT_ID' );
sleep( 3 );
$st = wp_cli( 'faable-auth status --format=json' );
check( 'managed without env: the stored client is not used', ! str_contains( $st, 'client_stale' ) && str_contains( $st, '"value":"native"' ), $st );
$r = $e->get( WP . '/wp-admin/options-general.php?page=faable-auth' );
check( '... the page says the managed configuration is incomplete', str_contains( $r['body'], 'configuration is incomplete' ) && ! str_contains( $r['body'], 'value="faable_auth_connect"' ) );
preg_match( '/name="action" value="faable_auth_save".*?name="_wpnonce" value="([^"]+)"/s', $r['body'], $m );
$e->post( WP . '/wp-admin/admin-post.php', array( 'action' => 'faable_auth_save', '_wpnonce' => $m[1] ?? '', 'faable_auth' => array( 'client_id' => 'client_evil' ) ) );
check( '... and a posted client id is still ignored', ! str_contains( wp_cli( 'option get faable_auth_settings --format=json' ), 'client_evil' ) );
foreach ( array( 'FAABLE_AUTH_MANAGED', 'FAABLE_AUTH_DOMAIN', 'FAABLE_AUTH_CLIENT_SECRET', 'FAABLE_AUTH_PROJECT_ID', 'FAABLE_AUTH_ACCOUNT_ID' ) as $c ) {
	wp_cli( "config delete $c" );
}

// --- Connect hands over the role prefix chosen in the dashboard.
echo "Connect with roles for this site only\n";
$connect = function ( Browser $b ): string {
	$r = $b->get( WP . '/wp-admin/options-general.php?page=faable-auth' );
	preg_match( '/name="action" value="faable_auth_connect".*?name="_wpnonce" value="([^"]+)"/s', $r['body'], $m );
	$r = $b->post( WP . '/wp-admin/admin-post.php', array( 'action' => 'faable_auth_connect', '_wpnonce' => $m[1] ?? '' ) );
	$hops = $b->follow( $r['location'] );
	return json_encode( array( 'nonce' => isset( $m[1] ), 'start' => $r['status'] . ' ' . $r['location'], 'hops' => array_map( fn( $h ) => $h['status'] . ' ' . $h['url'] . ' -> ' . $h['location'], $hops ), 'last' => substr( strip_tags( (string) end( $hops )['body'] ), 0, 300 ) ) );
};
sleep( 3 ); // the managed constants were just deleted.
idp( '/test/next-prefix?p=blog' );
$trace = $connect( $e );
check( 'Connect: the prefix chosen in the dashboard is stored', 'blog' === wp_cli( 'option pluck faable_auth_settings role_prefix' ), $trace );
idp( '/test/next-prefix?p=' );
$connect( $e );
check( 'Connect without a prefix (shared roles, or an older auth): none stored', '' === wp_cli( 'option pluck faable_auth_settings role_prefix' ) );

// --- Back-channel logout: Faable Auth ends a session server to server.
echo "Back-channel logout\n";
idp( '/test/set-roles?u=alice&r=editor' );
$in      = fn( Browser $b ) => 200 === $b->get( WP . '/wp-admin/profile.php' )['status'];
$session = function () use ( $in ): array {
	$b = new Browser();
	faable_login( $b, 'alice' );
	return array( $b, idp( '/test/last-sid?u=alice' )['sid'] );
};
$bcl = fn( array $q ) => ( new Browser() )->post( WP . '/wp-login.php?faable-auth=backchannel-logout', array( 'logout_token' => idp( '/test/logout-token?' . http_build_query( $q ) )['token'] ) );
list( $a1, $sid1 ) = $session();
list( $a2, $sid2 ) = $session();
check( 'two sessions of alice, each with its Faable sid', $in( $a1 ) && $in( $a2 ) && '' !== $sid1 && $sid1 !== $sid2, "$sid1 $sid2" );
$r = $bcl( array( 'sub' => 'user_alice', 'sid' => $sid1 ) );
check( 'a valid logout token is accepted (200)', 200 === $r['status'] && str_contains( $r['body'], '"ended":1' ), $r['status'] . ' ' . $r['body'] );
check( '... and ends only the session of that sid', ! $in( $a1 ) && $in( $a2 ) );
$r = $bcl( array( 'sub' => 'user_alice', 'sid' => 'sid_unknown', 'jti' => 'fixed-jti-1' ) );
check( 'an unknown sid ends nothing', 200 === $r['status'] && $in( $a2 ), $r['body'] );
$r = $bcl( array( 'sub' => 'user_alice', 'sid' => $sid2, 'jti' => 'fixed-jti-1' ) );
check( 'a replayed jti is refused', 400 === $r['status'] && str_contains( $r['body'], 'already used' ) && $in( $a2 ), $r['status'] . ' ' . $r['body'] );
$r = $bcl( array( 'sub' => 'user_alice', 'sid' => $sid2, 'nonce' => 'n' ) );
check( 'a token with a nonce is refused', 400 === $r['status'] && $in( $a2 ), $r['body'] );
$r = $bcl( array( 'sub' => 'user_alice', 'sid' => $sid2, 'no_events' => 1 ) );
check( 'a token without the back-channel event is refused', 400 === $r['status'] && $in( $a2 ), $r['body'] );
$r = $bcl( array( 'sub' => 'user_alice', 'sid' => $sid2, 'aud' => 'client_other_site' ) );
check( 'a token for another client is refused', 400 === $r['status'] && $in( $a2 ), $r['body'] );
$r = ( new Browser() )->post( WP . '/wp-login.php?faable-auth=backchannel-logout', array( 'logout_token' => 'not.a.jwt' ) );
check( 'garbage is refused', 400 === $r['status'] && $in( $a2 ) );
$r = ( new Browser() )->get( WP . '/wp-login.php?faable-auth=backchannel-logout' );
check( 'GET is refused', 405 === $r['status'], (string) $r['status'] );
list( $a3 ) = $session();
$r = $bcl( array( 'sub' => 'user_alice' ) );
check( 'sub only: every session of the user ends', 200 === $r['status'] && ! $in( $a2 ) && ! $in( $a3 ), $r['body'] );
list( $a4, $sid4 ) = $session();
$r = $bcl( array( 'sid' => $sid4 ) );
check( 'sid only: the session that carries it ends', 200 === $r['status'] && ! $in( $a4 ), $r['body'] );
$r = $e->get( WP . '/wp-admin/options-general.php?page=faable-auth' );
check( 'settings page shows the back-channel logout URL', str_contains( $r['body'], WP . '/wp-login.php?faable-auth=backchannel-logout' ) );

// --- Periodic role re-check: a role taken away in Faable Auth ends the open
// session within FAABLE_AUTH_ROLE_RECHECK_MINUTES, not 48 h later. The test
// ages the mark of the last check instead of waiting 15 minutes.
echo "Role re-check\n";
idp( '/test/set-roles?u=alice&r=editor' );
$rc = new Browser();
faable_login( $rc, 'alice' );
$age = fn() => wp_cli( 'user meta update alice faable_auth_roles_checked ' . ( time() - 3600 ) );
$checked = fn() => (int) wp_cli( 'user meta get alice faable_auth_roles_checked' );
check( 'the login marks the roles as just read', abs( time() - $checked() ) < 60 && $in( $rc ) );
idp( '/test/set-roles?u=alice&r=' );
check( 'not due yet: the session stays (no call to Faable Auth)', $in( $rc ) && 'editor' === wp_cli( 'user get alice --field=roles' ) );
idp( '/test/set-roles?u=alice&r=staff' ); // this site maps staff = author
$age();
check( 'due, role changed: alice is an author at once, still signed in', $in( $rc ) && 'author' === wp_cli( 'user get alice --field=roles' ) );
check( '... and the mark moves', abs( time() - $checked() ) < 60 );
idp( '/test/roles-down?on=1' );
idp( '/test/set-roles?u=alice&r=' );
$age();
check( 'Faable Auth down: nobody is thrown out', $in( $rc ) && 'author' === wp_cli( 'user get alice --field=roles' ) );
check( '... and the next try is in about a minute', ( $d = time() - $checked() ) > 800 && $d < 3600, (string) $d );
idp( '/test/roles-down' );
$age();
$r = $rc->get( WP . '/wp-admin/profile.php' );
check( 'role taken away: the open session ends on the next check', 302 === $r['status'] && ! $in( $rc ), (string) $r['status'] );
check( '... alice has no role and no session left', '' === wp_cli( 'user get alice --field=roles' ) && '' === wp_cli( 'user meta get alice session_tokens' ) );
idp( '/test/set-roles?u=alice&r=editor' );
$rc = new Browser();
faable_login( $rc, 'alice' );
wp_cli( "config set FAABLE_AUTH_ROLE_RECHECK_MINUTES 0 --raw" );
sleep( 3 ); // OPcache.
idp( '/test/set-roles?u=alice&r=' );
$age();
check( 'FAABLE_AUTH_ROLE_RECHECK_MINUTES 0 turns it off', $in( $rc ) );
wp_cli( 'config delete FAABLE_AUTH_ROLE_RECHECK_MINUTES' );
idp( '/test/set-roles?u=alice&r=editor' );
wp_cli( "config set FAABLE_AUTH_SESSION_HOURS 2 --raw" );
sleep( 3 );
$exp = wp_cli( "eval 'echo apply_filters( \"auth_cookie_expiration\", 172800, get_user_by( \"login\", \"alice\" )->ID, false ), \"|\", apply_filters( \"auth_cookie_expiration\", 172800, 1, false );'" );
wp_cli( 'config delete FAABLE_AUTH_SESSION_HOURS' );
check( 'FAABLE_AUTH_SESSION_HOURS sets how long a Faable sign-in lasts', str_starts_with( $exp, '7200|' ), $exp );

// --- The two session cookies drift apart (§597, from r/ProWordPress): wp-admin
// still works on the auth cookie while `logged_in` is missing or belongs to a
// session that ended, so a front-end editor renders as user 0 and its saves
// fail the nonce check. An admin request re-issues both for its session.
echo "Cookie re-sync\n";
idp( '/test/set-roles?u=alice&r=editor' );
wp_cli( 'user meta delete alice session_tokens' );
$front  = fn( Browser $b ) => (bool) preg_match( '/<body[^>]*class="[^"]*\blogged-in\b/', $b->get( WP . '/' )['body'] );
$tokens = fn() => count( (array) json_decode( wp_cli( 'user meta get alice session_tokens --format=json' ), true ) );
$cs     = new Browser();
faable_login( $cs, 'alice' );
check( 'signed in: the front end sees alice', $front( $cs ) && 1 === $tokens() );
$cs->set_cookie( 'wordpress_logged_in_', null );
check( 'logged_in gone: the front end is logged out', ! $front( $cs ) );
check( '... a wp-admin page still works', $in( $cs ) );
check( '... and puts logged_in back: the front end sees alice again', $front( $cs ) );
check( '... on the same session (no new one)', 1 === $tokens(), (string) $tokens() );
list( $other, $other_sid ) = $session();
$cs->set_cookie( 'wordpress_logged_in_', $other->cookie( 'wordpress_logged_in_' ) );
$bcl( array( 'sub' => 'user_alice', 'sid' => $other_sid ) );
check( 'logged_in of a session that ended: the front end is logged out', ! $front( $cs ) );
$cs->post( WP . '/wp-admin/admin-ajax.php', array( 'action' => 'faable_auth_e2e_nothing' ) );
check( '... an admin-ajax call (what a page builder makes) re-syncs it', $front( $cs ) );
check( '... to the session of the auth cookie', 1 === $tokens(), (string) $tokens() );
// UserSync gives a user made in WordPress a Faable sub; without one it is
// local (break glass, a service user), which the re-sync leaves alone.
wp_cli( 'user create localed localed@example.com --role=editor' );
wp_cli( 'user meta delete localed faable_auth_sub' );
$p     = q( wp_cli( 'faable-auth login-link localed' ) );
$plain = new Browser();
$plain->post( WP . '/wp-login.php', array( 'faable-auth' => 'link', 'u' => $p['u'], 't' => $p['t'] ) );
$plain->set_cookie( 'wordpress_logged_in_', null );
check( 'a local user is left alone', $in( $plain ) && '' === $plain->cookie( 'wordpress_logged_in_' ), $plain->cookie( 'wordpress_logged_in_' ) );

// WordPress address != site address (WordPress in a subdirectory): the
// callback and the logout return live where wp-login.php is, and Connect
// sends that base, so `<site_url>/wp-login.php?faable-auth=callback` (what
// the dashboard registers) is still the redirect URI.
$u = explode( '|', wp_cli( "eval 'add_filter( \"option_home\", fn() => \"http://wp.test/front\" ); echo FaableAuth\\Config::redirect_uri(), \"|\", FaableAuth\\Config::logout_return_uri(), \"|\", FaableAuth\\Config::connect_site_url();'" ) );
check( 'subdirectory install: callback under the WordPress address', WP . '/wp-login.php?faable-auth=callback' === ( $u[0] ?? '' ), implode( '|', $u ) );
check( '... logout return too', WP . '/wp-login.php?loggedout=true' === ( $u[1] ?? '' ), implode( '|', $u ) );
check( '... and Connect sends the base that matches the callback', ( $u[2] ?? '' ) . '/wp-login.php?faable-auth=callback' === ( $u[0] ?? '' ), implode( '|', $u ) );

// --- Translations shipped in languages/ (1.4.0): the site's locale picks them.
echo "Translations\n";
// The admin's own language (user meta `locale`, what wp-admin uses): the
// site language (WPLANG) needs WordPress's core pack installed, which the
// test does not download.
$user_ids = array_filter( explode( ' ', wp_cli( 'user list --field=ID --format=ids' ) ) );
foreach ( array( 'ca' => 'Tancament de sessió pel canal posterior', 'es_ES' => 'Cierre de sesión back-channel', 'de_DE' => 'Back-Channel-Abmeldung' ) as $locale => $text ) {
	foreach ( $user_ids as $uid ) {
		wp_cli( "user meta update $uid locale $locale" );
	}
	$r = $e->get( WP . '/wp-admin/options-general.php?page=faable-auth' );
	check( "settings page in $locale", str_contains( $r['body'], $text ), substr( strip_tags( $r['body'] ), 0, 200 ) );
}
foreach ( $user_ids as $uid ) {
	wp_cli( "user meta delete $uid locale" );
}
$r = $e->get( WP . '/wp-admin/options-general.php?page=faable-auth' );
check( '... and back to English', str_contains( $r['body'], 'Back-channel logout: when a Faable session ends' ) );

echo "\n$count checks, $fails failed\n";
exit( $fails ? 1 : 0 );
