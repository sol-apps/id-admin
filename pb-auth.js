/* pb-auth.js — the single seam between this app and platform identity.
 *
 * People sign in once, at id.solhann.net, and the identity provider decides whether
 * they may enter THIS app at all: someone without a grant never reaches this file,
 * because they never get an authorization code. So the questions worth asking here
 * are "who is this" and "are they an admin of this app", not "are they allowed in".
 *
 * Do not reimplement any of this in app code, and do not read `role` from anywhere
 * but the record — it is set server-side from the identity provider's claim on every
 * login (pb_hooks/identity.pb.js) and cannot be set by the browser.
 *
 *   PBAuth.getClient()          PocketBase client, authenticated if signed in
 *   PBAuth.mode()               reviewed runtime access mode (promise)
 *   PBAuth.signIn()             go to the identity provider to sign in; the page comes back
 *   PBAuth.completed            promise: the sign-in this page load finished (user or
 *                               null), rejected when the person came back without one
 *   PBAuth.signOut()            clear the local session
 *   PBAuth.user()               the signed-in record, or null
 *   PBAuth.isSignedIn()
 *   PBAuth.isAdmin()            true when this person is an admin OF THIS APP
 *   PBAuth.onChange(fn)         called whenever sign-in state changes
 *
 * Sessions are SHORT (thirty minutes) and there is no silent renewal: the server
 * refuses local token refresh on purpose, so the only way to get a new session is a
 * fresh sign-in at the identity provider — which is the one moment someone's grant is
 * re-checked. onChange fires with null the moment the session lapses; show a sign-in
 * control at that point and call signIn() from the click. Do not call signIn() on a
 * timer: it leaves the page, and someone mid-way through typing loses their work.
 *
 * Sign-in is a full-page round trip, not a popup. PocketBase's popup flow hands the
 * code to whichever realtime connection the request names, so a page on another site
 * could collect it (plans/security-review-2026-12-22.md). Here the code comes back only
 * to this app's own front page, which no other site can read, and is used only if the
 * state matches the one this tab sent. The person returns to the page they left.
 *
 * Collection rules key on `@request.auth.id`. An app whose rules key on anything the
 * browser can choose has no access control, only decoration.
 */
const PBAuth = (() => {
  const client = new PocketBase(location.origin);
  const listeners = [];
  let modePromise = null;

  function mode() {
    if (!modePromise) {
      modePromise = fetch('/api/greenlight/access', { credentials: 'same-origin' })
        .then((res) => {
          if (!res.ok) throw new Error('access policy is unavailable');
          return res.json();
        })
        .then((data) => data.mode);
    }
    return modePromise;
  }

  function notify() {
    const u = user();
    listeners.forEach((fn) => {
      try { fn(u); } catch (err) { console.error('[pb-auth] listener failed', err); }
    });
  }

  // The SDK marks a token invalid once its exp passes, but nothing tells the page
  // when that moment arrives — without this an app keeps rendering a signed-in UI
  // whose every API call now 401s. Fire onChange exactly when the session lapses so
  // the app can put a sign-in control on screen instead.
  let lapseTimer = null;

  function tokenExpiry() {
    const raw = client.authStore.token;
    if (!raw) return 0;
    try {
      let part = raw.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
      part += '='.repeat((4 - (part.length % 4)) % 4);
      return (JSON.parse(atob(part)).exp || 0) * 1000;
    } catch (err) {
      return 0; // opaque token: no scheduling, the next 401 is the signal
    }
  }

  function scheduleLapse() {
    if (lapseTimer) { clearTimeout(lapseTimer); lapseTimer = null; }
    const at = tokenExpiry();
    if (!at) return;
    // +1s so the SDK's own validity check has certainly flipped when listeners run.
    const ms = at - Date.now() + 1000;
    if (ms <= 0) return;
    // setTimeout saturates above ~24.8 days; a thirty-minute token never comes close,
    // and clamping keeps a bad exp from firing the callback immediately in a loop.
    lapseTimer = setTimeout(onLapse, Math.min(ms, 2147483647));
  }

  function onLapse() {
    lapseTimer = null;
    notify(); // user() is null now: authStore.isValid went false with the exp
  }

  client.authStore.onChange(() => { scheduleLapse(); notify(); }, false);
  scheduleLapse();

  function user() {
    return client.authStore.isValid ? client.authStore.record : null;
  }

  function isSignedIn() {
    return !!user();
  }

  // Authoritative because it is server-set. The hook writes it from the app-admin
  // client role on every login, so a revoked admin grant is gone at the next sign-in
  // without anyone editing a record.
  function isAdmin() {
    const u = user();
    return !!u && u.role === 'admin';
  }

  // Also the renewal path: a lapsed session is renewed by signing in again, not by
  // refreshing a token locally (the server refuses that). With a live SSO cookie the
  // round trip takes about a second and nobody touches anything.
  const PENDING = 'gl_signin';
  const CALLBACK = location.origin + '/';
  const PENDING_MS = 10 * 60 * 1000;

  async function signIn() {
    if (await mode() !== 'keycloak') {
      throw new Error('this app is public and has no sign-in');
    }
    // A lapsed token is still in storage, and PocketBase refuses any request that
    // carries one, this one included: drop it, or nobody could sign in again.
    if (!client.authStore.isValid) client.authStore.clear();
    const methods = await client.collection('users').listAuthMethods();
    const provider = ((methods.oauth2 || {}).providers || []).find((p) => p.name === 'oidc');
    if (!provider) throw new Error('sign-in is not configured for this app');
    sessionStorage.setItem(PENDING, JSON.stringify({
      state: provider.state,
      verifier: provider.codeVerifier,
      back: location.pathname + location.search + location.hash,
      at: Date.now(),
    }));
    // If this person has no grant for this app, the identity provider refuses and sends
    // them back with an error, which `completed` reports on the way in.
    location.assign(provider.authURL + encodeURIComponent(CALLBACK));
    return new Promise(() => {});   // the page is leaving
  }

  // Coming back. Read and remove the code from the address straight away, so it is in
  // no history entry or Referer, then exchange it.
  function finishSignIn() {
    const params = new URLSearchParams(location.search);
    const returnedState = params.get('state');
    const failed = sessionStorage.getItem(PENDING + '-failed');
    sessionStorage.removeItem(PENDING + '-failed');
    if (!returnedState || !(params.has('code') || params.has('error'))) {
      return failed ? Promise.reject(new Error(failed)) : Promise.resolve(null);
    }
    let pending = null;
    try { pending = JSON.parse(sessionStorage.getItem(PENDING) || 'null'); } catch (err) { /* none */ }
    sessionStorage.removeItem(PENDING);
    const code = params.get('code');
    const refused = params.get('error_description') || params.get('error');
    for (const k of ['code', 'state', 'session_state', 'iss', 'error', 'error_description', 'error_uri']) {
      params.delete(k);
    }
    const rest = params.toString();
    history.replaceState(history.state, '', location.pathname + (rest ? '?' + rest : '') + location.hash);
    return Promise.resolve().then(() => {
      // Only a sign-in this tab started, recently, with the same state. Anything else
      // may be someone signing this browser in as themselves; it is dropped.
      if (!pending || !(Date.now() - pending.at < PENDING_MS) || pending.state !== returnedState) {
        throw new Error('that sign-in was not started here; please sign in again');
      }
      if (refused) throw new Error('sign-in was refused: ' + refused);
      return client.collection('users').authWithOAuth2Code('oidc', code, pending.verifier, CALLBACK);
    }).then(() => {
      goBack(pending);
      return user();
    }, (err) => {
      // Said on the page the person left, which is where they will look for it.
      if (goBack(pending)) sessionStorage.setItem(PENDING + '-failed', err.message);
      throw err;
    });
  }

  // Back to where they were. Same-origin paths only: "//host" would leave the site.
  function goBack(pending) {
    const back = pending && pending.back;
    if (typeof back !== 'string' || back.charAt(0) !== '/' || back.charAt(1) === '/' ||
        back.charAt(1) === '\\' || back === location.pathname + location.search + location.hash) return false;
    location.replace(back);
    return true;
  }

  function signOut() {
    // Clears THIS app's session. The person stays signed in at the IdP, which is the
    // point of one login for the platform; signing out everywhere is a session
    // operation on the IdP, not something an app may do to its neighbours.
    client.authStore.clear();
  }

  function onChange(fn) {
    listeners.push(fn);
    fn(user());
    return () => {
      const i = listeners.indexOf(fn);
      if (i !== -1) listeners.splice(i, 1);
    };
  }

  function getClient() {
    return client;
  }

  const completed = finishSignIn();
  completed.catch(() => {});   // reported to whoever asks; never an unhandled rejection

  return { getClient, mode, signIn, signOut, user, isSignedIn, isAdmin, onChange, completed };
})();
