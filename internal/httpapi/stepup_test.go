package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/elcanotek/auth/internal/config"
	"github.com/elcanotek/auth/internal/store"
	"github.com/elcanotek/auth/internal/token"
)

// Step-up re-authentication (auth#29): prompt=login and max_age on
// /authorize, and the auth_time claim they are checked against.

const stepUpVerifier = "a-valid-pkce-verifier-that-is-longer-than-forty-three-characters"

func stepUpFixture(t *testing.T) (*httptest.Server, *store.Store, *config.Config, string) {
	t.Helper()
	ts, st, cfg, plain := newPasswordTestServer(t, false)
	if _, err := st.CreateApplication(t.Context(), testOAuthClientID, "Fleet", testOAuthRedirect, "",
		hashSecret(testOAuthClientSecret), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	grantAccess(t, st, "alice@example.com", testOAuthClientID)
	return ts, st, cfg, plain
}

// stepUpAuthorize is a valid authorization request plus the given parameters.
func stepUpAuthorize(extra url.Values) string {
	q := url.Values{
		"response_type": {"code"}, "client_id": {testOAuthClientID}, "redirect_uri": {testOAuthRedirect},
		"scope": {"openid email"}, "state": {"state-1"}, "nonce": {"nonce-1"},
		"code_challenge": {oauthChallenge(stepUpVerifier)}, "code_challenge_method": {"S256"},
	}
	for name, values := range extra {
		q[name] = values
	}
	return "/authorize?" + q.Encode()
}

// signInAged gives the browser a live password session whose person signed
// in age ago, without waiting: the row is written the way a login writes it,
// with every time moved back.
func signInAged(t *testing.T, b *browser, st *store.Store, cfg *config.Config, email string, age time.Duration) int64 {
	t.Helper()
	a, err := st.PasswordAccountByEmail(context.Background(), email)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := randomSecret(32)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-age).Unix()
	now := time.Now().Unix()
	if err := st.CreateAuthSession(context.Background(), hashSecret(raw), a.ID, a.PasswordHash, at, now+3600, now+7200); err != nil {
		t.Fatal(err)
	}
	b.cookies[cfg.PasswordCookieName] = &http.Cookie{Name: cfg.PasswordCookieName, Value: raw}
	return at
}

// callbackCode asserts the response is the redirect to the application with
// a code, and returns the code.
func callbackCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther || loc.Scheme+"://"+loc.Host+loc.Path != testOAuthRedirect ||
		loc.Query().Get("code") == "" || loc.Query().Get("state") != "state-1" || loc.Query().Get("error") != "" {
		t.Fatalf("want a code at the callback, got %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	return loc.Query().Get("code")
}

// callbackError asserts the response is the redirect to the application with
// the given OAuth error and no code.
func callbackError(t *testing.T, resp *http.Response, want string) {
	t.Helper()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther || loc.Scheme+"://"+loc.Host+loc.Path != testOAuthRedirect ||
		loc.Query().Get("error") != want || loc.Query().Get("state") != "state-1" ||
		loc.Query().Get("iss") != "http://auth.example.com" || loc.Query().Get("code") != "" {
		t.Fatalf("want error=%s at the callback, got %d %q", want, resp.StatusCode, resp.Header.Get("Location"))
	}
}

// loginFormRedirect asserts the response sends the browser to Auth's login
// form and returns the form's URL and the return_to it carries.
func loginFormRedirect(t *testing.T, resp *http.Response, wantReauth bool) (form string, returnTo *url.URL) {
	t.Helper()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther || loc.Host != "" || loc.Path != "/" || (loc.Query().Get("reauth") == "1") != wantReauth {
		t.Fatalf("want the login form (reauth=%v), got %d %q", wantReauth, resp.StatusCode, resp.Header.Get("Location"))
	}
	returnTo, err = url.Parse(loc.Query().Get("return_to"))
	if err != nil || returnTo.Host != "" || returnTo.Path != "/authorize" {
		t.Fatalf("return_to = %q", loc.Query().Get("return_to"))
	}
	return resp.Header.Get("Location"), returnTo
}

type stepUpIdentity struct {
	Email    string   `json:"email"`
	AuthTime int64    `json:"auth_time"`
	AMR      []string `json:"amr"`
	IDToken  string   `json:"id_token"`
}

// redeem exchanges a code and returns the response's claims after checking
// that the signed id_token says the same.
func redeem(t *testing.T, ts *httptest.Server, cfg *config.Config, code string) stepUpIdentity {
	t.Helper()
	resp := exchangeOAuthCode(t, ts.URL, code, stepUpVerifier, testOAuthClientSecret)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("token status = %d: %s", resp.StatusCode, body)
	}
	var got stepUpIdentity
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	claims, _, err := token.VerifyIdentity(cfg.PublicKey, got.IDToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims.AuthTime != got.AuthTime || claims.AuthTime <= 0 {
		t.Fatalf("id_token auth_time = %d, response auth_time = %d", claims.AuthTime, got.AuthTime)
	}
	// The claim is in the signed payload itself under its OIDC name.
	payload, err := decodeJWTPayload(got.IDToken)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := payload["auth_time"].(float64); !ok || int64(n) != got.AuthTime {
		t.Fatalf("id_token payload auth_time = %v", payload["auth_time"])
	}
	return got
}

func decodeJWTPayload(jwt string) (map[string]any, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return nil, io.ErrUnexpectedEOF
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	return payload, json.Unmarshal(raw, &payload)
}

// hiddenInput returns the value of a hidden form field on a rendered page,
// or "" when the page has none by that name.
func hiddenInput(page, name string) string {
	m := regexp.MustCompile(`<input type="hidden" name="` + regexp.QuoteMeta(name) + `" value="([^"]*)">`).FindStringSubmatch(page)
	if m == nil {
		return ""
	}
	return html.UnescapeString(m[1])
}

// submitLogin posts the login form the way the rendered page would: with the
// hidden return_to and reauth fields it carries.
func submitLogin(t *testing.T, b *browser, formURL, email, plain string) *http.Response {
	t.Helper()
	resp, page := b.get(formURL)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `action="/login"`) {
		t.Fatalf("login form at %s: %d\n%s", formURL, resp.StatusCode, page)
	}
	form := url.Values{"email": {email}, "password": {plain}}
	for _, name := range []string{"return_to", "reauth"} {
		if m := hiddenInput(page, name); m != "" {
			form.Set(name, m)
		}
	}
	resp, _ = b.post("/login", form)
	return resp
}

func TestAuthorizePromptLoginShowsTheFormDespiteALiveSession(t *testing.T) {
	ts, st, cfg, plain := stepUpFixture(t)
	b := newBrowser(t, ts)
	oldAuthTime := signInAged(t, b, st, cfg, "alice@example.com", 10*time.Minute)
	oldCookie := b.cookies[cfg.PasswordCookieName].Value

	// Without prompt, the live session is enough: a code, no form.
	resp, _ := b.get(stepUpAuthorize(nil))
	if got := redeem(t, ts, cfg, callbackCode(t, resp)); got.AuthTime != oldAuthTime {
		t.Fatalf("auth_time = %d, want the sign-in time %d", got.AuthTime, oldAuthTime)
	}

	before := time.Now().Unix()
	resp, _ = b.get(stepUpAuthorize(url.Values{"prompt": {"login"}, "ui_locales": {"en"}}))
	formURL, resume := loginFormRedirect(t, resp, true)
	// The session is not ended by the demand: backing out leaves the person
	// signed in to Auth, just without a code.
	if b.cookies[cfg.PasswordCookieName] == nil || b.cookies[cfg.PasswordCookieName].Value != oldCookie {
		t.Fatal("prompt=login ended the session before a new sign-in")
	}
	if resp, _ := b.get("/me"); resp.StatusCode != http.StatusOK {
		t.Fatalf("/me after prompt=login = %d", resp.StatusCode)
	}
	// The request resumes as itself, minus the prompt, plus the marker.
	rq := resume.Query()
	after, _ := strconv.ParseInt(rq.Get("reauth_after"), 10, 64)
	if rq.Has("prompt") || after < before || after > time.Now().Unix() {
		t.Fatalf("resume = %q", resume.String())
	}
	// It also names the session the form was demanded of, by a mark that is
	// neither the cookie nor the stored hash.
	oldHash := hashSecret(oldCookie)
	if mark := rq.Get("reauth_not"); mark != store.SessionMark(oldHash) || !validSessionMark(mark) ||
		strings.Contains(resume.String(), oldCookie) || strings.Contains(resume.String(), oldHash) {
		t.Fatalf("resume = %q", resume.String())
	}
	want, _ := url.Parse(stepUpAuthorize(url.Values{"ui_locales": {"en"}}))
	rq.Del("reauth_after")
	rq.Del("reauth_not")
	if rq.Encode() != want.Query().Encode() {
		t.Fatalf("resume changed the request:\n got %s\nwant %s", rq.Encode(), want.Query().Encode())
	}

	// The form really is shown to the signed-in browser, and says why.
	page, body := b.get(formURL)
	if page.StatusCode != http.StatusOK || !strings.Contains(body, `name="password"`) || !strings.Contains(body, "asked for your password again") ||
		hiddenInput(body, "reauth") != "1" || hiddenInput(body, "return_to") != resume.String() {
		t.Fatalf("forced login form: %d\n%s", page.StatusCode, body)
	}

	// Skipping the form does not work: the old session gets no code from the
	// resumed request, only the form again.
	resp, _ = b.get(resume.String())
	loginFormRedirect(t, resp, true)
	// Nor does the plain login page send the signed-in browser onward with a
	// code: it leads back to the demand.
	resp, _ = b.get("/?return_to=" + url.QueryEscape(resume.String()))
	if resp.Header.Get("Location") != resume.String() {
		t.Fatalf("signed-in login page = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// A wrong password comes back to the form, still a forced one.
	resp = submitLogin(t, b, formURL, "alice@example.com", "not the password")
	failed, _ := url.Parse(resp.Header.Get("Location"))
	if failed.Path != "/" || failed.Query().Get("err") == "" || failed.Query().Get("reauth") != "1" || failed.Query().Get("return_to") != resume.String() {
		t.Fatalf("failed forced login = %q", resp.Header.Get("Location"))
	}
	if page, body := b.get(resp.Header.Get("Location")); page.StatusCode != http.StatusOK || !strings.Contains(body, `name="password"`) {
		t.Fatalf("form after a failed forced login: %d\n%s", page.StatusCode, body)
	}
	if b.cookies[cfg.PasswordCookieName].Value != oldCookie {
		t.Fatal("a failed forced login replaced the session")
	}

	// The right password: a new session, and the request resumes to a code
	// whose auth_time is the new sign-in.
	resp = submitLogin(t, b, formURL, "alice@example.com", plain)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != resume.String() {
		t.Fatalf("forced login = %d %q, want the resumed request", resp.StatusCode, resp.Header.Get("Location"))
	}
	if b.cookies[cfg.PasswordCookieName].Value == oldCookie {
		t.Fatal("forced login kept the old session")
	}
	resp, _ = b.get(resume.String())
	got := redeem(t, ts, cfg, callbackCode(t, resp))
	if got.AuthTime < after || got.AuthTime <= oldAuthTime || got.AuthTime > time.Now().Unix() {
		t.Fatalf("auth_time after re-authentication = %d (demand at %d, old sign-in %d)", got.AuthTime, after, oldAuthTime)
	}

	// The next prompt=login asks again: one sign-in answers one demand.
	resp, _ = b.get(stepUpAuthorize(url.Values{"prompt": {"login"}}))
	loginFormRedirect(t, resp, true)
	// And prompt=login is never answered by a marker the caller supplies.
	resp, _ = b.get(stepUpAuthorize(url.Values{"prompt": {"login"}, "reauth_after": {"1"}}))
	loginFormRedirect(t, resp, true)
}

// With no session there is one form, not two: the sign-in the request was
// always going to need also answers its prompt=login or max_age=0.
func TestAuthorizePromptLoginAnonymousSignsInOnce(t *testing.T) {
	for _, extra := range []url.Values{{"prompt": {"login"}}, {"max_age": {"0"}}, {"prompt": {"login"}, "max_age": {"0"}}} {
		t.Run(extra.Encode(), func(t *testing.T) {
			ts, _, cfg, plain := stepUpFixture(t)
			b := newBrowser(t, ts)
			resp, _ := b.get(stepUpAuthorize(extra))
			formURL, resume := loginFormRedirect(t, resp, false)
			if resume.Query().Has("prompt") || !resume.Query().Has("reauth_after") || resume.Query().Has("reauth_not") {
				t.Fatalf("resume = %q", resume.String())
			}
			resp = submitLogin(t, b, formURL, "alice@example.com", plain)
			if resp.Header.Get("Location") != resume.String() {
				t.Fatalf("login = %d %q", resp.StatusCode, resp.Header.Get("Location"))
			}
			resp, _ = b.get(resume.String())
			redeem(t, ts, cfg, callbackCode(t, resp))
		})
	}
}

func TestAuthorizeMaxAgeAgainstTheSessionAuthTime(t *testing.T) {
	ts, st, cfg, plain := stepUpFixture(t)
	b := newBrowser(t, ts)
	authTime := signInAged(t, b, st, cfg, "alice@example.com", 10*time.Minute)

	// Within the bound: a code, and auth_time is the old sign-in.
	for _, maxAge := range []string{"3600", "660", "999999999"} {
		resp, _ := b.get(stepUpAuthorize(url.Values{"max_age": {maxAge}}))
		if got := redeem(t, ts, cfg, callbackCode(t, resp)); got.AuthTime != authTime {
			t.Fatalf("max_age=%s: auth_time = %d, want %d", maxAge, got.AuthTime, authTime)
		}
		// The silent check agrees.
		resp, _ = b.get(stepUpAuthorize(url.Values{"max_age": {maxAge}, "prompt": {"none"}}))
		callbackCode(t, resp)
	}

	// Past the bound: the form, although the session is live. A silent
	// check cannot show one, so it reports login_required.
	for _, maxAge := range []string{"0", "1", "60", "540"} {
		resp, _ := b.get(stepUpAuthorize(url.Values{"max_age": {maxAge}}))
		_, resume := loginFormRedirect(t, resp, true)
		if resume.Query().Get("max_age") != maxAge || !resume.Query().Has("reauth_after") {
			t.Fatalf("max_age=%s: resume = %q", maxAge, resume.String())
		}
		resp, _ = b.get(stepUpAuthorize(url.Values{"max_age": {maxAge}, "prompt": {"none"}}))
		callbackError(t, resp, "login_required")
	}

	// Signing in again answers it, max_age=0 included: the resumed request
	// yields a code rather than asking for a sign-in zero seconds old.
	resp, _ := b.get(stepUpAuthorize(url.Values{"max_age": {"0"}}))
	formURL, resume := loginFormRedirect(t, resp, true)
	demandedAt, _ := strconv.ParseInt(resume.Query().Get("reauth_after"), 10, 64)
	resp = submitLogin(t, b, formURL, "alice@example.com", plain)
	if resp.Header.Get("Location") != resume.String() {
		t.Fatalf("login = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = b.get(resume.String())
	got := redeem(t, ts, cfg, callbackCode(t, resp))
	if got.AuthTime < demandedAt || got.AuthTime <= authTime {
		t.Fatalf("auth_time = %d, want at or after %d", got.AuthTime, demandedAt)
	}
	// A new max_age=0 request is a new demand.
	resp, _ = b.get(stepUpAuthorize(url.Values{"max_age": {"0"}}))
	loginFormRedirect(t, resp, true)
}

// A session that also owes something (here a forced password change) is
// still asked to sign in again first; the silent check says login_required
// for a stale sign-in before it says anything else.
func TestAuthorizeStepUpComesBeforeWhatTheSessionOwes(t *testing.T) {
	ts, st, cfg, plain := newPasswordTestServer(t, true)
	if _, err := st.CreateApplication(t.Context(), testOAuthClientID, "Fleet", testOAuthRedirect, "",
		hashSecret(testOAuthClientSecret), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, ts)
	if resp, _ := b.login("alice@example.com", plain); resp.Header.Get("Location") != "/change-password" || !b.has(cfg.PasswordCookieName) {
		t.Fatalf("must-change login = %q", resp.Header.Get("Location"))
	}
	resp, _ := b.get(stepUpAuthorize(nil))
	if !strings.HasPrefix(resp.Header.Get("Location"), "/change-password?return_to=") {
		t.Fatalf("plain authorize = %q", resp.Header.Get("Location"))
	}
	resp, _ = b.get(stepUpAuthorize(url.Values{"prompt": {"login"}}))
	loginFormRedirect(t, resp, true)
	resp, _ = b.get(stepUpAuthorize(url.Values{"max_age": {"0"}, "prompt": {"none"}}))
	callbackError(t, resp, "login_required")
	// Within max_age the forced change is what is outstanding. No new
	// sign-in is demanded, so the request comes back as it was sent, and
	// finishing the change (which keeps the session and its auth_time)
	// yields the code.
	original := stepUpAuthorize(url.Values{"max_age": {"600"}})
	resp, _ = b.get(original)
	if want := "/change-password?return_to=" + url.QueryEscape(original); resp.Header.Get("Location") != want {
		t.Fatalf("max_age within bound, change owed = %q, want %q", resp.Header.Get("Location"), want)
	}
	grantAccess(t, st, "alice@example.com", testOAuthClientID)
	const replacement = "a brand new passphrase for alice"
	resp, _ = b.post("/change-password", url.Values{
		"current_password": {plain}, "new_password": {replacement}, "confirm_password": {replacement}, "return_to": {original},
	})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != original {
		t.Fatalf("change password = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = b.get(original)
	redeem(t, ts, cfg, callbackCode(t, resp))
}

// An enrolled account re-authenticates with both factors: the forced
// sign-in goes through the same login transaction as any other.
func TestAuthorizePromptLoginWithSecondFactor(t *testing.T) {
	ts, st, cfg, plain := stepUpFixture(t)
	secret, recovery := enrollViaStore(t, ts, st, cfg.MFAKeyring, "alice@example.com")
	b := newBrowser(t, ts)
	// A live two-factor session. A recovery code proves the factor here so
	// the authenticator's current code is still unused for the step-up.
	if resp, _ := b.login("alice@example.com", plain); resp.Header.Get("Location") != "/login/verify" {
		t.Fatalf("enrolled login = %q", resp.Header.Get("Location"))
	}
	if resp, _ := b.post("/login/verify", url.Values{"mode": {"recovery"}, "recovery_code": {recovery[0]}}); !b.has(cfg.PasswordCookieName) {
		t.Fatalf("recovery-code login = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	first := b.cookies[cfg.PasswordCookieName].Value
	resp, _ := b.get(stepUpAuthorize(nil))
	callbackCode(t, resp)

	// Demanded in the same second the session signed in: that session must
	// still not be what answers it.
	resp, _ = b.get(stepUpAuthorize(url.Values{"prompt": {"login"}}))
	formURL, resume := loginFormRedirect(t, resp, true)
	r, _ := b.get(resume.String())
	loginFormRedirect(t, r, true)
	resp = submitLogin(t, b, formURL, "alice@example.com", plain)
	if resp.Header.Get("Location") != "/login/verify" {
		t.Fatalf("enrolled forced login = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Half-way through (password given, code not yet), the session that was
	// already there still gets nothing from the resumed request.
	if b.cookies[cfg.PasswordCookieName].Value != first {
		t.Fatal("the password alone replaced a two-factor session")
	}
	r, _ = b.get(resume.String())
	loginFormRedirect(t, r, true)
	resp, _ = b.post("/login/verify", url.Values{"code": {codeFor(t, secret, time.Now())}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != resume.String() {
		t.Fatalf("second factor = %d %q, want the resumed request", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = b.get(resume.String())
	got := redeem(t, ts, cfg, callbackCode(t, resp))
	demandedAt, _ := strconv.ParseInt(resume.Query().Get("reauth_after"), 10, 64)
	if got.AuthTime < demandedAt || strings.Join(got.AMR, " ") != "pwd otp" {
		t.Fatalf("after two-factor re-authentication: auth_time=%d (demand %d) amr=%v", got.AuthTime, demandedAt, got.AMR)
	}
}

// The forced form keeps the previous session until the new sign-in is
// complete, and the person signing in need not be the one who was signed in.
// When their account owes a password change as well as a second factor, the
// change happens under the login transaction, with no session of its own
// yet. The change page must then serve that pending login, not the session
// still in the browser, which would send it to /account and drop the
// authorization request.
func TestForcedLoginAsAnotherAccountThatMustChangeItsPassword(t *testing.T) {
	ts, st, cfg, plain := stepUpFixture(t)
	ctx := context.Background()
	if _, err := st.CreatePasswordAccount(ctx, "bob@example.com", mustHash(t, plain), true, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	grantAccess(t, st, "bob@example.com", testOAuthClientID)
	secret, _ := enrollViaStore(t, ts, st, cfg.MFAKeyring, "bob@example.com")

	b := newBrowser(t, ts)
	signInAged(t, b, st, cfg, "alice@example.com", 10*time.Minute)
	aliceCookie := b.cookies[cfg.PasswordCookieName].Value
	// Alice's session has nothing to do on the change page.
	if resp, _ := b.get("/change-password"); resp.Header.Get("Location") != "/account" {
		t.Fatalf("alice at /change-password = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp, _ := b.get(stepUpAuthorize(url.Values{"prompt": {"login"}}))
	formURL, resume := loginFormRedirect(t, resp, true)
	resp = submitLogin(t, b, formURL, "bob@example.com", plain)
	if resp.Header.Get("Location") != "/login/verify" {
		t.Fatalf("bob's password = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = b.post("/login/verify", url.Values{"code": {codeFor(t, secret, time.Now())}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/change-password" {
		t.Fatalf("bob's code = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Alice's session is still the browser's; bob has none yet.
	if b.cookies[cfg.PasswordCookieName].Value != aliceCookie || !b.has("auth_login") {
		t.Fatal("expected alice's session and bob's pending login side by side")
	}

	// The page is bob's forced change, and it remembers where he was going.
	resp, page := b.get("/change-password")
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `name="new_password"`) || hiddenInput(page, "return_to") != resume.String() {
		t.Fatalf("change page with a pending login and another session: %d %q\n%s", resp.StatusCode, resp.Header.Get("Location"), page)
	}
	// It checks bob's password, not alice's (they differ once bob changes
	// his; here a wrong one is refused on the page rather than bounced).
	if resp, page := b.post("/change-password", url.Values{"current_password": {"wrong"}, "new_password": {"x"}, "confirm_password": {"x"}}); resp.StatusCode != http.StatusOK || !strings.Contains(page, "Current password is incorrect") {
		t.Fatalf("wrong current password: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	const replacement = "a brand new passphrase for bob"
	resp, _ = b.post("/change-password", url.Values{"current_password": {plain}, "new_password": {replacement}, "confirm_password": {replacement}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != resume.String() {
		t.Fatalf("bob's change = %d %q, want the resumed request", resp.StatusCode, resp.Header.Get("Location"))
	}
	if b.cookies[cfg.PasswordCookieName].Value == aliceCookie || b.has("auth_login") {
		t.Fatal("completing bob's login did not replace alice's session")
	}

	// The request finishes as bob, and alice's account is untouched.
	resp, _ = b.get(resume.String())
	got := redeem(t, ts, cfg, callbackCode(t, resp))
	if !strings.EqualFold(got.Email, "bob@example.com") || strings.Join(got.AMR, " ") != "pwd otp" {
		t.Fatalf("identity after the forced login = %+v", got)
	}
	bob, _ := st.PasswordAccountByEmail(ctx, "bob@example.com")
	alice, _ := st.PasswordAccountByEmail(ctx, "alice@example.com")
	if bob.MustChangePassword || alice.MustChangePassword {
		t.Fatalf("must-change flags: bob=%v alice=%v", bob.MustChangePassword, alice.MustChangePassword)
	}
	other := newBrowser(t, ts)
	if resp, _ := other.login("alice@example.com", plain); resp.Header.Get("Location") != "/account" {
		t.Fatalf("alice's password was changed: %q", resp.Header.Get("Location"))
	}
}

func TestAuthorizeRejectsUnsupportedPromptAndInvalidMaxAge(t *testing.T) {
	ts, st, cfg, _ := stepUpFixture(t)
	signedIn := newBrowser(t, ts)
	signInAged(t, signedIn, st, cfg, "alice@example.com", time.Minute)
	anonymous := newBrowser(t, ts)

	cases := map[string]url.Values{
		"prompt=consent":           {"prompt": {"consent"}},
		"prompt=select_account":    {"prompt": {"select_account"}},
		"prompt=create":            {"prompt": {"create"}},
		"prompt list":              {"prompt": {"login consent"}},
		"prompt none with login":   {"prompt": {"none login"}},
		"prompt case":              {"prompt": {"LOGIN"}},
		"prompt padded":            {"prompt": {" login"}},
		"prompt twice":             {"prompt": {"login", "none"}},
		"prompt twice, same":       {"prompt": {"login", "login"}},
		"max_age negative":         {"max_age": {"-1"}},
		"max_age word":             {"max_age": {"soon"}},
		"max_age empty":            {"max_age": {""}},
		"max_age decimal":          {"max_age": {"1.5"}},
		"max_age signed":           {"max_age": {"+5"}},
		"max_age padded":           {"max_age": {" 5"}},
		"max_age hex":              {"max_age": {"0x10"}},
		"max_age exponent":         {"max_age": {"1e3"}},
		"max_age too long":         {"max_age": {"1000000000"}},
		"max_age overflow":         {"max_age": {"99999999999999999999"}},
		"max_age twice":            {"max_age": {"0", "3600"}},
		"max_age bad, prompt none": {"max_age": {"x"}, "prompt": {"none"}},
		"reauth_after zero":        {"reauth_after": {"0"}},
		"reauth_after word":        {"reauth_after": {"now"}},
		"reauth_after negative":    {"reauth_after": {"-5"}},
		"reauth_after twice":       {"reauth_after": {"1", "2"}},
		"reauth_not empty":         {"reauth_not": {""}},
		"reauth_not short":         {"reauth_not": {"abc"}},
		"reauth_not long":          {"reauth_not": {strings.Repeat("a", 23)}},
		"reauth_not charset":       {"reauth_not": {strings.Repeat("a", 21) + "+"}},
		"reauth_not twice":         {"reauth_not": {strings.Repeat("a", 22), strings.Repeat("b", 22)}},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			for _, b := range []*browser{signedIn, anonymous} {
				resp, _ := b.get(stepUpAuthorize(extra))
				callbackError(t, resp, "invalid_request")
			}
		})
	}

	// The error only goes to a redirect URI that was checked first: the same
	// bad prompt on a request for someone else's callback is a plain 400.
	bad, _ := url.Parse(stepUpAuthorize(url.Values{"prompt": {"consent"}}))
	q := bad.Query()
	q.Set("redirect_uri", "https://evil.example/callback")
	resp, _ := signedIn.get("/authorize?" + q.Encode())
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
		t.Fatalf("bad prompt, unregistered redirect = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// auth_time is when the person signed in. Requests that touch the session
// (move last-seen and the idle expiry) never move it.
func TestAuthTimeClaimIsStableAcrossTouches(t *testing.T) {
	ts, st, cfg, _ := stepUpFixture(t)
	b := newBrowser(t, ts)
	// Ten minutes old and never touched since: every request below is past
	// the one-minute touch interval at least once.
	authTime := signInAged(t, b, st, cfg, "alice@example.com", 10*time.Minute)
	tokenHash := hashSecret(b.cookies[cfg.PasswordCookieName].Value)

	for i := 0; i < 3; i++ {
		if resp, _ := b.get("/me"); resp.StatusCode != http.StatusOK {
			t.Fatalf("/me = %d", resp.StatusCode)
		}
		resp, _ := b.get(stepUpAuthorize(nil))
		if got := redeem(t, ts, cfg, callbackCode(t, resp)); got.AuthTime != authTime {
			t.Fatalf("round %d: auth_time = %d, want %d", i, got.AuthTime, authTime)
		}
	}
	_, sess, err := st.ValidateAuthSession(context.Background(), tokenHash, time.Now().Unix(), time.Hour, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if sess.LastSeenAt.Unix() <= authTime {
		t.Fatalf("the session was never touched (last seen %d), so this test proved nothing", sess.LastSeenAt.Unix())
	}
	if sess.AuthTime.Unix() != authTime {
		t.Fatalf("stored auth_time = %d after touches, want %d", sess.AuthTime.Unix(), authTime)
	}
	// Still measured from the sign-in, not from the touch a moment ago.
	resp, _ := b.get(stepUpAuthorize(url.Values{"max_age": {"300"}}))
	loginFormRedirect(t, resp, true)
}

func TestDiscoveryAdvertisesAuthTimeAndPromptLogin(t *testing.T) {
	ts, _, _, _ := newPasswordTestServer(t, false)
	resp, err := http.Get(ts.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var discovery struct {
		Claims  []string `json:"claims_supported"`
		Prompts []string `json:"prompt_values_supported"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&discovery); err != nil {
		t.Fatal(err)
	}
	has := func(list []string, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}
	// Every claim the token endpoint signs, auth_time among them.
	for _, claim := range []string{"iss", "sub", "aud", "exp", "iat", "nonce", "auth_time", "amr", "acr", "email"} {
		if !has(discovery.Claims, claim) {
			t.Errorf("claims_supported lacks %q: %v", claim, discovery.Claims)
		}
	}
	if len(discovery.Prompts) != 2 || !has(discovery.Prompts, "none") || !has(discovery.Prompts, "login") {
		t.Errorf("prompt_values_supported = %v, want none and login only", discovery.Prompts)
	}
}

func TestAuthorizeFreshnessRules(t *testing.T) {
	const now = int64(1_800_000_000)
	old, other := store.SessionMark("old-session"), store.SessionMark("new-session")
	cases := []struct {
		name     string
		f        authorizeFreshness
		authTime int64
		mark     string
		want     bool
	}{
		{"nothing asked", authorizeFreshness{maxAge: -1}, now - 86400, old, false},
		{"prompt=login, signed in this second", authorizeFreshness{promptLogin: true, maxAge: -1}, now, old, true},
		{"prompt=login beats satisfied markers", authorizeFreshness{promptLogin: true, maxAge: -1, after: now - 10, notSession: old}, now, other, true},
		{"max_age exactly reached", authorizeFreshness{maxAge: 300}, now - 300, old, false},
		{"max_age one second past", authorizeFreshness{maxAge: 300}, now - 301, old, true},
		{"max_age=0, signed in this second", authorizeFreshness{maxAge: 0}, now, old, true},
		{"marker met", authorizeFreshness{maxAge: -1, after: now - 5}, now - 5, old, false},
		{"marker not met", authorizeFreshness{maxAge: -1, after: now - 5}, now - 6, old, true},
		{"marker met answers max_age=0", authorizeFreshness{maxAge: 0, after: now - 5}, now - 2, old, false},
		{"marker not met although max_age would pass", authorizeFreshness{maxAge: 3600, after: now - 5}, now - 60, old, true},
		// The same second for the demand, the session it was demanded of and
		// the one that replaces it: only the mark tells the two apart.
		{"same second, the session the form was demanded of", authorizeFreshness{maxAge: -1, after: now, notSession: old}, now, old, true},
		{"same second, its replacement", authorizeFreshness{maxAge: -1, after: now, notSession: old}, now, other, false},
		{"same second, its replacement, max_age=0", authorizeFreshness{maxAge: 0, after: now, notSession: old}, now, other, false},
		{"same second, the demanded session, max_age=0", authorizeFreshness{maxAge: 0, after: now, notSession: old}, now, old, true},
		{"another session, but older than the demand", authorizeFreshness{maxAge: -1, after: now, notSession: old}, now - 1, other, true},
		{"the mark alone, without a time, decides nothing", authorizeFreshness{maxAge: -1, notSession: old}, now - 86400, old, false},
	}
	for _, c := range cases {
		if got := c.f.demandsLogin(c.authTime, now, c.mark); got != c.want {
			t.Errorf("%s: demandsLogin = %v, want %v", c.name, got, c.want)
		}
	}
	if old == other || !validSessionMark(old) || store.SessionMark("old-session") != old {
		t.Fatalf("session marks: %q %q", old, other)
	}
}

// Sign-in times are whole seconds. A password manager can sign in again in
// the second the first session was made in, so the session, the demand and
// the replacement all carry the same time. The replacement must get its
// code without a second form, and the session it replaced must not.
func TestStepUpWithinTheSameSecondAsTheOriginalSignIn(t *testing.T) {
	for _, extra := range []url.Values{{"prompt": {"login"}}, {"max_age": {"0"}}} {
		t.Run(extra.Encode(), func(t *testing.T) {
			ts, st, cfg, plain := stepUpFixture(t)
			// The whole exchange takes a few milliseconds. It starts just
			// after a second begins, and a run that still crossed into the
			// next one (a stalled machine) proves nothing and is repeated;
			// the assertions are only made on a run that did not.
			for attempt := 1; ; attempt++ {
				time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second + 20*time.Millisecond)))
				b := newBrowser(t, ts)
				original := signInAged(t, b, st, cfg, "alice@example.com", 0)
				oldCookie := b.cookies[cfg.PasswordCookieName].Value

				resp, _ := b.get(stepUpAuthorize(extra))
				formURL, resume := loginFormRedirect(t, resp, true)
				demandedAt, _ := strconv.ParseInt(resume.Query().Get("reauth_after"), 10, 64)
				// The session the form was demanded of is refused whatever
				// the clock says.
				again, _ := b.get(resume.String())
				loginFormRedirect(t, again, true)

				resp = submitLogin(t, b, formURL, "alice@example.com", plain)
				if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != resume.String() {
					t.Fatalf("forced login = %d %q", resp.StatusCode, resp.Header.Get("Location"))
				}
				replacement := b.cookies[cfg.PasswordCookieName].Value
				if replacement == oldCookie {
					t.Fatal("forced login kept the old session")
				}
				_, sess, err := st.ValidateAuthSession(context.Background(), hashSecret(replacement), time.Now().Unix(), time.Hour, time.Minute)
				if err != nil {
					t.Fatal(err)
				}
				if sess.AuthTime.Unix() != original || demandedAt != original {
					if attempt == 5 {
						t.Fatalf("could not fit the exchange into one second in %d attempts", attempt)
					}
					continue
				}

				// One second for all three, and the replacement is accepted.
				resp, _ = b.get(resume.String())
				got := redeem(t, ts, cfg, callbackCode(t, resp))
				if got.AuthTime != original {
					t.Fatalf("auth_time = %d, want %d", got.AuthTime, original)
				}
				// The old cookie, still a live session, is still refused.
				stale := newBrowser(t, ts)
				stale.cookies[cfg.PasswordCookieName] = &http.Cookie{Name: cfg.PasswordCookieName, Value: oldCookie}
				if me, _ := stale.get("/me"); me.StatusCode != http.StatusOK {
					t.Fatalf("the replaced session should still be live for this check: /me = %d", me.StatusCode)
				}
				refused, _ := stale.get(resume.String())
				loginFormRedirect(t, refused, true)
				return
			}
		})
	}
}
