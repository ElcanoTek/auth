// Package httpapi wires the auth-server's HTTP surface.
//
// Routes:
//
//	GET  /           — login form (HTML)
//	POST /login      — password-mode login
//	GET|POST /change-password — password-mode forced replacement, or an administrator changing their own
//	GET  /account    — password-mode signed-in page with the logout form
//	GET  /authorize  — password-mode application authorization request
//	POST /token      — confidential-client authorization-code exchange
//	GET  /.well-known/openid-configuration — application handoff discovery
//	GET  /jwks.json  — current and overlapping identity signing keys
//	POST /magic      — issue + email a magic link and its sign-in code
//	GET  /sent       — "check your inbox" page with the code form
//	POST /magic/code — redeem the code in the browser that asked for it
//	GET  /callback   — verify magic token, set session cookie, redirect
//	POST /logout     — clear cookie, render goodbye
//	GET  /verify     — Caddy forward_auth target. 200 + X-User-Email
//	                    and X-User-Tenant on success, 401 otherwise.
//	GET  /me         — JSON view of current session. Convenience for
//	                    downstream services that don't want to parse the
//	                    token themselves.
//	GET  /healthz    — for orchestration probes.
//	GET  /assets/<hash>/… — embedded page CSS/JS and vendored Flag files (assets.go)
//	GET  /brand/logo?v=<hash>, /brand/theme-<hash>.css — client bundle mark and palette
//
// The HTTP server itself is plain net/http. No middleware library, no
// router — chi/mux/gorilla are wonderful but overkill for this small surface.
package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/elcanotek/auth/internal/config"
	"github.com/elcanotek/auth/internal/email"
	passwordauth "github.com/elcanotek/auth/internal/password"
	"github.com/elcanotek/auth/internal/store"
	"github.com/elcanotek/auth/internal/token"
)

type Server struct {
	cfg               *config.Config
	store             *store.Store
	sender            email.Sender
	tmpl              map[string]*template.Template
	dummyPasswordHash string
	passwordSlots     chan struct{} // bounds concurrent Argon2 computations
	attemptGate       chan struct{} // 1-slot gate around limit-check + attempt-reserve
	rateKeyMAC        []byte        // per-deployment HMAC key for rate-limit and audit hashes
	magicCodeKey      []byte        // per-deployment HMAC key for stored magic-link sign-in codes
	started           time.Time     // Last-Modified for assets snapshotted at startup (the brand logo)

	// sends tracks in-flight magic-link email goroutines so graceful
	// shutdown can drain them instead of dropping mid-flight emails.
	sends sync.WaitGroup
}

func New(cfg *config.Config, st *store.Store, sender email.Sender) *Server {
	s := &Server{
		cfg: cfg, store: st, sender: sender, tmpl: compiledTemplates(), started: time.Now(),
		passwordSlots: make(chan struct{}, 2),
		attemptGate:   make(chan struct{}, 1),
	}
	if cfg.LoginMode == "password" {
		s.dummyPasswordHash = passwordauth.DummyHash()
	}
	// Rate-limit and audit rows store hashes of emails and client IPs. A
	// plain SHA-256 of an IPv4 address falls to a 4-billion-entry dictionary
	// after a database leak, so key the hash with a secret derived from the
	// deployment's Ed25519 private key (itself derived from the
	// AUTH_SIGNING_KEY seed). HKDF with a fixed label keeps this key
	// independent of the signing use of the same material.
	mac, err := hkdf.Key(sha256.New, []byte(cfg.SigningKey), nil, "elcano-auth/rate-key/v1", 32)
	if err != nil {
		panic(fmt.Sprintf("derive rate-key MAC: %v", err))
	}
	s.rateKeyMAC = mac
	// Magic-link sign-in codes are stored as an HMAC under their own key
	// (see magic_code.go): a 10^6 code space hashed without a secret is a
	// lookup table away from plaintext.
	codeKey, err := hkdf.Key(sha256.New, []byte(cfg.SigningKey), nil, "elcano-auth/magic-code/v1", 32)
	if err != nil {
		panic(fmt.Sprintf("derive magic-code MAC: %v", err))
	}
	s.magicCodeKey = codeKey
	return s
}

// WaitSends blocks until every in-flight magic-link email send has finished,
// or ctx is done — whichever comes first. /magic dispatches email in a
// detached goroutine so a slow provider can't stall the response; this lets
// graceful shutdown wait for those sends to land instead of dropping them.
// It's bounded by ctx so a stuck send (despite the per-send deadline) can't
// hang shutdown forever. Call it only after the HTTP server has stopped
// accepting requests, so no new send can begin while we wait.
func (s *Server) WaitSends(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		s.sends.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// Handler wires the routes and returns an http.Handler. Mounted by
// cmd/auth-server/main.go on cfg.Addr.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleRoot)
	mux.HandleFunc("/magic", s.handleMagic)
	mux.HandleFunc("/magic/code", s.handleMagicCode)
	mux.HandleFunc("/login", s.handlePasswordLogin)
	mux.HandleFunc("/change-password", s.handleChangePassword)
	mux.HandleFunc("/set-password", s.handleSetPassword)
	mux.HandleFunc("/login/verify", s.handleLoginVerify)
	mux.HandleFunc("/login/enroll", s.handleLoginEnroll)
	mux.HandleFunc("/login/cancel", s.handleLoginCancel)
	mux.HandleFunc("/help/authenticator", s.handleAuthenticatorHelp)
	mux.HandleFunc("/account", s.handleAccount)
	mux.HandleFunc("/account/security", s.handleAccountSecurity)
	mux.HandleFunc("/account/security/verify", s.handleAccountSecurityVerify)
	mux.HandleFunc("/admin", s.handleAdmin)
	mux.HandleFunc("/authorize", s.handleAuthorize)
	mux.HandleFunc("/token", s.handleToken)
	mux.HandleFunc("/.well-known/openid-configuration", s.handleDiscovery)
	mux.HandleFunc("/jwks.json", s.handleJWKS)
	mux.HandleFunc("/sent", s.handleSent)
	mux.HandleFunc("/callback", s.handleCallback)
	mux.HandleFunc("/logout", s.handleLogout)
	mux.HandleFunc("/verify", s.handleVerify)
	mux.HandleFunc("/me", s.handleMe)
	mux.HandleFunc("/healthz", s.handleHealth)
	// Page CSS/JS and the vendored Flag fonts, tokens and theme controller,
	// embedded and content-addressed (assets.go).
	mux.HandleFunc("/assets/{version}/{path...}", handleAsset)
	mux.HandleFunc("/brand/logo", s.handleBrandLogo)
	if b := s.cfg.Brand; b != nil && b.CSS != "" {
		mux.HandleFunc(brandCSSPath(b.CSS), brandCSSHandler(b.CSS))
	}
	return logRequests(securityHeaders(s.withLanguage(mux)))
}

// ── login UI ─────────────────────────────────────────────────────────

func (s *Server) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	if s.passwordMode() {
		s.handlePasswordRoot(w, r)
		return
	}

	// If they're already signed in, skip the form. Bounce to ?return_to=
	// or AUTH_DEFAULT_RETURN_TO. The "already logged in" case is common
	// when an operator clicks the auth URL directly from an application's
	// tab; sending them back to where they came from is sleeker
	// than re-asking for an email.
	if sess := s.currentSession(r); sess != nil {
		dest := s.resolveReturnTo(r.URL.Query().Get("return_to"))
		if dest == "" {
			dest = s.defaultDest()
		}
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}

	// A browser still holding a magic transaction cookie may have a code in
	// its inbox: iOS can terminate a Home Screen web app while the person
	// reads Mail, and the relaunch opens the app's start page, which sends
	// it here rather than back to /sent. Offer the code form on presence
	// alone (see hasMagicTx), with only a validated return_to in it.
	if err := s.render(w, "login.html", map[string]any{
		"Brand":        s.cfg.BrandName,
		"ReturnTo":     r.URL.Query().Get("return_to"),
		"Error":        errorMessage(r.URL.Query().Get("err"), requestLanguage(r)),
		"HasCode":      s.hasMagicTx(r),
		"CodeReturnTo": s.resolveReturnTo(r.URL.Query().Get("return_to")),
	}); err != nil {
		log.Printf("render login: %v", err)
	}
}

func (s *Server) handlePasswordRoot(w http.ResponseWriter, r *http.Request) {
	// reauth=1 is how /authorize asks for the form although the browser is
	// signed in (prompt=login, max_age). It only ever shows the form: the
	// live session is left alone until a new sign-in replaces it, so a link
	// from elsewhere cannot use it to sign anyone out.
	reauth := r.URL.Query().Get("reauth") == "1"
	if identity := s.currentPasswordSession(r); identity != nil && !reauth {
		dest := s.resolveReturnTo(r.URL.Query().Get("return_to"))
		switch store.Assess(identity.Account, identity.Session, s.mfaPolicy(r).Mode) {
		case store.AssuranceMustChangePassword:
			location := "/change-password"
			if dest != "" {
				location += "?return_to=" + url.QueryEscape(dest)
			}
			http.Redirect(w, r, location, http.StatusSeeOther)
			return
		case store.AssuranceEnrollmentRequired:
			location := "/account/security"
			if dest != "" {
				location += "?return_to=" + url.QueryEscape(dest)
			}
			http.Redirect(w, r, location, http.StatusSeeOther)
			return
		case store.AssuranceFactorUnverified:
			// A session that never proved a factor the account now has is
			// not a sign-in; show the form.
			s.clearPasswordCookies(w)
		default:
			if dest == "" {
				dest = s.defaultDest()
			}
			http.Redirect(w, r, dest, http.StatusSeeOther)
			return
		}
	}
	csrf, err := s.ensureCSRFCookie(w, r)
	if err != nil {
		http.Error(w, translate(requestLanguage(r), "something went wrong"), http.StatusInternalServerError)
		return
	}
	notice := r.URL.Query().Get("notice")
	if reauth && notice == "" {
		notice = "reauth"
	}
	if err := s.render(w, "login.html", map[string]any{
		"Brand":        s.cfg.BrandName,
		"PasswordMode": true,
		"ReturnTo":     r.URL.Query().Get("return_to"),
		"Error":        errorMessage(r.URL.Query().Get("err"), requestLanguage(r)),
		"Notice":       s.noticeMessage(notice, requestLanguage(r)),
		"NoticeClass":  noticeClass(notice),
		"NoticeTitle":  noticeTitle(notice),
		"Reauth":       reauth,
		"CSRF":         csrf,
	}); err != nil {
		log.Printf("render password login: %v", err)
	}
}

func (s *Server) handleSent(w http.ResponseWriter, r *http.Request) {
	if s.passwordMode() {
		http.NotFound(w, r)
		return
	}
	// return_to is re-validated here, never reflected as given: it feeds
	// the code form's failure path and the "try again" link, which must
	// take the person back to the app that started the sign-in.
	returnTo := s.resolveReturnTo(r.URL.Query().Get("return_to"))
	if err := s.render(w, "sent.html", map[string]any{
		"Brand":      s.cfg.BrandName,
		"Email":      r.URL.Query().Get("email"),
		"Error":      errorMessage(r.URL.Query().Get("err"), requestLanguage(r)),
		"TTLMinutes": int(s.cfg.MagicTTL.Minutes()),
		"ReturnTo":   returnTo,
		"RetryHref":  loginLocation("", returnTo),
	}); err != nil {
		log.Printf("render sent: %v", err)
	}
}

// ── /magic — issue + email ───────────────────────────────────────────

// Rolling windows for the POST /magic abuse limits. The per-window caps
// live in config (cfg.MagicRatePerIP / cfg.MagicRatePerEmail /
// cfg.MagicGlobalLimit; 0 disables a limit); these fix the window each cap
// is measured over.
const (
	magicRateWindow   = 15 * time.Minute // per-client and per-email window
	magicGlobalWindow = 60 * time.Minute // stack-wide issuance window
)

func (s *Server) handleMagic(w http.ResponseWriter, r *http.Request) {
	if s.passwordMode() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, translate(requestLanguage(r), "method not allowed"), http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, translate(requestLanguage(r), "bad form"), http.StatusBadRequest)
		return
	}
	// One canonical address for everything below: the allowlist, the rate
	// limits, the signed link and the recipient handed to the mail driver.
	// Anything a mail parser could read as a different mailbox (display
	// names, angle brackets, a second '@' or recipient) is refused here, so
	// the domain that was checked is the domain that receives the link.
	canonical, addrErr := email.CanonicalAddress(r.FormValue("email"))
	if addrErr != nil {
		s.bounceWithErr(w, r, errInvalidEmail)
		return
	}
	email := canonical
	now := time.Now()
	// Per-client limit, first: before the allowlist lookup and before any
	// per-address or stack-wide count, so one client cycling through
	// addresses cannot spend the stack-wide budget everyone else shares.
	// Every request counts, including ones for a disallowed domain. A hit
	// looks exactly like a send.
	if s.cfg.MagicRatePerIP > 0 {
		limited, err := s.reserveMagicClientAttempt(r.Context(), s.rateKey("magic-ip", clientSource(r)), now)
		if err != nil {
			logUnlessCancelled("rate count (per-client)", err)
			s.bounceWithErr(w, r, errInternal)
			return
		}
		if limited {
			log.Printf("magic rate limit hit (per-client)")
			s.fakeSentResponse(w, r, email)
			return
		}
	}
	// DB is the source of truth at runtime — env AUTH_ALLOWED_DOMAINS
	// is seeded into the DB at startup, and `auth domain add` updates
	// the DB. We don't AND against cfg.AllowedDomains here because that
	// would make runtime additions ineffective until the operator also
	// restarted with the new env value. The startup seed gives the
	// same UX with one source of truth.
	//
	// Don't leak whether the domain is allowed — that would turn the
	// allowlist into an enumeration oracle. Same "we sent a link"
	// response regardless.
	if ok, err := s.store.DomainAllowed(r.Context(), email); err != nil {
		log.Printf("domain check: %v", err)
		s.bounceWithErr(w, r, errInternal)
		return
	} else if !ok {
		s.fakeSentResponse(w, r, email)
		return
	}

	// Abuse limits on this email-sending endpoint. We count links already
	// issued (a) to this address in the last magicRateWindow and (b)
	// stack-wide in the last magicGlobalWindow. On a hit we return the same
	// "check your inbox" page as a disallowed domain — never revealing the
	// limit or whether the address exists — and log a domain-only warning so
	// an operator can see an attack in progress. A cap of 0 disables it.
	//
	// One deliberate limit of this approach: the count and the issuance
	// aren't a single transaction, so a concurrent burst can overshoot a cap
	// by roughly the in-flight request count — acceptable for a spam throttle
	// (the single-use + collapse-to-newest guarantees stay transactional).
	// The per-client limit above is reserved under attemptGate and does not
	// overshoot.
	if s.cfg.MagicRatePerEmail > 0 {
		n, err := s.store.CountRecentByEmail(r.Context(), email, now.Add(-magicRateWindow).Unix())
		if err != nil {
			log.Printf("rate count (per-email): %v", err)
			s.bounceWithErr(w, r, errInternal)
			return
		}
		if n >= s.cfg.MagicRatePerEmail {
			log.Printf("magic rate limit hit (per-email): tenant=%s", emailTenant(email))
			s.fakeSentResponse(w, r, email)
			return
		}
	}
	if s.cfg.MagicGlobalLimit > 0 {
		n, err := s.store.CountRecentTotal(r.Context(), now.Add(-magicGlobalWindow).Unix())
		if err != nil {
			log.Printf("rate count (global): %v", err)
			s.bounceWithErr(w, r, errInternal)
			return
		}
		if n >= s.cfg.MagicGlobalLimit {
			log.Printf("magic rate limit hit (global)")
			s.fakeSentResponse(w, r, email)
			return
		}
	}

	returnTo := s.resolveReturnTo(r.FormValue("return_to"))

	nonce, err := token.NewNonce()
	if err != nil {
		log.Printf("nonce: %v", err)
		s.bounceWithErr(w, r, errInternal)
		return
	}
	exp := now.Add(s.cfg.MagicTTL)
	// The sign-in code and the transaction cookie that binds it to this
	// browser (magic_code.go). Neither is ever logged.
	code, err := newMagicCode()
	if err != nil {
		log.Printf("magic code: %v", err)
		s.bounceWithErr(w, r, errInternal)
		return
	}
	txRaw, err := randomSecret(32)
	if err != nil {
		log.Printf("magic tx: %v", err)
		s.bounceWithErr(w, r, errInternal)
		return
	}
	if err := s.store.IssueMagicWithCode(r.Context(), nonce, email, now.Unix(), exp.Unix(), store.MagicCode{
		TxHash: hashSecret(txRaw), CodeMAC: s.magicCodeMAC(nonce, code), Email: email, ReturnTo: returnTo,
	}); err != nil {
		log.Printf("issue magic: %v", err)
		s.bounceWithErr(w, r, errInternal)
		return
	}

	tok, err := token.Sign(s.cfg.SigningKey, token.Magic{
		Type:     token.TypeMagic,
		Email:    email,
		Nonce:    nonce,
		ReturnTo: returnTo,
		IAT:      now.Unix(),
		Exp:      exp.Unix(),
	})
	if err != nil {
		log.Printf("sign magic: %v", err)
		s.bounceWithErr(w, r, errInternal)
		return
	}

	link := s.absoluteURL(r, "/callback") + "?token=" + tok
	subject := translate(requestLanguage(r), "Your {0} sign-in link", s.cfg.BrandName)
	text := renderTextEmail(s.cfg.BrandName, link, code, s.cfg.MagicTTL, requestLanguage(r))
	html := renderHTMLEmail(s.cfg.BrandName, link, code, s.cfg.MagicTTL, requestLanguage(r))

	// Send happens asynchronously so a slow provider can't slow the
	// user's "check your inbox" page. We log the error if it fails —
	// the user will just see their inbox stay empty, which matches
	// real email behavior anyway. Tracked in s.sends so graceful shutdown
	// can drain it (WaitSends). NOTE: this goroutine may outlive shutdown
	// (drained best-effort), so it must NOT touch s.store — the DB may
	// already be closed by then. It only calls s.sender.Send.
	s.sends.Add(1)
	go func(to, subj, t, h string) {
		defer s.sends.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := s.sender.Send(ctx, to, subj, t, h); err != nil {
			// Log the tenant (domain) only — the full recipient address is
			// PII we don't want persisted in the journal.
			log.Printf("send magic email failed (tenant=%s): %s", emailTenant(to), redactedError(err))
		}
	}(email, subject, text, html)

	s.setMagicTxCookie(w, txRaw)
	http.Redirect(w, r, sentLocation(email, "", returnTo), http.StatusSeeOther)
}

// reserveMagicClientAttempt counts the client's /magic requests in the
// last magicRateWindow and, when it is under cfg.MagicRatePerIP, records this
// one, all under attemptGate so a parallel burst cannot overshoot. The rows
// share login_attempts (keyed by an HMAC of the client address, never the
// address itself) and its 24-hour sweep.
func (s *Server) reserveMagicClientAttempt(ctx context.Context, key string, now time.Time) (bool, error) {
	if err := acquire(ctx, s.attemptGate); err != nil {
		return false, err
	}
	defer release(s.attemptGate)
	n, err := s.store.CountFailedLoginAttempts(ctx, key, now.Add(-magicRateWindow).Unix())
	if err != nil {
		return false, err
	}
	if n >= s.cfg.MagicRatePerIP {
		return true, nil
	}
	_, err = s.store.ReserveLoginAttempts(ctx, now.Unix(), key)
	return false, err
}

// fakeSentResponse exits the magic flow with a "check your inbox" page
// even though we sent nothing. Used when the email's domain isn't on
// the allowlist or a send cap is hit; reveals nothing to a curious
// enumerator. It sets a transaction cookie of the same shape as a real one
// (random, never stored), so the response headers match a genuine send and
// a code typed against it fails exactly like a wrong one.
func (s *Server) fakeSentResponse(w http.ResponseWriter, r *http.Request, email string) {
	if decoy, err := randomSecret(32); err == nil {
		s.setMagicTxCookie(w, decoy)
	}
	// Same validated return_to as the real path, so the Location matches.
	http.Redirect(w, r, sentLocation(email, "", s.resolveReturnTo(r.FormValue("return_to"))), http.StatusSeeOther)
}

// Login-page error codes. The page only ever renders one of these fixed
// strings; the ?err= query value is a code, never free text, so nobody can
// craft a link that puts their own words on the sign-in page.
const (
	errInvalidEmail       = "invalid_email"
	errInternal           = "internal"
	errMissingToken       = "missing_token"
	errInvalidLink        = "invalid_link"
	errExpiredLink        = "expired_link"
	errUsedLink           = "used_link"
	errInvalidCredentials = "invalid_credentials"
)

// invalidCodeMessage is the only text a failed sign-in code shows (see
// errInvalidCode): it names every reason without saying which one applied.
const invalidCodeFormat = "That code didn't work. Use the code from the newest email: a code stops working when its link is used or expires, or after %d wrong tries. You can also open the link on this device, or request a fresh one."

var invalidCodeMessage = fmt.Sprintf(invalidCodeFormat, magicCodeMaxAttempts)

var errorMessages = map[string]string{
	errInvalidEmail:       "Please enter a valid email address.",
	errInternal:           "Something went wrong. Try again.",
	errMissingToken:       "Missing sign-in token.",
	errInvalidLink:        "Invalid sign-in link. Request a fresh one.",
	errExpiredLink:        "That link expired. Request a fresh one.",
	errUsedLink:           "That link has already been used. Request a fresh one.",
	errInvalidCredentials: "Invalid email or password.",
	errInvalidCode:        invalidCodeMessage,
	errMFALocked:          "Too many incorrect codes. Sign in again to get a fresh attempt.",
	errMFAExpired:         "That sign-in expired. Please sign in again.",
}

// errorMessage maps an ?err= code to its display text; unknown codes render
// nothing rather than echoing the input.
func errorMessage(code string, languages ...string) string {
	if code == errInvalidCode {
		return fmt.Sprintf(translate(selectedLanguage(languages), invalidCodeFormat), magicCodeMaxAttempts)
	}
	return translate(selectedLanguage(languages), errorMessages[code])
}

// noticeMessage maps a ?notice= code on the login page to neutral text; an
// unknown code renders nothing, so the query can never inject content.
// staleFormMessage is shown when a form arrives with an anti-forgery token
// that no longer matches the cookie: a page left open across a sign-in or
// sign-out. It says what happened (nothing) and what to do (try again).
const staleFormMessage = "That page had expired, so nothing was submitted. Please try again."

// noticeClass and noticeTitle style the login-page notice: a sign-out is a
// red banner so it cannot be mistaken for the ordinary sign-in page, an
// expired form is a warning.
func noticeClass(code string) string {
	switch code {
	case "signed_out":
		return "alert--destructive"
	case "stale_form", "mfa_required", "reauth":
		return "alert--warning"
	}
	return "alert--info"
}

func noticeTitle(code string) string {
	switch code {
	case "signed_out":
		return "Signed out."
	case "stale_form":
		return "Expired."
	case "mfa_required":
		return "Two-factor sign-in required."
	case "reauth":
		return "Sign in again."
	}
	return ""
}

func (s *Server) noticeMessage(code string, languages ...string) string {
	switch code {
	case "signed_out":
		// Sign-out of the other apps is delivered over the back-channel
		// (immediately, then a 2-second poll), so it is complete within
		// seconds rather than at the instant this page renders.
		return translate(selectedLanguage(languages), "You are signed out of {0}. Any {0} app still open is being signed out too.", s.cfg.BrandName)
	case "stale_form":
		return staleFormMessage
	case "mfa_required":
		return translate(selectedLanguage(languages), "Your account now requires an authenticator app. Sign in again to set it up.")
	case "password_set":
		return translate(selectedLanguage(languages), "Your password is set. Sign in with it.")
	case "reauth":
		return translate(selectedLanguage(languages), "The app you are using asked for your password again before it continues.")
	}
	return ""
}

// bounceStaleForm sends a stale login form back to a fresh login page with
// the stale_form notice, preserving a valid return_to so an app-initiated
// sign-in still lands in the app afterwards.
func (s *Server) bounceStaleForm(w http.ResponseWriter, r *http.Request, rawReturnTo string) {
	q := url.Values{"notice": {"stale_form"}}
	if dest := s.resolveReturnTo(rawReturnTo); dest != "" {
		q.Set("return_to", dest)
	}
	http.Redirect(w, r, "/?"+q.Encode(), http.StatusSeeOther)
}

// bounceWithErr redirects to the login page carrying an error code.
func (s *Server) bounceWithErr(w http.ResponseWriter, r *http.Request, code string) {
	q := url.Values{"err": []string{code}}
	if rt := r.FormValue("return_to"); rt != "" {
		q.Set("return_to", rt)
	}
	http.Redirect(w, r, "/?"+q.Encode(), http.StatusSeeOther)
}

// ── password login ──────────────────────────────────────────────────

const passwordRateWindow = 15 * time.Minute

func (s *Server) handlePasswordLogin(w http.ResponseWriter, r *http.Request) {
	if !s.passwordMode() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, translate(requestLanguage(r), "method not allowed"), http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, translate(requestLanguage(r), "bad form"), http.StatusBadRequest)
		return
	}
	if !s.validCSRF(r) {
		// A token mismatch is almost always a stale copy of this form (the
		// back button, a second tab) submitted after a sign-in rotated the
		// cookie, not an attack. Either way nothing is processed; send the
		// browser to a fresh page, keeping where it was going. A browser that
		// is already signed in is redirected onward from there.
		s.bounceStaleForm(w, r, r.FormValue("return_to"))
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	plain := r.FormValue("password")
	now := time.Now()
	ipRateKey := s.rateKey("ip", clientSource(r))
	account, valid, err := s.authenticatePassword(r.Context(), email, plain, ipRateKey, now, "login", true)
	if err != nil {
		logUnlessCancelled("password authentication", err)
		s.passwordLoginFailure(w, r)
		return
	}
	if !valid {
		s.passwordLoginFailure(w, r)
		return
	}
	// A password alone is enough only for an account with no factor that
	// nothing requires one from. Everyone else continues through the login
	// transaction: no session exists until the remaining steps are done.
	if policy := s.mfaPolicy(r); factorNeeded(account, policy.Mode) {
		dest := s.resolveReturnTo(r.FormValue("return_to"))
		if err := s.beginLoginTransaction(w, r, account, policy, dest, now); err != nil {
			logUnlessCancelled("begin login transaction", err)
			s.passwordLoginFailure(w, r)
		}
		return
	}
	s.clearLoginTxCookie(w)
	if err := s.issuePasswordSession(w, r, account, now); err != nil {
		// Includes the credential having been replaced between verify and
		// issue: the password was right a moment ago, but no session exists,
		// so this is not a successful login.
		logUnlessCancelled("issue password session", err)
		_ = s.store.RecordAudit(r.Context(), "login.session_refused", account.ID, ipRateKey, now.Unix())
		s.passwordLoginFailure(w, r)
		return
	}
	// Recorded only once a session actually exists.
	_ = s.store.RecordAudit(r.Context(), "login.succeeded", account.ID, ipRateKey, now.Unix())
	if account.MustChangePassword {
		location := "/change-password"
		if dest := s.resolveReturnTo(r.FormValue("return_to")); dest != "" {
			location += "?return_to=" + url.QueryEscape(dest)
		}
		http.Redirect(w, r, location, http.StatusSeeOther)
		return
	}
	dest := s.resolveReturnTo(r.FormValue("return_to"))
	if dest == "" {
		dest = s.defaultDest()
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

// authenticatePassword checks the persistent failure limits, verifies the
// credential, and records the attempt. The limit check and the attempt
// record happen together under attemptGate so a burst of parallel requests
// cannot all observe the same pre-failure count; the attempt is reserved as
// a failure BEFORE the expensive Argon2 work and settled to a success only
// after the credential verifies. That keeps the gate cheap (two SQLite
// statements) while Argon2 runs in parallel under passwordSlots. A request
// that is cancelled mid-verify keeps its reserved failure: fail closed.
//
// The account lookup happens only after the attempt is permitted, so a
// rate-limited request costs the same regardless of whether the email
// exists and its audit row is anonymous. Rate-limited audit rows are
// coalesced per source per window; the attacker already tripped the limit,
// and one row per window records that without letting them grow the table.
//
// On success the returned Account carries the verified hash (or its upgraded
// replacement); callers bind session issuance and MFA transactions to it so
// a concurrent credential replacement cannot be accepted as this login.
//
// auditPrefix names the flow so audit events distinguish a sign-in from a
// current-password check. upgradeHash is enabled only for a new login, before
// it creates a session or MFA transaction; other flows keep their binding.
func (s *Server) authenticatePassword(ctx context.Context, email, plain, ipRateKey string, now time.Time, auditPrefix string, upgradeHash bool) (store.Account, bool, error) {
	emailRateKey := s.rateKey("email", email)

	attempts, limited, err := s.reserveLoginAttempt(ctx, emailRateKey, ipRateKey, now)
	if err != nil {
		return store.Account{}, false, err
	}
	if limited {
		_, _ = s.store.RecordAuditIfAbsent(ctx, auditPrefix+".rate_limited", "", ipRateKey,
			now.Unix(), now.Add(-passwordRateWindow).Unix())
		return store.Account{}, false, nil
	}

	account, lookupErr := s.store.PasswordAccountByEmail(ctx, email)
	auditUser := ""
	encoded := s.dummyPasswordHash
	if lookupErr == nil {
		auditUser = account.ID
		encoded = account.PasswordHash
	}
	ok, needsRehash, verifyErr := s.verifyPassword(ctx, encoded, plain)
	valid := lookupErr == nil && verifyErr == nil && ok && account.DisabledAt == nil
	if !valid {
		_ = s.store.RecordAudit(ctx, auditPrefix+".failed", auditUser, ipRateKey, now.Unix())
		if lookupErr == nil && verifyErr != nil {
			// A stored hash that no longer parses is an operator problem,
			// not a bad password; surface it in the log.
			return store.Account{}, false, fmt.Errorf("verify stored credential: %w", verifyErr)
		}
		return store.Account{}, false, nil
	}
	// Upgrade on sign-in only. Password changes and step-up share this
	// helper, but may already be bound to an incomplete MFA transaction's
	// exact credential hash. A normal sign-in opens its transaction below.
	// An upgrade error leaves the reserved failure intact, including a CAS
	// loser: a replaced credential must never settle as a successful login.
	if upgradeHash && needsRehash {
		if err := acquire(ctx, s.passwordSlots); err != nil {
			return store.Account{}, false, err
		}
		upgraded, err := passwordauth.RehashVerified(plain)
		release(s.passwordSlots)
		if err != nil {
			return store.Account{}, false, fmt.Errorf("rehash verified credential: %w", err)
		}
		if err := s.store.UpgradePasswordHashIfCurrent(ctx, account.ID, encoded, upgraded); err != nil {
			return store.Account{}, false, err
		}
		account.PasswordHash = upgraded
	}
	// The email reservation becomes the success marker that resets that
	// account's failure count; the IP reservation is discarded so successful
	// sign-ins never count against a shared address.
	if err := s.store.SettleLoginAttemptSuccess(ctx, attempts[0], attempts[1]); err != nil {
		return store.Account{}, false, err
	}
	return account, true, nil
}

// reserveLoginAttempt is the short critical section: check both limits and,
// if neither is exhausted, insert one provisional failure per key.
func (s *Server) reserveLoginAttempt(ctx context.Context, emailKey, ipKey string, now time.Time) ([]int64, bool, error) {
	if err := acquire(ctx, s.attemptGate); err != nil {
		return nil, false, err
	}
	defer release(s.attemptGate)
	limited, err := s.passwordRateLimited(ctx, emailKey, ipKey, now)
	if err != nil || limited {
		return nil, limited, err
	}
	ids, err := s.store.ReserveLoginAttempts(ctx, now.Unix(), emailKey, ipKey)
	if err != nil {
		return nil, false, err
	}
	return ids, false, nil
}

func (s *Server) passwordRateLimited(ctx context.Context, emailKey, ipKey string, now time.Time) (bool, error) {
	since := now.Add(-passwordRateWindow).Unix()
	if s.cfg.PasswordRatePerEmail > 0 {
		n, err := s.store.CountFailedLoginAttempts(ctx, emailKey, since)
		if err != nil || n >= s.cfg.PasswordRatePerEmail {
			return n >= s.cfg.PasswordRatePerEmail, err
		}
	}
	if s.cfg.PasswordRatePerIP > 0 {
		n, err := s.store.CountFailedLoginAttempts(ctx, ipKey, since)
		if err != nil || n >= s.cfg.PasswordRatePerIP {
			return n >= s.cfg.PasswordRatePerIP, err
		}
	}
	return false, nil
}

func (s *Server) passwordLoginFailure(w http.ResponseWriter, r *http.Request) {
	q := url.Values{"err": []string{errInvalidCredentials}}
	if rt := r.FormValue("return_to"); rt != "" {
		q.Set("return_to", rt)
	}
	// A forced re-login that fails must come back to the form with its
	// error, not be sent onward by the session that is still live.
	if r.FormValue("reauth") == "1" {
		q.Set("reauth", "1")
	}
	http.Redirect(w, r, "/?"+q.Encode(), http.StatusSeeOther)
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if !s.passwordMode() {
		http.NotFound(w, r)
		return
	}
	// An incomplete login whose next step is the forced password change (the
	// account has, or must get, a factor) comes first, before any session
	// the browser also holds. A forced re-login (prompt=login, max_age)
	// keeps the previous session until the new sign-in completes, and that
	// sign-in may be for a different account: this page must then belong to
	// the person signing in, not to whoever was signed in before.
	if tr, account, ok := s.currentLoginTransaction(r); ok && tr.Stage == stagePasswordChange {
		s.changePasswordUnderTransaction(w, r, tr, account)
		return
	}
	identity := s.currentPasswordSession(r)
	if identity == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	// Passwords are managed by administrators. This page exists for two
	// people only: someone completing the forced change of a temporary
	// password, and an administrator changing their own (the console refuses
	// to reset its own operator). Everyone else is sent back to their apps
	// without anything being read or processed. An administrator who has
	// lost their password asks another administrator to reset it.
	if !identity.Account.MustChangePassword && !identity.Account.IsAdmin {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}
	// A session may only carry a password change when it is otherwise
	// assured. Two cases fail that: an administrator whose session never
	// proved their factor, and a forced-change session for an account that
	// now has, or must get, a factor (such a login belongs in the
	// transaction flow, where the factor comes first). Both start over.
	policy := s.mfaPolicy(r)
	if identity.Account.MustChangePassword && factorNeeded(identity.Account, policy.Mode) ||
		!identity.Account.MustChangePassword && store.Assess(identity.Account, identity.Session, policy.Mode) != store.AssuranceOK {
		s.clearPasswordCookies(w)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	csrf, err := s.ensureCSRFCookie(w, r)
	if err != nil {
		http.Error(w, translate(requestLanguage(r), "something went wrong"), http.StatusInternalServerError)
		return
	}
	if r.Method == http.MethodGet {
		s.renderChangePassword(w, "", csrf, s.resolveReturnTo(r.URL.Query().Get("return_to")))
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, translate(requestLanguage(r), "method not allowed"), http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, translate(requestLanguage(r), "bad form"), http.StatusBadRequest)
		return
	}
	if !s.validCSRF(r) {
		// Stale form (see handlePasswordLogin): nothing is changed; the
		// page re-renders with the live token so a retry just works.
		s.renderChangePassword(w, staleFormMessage, csrf, s.resolveReturnTo(r.FormValue("return_to")))
		return
	}
	current, next, confirm := r.FormValue("current_password"), r.FormValue("new_password"), r.FormValue("confirm_password")
	now := time.Now()
	ipRateKey := s.rateKey("ip", clientSource(r))
	account, valid, authErr := s.authenticatePassword(r.Context(), identity.Account.NormalizedEmail, current, ipRateKey, now, "password_change", false)
	if authErr != nil || !valid || account.ID != identity.Account.ID {
		if authErr != nil {
			logUnlessCancelled("password change authentication", authErr)
		}
		s.renderChangePassword(w, translate(requestLanguage(r), "Current password is incorrect."), csrf, s.resolveReturnTo(r.FormValue("return_to")))
		return
	}
	if next != confirm {
		s.renderChangePassword(w, translate(requestLanguage(r), "New passwords do not match."), csrf, s.resolveReturnTo(r.FormValue("return_to")))
		return
	}
	// The current password just verified, so a byte-equal replacement is the
	// same credential. Rejecting it is what makes a forced change a change:
	// the administrator who issued the temporary password must not keep
	// knowing the live one.
	if subtle.ConstantTimeCompare([]byte(next), []byte(current)) == 1 {
		s.renderChangePassword(w, translate(requestLanguage(r), "New password must be different from the current password."), csrf, s.resolveReturnTo(r.FormValue("return_to")))
		return
	}
	// Policy first, with what we know about this user and deployment, so a
	// password built from the email or the organisation's name is refused
	// before any Argon2 work. Hash re-runs the static checks without context.
	if err := passwordauth.Validate(next, s.passwordContext(identity.Account.Email)...); err != nil {
		s.renderChangePassword(w, translate(requestLanguage(r), passwordauth.UserMessage(err)), csrf, s.resolveReturnTo(r.FormValue("return_to")))
		return
	}
	encoded, err := s.hashPassword(r.Context(), next)
	if err != nil {
		s.renderChangePassword(w, translate(requestLanguage(r), passwordauth.UserMessage(err)), csrf, s.resolveReturnTo(r.FormValue("return_to")))
		return
	}
	// Compare-and-swap against the hash that just verified: if an
	// administrator replaced the password (or disabled the account) in the
	// meantime, this must not overwrite their change. Their replacement
	// already revoked this session, so send the user back to sign in.
	// Every session is signed out, this browser's token included (a copied
	// cookie must not outlive the change), and this browser continues under
	// a new token that carries its evidence forward: a proven factor stays
	// proven, so an enrolled account is not bounced to step-up. The CSRF
	// token rotates with it.
	rawSession, err := randomSecret(32)
	if err != nil {
		http.Error(w, translate(requestLanguage(r), "something went wrong"), http.StatusInternalServerError)
		return
	}
	newCSRF, err := randomSecret(32)
	if err != nil {
		http.Error(w, translate(requestLanguage(r), "something went wrong"), http.StatusInternalServerError)
		return
	}
	err = s.store.ReplacePasswordRotatingSession(r.Context(), account.ID, account.PasswordHash, encoded, identity.Session.TokenHash, hashSecret(rawSession), now.Unix())
	if errors.Is(err, store.ErrCredentialChanged) || errors.Is(err, store.ErrInvalidSession) {
		s.clearPasswordCookies(w)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if err != nil {
		log.Printf("replace password: %v", err)
		s.renderChangePassword(w, translate(requestLanguage(r), "Something went wrong. Try again."), csrf, s.resolveReturnTo(r.FormValue("return_to")))
		return
	}
	s.setSessionCookies(w, rawSession, newCSRF, identity.Session.AbsoluteExpiresAt)
	dest := s.resolveReturnTo(r.FormValue("return_to"))
	if dest == "" {
		dest = s.defaultDest()
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (s *Server) renderChangePassword(w http.ResponseWriter, errText, csrf, returnTo string) {
	if err := s.render(w, "change-password.html", map[string]any{
		"Brand": s.cfg.BrandName, "Error": errText, "CSRF": csrf, "ReturnTo": returnTo,
	}); err != nil {
		log.Printf("render change password: %v", err)
	}
}

// ── application authorization-code handoff ──────────────────────────

func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	if !s.passwordMode() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, translate(requestLanguage(r), "method not allowed"), http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	q := r.URL.Query()
	clientID, redirectURI := q.Get("client_id"), q.Get("redirect_uri")
	state, nonce := q.Get("state"), q.Get("nonce")
	challenge := q.Get("code_challenge")
	// prompt=none (OIDC Core 3.1.2.1) is a silent check: "sign this browser
	// in if it already has a central session, otherwise tell me, never show a
	// form". Applications use it to auto-start SSO on an anonymous visit and
	// fall back to their own login page when the answer is no.
	//
	// prompt=login and max_age (same section) are the step-up: the
	// application wants the password entered again, always or when the
	// sign-in is older than max_age seconds. See authorizeFreshness.
	app, err := s.store.ApplicationByID(r.Context(), clientID)
	if err != nil || app.DisabledAt != nil || redirectURI != app.RedirectURI || !validApplicationRedirect(app.RedirectURI) ||
		q.Get("response_type") != "code" || !validAuthorizationScope(q.Get("scope")) ||
		q.Get("code_challenge_method") != "S256" || !validCodeChallenge(challenge) ||
		!validProtocolValue(state, 512) || !validProtocolValue(nonce, 512) {
		http.Error(w, translate(requestLanguage(r), "invalid authorization request"), http.StatusBadRequest)
		return
	}
	// From here the client, its redirect URI and the state are known good,
	// so a request that is wrong in what it asks of the sign-in goes back to
	// the application as an OAuth error (OIDC Core 3.1.2.6) instead of
	// stranding the person on an Auth error page. An unsupported prompt
	// (consent, select_account, a combination) is refused rather than
	// ignored: silently treating prompt=consent as "no prompt" would tell
	// the application something happened that did not.
	prompt, fresh, ok := parseAuthorizeFreshness(q)
	if !ok {
		s.redirectAuthorizeError(w, r, redirectURI, state, "invalid_request")
		return
	}
	now := time.Now()
	identity := s.currentPasswordSession(r)
	// stale: the browser is signed in, but not recently enough for what
	// this request asks.
	stale := identity != nil && fresh.demandsLogin(identity.Session.AuthTime.Unix(), now.Unix(), identity.Session.Mark)
	// The session must carry the evidence the account's policy demands
	// (forced change done, factor enrolled and proven) before it is worth
	// anything here. level is what remains to be done, if anything.
	level := store.AssuranceOK
	if identity != nil {
		level = store.Assess(identity.Account, identity.Session, s.mfaPolicy(r).Mode)
	}
	// Per-application access: an account may only be handed to applications
	// an administrator granted. Checked before any redirect so a silent
	// check learns access_denied (OIDC Core 3.1.2.6) and an interactive one
	// gets Auth's own explanation instead of an error the app cannot word.
	hasAccess := false
	if identity != nil && level == store.AssuranceOK {
		ok, err := s.store.HasApplicationAccess(r.Context(), identity.Account.ID, clientID)
		if err != nil {
			logUnlessCancelled("authorize access check", err)
			http.Error(w, translate(requestLanguage(r), "something went wrong"), http.StatusInternalServerError)
			return
		}
		hasAccess = ok
	}
	if prompt == "none" && stale {
		// A silent check cannot show the form, so a sign-in older than
		// max_age is the same answer as no sign-in (OIDC Core 3.1.2.1).
		s.redirectAuthorizeError(w, r, redirectURI, state, "login_required")
		return
	}
	if prompt == "none" && identity != nil && level == store.AssuranceOK && !hasAccess {
		s.redirectAuthorizeError(w, r, redirectURI, state, "access_denied")
		return
	}
	if prompt == "none" && (identity == nil || level != store.AssuranceOK) {
		// The redirect target was validated against the registration above,
		// so an error response may go back to it (OIDC Core 3.1.2.6). No
		// code, no identity: only the fact that a silent sign-in is not
		// possible right now. interaction_required means "signed in, but
		// something (the forced password change, enrollment, the second
		// factor) has to happen at Auth first".
		code := "login_required"
		if identity != nil {
			code = "interaction_required"
			if level == store.AssuranceFactorUnverified {
				// Same as the interactive path: a session whose factor
				// evidence no longer holds is not worth keeping.
				s.clearPasswordCookies(w)
			}
		}
		s.redirectAuthorizeError(w, r, redirectURI, state, code)
		return
	}
	// Where the browser comes back to after a sign-in made for this request.
	// A request that asks about freshness resumes as one that only that
	// sign-in answers; see authorizeResumeURI.
	afterLogin := r.URL.RequestURI()
	if fresh.asked() {
		// Sign-in times are whole seconds, so the time alone cannot tell
		// the session the form is demanded of from one that replaces it
		// within the same second. The resumed request therefore also names
		// the session that must not be the one answering it.
		notSession := ""
		if identity != nil {
			notSession = identity.Session.Mark
		}
		afterLogin = authorizeResumeURI(q, now.Unix(), notSession)
	}
	if identity == nil {
		http.Redirect(w, r, "/?return_to="+url.QueryEscape(afterLogin), http.StatusSeeOther)
		return
	}
	if stale {
		// Before anything the session may still owe (a forced password
		// change, enrollment): signing in again leads through those too.
		// The session is not ended here. The form replaces it on success;
		// someone who backs out is still signed in to Auth, and still has
		// no code for this request.
		http.Redirect(w, r, "/?reauth=1&return_to="+url.QueryEscape(afterLogin), http.StatusSeeOther)
		return
	}
	switch level {
	case store.AssuranceMustChangePassword:
		// No new sign-in on these two detours: the session is recent enough
		// and continues, so the request comes back exactly as it was sent.
		http.Redirect(w, r, "/change-password?return_to="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	case store.AssuranceEnrollmentRequired:
		http.Redirect(w, r, "/account/security?return_to="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	case store.AssuranceFactorUnverified:
		s.clearPasswordCookies(w)
		http.Redirect(w, r, "/?return_to="+url.QueryEscape(afterLogin), http.StatusSeeOther)
		return
	}
	if !hasAccess {
		csrf, err := s.ensureCSRFCookie(w, r)
		if err != nil {
			http.Error(w, translate(requestLanguage(r), "something went wrong"), http.StatusInternalServerError)
			return
		}
		if err := s.renderStatus(w, http.StatusForbidden, "no-access.html", s.withAccountMenu(map[string]any{
			"Brand": s.cfg.BrandName, "AppName": app.Name,
		}, identity.Account, csrf, "/account")); err != nil {
			log.Printf("render no-access: %v", err)
		}
		return
	}
	rawCode, err := randomSecret(32)
	if err != nil {
		http.Error(w, translate(requestLanguage(r), "authorization failed"), http.StatusInternalServerError)
		return
	}
	codeTTL := s.cfg.CodeTTL
	if codeTTL <= 0 {
		codeTTL = 60 * time.Second
	}
	grant := store.AuthorizationGrant{
		ClientID: clientID, UserID: identity.Account.ID, SessionTokenHash: identity.Session.TokenHash,
		RedirectURI: redirectURI, Nonce: nonce, CodeChallenge: challenge,
		AuthTime: identity.Session.AuthTime.Unix(),
	}
	if err := s.store.IssueAuthorizationCode(r.Context(), hashSecret(rawCode), grant, now.Unix(), now.Add(codeTTL).Unix()); err != nil {
		log.Printf("issue authorization code: %v", err)
		http.Error(w, translate(requestLanguage(r), "authorization failed"), http.StatusInternalServerError)
		return
	}
	dest, _ := url.Parse(redirectURI)
	callbackQuery := dest.Query()
	callbackQuery.Set("code", rawCode)
	callbackQuery.Set("state", state)
	// RFC 9207: name the issuer on the response so a client that ever talks
	// to more than one authorization server can detect a mix-up. Clients may
	// ignore it; it costs nothing and the callback signature is
	// forward-compatible.
	callbackQuery.Set("iss", s.issuerURL())
	dest.RawQuery = callbackQuery.Encode()
	http.Redirect(w, r, dest.String(), http.StatusSeeOther)
}

// authorizeFreshness is what an authorization request asks about how recently
// the person signed in (OIDC Core 3.1.2.1).
type authorizeFreshness struct {
	// promptLogin: prompt=login, show the form whatever the session says.
	promptLogin bool
	// maxAge: max_age in seconds, or -1 when the request has none. Zero
	// means "sign in now", the same as prompt=login.
	maxAge int64
	// after: reauth_after, a Unix time, or 0. Auth's own marker on the URL
	// a forced sign-in resumes at; see authorizeResumeURI.
	after int64
	// notSession: reauth_not, the Mark of the session the form was
	// demanded of, or "" when there was none. Only read with after.
	notSession string
}

// asked reports whether the request says anything about freshness.
func (f authorizeFreshness) asked() bool {
	return f.promptLogin || f.maxAge >= 0 || f.after > 0
}

// demandsLogin reports whether a session whose person signed in at authTime
// is too old for the request, so the form must be shown.
//
// A resumed request (after > 0) is answered by exactly one thing: a sign-in
// at or after the moment the form was demanded, in a session other than the
// one it was demanded of. That sign-in satisfies max_age as well, including
// max_age=0, which nothing could satisfy a second later otherwise; and the
// session that was already there does not satisfy it even where max_age
// alone would, so a failed or abandoned forced sign-in cannot be stepped
// around with it. The session is told apart by its mark, not by its time:
// times are whole seconds, and a password manager signs in again within the
// second the first session was made in.
func (f authorizeFreshness) demandsLogin(authTime, now int64, mark string) bool {
	switch {
	case f.promptLogin:
		return true
	case f.after > 0:
		return authTime < f.after || (f.notSession != "" && f.notSession == mark)
	case f.maxAge >= 0:
		return f.maxAge == 0 || now-authTime > f.maxAge
	}
	return false
}

// parseAuthorizeFreshness reads prompt, max_age, reauth_after and reauth_not.
// ok is false for anything Auth does not implement or cannot read exactly one
// way: a prompt other than none or login (consent, select_account, or a list
// such as "login consent"), a max_age or reauth_after that is not a plain
// non-negative decimal, a reauth_not that is not shaped like a session Mark,
// and any of the four sent twice, where two readers could disagree about
// which copy counts.
func parseAuthorizeFreshness(q url.Values) (prompt string, f authorizeFreshness, ok bool) {
	f.maxAge = -1
	for _, name := range []string{"prompt", "max_age", "reauth_after", "reauth_not"} {
		if len(q[name]) > 1 {
			return "", f, false
		}
	}
	prompt = q.Get("prompt")
	switch prompt {
	case "", "none":
	case "login":
		f.promptLogin = true
	default:
		return "", f, false
	}
	if q.Has("max_age") {
		// Nine digits is 31 years: more than any session lives, and far
		// from overflowing the subtraction it is compared with.
		n, valid := decimalParam(q.Get("max_age"), 9)
		if !valid {
			return "", f, false
		}
		f.maxAge = n
	}
	if q.Has("reauth_after") {
		n, valid := decimalParam(q.Get("reauth_after"), 12)
		if !valid || n == 0 {
			return "", f, false
		}
		f.after = n
	}
	if q.Has("reauth_not") {
		f.notSession = q.Get("reauth_not")
		if !validSessionMark(f.notSession) {
			return "", f, false
		}
	}
	return prompt, f, true
}

// decimalParam parses 1 to maxDigits ASCII digits; no sign, space or
// exponent, which strconv would otherwise accept in part.
func decimalParam(raw string, maxDigits int) (int64, bool) {
	if raw == "" || len(raw) > maxDigits {
		return 0, false
	}
	var n int64
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
		n = n*10 + int64(raw[i]-'0')
	}
	return n, true
}

// validSessionMark: the 22 base64url characters of a store.AuthSession Mark.
func validSessionMark(raw string) bool {
	if len(raw) != 22 {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; !isASCIIAlphaNumeric(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// authorizeResumeURI is the authorization request to come back to after the
// sign-in it demanded: the same request with prompt=login taken off,
// reauth_after set to notBefore (the moment of the demand) and reauth_not to
// the mark of the session it was demanded of, if there was one. Left as it
// was, prompt=login (or max_age=0) would demand the form again the moment
// the person returned from it. The markers are what keep the demand in force
// meanwhile: only another session, signed in at or after it, gets a code.
//
// The markers travel in the browser, like the rest of the request, so they
// are no stronger than prompt and max_age themselves: someone who edits
// their own URL can drop any of them. What an application relies on is the
// signed auth_time claim, which it must check (docs/INTEGRATION.md).
func authorizeResumeURI(q url.Values, notBefore int64, notSession string) string {
	next := url.Values{}
	for name, values := range q {
		if name != "prompt" && name != "reauth_not" {
			next[name] = values
		}
	}
	next.Set("reauth_after", strconv.FormatInt(notBefore, 10))
	if notSession != "" {
		next.Set("reauth_not", notSession)
	}
	return "/authorize?" + next.Encode()
}

// redirectAuthorizeError sends the browser back to a validated redirect URI
// with an OAuth error, the caller's state, and the issuer (RFC 9207).
func (s *Server) redirectAuthorizeError(w http.ResponseWriter, r *http.Request, redirectURI, state, code string) {
	dest, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, translate(requestLanguage(r), "invalid authorization request"), http.StatusBadRequest)
		return
	}
	callbackQuery := dest.Query()
	callbackQuery.Set("error", code)
	callbackQuery.Set("state", state)
	callbackQuery.Set("iss", s.issuerURL())
	dest.RawQuery = callbackQuery.Encode()
	http.Redirect(w, r, dest.String(), http.StatusSeeOther)
}

func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	if !s.passwordMode() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != http.MethodPost {
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request")
		return
	}
	if mediaType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0])); mediaType != "application/x-www-form-urlencoded" {
		writeOAuthError(w, http.StatusUnsupportedMediaType, "invalid_request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	now := time.Now()
	ipRateKey := s.rateKey("ip", clientSource(r))
	// Token-endpoint refusals are the signal for a stolen or brute-forced
	// client secret and for code replay. Coalesced per source per window, the
	// same way rate-limit events are, so a flood cannot grow the audit table.
	auditRefusal := func(event string) {
		_, _ = s.store.RecordAuditIfAbsent(r.Context(), event, "", ipRateKey, now.Unix(), now.Add(-passwordRateWindow).Unix())
	}
	// RFC 6749 §2.3.1: with client_secret_basic the client is identified by
	// the Authorization header; a client_id in the body is allowed but must
	// then agree with it.
	clientID, clientSecret, ok := r.BasicAuth()
	if bodyID := r.FormValue("client_id"); !ok || clientID == "" || (bodyID != "" && bodyID != clientID) {
		auditRefusal("token.invalid_client")
		writeInvalidClient(w)
		return
	}
	app, err := s.store.ApplicationByID(r.Context(), clientID)
	providedSecretHash := hashSecret(clientSecret)
	if err != nil || app.DisabledAt != nil || len(app.ClientSecretHash) != len(providedSecretHash) ||
		subtle.ConstantTimeCompare([]byte(app.ClientSecretHash), []byte(providedSecretHash)) != 1 {
		auditRefusal("token.invalid_client")
		writeInvalidClient(w)
		return
	}
	code, redirectURI, verifier := r.FormValue("code"), r.FormValue("redirect_uri"), r.FormValue("code_verifier")
	if r.FormValue("grant_type") != "authorization_code" || code == "" || redirectURI != app.RedirectURI || !validCodeVerifier(verifier) {
		auditRefusal("token.invalid_grant")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	challenge := pkceChallenge(verifier)
	codeHash := hashSecret(code)
	grant, err := s.store.ConsumeAuthorizationCode(r.Context(), codeHash, clientID, redirectURI, challenge, now.Unix())
	if err != nil {
		if !errors.Is(err, store.ErrInvalidGrant) {
			log.Printf("consume authorization code: %v", err)
		}
		// OAuth 2.1 §4.1.2: a code presented twice is evidence it leaked, so
		// revoke what the first exchange produced. The application session
		// is what that produced; a back-channel logout for this user at this
		// client ends it. Only codes that were actually exchanged carry
		// consumed_at, so a superseded second-tab code never trips this.
		if userID, codeClient, replayed, lookupErr := s.store.ReplayedAuthorizationCode(r.Context(), codeHash); lookupErr != nil {
			log.Printf("replay lookup: %v", lookupErr)
		} else if replayed && codeClient == clientID {
			// A client may only trigger replay revocation for its own
			// grants. Knowing another client's code is not authority to
			// sign that client's user out.
			if _, err := s.store.EnqueueClientLogout(r.Context(), userID, codeClient, "code_replayed", now.Unix()); err != nil {
				log.Printf("revoke after code replay: %v", err)
			}
		}
		auditRefusal("token.invalid_grant")
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant")
		return
	}
	assertionTTL := s.cfg.AssertionTTL
	if assertionTTL <= 0 {
		assertionTTL = 5 * time.Minute
	}
	claims := token.IdentityClaims{
		Issuer: s.issuerURL(), Subject: grant.UserID, Audience: grant.ClientID, Email: grant.Email,
		IssuedAt: now.Unix(), ExpiresAt: now.Add(assertionTTL).Unix(), Nonce: grant.Nonce,
		AuthTime: grant.AuthTime, AMR: amrClaims(grant.AMR), ACR: acrFor(grant.MFAVerifiedAt),
	}
	idToken, err := token.SignIdentity(s.cfg.SigningKey, claims)
	if err != nil {
		log.Printf("sign identity assertion: %v", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	// No access_token, token_type, or expires_in in this response, on purpose.
	//
	// An OAuth access token is a credential a client presents to some OTHER
	// service (a resource server) on the user's behalf, and that service must
	// be able to verify it. Auth has no resource server: applications receive
	// the identity claims here, apply their own membership rules, and mint
	// their own sessions. Nothing anywhere accepts an Auth access token, so
	// issuing one would hand clients a bearer credential that nothing checks.
	// An earlier revision returned 32 random, unstored bytes purely to match
	// the textbook OAuth response shape; that is a credential-shaped value
	// with no verifier behind it, which is exactly the kind of thing that
	// gets trusted by mistake later. Every credential Auth mints must be
	// verifiable by something, so the field is gone rather than fake.
	//
	// Note that this is unrelated to MFA or upstream Google/Microsoft login:
	// MFA lands in the id_token's amr/acr claims and the reserved
	// authenticators tables; upstream login makes Auth an OAuth CLIENT of
	// Google, consuming Google's tokens inside Auth and still minting only an
	// id_token downstream. Neither needs an Auth-issued access token.
	//
	// Add access_token back when, and only when, an API exists that a client
	// should call as the signed-in user: for example a shared profile or team
	// membership endpoint at Auth, or one application calling another's API
	// on the user's behalf. Doing it properly means: store the token's hash
	// with user, client, scopes, and expiry; give the API a way to verify it
	// (an introspection endpoint here, or a signed JWT whose aud names that
	// API, never the client); define the scopes; sweep expired rows; rate
	// limit and audit the verifying endpoint; and return token_type "Bearer"
	// plus expires_in alongside it. Until then, generic OIDC client
	// libraries that insist on access_token are not supported; every current
	// consumer reads the claims and id_token only.
	writeJSON(w, http.StatusOK, map[string]any{
		"iss": claims.Issuer, "sub": claims.Subject, "aud": claims.Audience, "email": claims.Email,
		"iat": claims.IssuedAt, "exp": claims.ExpiresAt, "nonce": claims.Nonce, "auth_time": claims.AuthTime,
		"amr": claims.AMR, "acr": claims.ACR, "id_token": idToken,
	})
}

func (s *Server) handleDiscovery(w http.ResponseWriter, r *http.Request) {
	if !s.passwordMode() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, translate(requestLanguage(r), "method not allowed"), http.StatusMethodNotAllowed)
		return
	}
	issuer := s.issuerURL()
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
		"jwks_uri": issuer + "/jwks.json", "response_types_supported": []string{"code"},
		"grant_types_supported": []string{"authorization_code"}, "subject_types_supported": []string{"public"},
		"id_token_signing_alg_values_supported": []string{"EdDSA"}, "token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		"code_challenge_methods_supported": []string{"S256"}, "scopes_supported": []string{"openid", "email"},
		"claims_supported":             []string{"iss", "sub", "aud", "exp", "iat", "nonce", "auth_time", "amr", "acr", "email"},
		"prompt_values_supported":      []string{"none", "login"},
		"backchannel_logout_supported": true, "backchannel_logout_session_supported": false,
	})
}

func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if !s.passwordMode() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, translate(requestLanguage(r), "method not allowed"), http.StatusMethodNotAllowed)
		return
	}
	publicKeys := append([]ed25519.PublicKey{s.cfg.PublicKey}, s.cfg.PreviousPublicKeys...)
	keys := make([]map[string]string, 0, len(publicKeys))
	seen := map[string]bool{}
	for _, publicKey := range publicKeys {
		if len(publicKey) != ed25519.PublicKeySize {
			continue
		}
		kid := token.KeyID(publicKey)
		if seen[kid] {
			continue
		}
		seen[kid] = true
		keys = append(keys, map[string]string{
			"kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": kid,
			"x": base64.RawURLEncoding.EncodeToString(publicKey),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *Server) issuerURL() string {
	if issuer := strings.TrimRight(s.cfg.IssuerURL, "/"); issuer != "" {
		return issuer
	}
	scheme := "https"
	if !s.cfg.CookieSecure {
		scheme = "http"
	}
	return scheme + "://" + s.cfg.Hostname
}

func validAuthorizationScope(scope string) bool {
	return scope == "email" || scope == "openid email" || scope == "email openid"
}

func validApplicationRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.Path == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return u.Scheme == "https" || (u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1"))
}

func validProtocolValue(raw string, max int) bool {
	return raw != "" && len(raw) <= max && !strings.ContainsAny(raw, "\x00\r\n")
}

func validCodeChallenge(raw string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	return err == nil && len(raw) == 43 && len(decoded) == sha256.Size
}

func validCodeVerifier(raw string) bool {
	if len(raw) < 43 || len(raw) > 128 {
		return false
	}
	for _, c := range []byte(raw) {
		if !isASCIIAlphaNumeric(c) && !strings.ContainsRune("-._~", rune(c)) {
			return false
		}
	}
	return true
}

func isASCIIAlphaNumeric(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func writeOAuthError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeInvalidClient(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="token"`)
	writeOAuthError(w, http.StatusUnauthorized, "invalid_client")
}

// handleAccount is the signed-in landing page on the auth host: it shows who
// is signed in and carries the only same-origin logout form, which is the
// one place a password-mode user can end their central session on demand.
func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	if !s.passwordMode() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, translate(requestLanguage(r), "method not allowed"), http.StatusMethodNotAllowed)
		return
	}
	identity := s.assuredIdentity(w, r, false)
	if identity == nil {
		return
	}
	csrf, err := s.ensureCSRFCookie(w, r)
	if err != nil {
		http.Error(w, translate(requestLanguage(r), "something went wrong"), http.StatusInternalServerError)
		return
	}
	// The quick links are a convenience on a page whose job is the account
	// itself, so a registry read failure greys every tile out rather than
	// turning the page into a 500.
	apps, err := s.store.ListApplications(r.Context())
	if err != nil {
		log.Printf("account: list applications: %v", err)
		apps = nil
	}
	granted, err := s.store.ApplicationAccess(r.Context(), identity.Account.ID)
	if err != nil {
		log.Printf("account: application access: %v", err)
		granted = nil
	}
	if err := s.render(w, "account.html", s.withAccountMenu(map[string]any{
		"Brand":        s.cfg.BrandName,
		"Links":        quickLinksFor(apps, accessSet(granted), identity.Account.IsAdmin),
		"UsedRecovery": hasMethod(identity.Session.AMR, "mfa"),
	}, identity.Account, csrf, "/account")); err != nil {
		log.Printf("render account: %v", err)
	}
}

// withAccountMenu adds what the Your account popup ("account-menu" in
// _partials.html) reads to a signed-in page's data: the account's email,
// team, administrator and authenticator state, and links that come back to
// back.
func (s *Server) withAccountMenu(data map[string]any, a store.Account, csrf, back string) map[string]any {
	data["Email"], data["CSRF"] = a.Email, csrf
	data["ActorTeam"], data["ActorAdmin"], data["ActorEnrolled"] = a.Team, a.IsAdmin, a.MFAEnrolled
	data["MFAAvailable"] = s.mfaAvailable()
	data["SecurityURL"] = "/account/security?return_to=" + url.QueryEscape(back)
	data["PasswordURL"] = "/change-password?return_to=" + back
	return data
}

// verifyPassword and hashPassword bound concurrent Argon2 work to
// passwordSlots (each computation pins 64 MiB). The wait honours the request
// context so a flood queues briefly and then sheds load instead of piling
// up goroutines behind an uncancellable lock.
func (s *Server) verifyPassword(ctx context.Context, encoded, plain string) (bool, bool, error) {
	if err := acquire(ctx, s.passwordSlots); err != nil {
		return false, false, err
	}
	defer release(s.passwordSlots)
	return passwordauth.Verify(encoded, plain)
}

// passwordContext lists the words a new password for email may not be built
// from: the address itself, the brand, this host's name and issuer, and the
// operator's AUTH_PASSWORD_BLOCKED_TERMS (typically the client's name).
func (s *Server) passwordContext(email string) []string {
	return passwordauth.ContextTerms(email, s.cfg.BrandName, s.cfg.Hostname, s.cfg.IssuerURL,
		strings.Join(s.cfg.PasswordBlockedTerms, ","))
}

func (s *Server) hashPassword(ctx context.Context, plain string) (string, error) {
	if err := acquire(ctx, s.passwordSlots); err != nil {
		return "", err
	}
	defer release(s.passwordSlots)
	return passwordauth.Hash(plain)
}

// logUnlessCancelled keeps client disconnects out of the error log: a
// request abandoned while waiting on a gate is not a server fault, and under
// a flood those lines would bury the ones that matter.
func logUnlessCancelled(what string, err error) {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	log.Printf("%s: %s", what, logSafe(err.Error()))
}

func acquire(ctx context.Context, slots chan struct{}) error {
	select {
	case slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func release(slots chan struct{}) { <-slots }

// ── /callback — verify magic, set cookie ─────────────────────────────

func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
	if s.passwordMode() {
		http.NotFound(w, r)
		return
	}
	raw := r.URL.Query().Get("token")
	if raw == "" {
		s.bounceWithErr(w, r, errMissingToken)
		return
	}
	m, err := token.VerifyMagic(s.cfg.PublicKey, raw)
	if err != nil {
		s.bounceWithErr(w, r, errInvalidLink)
		return
	}
	if m.Exp <= time.Now().Unix() {
		s.bounceWithErr(w, r, errExpiredLink)
		return
	}

	// Single-use: consume the nonce. Any error here (already-used,
	// expired in DB, never issued) becomes the same "invalid" message
	// — keeping the failure modes indistinguishable from the outside.
	if _, err := s.store.ConsumeMagic(r.Context(), m.Nonce, time.Now().Unix()); err != nil {
		if errors.Is(err, store.ErrConsumed) {
			s.bounceWithErr(w, r, errUsedLink)
			return
		}
		s.bounceWithErr(w, r, errInvalidLink)
		return
	}

	// The link won, so this browser's pending code (if it is the one that
	// asked) is dead too; drop its cookie.
	s.clearMagicTxCookie(w)
	s.completeMagicSignIn(w, r, m.Email, m.ReturnTo, time.Now())
}

// ── /logout ──────────────────────────────────────────────────────────

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.passwordMode() {
		s.handlePasswordLogout(w, r)
		return
	}
	// The magic-mode cookie is a self-contained signed token, so clearing it
	// in this browser is not enough: a copy taken earlier would keep working
	// until it expired. Record it as signed out; currentSession (/verify,
	// /me) refuses it from now on. Only a cookie that verifies is recorded,
	// so the table holds nothing a stranger can make up. Fail closed like the
	// password-mode logout: keep the cookie and say so when the database did
	// not record the sign-out.
	if c, err := r.Cookie(s.cfg.CookieName); err == nil && c.Value != "" {
		if sess, err := token.VerifySession(s.cfg.PublicKey, c.Value); err == nil {
			if err := s.store.RevokeSessionToken(r.Context(), hashSecret(c.Value), sess.Exp, time.Now().Unix()); err != nil {
				log.Printf("magic logout revoke: %v", err)
				http.Error(w, translate(requestLanguage(r), "sign-out failed, please try again"), http.StatusInternalServerError)
				return
			}
		}
	}
	s.clearSessionCookie(w)
	if r.Method == http.MethodPost {
		// XHR-style logout from a downstream service.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, logoutLocation(r, "/"), http.StatusSeeOther)
}

// handlePasswordLogout is "sign out of every application". Two entry points
// share it:
//
//   - POST with the CSRF token: the form on /account.
//   - GET /logout?client_id=<registered app>: RP-initiated logout (OpenID
//     Connect RP-Initiated Logout 1.0, without id_token_hint). Applications
//     send the browser here after ending their own session.
//
// Either way every central session of the signed-in account is revoked and a
// back-channel logout is queued, in the same transaction
// (RevokeAllAuthSessions), to every application that registered a receiver.
// Delivery is asynchronous and retried for up to seven days, so application
// sessions normally end within seconds of the receiver accepting the event
// (an application that is down catches up later), and an application that
// signs in silently (prompt=none) cannot sign the user straight back in. The browser lands on this host's
// login page with a notice.
//
// The GET form can be triggered by a hostile page navigating the browser
// here. That is a forced sign-out, not access; RP-initiated logout permits GET
// and we accept the nuisance rather than add a confirmation click. Only a
// registered client_id is honoured; application ids are public anyway, so
// this is hygiene, not a secret.
func (s *Server) handlePasswordLogout(w http.ResponseWriter, r *http.Request) {
	redirectTo := ""
	switch r.Method {
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, translate(requestLanguage(r), "bad form"), http.StatusBadRequest)
			return
		}
		if !s.validCSRF(r) {
			// Stale /account page: nothing is revoked; a fresh copy of the
			// page carries the live token and its Sign out button works.
			http.Redirect(w, r, logoutLocation(r, "/account"), http.StatusSeeOther)
			return
		}
		redirectTo = r.FormValue("redirect_to")
	case http.MethodGet:
		// Any registered application may start a logout, disabled ones
		// included: their users still hold sessions that should end (and the
		// fan-out below reaches disabled apps too). A database error is a
		// 500, never folded into "unknown client".
		if _, err := s.store.ApplicationByID(r.Context(), r.URL.Query().Get("client_id")); err != nil {
			if errors.Is(err, store.ErrApplicationNotFound) {
				http.Error(w, translate(requestLanguage(r), "invalid logout request"), http.StatusBadRequest)
				return
			}
			log.Printf("logout client lookup: %v", err)
			http.Error(w, translate(requestLanguage(r), "sign-out failed, please try again"), http.StatusInternalServerError)
			return
		}
		redirectTo = "/?notice=signed_out"
	default:
		http.Error(w, translate(requestLanguage(r), "method not allowed"), http.StatusMethodNotAllowed)
		return
	}
	now := time.Now()
	if c, err := r.Cookie(s.cfg.PasswordCookieName); err == nil && c.Value != "" {
		userID, err := s.store.RevokeAllAuthSessionsByToken(r.Context(), hashSecret(c.Value), now.Unix(), "user_logout")
		if err != nil {
			// Fail closed: keep the cookie so the user can retry, and do not
			// claim a sign-out the database did not record. A stolen copy of
			// this session would otherwise stay valid while the user believes
			// it is gone.
			log.Printf("logout revoke: %v", err)
			http.Error(w, translate(requestLanguage(r), "sign-out failed, please try again"), http.StatusInternalServerError)
			return
		}
		if userID != "" {
			_ = s.store.RecordAudit(r.Context(), "session.logged_out", userID, s.rateKey("ip", clientSource(r)), now.Unix())
		}
	}
	// An incomplete login in this browser ends with the sign-out as well.
	if tr, _, ok := s.currentLoginTransaction(r); ok {
		_ = s.store.AbandonAuthTransaction(r.Context(), tr.ID)
	}
	s.clearPasswordCookies(w)
	if redirectTo == "" {
		// API-style callers omit redirect_to and get the bare 204.
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// Keep redirect validation at the final boundary after decorating only
	// Auth-owned logout landings with their display preference.
	dest := s.resolveReturnTo(logoutLocation(r, redirectTo))
	if dest == "" {
		dest = logoutLocation(r, "/")
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

// ── /verify — Caddy forward_auth target ──────────────────────────────

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if s.passwordMode() {
		identity := s.currentPasswordSession(r)
		if identity == nil || store.Assess(identity.Account, identity.Session, s.mfaPolicy(r).Mode) != store.AssuranceOK {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("X-User-ID", identity.Account.ID)
		w.Header().Set("X-User-Email", identity.Account.Email)
		w.Header().Set("X-User-Tenant", emailTenant(identity.Account.Email))
		w.WriteHeader(http.StatusOK)
		return
	}
	sess := s.currentSession(r)
	if sess == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// These are picked up by Caddy's `copy_headers` directive and
	// forwarded to the upstream service so the app code can read who
	// the user is without parsing the cookie itself.
	w.Header().Set("X-User-Email", sess.Email)
	w.Header().Set("X-User-Tenant", sess.Tenant)
	w.WriteHeader(http.StatusOK)
}

// ── /me — JSON view of current session ───────────────────────────────

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	if s.passwordMode() {
		identity := s.currentPasswordSession(r)
		if identity == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false})
			return
		}
		// An incomplete account (forced change, enrollment pending, factor
		// not proven) is not authenticated for any caller's purposes; the
		// state is named so a client can route the person correctly.
		if level := store.Assess(identity.Account, identity.Session, s.mfaPolicy(r).Mode); level != store.AssuranceOK {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false, "state": level.String()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": true,
			"sub":           identity.Account.ID,
			"email":         identity.Account.Email,
			"amr":           identity.Session.AMR,
			"exp":           identity.Session.AbsoluteExpiresAt.Unix(),
		})
		return
	}
	sess := s.currentSession(r)
	if sess == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"email":         sess.Email,
		"tenant":        sess.Tenant,
		"exp":           sess.Exp,
	})
}

// handleHealth is what the updater and the proxy watch: it answers ok only
// when the database answers too, so a build that starts but cannot reach
// its store is not declared healthy.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		log.Printf("healthz: database: %v", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

// ── cookie helpers ───────────────────────────────────────────────────

func (s *Server) setSessionCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    tok,
		Path:     "/",
		Domain:   s.cfg.CookieDomain,
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
		Secure:   s.cfg.CookieSecure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    "",
		Path:     "/",
		Domain:   s.cfg.CookieDomain,
		MaxAge:   -1,
		Secure:   s.cfg.CookieSecure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) currentSession(r *http.Request) *token.Session {
	c, err := r.Cookie(s.cfg.CookieName)
	if err != nil {
		return nil
	}
	sess, err := token.VerifySession(s.cfg.PublicKey, c.Value)
	if err != nil {
		return nil
	}
	// A cookie signed out at /logout stays refused until it expires. A
	// database error fails closed: no identity is vouched for unchecked.
	revoked, err := s.store.SessionTokenRevoked(r.Context(), hashSecret(c.Value))
	if err != nil {
		logUnlessCancelled("session revocation check", err)
		return nil
	}
	if revoked {
		return nil
	}
	return sess
}

type passwordIdentity struct {
	Account store.Account
	Session store.AuthSession
}

func (s *Server) passwordMode() bool { return s.cfg.LoginMode == "password" }

func (s *Server) issuePasswordSession(w http.ResponseWriter, r *http.Request, account store.Account, now time.Time) error {
	raw, err := randomSecret(32)
	if err != nil {
		return err
	}
	csrf, err := randomSecret(32)
	if err != nil {
		return err
	}
	idle := now.Add(s.cfg.PasswordIdleTTL)
	absolute := now.Add(s.cfg.PasswordAbsoluteTTL)
	if idle.After(absolute) {
		idle = absolute
	}
	if err := s.store.CreateAuthSession(r.Context(), hashSecret(raw), account.ID, account.PasswordHash,
		now.Unix(), idle.Unix(), absolute.Unix()); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: s.cfg.PasswordCookieName, Value: raw, Path: "/",
		MaxAge: int(s.cfg.PasswordAbsoluteTTL.Seconds()), Expires: absolute,
		Secure: s.cfg.CookieSecure, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	s.setCSRFCookie(w, csrf)
	return nil
}

func (s *Server) currentPasswordSession(r *http.Request) *passwordIdentity {
	c, err := r.Cookie(s.cfg.PasswordCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	a, sess, err := s.store.ValidateAuthSession(r.Context(), hashSecret(c.Value), time.Now().Unix(),
		s.cfg.PasswordIdleTTL, sessionTouchInterval)
	if err != nil {
		return nil
	}
	return &passwordIdentity{Account: a, Session: sess}
}

// sessionTouchInterval bounds how often a validated session writes its
// last-seen and idle-expiry columns. Every request reads the session; only a
// request more than this long after the previous touch writes. The idle
// timeout therefore behaves as "idle limit minus at most one interval", never
// longer, and a burst of requests from one page load costs one write.
//
// Convention for every service that keeps its own sessions after the central
// handoff (Auth and every application built so far): one minute. It is short enough
// that the stated idle limit stays accurate to the minute, and long enough to
// collapse a page's burst of requests into a single write. Do not make it
// configurable; it is a property of the storage pattern, not a policy knob.
const sessionTouchInterval = time.Minute

const csrfCookieName = "__Host-auth_csrf"

func (s *Server) effectiveCSRFCookieName() string {
	if s.cfg.CookieSecure {
		return csrfCookieName
	}
	return "auth_csrf"
}

func (s *Server) ensureCSRFCookie(w http.ResponseWriter, r *http.Request) (string, error) {
	if c, err := r.Cookie(s.effectiveCSRFCookieName()); err == nil && len(c.Value) >= 32 {
		return c.Value, nil
	}
	return s.rotateCSRFCookie(w)
}

func (s *Server) rotateCSRFCookie(w http.ResponseWriter) (string, error) {
	raw, err := randomSecret(32)
	if err != nil {
		return "", err
	}
	s.setCSRFCookie(w, raw)
	return raw, nil
}

func (s *Server) setCSRFCookie(w http.ResponseWriter, raw string) {
	http.SetCookie(w, &http.Cookie{
		Name: s.effectiveCSRFCookieName(), Value: raw, Path: "/",
		MaxAge: int(s.cfg.PasswordAbsoluteTTL.Seconds()), Secure: s.cfg.CookieSecure,
		// The token reaches the browser inside the rendered form, so script
		// never needs to read this cookie. HttpOnly keeps it out of reach
		// of any script that does run on the page.
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) validCSRF(r *http.Request) bool {
	c, err := r.Cookie(s.effectiveCSRFCookieName())
	if err != nil || c.Value == "" {
		return false
	}
	submitted := r.FormValue("csrf_token")
	return len(submitted) == len(c.Value) && subtle.ConstantTimeCompare([]byte(submitted), []byte(c.Value)) == 1
}

func (s *Server) clearPasswordCookies(w http.ResponseWriter) {
	// The incomplete-login cookie goes too: a sign-out (or a sign-in that
	// starts over) leaves no half-finished login behind in the browser.
	for _, cookie := range []http.Cookie{
		{Name: s.cfg.PasswordCookieName, HttpOnly: true},
		{Name: s.effectiveCSRFCookieName(), HttpOnly: true},
		{Name: s.loginTxCookieName(), HttpOnly: true},
	} {
		cookie.Value = ""
		cookie.Path = "/"
		cookie.MaxAge = -1
		cookie.Expires = time.Unix(1, 0)
		cookie.Secure = s.cfg.CookieSecure
		cookie.SameSite = http.SameSiteLaxMode
		http.SetCookie(w, &cookie)
	}
}

func randomSecret(bytes int) (string, error) {
	b := make([]byte, bytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashSecret(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// rateKey derives the stored key for a rate-limit bucket or audit source.
// It is an HMAC under a per-deployment secret, so a leaked database does not
// let anyone recover client IPs (or confirm email guesses) by hashing a
// dictionary. Session tokens use plain hashSecret instead: they are already
// 256 random bits and gain nothing from a key.
func (s *Server) rateKey(kind, value string) string {
	m := hmac.New(sha256.New, s.rateKeyMAC)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write([]byte(strings.ToLower(strings.TrimSpace(value))))
	return hex.EncodeToString(m.Sum(nil))
}

// clientSource is the client as rate limits and audit sources key it (always
// through rateKey): an IPv4 address exactly, an IPv6 address as its /64.
// An IPv6 subscriber is normally given a whole /64, so keying by the full
// address would hand one client 2^64 separate budgets to rotate through. An
// IPv4-mapped IPv6 address is the IPv4 address it carries. Anything that is
// not an address is kept as given.
func clientSource(r *http.Request) string {
	raw := clientIP(r)
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return raw
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	network, err := addr.WithZone("").Prefix(64)
	if err != nil {
		return raw
	}
	return network.String()
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	// The production listener is loopback-only behind Caddy. Trust its
	// forwarded client address only when the immediate peer is loopback;
	// a mistakenly public listener must not permit rate-limit spoofing.
	//
	// Use the LAST hop, not the first: a reverse proxy appends the address
	// it actually saw, while any earlier entries arrived from the client and
	// are attacker-controlled. Caddy strips untrusted X-Forwarded-For by
	// default, but the limiter must not depend on that setting staying put.
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
			hops := strings.Split(forwarded, ",")
			if last := strings.TrimSpace(hops[len(hops)-1]); last != "" {
				return last
			}
		}
	}
	return host
}

// ── helpers ──────────────────────────────────────────────────────────

// defaultDest is where we send a user when no valid return_to was given:
// the configured AUTH_DEFAULT_RETURN_TO (which defaults to the stack's
// home service, home.<cookie-domain>) if it passes the allowlist, else
// the local /me JSON view. Re-validating through resolveReturnTo means a
// misconfigured default can never become an open redirect.
func (s *Server) defaultDest() string {
	if d := s.resolveReturnTo(s.cfg.DefaultReturnTo); d != "" {
		return d
	}
	if s.passwordMode() {
		return "/account"
	}
	return "/me"
}

// resolveReturnTo validates a candidate post-login URL against the
// configured allowlist. Returns "" for anything not allowed; the
// caller picks a safe default.
//
// Accepts absolute URLs (must match an allowed host, and be https when
// cookies are secure) and absolute paths (those serve from the auth host
// itself, so they're always safe).
func (s *Server) resolveReturnTo(raw string) string {
	if raw == "" {
		return ""
	}
	// Browsers follow the WHATWG URL parser, which treats a backslash like a
	// forward slash: a Location of "/\evil.com" is scheme-relative and lands
	// on evil.com even though Go's url.Parse (and the "//" check below) sees a
	// plain path. Control characters have no place in a redirect target
	// either. Reject both up front so every later check reasons about the
	// same URL the browser will.
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c == '\\' || c < 0x20 || c == 0x7f {
			return ""
		}
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") && !strings.HasPrefix(raw, `/\`) {
		// Relative URL pointing at the auth host. Allowed.
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		// Userinfo ("https://allowed.example.com@evil.com/") only exists to
		// confuse allowlists; no legitimate application is addressed that way.
		return ""
	}
	// Plain http only in development: with secure cookies (production) the
	// hop after sign-in must not leave TLS, matching the issuer's own scheme.
	if u.Scheme != "https" && (u.Scheme != "http" || s.cfg.CookieSecure) {
		return ""
	}
	for _, h := range s.cfg.ReturnToHosts {
		if hostMatches(u.Host, h) {
			return u.String()
		}
	}
	return ""
}

// hostMatches supports exact-host entries and ".example.com" wildcard
// suffix entries (matches example.com and any subdomain).
func hostMatches(host, pattern string) bool {
	host = strings.ToLower(host)
	pattern = strings.ToLower(pattern)
	if strings.HasPrefix(pattern, ".") {
		bare := pattern[1:]
		return host == bare || strings.HasSuffix(host, "."+bare)
	}
	return host == pattern
}

func (s *Server) absoluteURL(r *http.Request, path string) string {
	scheme := "https"
	if !s.cfg.CookieSecure {
		scheme = "http"
	}
	host := r.Host
	if s.cfg.Hostname != "" && s.cfg.Hostname != "localhost" {
		host = s.cfg.Hostname
	}
	return scheme + "://" + host + path
}

// emailTenant is the domain part of an address, the only part of it that is
// ever logged. It strips CR and LF itself (logSafe) so a tenant can go into a
// log line whatever validation its caller did.
func emailTenant(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return ""
	}
	return logSafe(strings.ToLower(email[at+1:]))
}

// redactedError is err's text with any email address in it replaced: a
// provider's refusal can quote the recipient.
func redactedError(err error) string {
	return email.RedactAddresses(err.Error())
}

// logSafe removes line breaks from a value bound for a log line, so it can
// never end the line and start a forged one.
func logSafe(v string) string {
	return strings.ReplaceAll(strings.ReplaceAll(v, "\n", ""), "\r", "")
}

// logRequests is the only middleware: status + duration + remote addr +
// method + path. Avoids dragging in a real logger; structured logging
// can come later if any operator asks for it.
//
// Every request-controlled field is written in an escaped form: the path as
// the browser would send it (r.URL.Path is percent-DECODED, so an encoded
// newline in the request would otherwise start a forged log line), and the
// method through logField.
func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusRecorder{ResponseWriter: w, status: 200}
		h.ServeHTTP(rw, r)
		log.Printf("%s %s %s %d %s",
			logField(r.RemoteAddr), logField(r.Method), logField(r.URL.EscapedPath()), rw.status, time.Since(start))
	})
}

// logField makes a request-supplied value safe for one space-separated log
// line: control characters, spaces, backslashes and non-ASCII bytes are
// written as \xNN, so the value can neither end the line nor pose as another
// field. Ordinary printable ASCII passes unchanged.
func logField(v string) string {
	clean := true
	for i := 0; i < len(v); i++ {
		if c := v[i]; c <= 0x20 || c >= 0x7f || c == '\\' {
			clean = false
			break
		}
	}
	if clean {
		if v == "" {
			return "-"
		}
		return logSafe(v) // already free of CR/LF; kept as the visible barrier
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c <= 0x20 || c >= 0x7f || c == '\\' {
			fmt.Fprintf(&b, "\\x%02x", c)
			continue
		}
		b.WriteByte(c)
	}
	return logSafe(b.String())
}

// render executes an HTML page under two Content-Security-Policies, sent as
// one comma-separated header so the browser enforces both:
//
//   - the page policy: scripts and styles only from this origin ('self', so
//     no inline <script>, <style>, style="" or on*= handler can run), fonts
//     from this origin, images from this origin or data: (the enrollment QR),
//     no <base>, no framing;
//   - a nonce policy: every <script> and <link rel=stylesheet> must also
//     carry this response's nonce, so injected markup cannot load even one
//     of our own same-origin files.
//
// A resource must satisfy both. The pages themselves contain no inline code;
// their CSS and JavaScript are embedded static files (assets.go). No
// form-action directive: browsers apply it to the redirect that follows a
// form post, which would break the post-login bounce to a client
// application host.
func (s *Server) render(w http.ResponseWriter, name string, data map[string]any) error {
	return s.renderStatus(w, 0, name, data)
}

// renderStatus is render with an explicit status code. Headers (the nonce
// CSP, the content type) are set before the status is written, because
// anything set after WriteHeader is silently dropped; status 0 leaves the
// implicit 200.
func (s *Server) renderStatus(w http.ResponseWriter, status int, name string, data map[string]any) error {
	nonce, err := randomSecret(16)
	if err != nil {
		return err
	}
	s.decorate(data)
	// Do not add form-action 'self' without changing the handoff flow:
	// Chromium also checks redirects after a form submission, including
	// the 303 chain from sign-in through /authorize to an application's
	// callback. A same-origin form action alone does not make it safe.
	w.Header().Set("Content-Security-Policy", pageCSP+", script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", languageOf(w))
	if status != 0 {
		w.WriteHeader(status)
	}
	data["Nonce"] = nonce
	lang := languageOf(w)
	data["LanguageCanChange"] = false
	if localized, ok := w.(*languageWriter); ok {
		data["LanguageCanChange"] = localized.canChange
		data["LanguageQuery"] = localized.query
	}
	return s.tmpl[lang].ExecuteTemplate(w, name, data)
}

// pageCSP is the first of the two page policies (see render).
const pageCSP = "default-src 'none'; script-src 'self'; style-src 'self'; " +
	"font-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'"

// decorate adds the branding fields every page template reads. Without a
// bundle the wordmark is the prose brand name and the rest is empty, which
// renders exactly the pre-bundle pages. BrandCSSURL points at the bundle's
// palette overrides, which the branding package validated against a strict
// grammar at load and Handler serves as a stylesheet.
func (s *Server) decorate(data map[string]any) {
	data["Wordmark"] = BrandName(s.cfg)
	data["LogoURL"] = ""
	data["BrandCSSURL"] = ""
	data["LoginTitle"] = ""
	data["LoginTagline"] = ""
	b := s.cfg.Brand
	if b == nil {
		return
	}
	if len(b.Logo) > 0 {
		data["LogoURL"] = "/brand/logo?v=" + brandLogoVersion(b.Logo)
	}
	data["BrandCSSURL"] = brandCSSPath(b.CSS)
	data["LoginTitle"] = b.LoginTitle
	data["LoginTagline"] = b.LoginTagline
}

// BrandName is the wordmark the pages show: the bundle's app_name when one
// is configured, AUTH_BRAND_NAME otherwise. Emails use AUTH_BRAND_NAME alone.
func BrandName(cfg *config.Config) string {
	if cfg.Brand != nil && cfg.Brand.AppName != "" {
		return cfg.Brand.AppName
	}
	return cfg.BrandName
}

// handleBrandLogo serves the bundle's mark from the bytes captured at load
// (containment- and size-checked then), so nothing on disk is consulted per
// request and a later bundle change cannot redirect this route to another
// file. SVG can carry script, so the response is sandboxed in case someone
// opens it directly rather than as an <img>.
func (s *Server) handleBrandLogo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, translate(requestLanguage(r), "method not allowed"), http.StatusMethodNotAllowed)
		return
	}
	b := s.cfg.Brand
	if b == nil || len(b.Logo) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", b.LogoContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	// Pages link /brand/logo?v=<content hash>, which is immutable: a new mark
	// changes the URL. The bare or stale URL (kept for anything that
	// hard-coded it) must revalidate, so it never pins an old mark.
	if r.URL.Query().Get("v") == brandLogoVersion(b.Logo) {
		w.Header().Set("Cache-Control", immutableCache)
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	w.Header().Del("Pragma")
	http.ServeContent(w, r, "", s.started, bytes.NewReader(b.Logo))
}

// writeJSON encodes v with encoding/json so every string is escaped by JSON
// rules. fmt's %q is Go-syntax quoting and can emit \a or \xNN, which a
// JSON parser rejects.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		// Pages replace this with a nonce policy in render(); JSON,
		// redirects, and errors keep the closed default.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(c int) {
	s.status = c
	s.ResponseWriter.WriteHeader(c)
}
