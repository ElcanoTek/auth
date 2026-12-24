package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/elcanotek/auth/internal/mfa"
	"github.com/elcanotek/auth/internal/store"
)

// The operator CLI is exercised as the real binary: every command an
// administrator runs on the box (accounts, two-factor policy and reset,
// applications, audit, keys) against a throwaway data directory, with the
// database state checked through the store afterwards.

var cliBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "auth-admin-e2e")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cliBin = filepath.Join(dir, "auth-admin")
	build := exec.Command("go", "build", "-o", cliBin, ".")
	build.Env = append(os.Environ(), "GOFLAGS=-buildvcs=false")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build auth-admin: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type cli struct {
	t       *testing.T
	dataDir string
	env     []string
}

func newCLI(t *testing.T) *cli {
	t.Helper()
	dataDir := t.TempDir()
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	seed := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	return &cli{t: t, dataDir: dataDir, env: []string{
		"AUTH_DATA_DIR=" + dataDir, "AUTH_MFA_KEY=" + key, "AUTH_MFA_KEY_ID=1", "AUTH_SIGNING_KEY=" + seed,
		"AUTH_BRAND_NAME=Northwind", "AUTH_HOSTNAME=auth.example.test", "SUDO_USER=operator",
	}}
}

// run executes the CLI; stdin is fed the given lines (passwords).
func (c *cli) run(stdin string, args ...string) (string, int) {
	c.t.Helper()
	cmd := exec.Command(cliBin, args...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + c.dataDir}, c.env...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		c.t.Fatalf("run %v: %v", args, err)
	}
	return string(out), code
}

func (c *cli) must(stdin string, args ...string) string {
	c.t.Helper()
	out, code := c.run(stdin, args...)
	if code != 0 {
		c.t.Fatalf("%v exited %d:\n%s", args, code, out)
	}
	return out
}

func (c *cli) store() *store.Store {
	c.t.Helper()
	st, err := store.Open(c.dataDir)
	if err != nil {
		c.t.Fatal(err)
	}
	c.t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestCLIAccountsLifecycle(t *testing.T) {
	c := newCLI(t)
	const pw = "a long enough passphrase 123\na long enough passphrase 123\n"
	out := c.must(pw, "user", "create", "alice@example.com")
	if !strings.Contains(out, "created alice@example.com") || !strings.Contains(out, "password change required") {
		t.Fatalf("create:\n%s", out)
	}
	// A weak or mismatched password is refused before anything is written.
	if out, code := c.run("short\nshort\n", "user", "create", "bob@example.com"); code == 0 || !strings.Contains(strings.ToLower(out), "password") {
		t.Fatalf("weak password accepted: %d\n%s", code, out)
	}
	if out, code := c.run("a long enough passphrase 123\ndifferent passphrase 123456\n", "user", "create", "bob@example.com"); code == 0 || !strings.Contains(strings.ToLower(out), "match") {
		t.Fatalf("mismatch accepted: %d\n%s", code, out)
	}
	// Duplicate is a clear error, not a crash.
	if out, code := c.run(pw, "user", "create", "alice@example.com"); code == 0 || !strings.Contains(strings.ToLower(out), "exist") {
		t.Fatalf("duplicate: %d\n%s", code, out)
	}
	c.must(pw, "user", "create", "bob@example.com")
	c.must("", "user", "admin", "alice@example.com", "on")
	c.must("", "user", "team", "bob@example.com", "Trading")
	list := c.must("", "user", "list")
	for _, want := range []string{"alice@example.com", "true", "Trading", "Not enrolled", "two-factor policy: Optional"} {
		if !strings.Contains(list, want) {
			t.Fatalf("list lacks %q:\n%s", want, list)
		}
	}
	st := c.store()
	ctx := context.Background()
	alice, err := st.PasswordAccountByEmail(ctx, "alice@example.com")
	if err != nil || !alice.IsAdmin || !alice.MustChangePassword {
		t.Fatalf("alice after create/admin: %+v %v", alice, err)
	}
	// Disable and enable round-trip, with the last-admin guard.
	if out, code := c.run("", "user", "disable", "alice@example.com"); code == 0 || !strings.Contains(strings.ToLower(out), "admin") {
		t.Fatalf("last admin disabled: %d\n%s", code, out)
	}
	c.must("", "user", "disable", "bob@example.com")
	if bob, _ := st.PasswordAccountByEmail(ctx, "bob@example.com"); bob.DisabledAt == nil {
		t.Fatal("bob not disabled")
	}
	c.must("", "user", "enable", "bob@example.com")
	if bob, _ := st.PasswordAccountByEmail(ctx, "bob@example.com"); bob.DisabledAt != nil {
		t.Fatal("bob not enabled")
	}
	// set-password revokes sessions and forces a change; unknown account is an error.
	c.must(pw, "user", "set-password", "bob@example.com")
	if out, code := c.run("", "user", "show", "nobody@example.com"); code == 0 || !strings.Contains(strings.ToLower(out), "not found") {
		t.Fatalf("unknown show: %d\n%s", code, out)
	}
	show := c.must("", "user", "show", "bob@example.com")
	if !strings.Contains(show, "bob@example.com") || !strings.Contains(strings.ToLower(show), "two-factor") {
		t.Fatalf("show:\n%s", show)
	}
	// Audit lists the CLI's own actions with the operator's name.
	audit := c.must("", "audit", "list", "bob@example.com", "20")
	if !strings.Contains(audit, "account.created") {
		t.Fatalf("audit:\n%s", audit)
	}
}

func TestCLITwoFactorPolicyRequirementAndReset(t *testing.T) {
	c := newCLI(t)
	const pw = "a long enough passphrase 123\na long enough passphrase 123\n"
	c.must(pw, "user", "create", "alice@example.com")
	c.must("", "user", "admin", "alice@example.com", "on")
	c.must(pw, "user", "create", "bob@example.com")
	st := c.store()
	ctx := context.Background()
	// Policy: show, set, refuse garbage, and the effect on unenrolled accounts.
	if out := c.must("", "mfa", "policy"); !strings.Contains(out, "optional") {
		t.Fatalf("policy show:\n%s", out)
	}
	if out, code := c.run("", "mfa", "policy", "sometimes"); code == 0 {
		t.Fatalf("garbage policy accepted:\n%s", out)
	}
	out := c.must("", "mfa", "policy", "admins")
	if !strings.Contains(out, "Required for administrators") {
		t.Fatalf("set admins:\n%s", out)
	}
	if p, _ := st.MFAPolicy(ctx); p.Mode != mfa.ModeAdmins {
		t.Fatalf("policy = %s", p.Mode)
	}
	// The policy audit names the CLI operator.
	events, _ := st.RecentAuditEvents(ctx, "", 50)
	found := false
	for _, e := range events {
		if e.EventType == "mfa.policy_changed" && strings.Contains(e.Metadata, "cli:operator") {
			found = true
		}
	}
	if !found {
		t.Fatalf("policy change not attributed to cli:operator: %+v", events)
	}
	c.must("", "mfa", "policy", "optional")
	// Per-account requirement.
	out = c.must("", "user", "mfa-required", "bob@example.com", "on")
	if !strings.Contains(out, "required for bob@example.com") {
		t.Fatalf("require:\n%s", out)
	}
	if bob, _ := st.PasswordAccountByEmail(ctx, "bob@example.com"); !bob.MFARequired {
		t.Fatal("bob not required")
	}
	c.must("", "user", "mfa-required", "bob@example.com", "off")
	if bob, _ := st.PasswordAccountByEmail(ctx, "bob@example.com"); bob.MFARequired {
		t.Fatal("bob still required")
	}
	// Reset: refuses without a reason, refuses an unenrolled account, works on
	// an enrolled one and leaves it required.
	if out, code := c.run("", "user", "mfa-reset", "bob@example.com"); code == 0 || !strings.Contains(strings.ToLower(out), "reason") {
		t.Fatalf("reset without reason: %d\n%s", code, out)
	}
	if out, code := c.run("", "user", "mfa-reset", "bob@example.com", "--reason", "lost phone"); code == 0 || !strings.Contains(strings.ToLower(out), "no authenticator") {
		t.Fatalf("reset unenrolled: %d\n%s", code, out)
	}
	bob, _ := st.PasswordAccountByEmail(ctx, "bob@example.com")
	now := time.Now().Unix()
	if err := st.CreatePendingAuthenticator(ctx, "f-bob", bob.ID, "", []byte("sealed"), "1", now, now+600); err != nil {
		t.Fatal(err)
	}
	var hashes []string
	for i := 0; i < mfa.RecoveryCodeCount; i++ {
		hashes = append(hashes, mfa.HashRecoveryCode(fmt.Sprintf("cli-%02d", i)))
	}
	if _, err := st.ActivateAuthenticator(ctx, "f-bob", bob.ID, 1, hashes, "set", "", nil, now); err != nil {
		t.Fatal(err)
	}
	out = c.must("", "user", "mfa-reset", "bob@example.com", "--reason", "lost phone, verified by call")
	if !strings.Contains(out, "removed the authenticator for bob@example.com and signed them out everywhere") {
		t.Fatalf("reset:\n%s", out)
	}
	bob, _ = st.PasswordAccountByEmail(ctx, "bob@example.com")
	if bob.MFAEnrolled || !bob.MFARequired {
		t.Fatalf("bob after reset: enrolled=%v required=%v", bob.MFAEnrolled, bob.MFARequired)
	}
	// Without a key, tightening is refused before anything changes.
	c.env = append(c.env, "AUTH_MFA_KEY=")
	if out, code := c.run("", "mfa", "policy", "everyone"); code == 0 || !strings.Contains(out, "AUTH_MFA_KEY") {
		t.Fatalf("policy without key: %d\n%s", code, out)
	}
	if p, _ := st.MFAPolicy(ctx); p.Mode != mfa.ModeOptional {
		t.Fatal("policy changed without a key")
	}
}

// `mfa policy --if-new` is bootstrap's first-install default: it sets the
// policy on a new deployment and leaves every other one exactly as it is.
func TestCLITwoFactorPolicyIfNew(t *testing.T) {
	ctx := context.Background()
	const pw = "a long enough passphrase 123\na long enough passphrase 123\n"

	// New deployment: set, attributed to the operator; a rerun keeps it.
	c := newCLI(t)
	if out := c.must("", "mfa", "policy", "--if-new", "admins"); !strings.Contains(out, "two-factor policy is now admins (Required for administrators) on this new deployment") {
		t.Fatalf("new deployment:\n%s", out)
	}
	st := c.store()
	if p, _ := st.MFAPolicy(ctx); p.Mode != mfa.ModeAdmins {
		t.Fatalf("policy = %s", p.Mode)
	}
	events, _ := st.RecentAuditEvents(ctx, "", 10)
	if len(events) != 1 || !strings.Contains(events[0].Metadata, "cli:operator") {
		t.Fatalf("audit = %+v", events)
	}
	if out := c.must("", "mfa", "policy", "--if-new", "everyone"); !strings.Contains(out, "admins (Required for administrators), set earlier; left as it is") {
		t.Fatalf("rerun:\n%s", out)
	}
	if p, _ := st.MFAPolicy(ctx); p.Mode != mfa.ModeAdmins {
		t.Fatalf("rerun changed the policy to %s", p.Mode)
	}

	// An explicit choice stays: optional (relaxed from admins) and everyone.
	for _, explicit := range []string{"optional", "everyone"} {
		c := newCLI(t)
		c.must("", "mfa", "policy", "admins")
		c.must("", "mfa", "policy", explicit)
		if out := c.must("", "mfa", "policy", "--if-new", "admins"); !strings.Contains(out, "two-factor policy: "+explicit+" (") || !strings.Contains(out, "left as it is") {
			t.Fatalf("explicit %s:\n%s", explicit, out)
		}
		if p, _ := c.store().MFAPolicy(ctx); string(p.Mode) != explicit {
			t.Fatalf("explicit %s became %s", explicit, p.Mode)
		}
	}

	// A deployment with accounts that never set a policy is left alone.
	c = newCLI(t)
	c.must(pw, "user", "create", "alice@example.com")
	c.must("", "user", "admin", "alice@example.com", "on")
	if out := c.must("", "mfa", "policy", "--if-new", "admins"); !strings.Contains(out, "optional (Optional), never set; left as it is because accounts already exist") {
		t.Fatalf("in use:\n%s", out)
	}
	if p, _ := c.store().MFAPolicy(ctx); p.Mode != mfa.ModeOptional || p.Revision != 0 {
		t.Fatalf("in use: policy = %+v", p)
	}

	// No mode, or no key for a requiring mode: refused, nothing stored.
	c = newCLI(t)
	if out, code := c.run("", "mfa", "policy", "--if-new"); code == 0 || !strings.Contains(out, "usage") {
		t.Fatalf("no mode: %d\n%s", code, out)
	}
	c.env = append(c.env, "AUTH_MFA_KEY=")
	if out, code := c.run("", "mfa", "policy", "--if-new", "admins"); code == 0 || !strings.Contains(out, "AUTH_MFA_KEY") {
		t.Fatalf("no key: %d\n%s", code, out)
	}
	if p, _ := c.store().MFAPolicy(ctx); p.Revision != 0 {
		t.Fatalf("no key: policy = %+v", p)
	}
}

func TestCLIApplicationsAndKeys(t *testing.T) {
	c := newCLI(t)
	out := c.must("", "app", "create", "fleet", "https://fleet.example.com/api/auth/oidc/callback", "https://fleet.example.com/signed-out")
	if !strings.Contains(out, "fleet") || !strings.Contains(strings.ToLower(out), "secret") {
		t.Fatalf("app create:\n%s", out)
	}
	// The printed secret is the only copy: the store holds a hash.
	st := c.store()
	app, err := st.ApplicationByID(context.Background(), "fleet")
	if err != nil || app.ClientSecretHash == "" || strings.Contains(out, app.ClientSecretHash) {
		t.Fatalf("app record: %+v %v", app, err)
	}
	if out, code := c.run("", "app", "create", "fleet", "https://fleet.example.com/cb"); code == 0 {
		t.Fatalf("duplicate app accepted:\n%s", out)
	}
	if out, code := c.run("", "app", "create", "bad", "http://insecure.example.com/cb"); code == 0 {
		t.Fatalf("plain-http callback accepted:\n%s", out)
	}
	if _, err := st.ApplicationByID(context.Background(), "bad"); err == nil {
		t.Fatal("an application with a plain-http callback was recorded")
	}
	list := c.must("", "app", "list")
	if !strings.Contains(list, "fleet") {
		t.Fatalf("app list:\n%s", list)
	}
	rotated := c.must("", "app", "rotate-secret", "fleet")
	app2, _ := st.ApplicationByID(context.Background(), "fleet")
	if app2.ClientSecretHash == app.ClientSecretHash || !strings.Contains(strings.ToLower(rotated), "secret") {
		t.Fatal("rotate-secret did not change the hash")
	}
	c.must("", "app", "disable", "fleet")
	if a, _ := st.ApplicationByID(context.Background(), "fleet"); a.DisabledAt == nil {
		t.Fatal("app not disabled")
	}
	c.must("", "app", "enable", "fleet")
	// Keys: keygen prints a pair, pubkey derives the public half of the configured seed.
	kg := c.must("", "keygen")
	if !strings.Contains(kg, "AUTH_SIGNING_KEY=") || !strings.Contains(kg, "AUTH_SIGNING_PUBKEY=") {
		t.Fatalf("keygen:\n%s", kg)
	}
	pk := c.must("", "pubkey")
	if !strings.Contains(pk, "AUTH_SIGNING_PUBKEY=") {
		t.Fatalf("pubkey:\n%s", pk)
	}
	mk := c.must("", "mfa", "keygen")
	if !strings.Contains(mk, "AUTH_MFA_KEY=") || !strings.Contains(mk, "AUTH_MFA_KEY_ID=1") {
		t.Fatalf("mfa keygen:\n%s", mk)
	}
	// Nothing printed by keygen is stored anywhere: the data dir has only the database.
	entries, _ := os.ReadDir(c.dataDir)
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "state.db") {
			t.Fatalf("unexpected file in data dir: %s", e.Name())
		}
	}
	// Domains (magic-link allowlist) still administrable.
	c.must("", "domain", "add", "example.com")
	if d := c.must("", "domain", "list"); !strings.Contains(d, "example.com") {
		t.Fatalf("domain list:\n%s", d)
	}
}

func settingsSnapshot(t *testing.T, st *store.Store) string {
	t.Helper()
	ctx := context.Background()
	access, err := st.AllApplicationAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := st.AllApplicationAccessSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	accounts, err := st.ListPasswordAccounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range accounts {
		p, _, _ := st.AccessProvisioningState(ctx, a.ID, "fleet")
		fmt.Fprintf(&b, "%s %v %v %d\n", a.Email, access[a.ID], settings[a.ID], p.Version)
	}
	return b.String()
}

func TestCLITeamSyncImportTeams(t *testing.T) {
	c := newCLI(t)
	c.must("", "app", "create", "fleet", "https://fleet.example.com/api/auth/oidc/callback")
	c.must("", "app", "create", "explorer", "https://explorer.example.com/auth/callback")
	st := c.store()
	ctx := context.Background()
	now := time.Now().Unix()
	mk := func(email, team string, apps ...string) {
		a, err := st.CreatePasswordAccount(ctx, email, "hash", false, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(apps) > 0 {
			if _, _, err := st.SetApplicationAccessWithSettings(ctx, a.ID, apps, map[string]string{"fleet": `{"chat_role":"member","ops_role":"none"}`}, now); err != nil {
				t.Fatal(err)
			}
		}
		if team != "" {
			if err := st.SetAccountTeam(ctx, email, team, now); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("move@example.com", "Elcano Dev", "fleet")
	mk("same@example.com", "Reklaim Internal", "fleet")
	mk("nofleet@example.com", "Elcano Dev", "explorer")
	export := strings.Join([]string{
		`{"email":"move@example.com","enabled":true,"chat_role":"member","ops_role":"none","team":"Reklaim Internal"}`,
		`{"email":"same@example.com","enabled":true,"chat_role":"member","ops_role":"none","team":"Reklaim Internal"}`,
		`{"email":"stranger@example.com","enabled":true,"chat_role":"member","ops_role":"none","team":"testing"}`,
	}, "\n") + "\n"
	teams := func() string {
		accounts, err := st.ListPasswordAccounts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, a := range accounts {
			fmt.Fprintf(&b, "%s=%q ", a.Email, a.Team)
		}
		return b.String()
	}
	if show := c.must("", "app", "show", "fleet"); !strings.Contains(show, "team sync: off") {
		t.Fatalf("app show:\n%s", show)
	}
	// Dry run: the plan, nothing written, sync still off.
	before, beforeSettings := teams(), settingsSnapshot(t, st)
	out := c.must(export, "app", "import-teams", "fleet", "-")
	for _, want := range []string{
		"move@example.com", `set`, `"Elcano Dev" -> "Reklaim Internal"`,
		"same@example.com", "no-op",
		"nofleet@example.com", "clear", `"Elcano Dev" -> (none)`,
		"stranger@example.com", "no Auth account",
		"1 set, 1 clear, 1 no-op, 1 skipped, 0 invalid", "Dry run",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("dry run lacks %q:\n%s", want, out)
		}
	}
	if teams() != before || settingsSnapshot(t, st) != beforeSettings {
		t.Fatal("the dry run wrote to the database")
	}
	if on, _ := st.ApplicationTeamSync(ctx, "fleet"); on {
		t.Fatal("the dry run switched team sync on")
	}
	// An export without teams (an older application) is refused.
	if out, code := c.run(`{"email":"move@example.com","enabled":true,"chat_role":"member","ops_role":"none"}`+"\n", "app", "import-teams", "fleet", "-"); code == 0 || !strings.Contains(out, "no team") {
		t.Fatalf("teamless export exited %d:\n%s", code, out)
	}
	if out, code := c.run(export, "app", "import-teams", "explorer", "-", "--apply"); code == 0 || !strings.Contains(out, "fleet application only") {
		t.Fatalf("explorer import exited %d:\n%s", code, out)
	}
	// An export with a team Auth cannot take applies nothing and leaves sync
	// off, listing the account as invalid.
	bad := `{"email":"move@example.com","enabled":true,"chat_role":"member","ops_role":"none","team":"a\u0001b"}` + "\n"
	if out, code := c.run(bad, "app", "import-teams", "fleet", "-", "--apply"); code == 0 || !strings.Contains(out, "invalid") ||
		!strings.Contains(out, "nothing was applied") {
		t.Fatalf("invalid export exited %d:\n%s", code, out)
	}
	if teams() != before {
		t.Fatal("an invalid export wrote teams")
	}
	if on, _ := st.ApplicationTeamSync(ctx, "fleet"); on {
		t.Fatal("an invalid export switched team sync on")
	}
	// Apply.
	out = c.must(export, "app", "import-teams", "fleet", "-", "--apply")
	if !strings.Contains(out, "Applied. Team sync is on") {
		t.Fatalf("apply:\n%s", out)
	}
	if got := teams(); !strings.Contains(got, `move@example.com="Reklaim Internal"`) || !strings.Contains(got, `nofleet@example.com=""`) || !strings.Contains(got, `same@example.com="Reklaim Internal"`) {
		t.Fatalf("teams after apply: %s", got)
	}
	if show := c.must("", "app", "show", "fleet"); !strings.Contains(show, "team sync: on") {
		t.Fatalf("app show after import:\n%s", show)
	}
	// Manual control, fleet only.
	if out := c.must("", "app", "team-sync", "fleet", "off"); !strings.Contains(out, "team sync off") {
		t.Fatalf("team-sync off:\n%s", out)
	}
	if on, _ := st.ApplicationTeamSync(ctx, "fleet"); on {
		t.Fatal("team sync still on")
	}
	if out, code := c.run("", "app", "team-sync", "explorer", "on"); code == 0 || !strings.Contains(out, "fleet application only") {
		t.Fatalf("explorer team-sync exited %d:\n%s", code, out)
	}
	if out, code := c.run("", "app", "team-sync", "fleet", "maybe"); code == 0 || !strings.Contains(out, "usage") {
		t.Fatalf("bad team-sync arg exited %d:\n%s", code, out)
	}
}

// Membership flows one way, Auth to Fleet: the commands that set up and
// previewed Fleet's account reports are gone, and app show no longer
// mentions reports.
func TestCLIHasNoApplicationReportCommands(t *testing.T) {
	c := newCLI(t)
	c.must("", "app", "create", "fleet", "https://fleet.example.com/api/auth/oidc/callback")
	for _, args := range [][]string{
		{"app", "set-events-secret", "fleet"},
		{"app", "clear-events-secret", "fleet"},
		{"app", "compare", "fleet", "-"},
	} {
		if out, code := c.run("", args...); code == 0 || !strings.Contains(out, "unknown app subcommand") {
			t.Errorf("%v: code %d\n%s", args, code, out)
		}
	}
	if show := c.must("", "app", "show", "fleet"); strings.Contains(show, "account reports") {
		t.Fatalf("app show mentions reports:\n%s", show)
	}
}

// `team list` and `team rename`: a rename relabels every account and, with
// team sync on, queues one rename for Fleet that `app show` reports until it
// is delivered.
func TestCLITeamListAndRename(t *testing.T) {
	c := newCLI(t)
	c.must("", "app", "create", "fleet", "https://fleet.example.com/api/auth/oidc/callback")
	c.must("", "app", "set-backchannel", "fleet", "https://fleet.example.com/api/auth/backchannel-logout")
	c.must("", "app", "team-sync", "fleet", "on")
	st := c.store()
	ctx := context.Background()
	for _, e := range []string{"ann@example.com", "ben@example.com"} {
		if _, err := st.CreatePasswordAccount(ctx, e, "hash", false, time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
		if err := st.SetAccountTeam(ctx, e, "Trading", time.Now().Unix()); err != nil {
			t.Fatal(err)
		}
	}
	if out := c.must("", "team", "list"); !strings.Contains(out, "Trading\t2") {
		t.Fatalf("team list:\n%s", out)
	}
	out := c.must("", "team", "rename", "Trading", "Research")
	if !strings.Contains(out, `renamed team "Trading" into "Research" (2 accounts)`) || !strings.Contains(out, "Fleet gets the rename next") {
		t.Fatalf("team rename:\n%s", out)
	}
	if out := c.must("", "team", "list"); !strings.Contains(out, "Research\t2") || strings.Contains(out, "Trading") {
		t.Fatalf("team list after rename:\n%s", out)
	}
	if show := c.must("", "app", "show", "fleet"); !strings.Contains(show, `team rename pending: "Trading" -> "Research" (version 1`) {
		t.Fatalf("app show:\n%s", show)
	}
	if out, code := c.run("", "team", "rename", "Nobody", "X"); code == 0 || !strings.Contains(out, `no account is on team "Nobody"`) {
		t.Fatalf("unknown team: %d\n%s", code, out)
	}
	// Without a back-channel endpoint the rename waits, and says how to end
	// the wait.
	c.must("", "app", "clear-backchannel", "fleet")
	if out := c.must("", "team", "rename", "Research", "Markets"); !strings.Contains(out, "Fleet has no back-channel endpoint") ||
		!strings.Contains(out, "auth app set-backchannel") || strings.Contains(out, "Fleet gets the rename next") {
		t.Fatalf("team rename without an endpoint:\n%s", out)
	}
	// With team sync off the rename waits for it, and `app show` says pushes
	// are not held.
	c.must("", "app", "team-sync", "fleet", "off")
	if out := c.must("", "team", "rename", "Markets", "Desk"); !strings.Contains(out, "Fleet's team sync is off: the rename waits") {
		t.Fatalf("team rename with sync off:\n%s", out)
	}
	if show := c.must("", "app", "show", "fleet"); !strings.Contains(show, `team rename pending: "Markets" -> "Desk"`) ||
		!strings.Contains(show, "team sync is off: renames wait for it") || strings.Contains(show, "pushes to this application wait") {
		t.Fatalf("app show with sync off:\n%s", show)
	}
}

// `user delete` keeps the account 30 days, lists and shows it as deleted,
// refuses the last administrator, and `user create` brings it back. The
// legacy `user del` only ever touches the magic-link login audit, even when
// a password account has the same email.
// Enabling a disabled account that requires two-factor sign-in needs the
// key, like `user mfa-required on`: without it the account could not enroll
// and the server would refuse to start. Accounts without the requirement,
// and one already enabled, are not held up.
func TestCLIEnableNeedsTheKeyForAnAccountThatRequiresTwoFactor(t *testing.T) {
	c := newCLI(t)
	const pw = "a long enough passphrase 123\na long enough passphrase 123\n"
	for _, email := range []string{"bob@example.com", "carol@example.com", "dave@example.com"} {
		c.must(pw, "user", "create", email)
	}
	c.must("", "user", "mfa-required", "bob@example.com", "on")
	c.must("", "user", "mfa-required", "dave@example.com", "on")
	c.must("", "user", "disable", "bob@example.com")
	c.must("", "user", "disable", "carol@example.com")
	st := c.store()
	ctx := context.Background()

	keyed := c.env
	c.env = append(append([]string(nil), keyed...), "AUTH_MFA_KEY=")
	if out, code := c.run("", "user", "enable", "bob@example.com"); code == 0 || !strings.Contains(out, "enabling bob@example.com, an account that requires two-factor sign-in, needs AUTH_MFA_KEY") {
		t.Fatalf("enable without the key: %d\n%s", code, out)
	}
	if bob, _ := st.PasswordAccountByEmail(ctx, "bob@example.com"); bob.DisabledAt == nil {
		t.Fatal("bob was enabled without the key")
	}
	c.must("", "user", "enable", "carol@example.com")
	c.must("", "user", "enable", "dave@example.com")
	c.must("", "user", "disable", "bob@example.com")
	c.env = keyed
	if out := c.must("", "user", "enable", "bob@example.com"); !strings.Contains(out, "enabled bob@example.com") {
		t.Fatalf("enable with the key:\n%s", out)
	}
	if bob, _ := st.PasswordAccountByEmail(ctx, "bob@example.com"); bob.DisabledAt != nil || !bob.MFARequired {
		t.Fatalf("bob after enable: disabled=%v required=%v", bob.DisabledAt != nil, bob.MFARequired)
	}
}

func TestCLIDeleteListShowAndRestore(t *testing.T) {
	c := newCLI(t)
	const pw = "a long enough passphrase 123\na long enough passphrase 123\n"
	c.must(pw, "user", "create", "alice@example.com")
	c.must(pw, "user", "create", "bob@example.com")
	c.must("", "user", "admin", "alice@example.com", "on")
	c.must("", "user", "team", "bob@example.com", "Trading")
	c.must("", "app", "create", "fleet", "https://fleet.example.test/cb")
	c.must("", "user", "access", "bob@example.com", "fleet", "on")
	c.must("", "user", "mfa-required", "bob@example.com", "on")
	st := c.store()
	ctx := context.Background()
	bob, err := st.PasswordAccountByEmail(ctx, "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}

	if out, code := c.run("", "user", "delete", "alice@example.com"); code == 0 || !strings.Contains(out, "last enabled administrator") {
		t.Fatalf("last admin deleted: %d\n%s", code, out)
	}
	out := c.must("", "user", "delete", "BOB@example.com")
	purge := time.Now().Add(store.DeletedAccountRetention).UTC().Format("2006-01-02")
	for _, want := range []string{"deleted bob@example.com", "signed out everywhere", "removed from fleet", "Kept until " + purge, "auth user create bob@example.com"} {
		if !strings.Contains(out, want) {
			t.Fatalf("delete output lacks %q:\n%s", want, out)
		}
	}
	list := c.must("", "user", "list")
	accountsTable, deletedTable, ok := strings.Cut(list, "DELETED ACCOUNTS")
	if !ok || strings.Contains(accountsTable, "bob@example.com") || !strings.Contains(deletedTable, "bob@example.com") ||
		!strings.Contains(deletedTable, "Trading") || !strings.Contains(deletedTable, purge) {
		t.Fatalf("list:\n%s", list)
	}
	show := c.must("", "user", "show", "bob@example.com")
	if !strings.Contains(show, "status: deleted") || !strings.Contains(show, bob.ID) || !strings.Contains(show, "removed after: "+purge) {
		t.Fatalf("show:\n%s", show)
	}
	if out, code := c.run("", "user", "delete", "bob@example.com"); code == 0 || !strings.Contains(out, "already deleted") {
		t.Fatalf("second delete: %d\n%s", code, out)
	}
	for _, args := range [][]string{{"user", "enable", "bob@example.com"}, {"user", "access", "bob@example.com", "fleet", "on"}} {
		if out, code := c.run("", args...); code == 0 || !strings.Contains(out, "not found") {
			t.Fatalf("%v on a deleted account: %d\n%s", args, code, out)
		}
	}

	// bob's two-factor requirement would come back, so restoring him needs
	// the key, like `user mfa-required on`. Meanwhile it cannot be changed.
	if _, err := st.SetAccountMFARequired(ctx, "bob@example.com", true, "", time.Now().Unix()); err == nil {
		t.Fatal("changed a deleted account's two-factor requirement")
	}
	keyed := c.env
	c.env = nil
	for _, kv := range keyed {
		if !strings.HasPrefix(kv, "AUTH_MFA_KEY=") {
			c.env = append(c.env, kv)
		}
	}
	if out, code := c.run(pw, "user", "create", "bob@example.com"); code == 0 || !strings.Contains(out, "needs AUTH_MFA_KEY") {
		t.Fatalf("restore without the key: %d\n%s", code, out)
	}
	c.env = keyed
	out = c.must(pw, "user", "create", "bob@example.com")
	if !strings.Contains(out, "restored deleted account bob@example.com ("+bob.ID+")") || !strings.Contains(out, "no applications") {
		t.Fatalf("restore:\n%s", out)
	}
	if restored, err := st.PasswordAccountByEmail(ctx, "bob@example.com"); err != nil || restored.ID != bob.ID || restored.Team != "Trading" {
		t.Fatalf("restored = %+v (%v)", restored, err)
	}
	if list := c.must("", "user", "list"); strings.Contains(list, "DELETED ACCOUNTS") {
		t.Fatalf("restored account still listed as deleted:\n%s", list)
	}

	if out, code := c.run("", "user", "delete", "nobody@example.com"); code == 0 || !strings.Contains(out, "no such account") {
		t.Fatalf("unknown delete: %d\n%s", code, out)
	}
	// bob also has a legacy login-audit row: del removes that row and
	// leaves his account alone.
	if err := st.RecordLogin(ctx, "bob@example.com", "example.com", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if out := c.must("", "user", "del", "bob@example.com"); !strings.Contains(out, "removed bob@example.com") {
		t.Fatalf("legacy del:\n%s", out)
	}
	if _, err := st.PasswordAccountByEmail(ctx, "bob@example.com"); err != nil {
		t.Fatalf("legacy del touched the account: %v", err)
	}
	if out, code := c.run("", "user", "del", "bob@example.com"); code == 0 || !strings.Contains(out, "no such user") {
		t.Fatalf("legacy del again: %d\n%s", code, out)
	}
}

// invite and reset-password queue emailed links (the server sends them);
// without an email driver they refuse and point at the temporary-password
// commands.
func TestCLIInviteAndResetPasswordQueueEmailedLinks(t *testing.T) {
	c := newCLI(t)
	const pw = "a long enough passphrase 123\na long enough passphrase 123\n"
	if out, code := c.run("", "user", "invite", "new@example.com"); code == 0 || !strings.Contains(out, "emailed links need AUTH_EMAIL_DRIVER") {
		t.Fatalf("invite without email: %d\n%s", code, out)
	}
	c.env = append(c.env, "AUTH_EMAIL_DRIVER=ses")
	// Configured, but the running server is not sending links yet (not
	// restarted): refused, nothing created.
	if out, code := c.run("", "user", "invite", "new@example.com"); code == 0 || !strings.Contains(out, "not sending emailed links") {
		t.Fatalf("invite with no mailer running: %d\n%s", code, out)
	}
	if err := c.store().RecordMailerRun(context.Background(), time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	out := c.must("", "user", "invite", "New@Example.com")
	if !strings.Contains(out, "created New@Example.com") || !strings.Contains(out, "queued an invite email") || !strings.Contains(out, "works for 7 days once sent") {
		t.Fatalf("invite:\n%s", out)
	}
	st := c.store()
	ctx := context.Background()
	invited, err := st.PasswordAccountByEmail(ctx, "new@example.com")
	if err != nil || !invited.MustChangePassword {
		t.Fatalf("invited = %+v (%v)", invited, err)
	}
	if show := c.must("", "user", "show", "new@example.com"); !strings.Contains(show, "emailed link: invite email queued") {
		t.Fatalf("show:\n%s", show)
	}
	// Again within a minute: refused; an account with its own password:
	// pointed at reset-password.
	if out, code := c.run("", "user", "invite", "new@example.com"); code == 0 || !strings.Contains(out, "under a minute ago") {
		t.Fatalf("second invite: %d\n%s", code, out)
	}
	c.must(pw, "user", "create", "bob@example.com")
	if err := st.ReplacePasswordIfCurrent(ctx, mustAccount(t, st, "bob@example.com").ID, mustAccount(t, st, "bob@example.com").PasswordHash, "$argon2id$bob-own", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if out, code := c.run("", "user", "invite", "bob@example.com"); code == 0 || !strings.Contains(out, "auth user reset-password bob@example.com") {
		t.Fatalf("invite an active account: %d\n%s", code, out)
	}
	out = c.must("", "user", "reset-password", "bob@example.com")
	if !strings.Contains(out, "the old password no longer works") || !strings.Contains(out, "works for 24 hours once sent") {
		t.Fatalf("reset-password:\n%s", out)
	}
	bob := mustAccount(t, st, "bob@example.com")
	if bob.PasswordHash == "$argon2id$bob-own" || !bob.MustChangePassword {
		t.Fatalf("bob after reset = %+v", bob)
	}
	if l, ok, _ := st.PasswordLinkFor(ctx, bob.ID); !ok || l.Purpose != store.LinkReset {
		t.Fatalf("reset link = %+v ok=%v", l, ok)
	}
	if out, code := c.run("", "user", "reset-password", "nobody@example.com"); code == 0 || !strings.Contains(out, "no such account") {
		t.Fatalf("reset an unknown account: %d\n%s", code, out)
	}
	c.must("", "user", "disable", "bob@example.com")
	if out, code := c.run("", "user", "reset-password", "bob@example.com"); code == 0 || !strings.Contains(out, "is disabled") {
		t.Fatalf("reset a disabled account: %d\n%s", code, out)
	}
}

// The operator files leave the binary without a database or any setting:
// install.sh runs this on a box that has neither.
func TestCLIExtractDeploy(t *testing.T) {
	run := func(args ...string) (string, int) {
		cmd := exec.Command(cliBin, args...)
		cmd.Env = []string{}
		out, err := cmd.CombinedOutput()
		if err != nil && cmd.ProcessState == nil {
			t.Fatal(err)
		}
		return string(out), cmd.ProcessState.ExitCode()
	}
	dir := filepath.Join(t.TempDir(), "operator")
	if out, code := run("extract-deploy", dir); code != 0 {
		t.Fatalf("extract-deploy: exit %d: %s", code, out)
	}
	for name, repo := range map[string]string{
		"update.sh": "scripts/update.sh", "lib/release.sh": "scripts/lib/release.sh",
		"cosign.lock": "scripts/cosign.lock", "deploy/auth-cli": "deploy/auth-cli",
	} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join("..", "..", repo))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is not %s", name, repo)
		}
	}
	if out, code := run("extract-deploy", dir); code != 1 {
		t.Errorf("a directory with files in it: exit %d, want 1: %s", code, out)
	}
	if out, code := run("extract-deploy"); code != 2 {
		t.Errorf("no directory: exit %d, want 2: %s", code, out)
	}
}

func mustAccount(t *testing.T, st *store.Store, email string) store.Account {
	t.Helper()
	a, err := st.PasswordAccountByEmail(context.Background(), email)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The auth wrapper hands auth-admin only the variables on its allowlist
// (deploy/auth-cli); every AUTH_* setting auth-admin reads must be on it, or
// the command works in tests and fails on a box.
func TestTheWrapperPassesEverySettingTheCLIReads(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := os.ReadFile("../../deploy/auth-cli")
	if err != nil {
		t.Fatal(err)
	}
	allow := regexp.MustCompile(`(?m)^\s*(AUTH_[A-Z_|]+)\) ;;`).FindSubmatch(wrapper)
	if allow == nil {
		t.Fatal("no allowlist found in deploy/auth-cli")
	}
	allowed := map[string]bool{}
	for _, v := range strings.Split(string(allow[1]), "|") {
		allowed[v] = true
	}
	read := regexp.MustCompile(`(?:Getenv|envOrDefault|envTrue)\("(AUTH_[A-Z_]+)"`).FindAllSubmatch(src, -1)
	if len(read) < 5 {
		t.Fatalf("found only %d settings read; the pattern is stale", len(read))
	}
	for _, m := range read {
		if name := string(m[1]); !allowed[name] {
			t.Errorf("auth-admin reads %s, which the wrapper does not pass", name)
		}
	}
}

// `user fleet` gives an account Fleet permissions the way the console's
// Access popup does: it refuses until Fleet is registered with team sync
// on, fixes a bare `user access ... fleet on` grant (which sets none, so
// Fleet keeps its default member role), keeps the other applications, is a
// no-op when rerun, and `user show` and `audit list` report it.
func TestCLIUserFleetPermissions(t *testing.T) {
	c := newCLI(t)
	const pw = "a long enough passphrase 123\na long enough passphrase 123\n"
	c.must(pw, "user", "create", "alice@example.com")
	if out, code := c.run("", "user", "fleet", "alice@example.com", "--admin"); code == 0 || !strings.Contains(out, "no fleet application is registered") {
		t.Fatalf("no fleet app exited %d:\n%s", code, out)
	}
	c.must("", "app", "create", "fleet", "https://fleet.example.com/api/auth/oidc/callback")
	c.must("", "app", "create", "explorer", "https://explorer.example.com/auth/callback")
	c.must("", "user", "access", "alice@example.com", "explorer", "on")
	c.must("", "user", "access", "alice@example.com", "fleet", "on")
	if show := c.must("", "user", "show", "alice@example.com"); !strings.Contains(show, "fleet permissions: not set by Auth") {
		t.Fatalf("show after a bare grant:\n%s", show)
	}
	if out, code := c.run("", "user", "fleet", "alice@example.com", "--admin"); code == 0 || !strings.Contains(out, "team sync is off, so nothing was changed") {
		t.Fatalf("team sync off exited %d:\n%s", code, out)
	}
	c.must("", "app", "team-sync", "fleet", "on")
	for _, bad := range [][]string{
		{"--admin", "--chat", "viewer"},
		{"--chat", "viewer"},
		{"--chat", "admin", "--ops", "admin"},
		{"--chat", "owner", "--ops", "none"},
		{"--chat", "viewer", "--ops", "everything"},
		{"--admin", "extra"},
		{"--bogus"},
	} {
		out, code := c.run("", append([]string{"user", "fleet", "alice@example.com"}, bad...)...)
		if code == 0 || !strings.Contains(out, "usage: auth-admin user fleet") {
			t.Fatalf("%v exited %d:\n%s", bad, code, out)
		}
	}
	st := c.store()
	ctx := context.Background()
	alice, err := st.PasswordAccountByEmail(ctx, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.FleetPermissionsFor(ctx, alice.ID); ok {
		t.Fatal("a refused command stored Fleet permissions")
	}

	out := c.must("", "user", "fleet", "alice@example.com", "--admin")
	for _, want := range []string{"set Fleet permissions for alice@example.com to Fleet Admin (Fleet kept its own until now)", "fleet permissions: Fleet Admin (chat admin, ops admin)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("fleet --admin lacks %q:\n%s", want, out)
		}
	}
	if p, ok, err := st.FleetPermissionsFor(ctx, alice.ID); err != nil || !ok || !p.Admin() {
		t.Fatalf("stored = %+v %v %v", p, ok, err)
	}
	if apps, _ := st.ApplicationAccess(ctx, alice.ID); strings.Join(apps, ",") != "explorer,fleet" {
		t.Fatalf("applications = %v", apps)
	}
	if out := c.must("", "user", "fleet", "alice@example.com", "--admin"); !strings.Contains(out, "no change for alice@example.com on fleet: already Fleet Admin") || strings.Contains(out, "within seconds") {
		t.Fatalf("rerun:\n%s", out)
	}
	if show := c.must("", "user", "show", "alice@example.com"); !strings.Contains(show, "fleet permissions: Fleet Admin (chat admin, ops admin)") {
		t.Fatalf("show:\n%s", show)
	}
	out = c.must("", "user", "fleet", "alice@example.com", "--chat", "contributor", "--ops=viewer")
	if !strings.Contains(out, "changed Fleet permissions for alice@example.com from Fleet Admin to Chat Contributor · Ops Viewer\n") {
		t.Fatalf("change:\n%s", out)
	}
	// Fleet's own role names work too, and a new account is granted Fleet.
	c.must(pw, "user", "create", "bob@example.com")
	out = c.must("", "user", "fleet", "bob@example.com", "--chat", "member", "--ops", "client")
	if !strings.Contains(out, "bob@example.com can now sign in to fleet as Chat Contributor · Ops Contributor\n") {
		t.Fatalf("grant:\n%s", out)
	}
	if out, code := c.run("", "user", "fleet", "nobody@example.com", "--admin"); code == 0 || !strings.Contains(out, "no such account") {
		t.Fatalf("unknown account exited %d:\n%s", code, out)
	}
	audit := c.must("", "audit", "list", "alice@example.com")
	if !strings.Contains(audit, "access.settings_changed") || !strings.Contains(audit, "cli:operator") {
		t.Fatalf("audit list:\n%s", audit)
	}
	// Both helps list it: auth-admin's and the installed wrapper's `auth --help`.
	if help, _ := c.run("", "help"); !strings.Contains(help, "user fleet <email> --admin") {
		t.Fatalf("auth-admin help:\n%s", help)
	}
	if wrapper, err := os.ReadFile("../../deploy/auth-cli"); err != nil || !strings.Contains(string(wrapper), "auth user fleet <email> --admin") {
		t.Fatalf("auth --help lacks user fleet: %v", err)
	}
	// Revoking Fleet keeps the roles for a later grant, and show says so.
	c.must("", "user", "access", "alice@example.com", "fleet", "off")
	if show := c.must("", "user", "show", "alice@example.com"); !strings.Contains(show, "fleet permissions: Chat Contributor · Ops Viewer (chat member, ops readonly), kept while Fleet is not granted") {
		t.Fatalf("show after revoke:\n%s", show)
	}
}
