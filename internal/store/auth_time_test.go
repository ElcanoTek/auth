package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The session's auth_time (auth#29) is when its person signed in. It is
// written once and no later write to the row moves it.

func TestAuthTimeIsSetAtSignInAndSurvivesTouches(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	t0 := time.Now().Unix()
	a, _ := s.CreatePasswordAccount(ctx, "alice@example.com", "hash", false, t0)
	if err := s.CreateAuthSession(ctx, "session", a.ID, a.PasswordHash, t0, t0+3600, t0+86400); err != nil {
		t.Fatal(err)
	}
	// Each validation is past the touch interval, so each one writes.
	for i, at := range []int64{t0 + 120, t0 + 600, t0 + 3000} {
		_, sess, err := s.ValidateAuthSession(ctx, "session", at, time.Hour, time.Minute)
		if err != nil {
			t.Fatalf("validate %d: %v", i, err)
		}
		if sess.LastSeenAt.Unix() != at {
			t.Fatalf("validate %d did not touch: last seen %d, want %d", i, sess.LastSeenAt.Unix(), at)
		}
		if sess.AuthTime.Unix() != t0 || sess.CreatedAt.Unix() != t0 {
			t.Fatalf("validate %d: auth_time=%d created=%d, want %d", i, sess.AuthTime.Unix(), sess.CreatedAt.Unix(), t0)
		}
	}
	var stored, lastSeen int64
	if err := s.db.QueryRowContext(ctx, `SELECT auth_time, last_seen_at FROM auth_sessions WHERE token_hash = 'session'`).Scan(&stored, &lastSeen); err != nil {
		t.Fatal(err)
	}
	if stored != t0 || lastSeen != t0+3000 {
		t.Fatalf("stored auth_time=%d last_seen_at=%d, want %d and %d", stored, lastSeen, t0, t0+3000)
	}
}

// A password change rotates the session token. The person did not sign in
// again as far as an application is concerned, so the new row carries the
// old sign-in time, not the time of the change.
func TestAuthTimeIsCarriedAcrossPasswordRotation(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	t0 := time.Now().Unix()
	a, _ := s.CreatePasswordAccount(ctx, "alice@example.com", "hash", false, t0)
	if err := s.CreateAuthSession(ctx, "laptop", a.ID, a.PasswordHash, t0, t0+3600, t0+86400); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplacePasswordRotatingSession(ctx, a.ID, a.PasswordHash, "new-hash", "laptop", "laptop-2", t0+900); err != nil {
		t.Fatal(err)
	}
	_, sess, err := s.ValidateAuthSession(ctx, "laptop-2", t0+901, time.Hour, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if sess.AuthTime.Unix() != t0 {
		t.Fatalf("auth_time after rotation = %d, want %d", sess.AuthTime.Unix(), t0)
	}
}

// A login that goes through the login transaction mints its session in
// CompleteLogin; that path records the sign-in time too, as the moment the
// last step finished rather than when the password was typed.
func TestAuthTimeIsSetByCompleteLogin(t *testing.T) {
	s, a, now := mfaFixture(t)
	ctx := context.Background()
	newLoginTx(t, s, a, "t1", "st1", "done", now)
	if _, err := s.CompleteLogin(ctx, "t1", "done", "s1", LoginProof{Kind: ProofNone}, now+7, now+3600, now+86400); err != nil {
		t.Fatal(err)
	}
	_, sess, err := s.ValidateAuthSession(ctx, "s1", now+200, time.Hour, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if sess.AuthTime.Unix() != now+7 || sess.LastSeenAt.Unix() != now+200 {
		t.Fatalf("auth_time = %d (last seen %d), want the completion time %d", sess.AuthTime.Unix(), sess.LastSeenAt.Unix(), now+7)
	}
}

// A database from before the column gains it on open, and its live sessions
// keep the sign-in time they always had: the time they were created. A row
// with no value (inserted by an older binary during a rollback) reads the
// same way.
func TestAuthTimeMigrationBackfillsExistingSessions(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	t0 := time.Now().Unix() - 500
	a, _ := s.CreatePasswordAccount(ctx, "alice@example.com", "hash", false, t0)
	if err := s.CreateAuthSession(ctx, "old", a.ID, a.PasswordHash, t0, t0+3600, t0+86400); err != nil {
		t.Fatal(err)
	}
	// Touch it first, so created_at and last_seen_at differ and the backfill
	// can be seen to pick the right one.
	if _, _, err := s.ValidateAuthSession(ctx, "old", t0+300, time.Hour, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `ALTER TABLE auth_sessions DROP COLUMN auth_time`); err != nil {
		t.Fatal(err)
	}
	if s.hasColumn(ctx, "auth_sessions", "auth_time") {
		t.Fatal("fixture still has auth_sessions.auth_time")
	}
	_ = s.Close()

	s, err = Open(dir)
	if err != nil {
		t.Fatalf("open a database without auth_time: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	var stored int64
	if err := s.db.QueryRowContext(ctx, `SELECT auth_time FROM auth_sessions WHERE token_hash = 'old'`).Scan(&stored); err != nil || stored != t0 {
		t.Fatalf("backfilled auth_time = %d (%v), want created_at %d", stored, err, t0)
	}
	_, sess, err := s.ValidateAuthSession(ctx, "old", t0+400, time.Hour, time.Minute)
	if err != nil || sess.AuthTime.Unix() != t0 {
		t.Fatalf("session after upgrade: auth_time=%d %v", sess.AuthTime.Unix(), err)
	}

	// The shape an older binary writes: no auth_time at all.
	if _, err := s.db.ExecContext(ctx, `INSERT INTO auth_sessions(token_hash, user_id, created_at, last_seen_at, idle_expires_at, absolute_expires_at, amr, security_version)
		VALUES('rollback', ?, ?, ?, ?, ?, 'pwd', 0)`, a.ID, t0+50, t0+450, t0+3600, t0+86400); err != nil {
		t.Fatal(err)
	}
	_, sess, err = s.ValidateAuthSession(ctx, "rollback", t0+460, time.Hour, time.Minute)
	if err != nil || sess.AuthTime.Unix() != t0+50 {
		t.Fatalf("session without auth_time: auth_time=%d %v, want created_at %d", sess.AuthTime.Unix(), err, t0+50)
	}
	// Rotating such a session writes the fallback into the new row.
	if err := s.ReplacePasswordRotatingSession(ctx, a.ID, a.PasswordHash, "new-hash", "rollback", "rollback-2", t0+470); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT auth_time FROM auth_sessions WHERE token_hash = 'rollback-2'`).Scan(&stored); err != nil || stored != t0+50 {
		t.Fatalf("rotated auth_time = %d (%v), want %d", stored, err, t0+50)
	}
}

// A session's Mark names it in public: stable for the session, different for
// every other, and not the stored hash or any part of it.
func TestSessionMarkNamesASessionWithoutExposingIt(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	now := time.Now().Unix()
	a, _ := s.CreatePasswordAccount(ctx, "alice@example.com", "hash", false, now)
	const first, second = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0", "1f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
	for _, hash := range []string{first, second} {
		if err := s.CreateAuthSession(ctx, hash, a.ID, a.PasswordHash, now, now+3600, now+86400); err != nil {
			t.Fatal(err)
		}
	}
	_, one, err := s.ValidateAuthSession(ctx, first, now+1, time.Hour, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, again, _ := s.ValidateAuthSession(ctx, first, now+200, time.Hour, time.Minute)
	_, two, _ := s.ValidateAuthSession(ctx, second, now+1, time.Hour, time.Minute)
	if one.Mark == "" || one.Mark != again.Mark || one.Mark != SessionMark(first) {
		t.Fatalf("mark is not stable: %q %q", one.Mark, again.Mark)
	}
	if one.Mark == two.Mark {
		t.Fatalf("two sessions share the mark %q", one.Mark)
	}
	if len(one.Mark) != 22 || strings.Contains(first, one.Mark) || strings.Contains(one.Mark, first[:8]) {
		t.Fatalf("mark = %q", one.Mark)
	}
}
