package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/elcanotek/auth/internal/branding"
	"github.com/elcanotek/auth/internal/config"
	"github.com/elcanotek/auth/internal/store"
)

func TestMagicAllowlistStartCheckUsesPersistentDomains(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	cfg := &config.Config{LoginMode: "magic"}
	if err := magicAllowlistStartCheck(cfg, st); err == nil || !strings.Contains(err.Error(), "domain allowlist") {
		t.Fatalf("empty production allowlist: %v", err)
	}
	if err := st.AddDomain(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := magicAllowlistStartCheck(cfg, st); err != nil {
		t.Fatalf("persistent allowlist was rejected: %v", err)
	}
}

// subjectSender keeps the subject of each email it is given.
type subjectSender struct{ subjects []string }

func (s *subjectSender) Send(_ context.Context, _, subject, _, _ string) error {
	s.subjects = append(s.subjects, subject)
	return nil
}

func TestPasswordEmailsUseTheProseBrandNotTheWordmark(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := st.InvitePasswordAccount(context.Background(), "bob@example.com", "$argon2id$unusable", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		IssuerURL: "https://auth.example.com",
		BrandName: "Northwind",
		Brand:     &branding.Brand{AppName: "NORTHWIND"},
	}
	sender := &subjectSender{}
	if err := newPasswordMailer(cfg, st, sender).RunOnce(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(sender.subjects) != 1 || sender.subjects[0] != "You have been invited to Fleet for Northwind" {
		t.Fatalf("subjects = %q", sender.subjects)
	}
}
