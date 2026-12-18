package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestProfiles exercises the filesystem profile registry + the Current seam.
func TestProfiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("FREEHOLD_HOME", t.TempDir())

	if got := List(); len(got) != 0 {
		t.Fatalf("empty box has %d profiles, want 0", len(got))
	}
	if Resolve("demo") != nil {
		t.Fatal("no profile => Resolve must return nil")
	}

	// A named profile lives at its own config + scoped state dir.
	name := "demo-prod"
	np := &Profile{Name: name, ConfigPath: NewProfilePath(name), StateDir: NewProfileState(name)}
	if err := (&Config{CPURL: "https://cp.demo.example"}).Save(np.ConfigPath); err != nil {
		t.Fatal(err)
	}
	if p := Resolve(name); p == nil {
		t.Fatal("named profile not listed")
	} else if p.ConfigPath != np.ConfigPath || p.StateDir != np.StateDir {
		t.Fatalf("named profile scoped wrong: %+v", p)
	}
	SetCurrent(np)
	if ConfigPath() != np.ConfigPath || StateDir() != np.StateDir {
		t.Fatal("Current must scope config + state to the named profile")
	}
	if _, err := os.Stat(filepath.Join(np.StateDir, "x")); !os.IsNotExist(err) {
		t.Fatal("named profile state dir must be scoped, not the freehold root")
	}

	// Names: "default" is an ordinary slug now (no reserved/legacy special
	// case); reject blanks and unsafe chars.
	for _, good := range []string{"default", "a", "demo-prod", "tenant_2", "A"} {
		if !ValidProfileName(good) {
			t.Errorf("ValidProfileName(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"", "has space", "-lead", "_lead", "end-", "cap!"} {
		if ValidProfileName(bad) {
			t.Errorf("ValidProfileName(%q) = true, want false", bad)
		}
	}
}

// TestProfilesDirAlwaysAbsolute guards the fallback bug: with both HOME and
// XDG_CONFIG_HOME unset, ProfilesDir must still return an absolute /root-rooted
// path (never a CWD-relative "freehold/profiles" that scatters the registry
// across working directories).
func TestProfilesDirAlwaysAbsolute(t *testing.T) {
	for _, set := range []bool{true, false} {
		if set {
			t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		} else {
			os.Unsetenv("XDG_CONFIG_HOME")
		}
		os.Setenv("HOME", "")
		dir := ProfilesDir()
		if !filepath.IsAbs(dir) {
			t.Fatalf("ProfilesDir must be absolute, got %q", dir)
		}
	}
}

// TestPangolinCoordsTOMLKeys pins the profile [pangolin] block's lowercase
// snake_case keys (the doc + the rest of the config use that shape). Without
// toml tags the struct serialized as Org/Site/DNSIP/Apps/Relay, so the doc's
// `apps`/`relay` described keys the tool never wrote.
func TestPangolinCoordsTOMLKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	in := &Config{Pangolin: &PangolinCoords{
		Org: "freehold", Site: "librem", Domain: "x.test", DNSIP: "203.0.113.9",
		Apps: []string{"navidrome"}, Relay: true,
	}}
	if err := in.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"org = ", "site = ", "domain = ", "dns_ip = ", "apps = ", "relay = "} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("the [pangolin] block must use lowercase %q keys:\n%s", key, raw)
		}
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	p := got.Pangolin
	if p == nil || p.Org != "freehold" || p.Site != "librem" || p.Domain != "x.test" ||
		p.DNSIP != "203.0.113.9" || len(p.Apps) != 1 || p.Apps[0] != "navidrome" || !p.Relay {
		t.Fatalf("round-trip lost the pangolin block: %+v", p)
	}
}
