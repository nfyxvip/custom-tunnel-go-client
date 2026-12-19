package tunnel

import "testing"

// bulk1 pilot: exported IsBulkDomain is what the Android TUN
// path consults before passing a reverse-mapped domain to OPEN.
func TestIsBulkDomainExported(t *testing.T) {
	cfg := &Config{}
	for _, h := range []string{"fast.com", "www.fast.com", "rr1.googlevideo.com", "www.youtube.com", "ipv4-c001.1.oca.nflxvideo.net"} {
		if !cfg.IsBulkDomain(h) {
			t.Errorf("IsBulkDomain(%q) = false, want true", h)
		}
	}
	for _, h := range []string{"www.example.com", "www.notfast.com", "fast.com.evil.example", "1.2.3.4", ""} {
		if cfg.IsBulkDomain(h) {
			t.Errorf("IsBulkDomain(%q) = true, want false", h)
		}
	}

	// Configured table replaces the builtin one; empty disables.
	cfgCustom := &Config{BulkHostSuffixes: []string{"cdn.example.net"}}
	if cfgCustom.IsBulkDomain("www.fast.com") || !cfgCustom.IsBulkDomain("a.cdn.example.net") {
		t.Errorf("custom bulk_host_suffixes not honoured")
	}
	cfgOff := &Config{BulkHostSuffixes: []string{}}
	if cfgOff.IsBulkDomain("www.fast.com") {
		t.Errorf("empty bulk_host_suffixes should disable prediction")
	}
	cfgExtra := &Config{BulkDomains: []string{"video.example.org"}}
	if !cfgExtra.IsBulkDomain("www.fast.com") || !cfgExtra.IsBulkDomain("v.video.example.org") {
		t.Errorf("bulk_domains should append to the builtin table")
	}
}
