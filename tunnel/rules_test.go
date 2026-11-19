package tunnel

import "testing"

func TestMatchPattern(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"example.com", "example.com", true},
		{"example.com", "www.example.com", false},
		{"example.com", "EXAMPLE.COM", true},
		{"*.example.com", "example.com", true},
		{"*.example.com", "www.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.org", false},
		{"*.example.com", "badexample.com", false},
		{".example.com", "example.com", true},
		{".example.com", "www.example.com", true},
		{"192.168.0.0/16", "192.168.1.5", true},
		{"192.168.0.0/16", "10.0.0.1", false},
		{"192.168.0.0/16", "example.com", false},
		{"10.0.0.0/8", "10.1.2.3", true},
		{"127.0.0.1/32", "127.0.0.1", true},
		{"127.0.0.1/32", "127.0.0.2", false},
	}
	for _, c := range cases {
		if got := matchPattern(c.pattern, c.host); got != c.want {
			t.Errorf("matchPattern(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestRoute(t *testing.T) {
	cfg := &Config{
		Rules: []Rule{
			{Pattern: "*.cn", Action: "direct"},
			{Pattern: "10.0.0.0/8", Action: "direct"},
		},
		DefaultAction: "proxy",
	}
	if got := cfg.Route("www.example.cn"); got != "direct" {
		t.Errorf("Route www.example.cn = %q, want direct", got)
	}
	if got := cfg.Route("10.2.3.4"); got != "direct" {
		t.Errorf("Route 10.2.3.4 = %q, want direct", got)
	}
	if got := cfg.Route("www.google.com"); got != "proxy" {
		t.Errorf("Route www.google.com = %q, want proxy", got)
	}
}
