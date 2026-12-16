package tunnel

import "testing"

func TestWindowDefaultsV445(t *testing.T) {
	c := &Config{}
	if c.stripeDownWindow() != 8192<<10 || c.stripeUpWindow() != 4096<<10 {
		t.Fatalf("windows down=%d up=%d", c.stripeDownWindow(), c.stripeUpWindow())
	}
	if streamRecvBufferFrames != 32 {
		t.Fatalf("recv frames %d want 32 (512KB)", streamRecvBufferFrames)
	}
	if c := memberCapBytes(false, 0, 4096<<10, 4, 0, 0, 256<<10); c != 2<<20 {
		t.Fatalf("bbr-off member cap %d want 2MiB", c)
	}
}
