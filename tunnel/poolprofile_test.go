package tunnel

import "testing"

func TestPoolProfileValidateAndPersist(t *testing.T) {
	if ValidatePoolProfile(4, 2, 8) != nil || ValidatePoolProfile(6, 3, 12) != nil || ValidatePoolProfile(8, 4, 16) != nil {
		t.Fatal("presets must validate")
	}
	for _, bad := range [][3]int{{4, 6, 8}, {4, 2, 17}, {0, 0, 0}, {8, 4, 4}} {
		if ValidatePoolProfile(bad[0], bad[1], bad[2]) == nil {
			t.Fatalf("bad profile %v accepted", bad)
		}
	}
	cfgPath := writeTempConfig(t, "")
	c, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetPoolProfile(6, 3, 12); err != nil {
		t.Fatal(err)
	}
	c2, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if s, mn, mx := c2.PoolProfile(); s != 6 || mn != 3 || mx != 12 {
		t.Fatalf("persisted profile = %d/%d/%d", s, mn, mx)
	}
}
