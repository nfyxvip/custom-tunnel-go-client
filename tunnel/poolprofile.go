package tunnel

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// Pool profile presets (UI pilot): stealth 4/2/8, balanced 6/3/12,
// speed 8/4/16. Custom values must satisfy 1<=min<=size<=max<=16.
func ValidatePoolProfile(size, minSize, maxSize int) error {
	if minSize < 1 || minSize > size || size > maxSize || maxSize > 16 {
		return fmt.Errorf("pool profile %d/%d/%d invalid: need 1<=min<=size<=max<=16", size, minSize, maxSize)
	}
	return nil
}

type poolOverride struct {
	PoolSize    int `json:"pool_size"`
	PoolMinSize int `json:"pool_min_size"`
	PoolMaxSize int `json:"pool_max_size"`
}

// poolProfileMu serializes profile set/clear (pool-supply pilot):
// persist + apply is one critical section, so concurrent UI calls
// cannot interleave file and live-pool state.
var poolProfileMu sync.Mutex

func (c *Config) poolOverridePath() string {
	if c.configPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.configPath), "pool-override.json")
}

// applyPoolOverrideFile loads the UI-persisted override (if valid) over
// the YAML/default profile. Invalid files are ignored with a log line.
// The YAML profile is remembered so ClearPoolProfile can restore it.
func (c *Config) applyPoolOverrideFile() {
	c.yamlPoolSize, c.yamlPoolMinSize, c.yamlPoolMaxSize = c.PoolSize, c.PoolMinSize, c.PoolMaxSize
	p := c.poolOverridePath()
	if p == "" {
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var o poolOverride
	if json.Unmarshal(data, &o) != nil || ValidatePoolProfile(o.PoolSize, o.PoolMinSize, o.PoolMaxSize) != nil {
		log.Printf("config: ignoring invalid pool override %s", p)
		return
	}
	c.PoolSize, c.PoolMinSize, c.PoolMaxSize = o.PoolSize, o.PoolMinSize, o.PoolMaxSize
	log.Printf("config: pool override from UI: size=%d min=%d max=%d", o.PoolSize, o.PoolMinSize, o.PoolMaxSize)
}

// NoteYAMLPoolProfile records the config-file profile for
// ClearPoolProfile (mobile loader bypasses applyPoolOverrideFile).
func (c *Config) NoteYAMLPoolProfile(size, minSize, maxSize int) {
	c.yamlPoolSize, c.yamlPoolMinSize, c.yamlPoolMaxSize = size, minSize, maxSize
}

// PoolProfile returns the current profile.
func (c *Config) PoolProfile() (int, int, int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.PoolSize, c.PoolMinSize, c.PoolMaxSize
}

// applyPoolProfileLocked applies to config and all live pools.
// Caller holds poolProfileMu.
func (c *Config) applyPoolProfileLocked(size, minSize, maxSize int) {
	c.mu.Lock()
	c.PoolSize, c.PoolMinSize, c.PoolMaxSize = size, minSize, maxSize
	c.mu.Unlock()
	if c.poolMu != nil {
		c.poolMu.Lock()
		pools := make([]*Pool, 0, len(c.pools))
		for _, p := range c.pools {
			pools = append(pools, p)
		}
		c.poolMu.Unlock()
		for _, p := range pools {
			p.mu.Lock()
			p.size, p.minSize, p.maxSize = size, minSize, maxSize
			// Respect the per-IP cap the pool was built with.
			if capIP := c.serverConnCapPerIP(); p.maxSize > capIP {
				p.maxSize = capIP
			}
			if p.size > p.maxSize {
				p.size = p.maxSize
			}
			if p.minSize > p.size {
				p.minSize = p.size
			}
			p.mu.Unlock()
		}
	}
}

// SetPoolProfile validates, persists the override atomically
// (tmp+rename beside the config) and only then applies it, so a
// persist failure leaves the running profile untouched.
func (c *Config) SetPoolProfile(size, minSize, maxSize int) error {
	if err := ValidatePoolProfile(size, minSize, maxSize); err != nil {
		return err
	}
	poolProfileMu.Lock()
	defer poolProfileMu.Unlock()
	if p := c.poolOverridePath(); p != "" {
		data, _ := json.Marshal(poolOverride{size, minSize, maxSize})
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, append(data, '\n'), 0600); err != nil {
			return fmt.Errorf("persist pool override: %w", err)
		}
		if err := os.Rename(tmp, p); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("persist pool override: %w", err)
		}
	}
	c.applyPoolProfileLocked(size, minSize, maxSize)
	log.Printf("pool profile set via UI: size=%d min=%d max=%d", size, minSize, maxSize)
	return nil
}

// ClearPoolProfile removes the UI override and restores the YAML
// profile on config and live pools (pool-supply pilot).
func (c *Config) ClearPoolProfile() error {
	poolProfileMu.Lock()
	defer poolProfileMu.Unlock()
	if p := c.poolOverridePath(); p != "" {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove pool override: %w", err)
		}
	}
	size, minSize, maxSize := c.yamlPoolSize, c.yamlPoolMinSize, c.yamlPoolMaxSize
	if size < 1 {
		size, minSize, maxSize = DefaultPoolSize, DefaultPoolMinSize, DefaultPoolMaxSize
	}
	c.applyPoolProfileLocked(size, minSize, maxSize)
	log.Printf("pool profile override cleared, back to config: size=%d min=%d max=%d", size, minSize, maxSize)
	return nil
}
