package tunnel

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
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

func (c *Config) poolOverridePath() string {
	if c.configPath == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.configPath), "pool-override.json")
}

// applyPoolOverrideFile loads the UI-persisted override (if valid) over
// the YAML/default profile. Invalid files are ignored with a log line.
func (c *Config) applyPoolOverrideFile() {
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

// PoolProfile returns the current profile.
func (c *Config) PoolProfile() (int, int, int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.PoolSize, c.PoolMinSize, c.PoolMaxSize
}

// SetPoolProfile validates, applies to config and all live pools
// (refill/adapt loops converge within seconds; existing connections
// are not cut), and persists the override beside the config file.
func (c *Config) SetPoolProfile(size, minSize, maxSize int) error {
	if err := ValidatePoolProfile(size, minSize, maxSize); err != nil {
		return err
	}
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
			p.mu.Unlock()
		}
	}
	if p := c.poolOverridePath(); p != "" {
		data, _ := json.Marshal(poolOverride{size, minSize, maxSize})
		if err := os.WriteFile(p, append(data, '\n'), 0600); err != nil {
			return fmt.Errorf("persist pool override: %w", err)
		}
	}
	log.Printf("pool profile set via UI: size=%d min=%d max=%d", size, minSize, maxSize)
	return nil
}
