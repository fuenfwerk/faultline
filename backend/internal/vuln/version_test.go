package vuln

import "testing"

func TestCompare(t *testing.T) {
	cases := []struct {
		eco, a, b string
		want      int
	}{
		// semver
		{"npm", "1.2.3", "1.2.3", 0},
		{"npm", "1.2.3", "1.2.10", -1},
		{"npm", "1.10.0", "1.9.9", 1},
		{"npm", "1.0.0-alpha", "1.0.0", -1},
		{"npm", "1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"npm", "1.0.0-alpha.beta", "1.0.0-beta", -1},
		{"npm", "1.0.0-beta.2", "1.0.0-beta.11", -1},
		{"npm", "1.0.0-rc.1", "1.0.0", -1},
		{"npm", "1.0.0+build", "1.0.0", 0},
		{"Go", "v1.2.3", "1.2.3", 0},
		{"Go", "v0.0.0-20240101000000-abcdef", "v0.0.1", -1},
		{"Go", "v2.0.0+incompatible", "2.0.0", 0},
		{"NuGet", "4.3.0.1", "4.3.0", 1},
		{"crates.io", "0.10.0", "0.9.12", 1},
		{"Debian:12", "1.2", "1.2", 0},
		// PEP 440
		{"PyPI", "1.0", "1.0.0", 0},
		{"PyPI", "1.0a1", "1.0", -1},
		{"PyPI", "1.0.dev1", "1.0a1", -1},
		{"PyPI", "1.0b2", "1.0rc1", -1},
		{"PyPI", "1.0rc1", "1.0", -1},
		{"PyPI", "1.0.post1", "1.0", 1},
		{"PyPI", "1.0.post1", "1.1", -1},
		{"PyPI", "1!0.5", "2.0", 1},
		{"PyPI", "2.0.0-beta.3", "2.0.0b3", 0},
		{"PyPI", "1.0+local.1", "1.0", 1},
		// Maven
		{"Maven", "1.0", "1.0.0", 0},
		{"Maven", "1.0-alpha-1", "1.0", -1},
		{"Maven", "1.0-SNAPSHOT", "1.0", -1},
		{"Maven", "1.0-rc1", "1.0-SNAPSHOT", -1},
		{"Maven", "1.0.Final", "1.0", 0},
		{"Maven", "1.0-sp1", "1.0", 1},
		{"Maven", "2.17.1", "2.17.0", 1},
		{"Maven", "2.15.0-rc2", "2.15.0", -1},
		{"Maven", "1.0.1", "1.0-rc", 1},
		// Packagist
		{"Packagist", "v6.4.3", "6.4.3", 0},
		{"Packagist", "1.0.0-beta2", "1.0.0", -1},
		{"Packagist", "1.0.0-RC1", "1.0.0-beta3", 1},
		{"Packagist", "1.0", "1.0.1", -1},
		{"Packagist", "1.0.0-dev", "1.0.0-alpha", -1},
		{"Packagist", "1.0.0-pl1", "1.0.0", 1},
		{"Packagist", "5.4.47", "5.4.100", -1},
		// RubyGems
		{"RubyGems", "1.0", "1.0.0", 0},
		{"RubyGems", "1.0.0.pre", "1.0.0", -1},
		{"RubyGems", "1.0.0-rc1", "1.0.0", -1},
		{"RubyGems", "1.10", "1.9", 1},
		// dpkg
		{"Debian:12", "2.36-9+deb12u4", "2.36-9+deb12u10", -1},
		{"Debian:12", "1.0~rc1-1", "1.0-1", -1},
		{"Debian:12", "1:1.0-1", "2.0-1", 1},
		{"Debian:12", "1.2.3", "1.2.3-0", 0},
		{"Debian:12", "7.88.1-10+deb12u5", "7.88.1-10+deb12u8", -1},
		{"Ubuntu:22.04:LTS", "1.0-1ubuntu1", "1.0-1", 1},
		{"Debian:11", "1.1.1n-0+deb11u5", "1.1.1n-0+deb11u4", 1},
		// apk
		{"Alpine:v3.18", "1.2.3-r0", "1.2.3-r1", -1},
		{"Alpine:v3.18", "1.2.3_rc1-r0", "1.2.3-r0", -1},
		{"Alpine:v3.18", "1.2.3_p1-r0", "1.2.3-r0", 1},
		{"Alpine:v3.18", "3.0.10-r0", "3.0.9-r3", 1},
		{"Alpine:v3.18", "1.1.1t-r0", "1.1.1s-r5", 1},
		// generic
		{"Unknown", "1.2", "1.10", -1},
		{"Unknown", "1.0beta", "1.0", -1},
		{"Unknown", "20240101", "20231231", 1},
		{"npm", "99999999999999999999.0.0", "99999999999999999998.0.0", 1},
	}
	for _, c := range cases {
		if got := Compare(c.eco, c.a, c.b); got != c.want {
			t.Errorf("Compare(%s, %q, %q) = %d, want %d", c.eco, c.a, c.b, got, c.want)
		}
		if got := Compare(c.eco, c.b, c.a); got != -c.want {
			t.Errorf("Compare(%s, %q, %q) = %d, want %d (antisymmetry)", c.eco, c.b, c.a, got, -c.want)
		}
	}
}
