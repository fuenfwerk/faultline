package config

import (
	"os"
	"testing"
)

func TestSecureDefaults(t *testing.T) {
	for _, k := range []string{"FAULTLINE_OIDC_AUTO_CREATE", "FAULTLINE_OIDC_LINK_BY_EMAIL", "FAULTLINE_ALERT_ALLOW_PRIVATE", "FAULTLINE_TRUST_PROXY"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDC.AutoCreate || c.OIDC.LinkByEmail || c.AlertAllowPrivate || c.TrustProxy {
		t.Fatalf("insecure defaults: %+v", c)
	}
	t.Setenv("FAULTLINE_ALERT_ALLOW_PRIVATE", "true")
	if c, _ := Load(); !c.AlertAllowPrivate {
		t.Fatal("FAULTLINE_ALERT_ALLOW_PRIVATE not read")
	}
}
