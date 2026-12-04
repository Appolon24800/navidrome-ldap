package conf

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/spf13/viper"
)

type oidcOptions struct {
	Enabled            bool
	AutoRedirect       bool
	DisplayName        string
	IssuerURL          string
	ClientID           string
	ClientSecret       string
	RedirectURL        string
	MaxSessionDuration time.Duration
	GroupsClaim        string
	AdminGroups        []string
	AllowedGroups      []string
	AllowedDomains     []string
	AutoCreateUsers    bool
}

var oidcDomainLabel = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// validateOIDC only accepts administrator-configured URLs, and HTTPS unless the host is loopback.
func (s *Options) validateOIDC() error {
	o := s.OIDC
	if !o.Enabled {
		if o.AutoRedirect {
			return errors.New("OIDC.AutoRedirect requires OIDC.Enabled=true")
		}
		return nil
	}
	if strings.TrimSpace(o.ClientID) == "" || strings.TrimSpace(o.DisplayName) == "" {
		return errors.New("OIDC.ClientID and OIDC.DisplayName are required")
	}
	for name, value := range map[string]string{"IssuerURL": o.IssuerURL, "RedirectURL": o.RedirectURL} {
		u, err := url.Parse(value)
		if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
			return fmt.Errorf("OIDC.%s must be an absolute URL without credentials, query or fragment", name)
		}
		ip := net.ParseIP(u.Hostname())
		loopback := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
		if u.Scheme != "https" && (!loopback || u.Scheme != "http") {
			return fmt.Errorf("OIDC.%s requires HTTPS (HTTP is allowed only on loopback)", name)
		}
		if name == "RedirectURL" {
			base, err := url.Parse(s.BaseURL)
			if err != nil || u.Path != strings.TrimRight(base.Path, "/")+"/auth/oidc/callback" {
				return errors.New("OIDC.RedirectURL must end with the configured base path followed by /auth/oidc/callback")
			}
		}
	}
	if o.MaxSessionDuration <= 0 {
		return errors.New("OIDC.MaxSessionDuration must be positive")
	}
	if strings.TrimSpace(o.GroupsClaim) == "" || strings.TrimSpace(o.GroupsClaim) != o.GroupsClaim {
		return errors.New("OIDC.GroupsClaim must be a non-empty claim name without surrounding whitespace")
	}
	for _, list := range []struct {
		name   string
		groups []string
	}{{"AdminGroups", o.AdminGroups}, {"AllowedGroups", o.AllowedGroups}} {
		for _, group := range list.groups {
			if strings.TrimSpace(group) == "" {
				return fmt.Errorf("OIDC.%s must not contain blank group names", list.name)
			}
		}
	}
	for _, domain := range o.AllowedDomains {
		domain = strings.TrimSpace(domain)
		if len(domain) > 253 {
			return errors.New("OIDC.AllowedDomains must contain bare DNS names")
		}
		for label := range strings.SplitSeq(domain, ".") {
			if !oidcDomainLabel.MatchString(label) {
				return errors.New("OIDC.AllowedDomains must contain bare DNS names")
			}
		}
	}
	return nil
}

// oidcDefaults is called from setViperDefaults. The OIDC options, their
// validation and their defaults live in this fork-owned file so that upstream
// edits to configuration.go merge without conflicts.
func oidcDefaults() {
	viper.SetDefault("oidc.enabled", false)
	viper.SetDefault("oidc.autoredirect", false)
	viper.SetDefault("oidc.displayname", "PocketID")
	viper.SetDefault("oidc.issuerurl", "")
	viper.SetDefault("oidc.clientid", "")
	viper.SetDefault("oidc.clientsecret", "")
	viper.SetDefault("oidc.redirecturl", "")
	viper.SetDefault("oidc.maxsessionduration", 12*time.Hour)
	viper.SetDefault("oidc.groupsclaim", "groups")
	viper.SetDefault("oidc.admingroups", []string{})
	viper.SetDefault("oidc.allowedgroups", []string{})
	viper.SetDefault("oidc.alloweddomains", []string{})
	viper.SetDefault("oidc.autocreateusers", true)
}
