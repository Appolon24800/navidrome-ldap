package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/go-ldap/ldap"
	"github.com/navidrome/navidrome/conf"
)

func dialLDAP(ctx context.Context) (*ldap.Conn, error) {
	cfg := conf.Server().LDAP
	endpoint, err := url.Parse(cfg.Host)
	if err != nil {
		return nil, errors.New("invalid LDAP URL")
	}
	ldaps := endpoint.Scheme == "ldaps"
	port := endpoint.Port()
	if port == "" {
		port = ldap.DefaultLdapPort
		if ldaps {
			port = ldap.DefaultLdapsPort
		}
	}

	var tlsConfig *tls.Config
	if ldaps || cfg.StartTLS {
		tlsConfig = &tls.Config{ServerName: endpoint.Hostname(), MinVersion: tls.VersionTLS12}
		if cfg.CAFile != "" {
			pem, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, fmt.Errorf("reading LDAP CA file: %w", err)
			}
			tlsConfig.RootCAs, err = x509.SystemCertPool()
			if err != nil {
				tlsConfig.RootCAs = x509.NewCertPool()
			}
			if !tlsConfig.RootCAs.AppendCertsFromPEM(pem) {
				return nil, errors.New("LDAP CA file contains no certificates")
			}
		}
	}

	dialer := net.Dialer{Timeout: cfg.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(endpoint.Hostname(), port))
	if err != nil {
		return nil, fmt.Errorf("dialing LDAP: %w", err)
	}
	// go-ldap's request timeout does not cover the StartTLS handshake.
	if err := conn.SetDeadline(time.Now().Add(cfg.Timeout)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if ldaps {
		secure := tls.Client(conn, tlsConfig)
		if err := secure.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("starting LDAPS: %w", err)
		}
		conn = secure
	}
	l := ldap.NewConn(conn, ldaps)
	l.SetTimeout(cfg.Timeout)
	l.Start()
	if cfg.StartTLS {
		if err := l.StartTLS(tlsConfig); err != nil {
			l.Close()
			return nil, fmt.Errorf("starting LDAP TLS: %w", err)
		}
	}
	if err := l.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
		l.Close()
		return nil, fmt.Errorf("binding LDAP service account: %w", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}
