package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/mail"
	"net/url"
	"slices"
	"strings"

	"github.com/navidrome/navidrome/consts"
	"github.com/navidrome/navidrome/model"
	"github.com/navidrome/navidrome/model/id"
)

type oidcUserClaims struct {
	AuthorizedParty   string          `json:"azp"`
	PreferredUsername string          `json:"preferred_username"`
	Name              *string         `json:"name"`
	Email             *string         `json:"email"`
	EmailVerified     json.RawMessage `json:"email_verified"`
	Picture           json.RawMessage `json:"picture"`
	groups            []string
	hasGroups         bool
}

func parseOIDCGroups(raw json.RawMessage) ([]string, bool) {
	var group *string
	if err := json.Unmarshal(raw, &group); err == nil && group != nil {
		return []string{*group}, true
	}
	var entries []*string
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
		return nil, false
	}
	groups := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry == nil {
			return nil, false
		}
		groups = append(groups, *entry)
	}
	return groups, true
}

func matchesOIDCGroup(groups, allowed []string) bool {
	return slices.ContainsFunc(allowed, func(group string) bool {
		return slices.Contains(groups, strings.TrimSpace(group))
	})
}

func (c oidcUserClaims) matchesDomain(allowed []string) bool {
	// The provider must attest to ownership before the email can grant access.
	var verified bool
	if c.Email == nil || json.Unmarshal(c.EmailVerified, &verified) != nil || !verified {
		return false
	}
	email, err := mail.ParseAddress(*c.Email)
	if err != nil || email.Address != *c.Email {
		return false
	}
	domain := email.Address[strings.LastIndexByte(email.Address, '@')+1:]
	return slices.ContainsFunc(allowed, func(value string) bool {
		return strings.EqualFold(domain, strings.TrimSpace(value))
	})
}

func (c oidcUserClaims) pictureURL() string {
	var picture string
	if json.Unmarshal(c.Picture, &picture) != nil {
		return ""
	}
	u, err := url.Parse(picture)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return picture
}

func oidcUserKey(kind, issuer, value string) string {
	hash := sha256.Sum256([]byte(issuer + "\x00" + value))
	return "oidc." + kind + ":" + hex.EncodeToString(hash[:])
}

// resolveUser keeps the subject bound to the same account across provider username changes.
func (o *oidcLogin) resolveUser(ctx context.Context, subject string, claims oidcUserClaims) (*model.User, error) {
	username := strings.TrimSpace(claims.PreferredUsername)
	if subject == "" || username == "" || strings.ContainsAny(username, "\x00\r\n") {
		return nil, errors.New("OIDC token requires a non-empty preferred_username")
	}
	if len(o.allowedGroups) > 0 && !matchesOIDCGroup(claims.groups, o.allowedGroups) {
		return nil, errors.New("OIDC user is not in an allowed group")
	}
	if len(o.allowedDomains) > 0 && !claims.matchesDomain(o.allowedDomains) {
		return nil, errors.New("OIDC user is not in an allowed email domain")
	}
	identityKey := oidcUserKey("identity", o.issuer, subject)
	var user *model.User
	err := o.ds.WithTxImmediate(func(ds model.DataStore) error {
		var err error
		user, err = o.linkUser(ctx, ds, identityKey, username)
		if err != nil {
			return err
		}
		if err := o.updateProfile(ctx, ds.User(), user, claims); err != nil {
			return err
		}
		if picture := claims.pictureURL(); picture != "" {
			return ds.Property().Put(ctx, oidcUserKey("picture", o.issuer, user.ID), picture)
		}
		return nil
	}, "oidc_user")
	return user, err
}

func (o *oidcLogin) linkUser(ctx context.Context, ds model.DataStore, identityKey, username string) (*model.User, error) {
	users, properties := ds.User(), ds.Property()
	boundID, err := properties.Get(ctx, identityKey)
	if err == nil {
		user, err := users.Get(ctx, boundID)
		if !errors.Is(err, model.ErrNotFound) {
			return user, err
		}
	} else if !errors.Is(err, model.ErrNotFound) {
		return nil, err
	}

	user, err := users.FindByUsername(ctx, username)
	switch {
	case err == nil:
		// A stale binding must not inherit a replacement account's data or privileges.
		if boundID != "" && boundID != user.ID {
			return nil, errors.New("OIDC identity refers to a deleted account")
		}
	case errors.Is(err, model.ErrNotFound):
		if !o.autoCreateUsers {
			return nil, errors.New("OIDC user creation is disabled")
		}
		user = &model.User{ID: id.NewRandom(), UserName: username, Name: username, AuthType: model.AuthTypeLocal,
			NewPassword: consts.PasswordAutogenPrefix + id.NewRandom()}
	default:
		return nil, err
	}

	ownerKey := oidcUserKey("owner", o.issuer, user.ID)
	owner, err := properties.Get(ctx, ownerKey)
	if err == nil && owner != identityKey {
		return nil, errors.New("username is already linked to another OIDC identity")
	}
	if err != nil && !errors.Is(err, model.ErrNotFound) {
		return nil, err
	}
	if err := properties.Put(ctx, identityKey, user.ID); err != nil {
		return nil, err
	}
	return user, properties.Put(ctx, ownerKey, identityKey)
}

func (o *oidcLogin) updateProfile(ctx context.Context, users model.UserRepository, user *model.User, claims oidcUserClaims) error {
	name, email, admin := user.Name, user.Email, user.IsAdmin
	if claims.Name != nil {
		if name = strings.TrimSpace(*claims.Name); name == "" {
			name = user.UserName
		}
	}
	if claims.Email != nil {
		email = *claims.Email
	}
	// Missing or malformed group claims leave the role intact because they cannot establish non-membership.
	if len(o.adminGroups) > 0 && claims.hasGroups {
		admin = matchesOIDCGroup(claims.groups, o.adminGroups)
	}
	if user.NewPassword == "" && user.Name == name && user.Email == email && user.IsAdmin == admin {
		return nil
	}
	user.Name, user.Email, user.IsAdmin = name, email, admin
	return users.Put(ctx, user)
}
