package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"

	"github.com/navidrome/navidrome/conf"
	"github.com/navidrome/navidrome/log"
	"github.com/navidrome/navidrome/model"
)

// OIDCUserKey is the property that holds a per-user value received from an OIDC issuer.
func OIDCUserKey(kind, issuer, value string) string {
	hash := sha256.Sum256([]byte(issuer + "\x00" + value))
	return "oidc." + kind + ":" + hex.EncodeToString(hash[:])
}

// OIDCPicture returns the profile picture URL stored at the user's last OIDC login, or "".
func OIDCPicture(ctx context.Context, ds model.DataStore, userID string) string {
	o := conf.Server().OIDC
	if !o.Enabled {
		return ""
	}
	picture, err := ds.Property().DefaultGet(ctx, OIDCUserKey("picture", o.IssuerURL, userID), "")
	if err != nil {
		log.Warn(ctx, "Could not read the OIDC profile picture", err)
		return ""
	}
	return picture
}
