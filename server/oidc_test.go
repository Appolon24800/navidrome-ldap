package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/navidrome/navidrome/conf"
	"github.com/navidrome/navidrome/consts"
	"github.com/navidrome/navidrome/core/auth"
	"github.com/navidrome/navidrome/db"
	"github.com/navidrome/navidrome/model"
	"github.com/navidrome/navidrome/persistence"
	"github.com/navidrome/navidrome/persistence/persistencetest"
	"github.com/navidrome/navidrome/tests"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// unavailableUserRepo fails user lookups the way a database outage would.
type unavailableUserRepo struct{ model.UserRepository }

func (unavailableUserRepo) FindByUsername(context.Context, string) (*model.User, error) {
	return nil, errors.New("database unavailable")
}

// A real discovery/JWKS/code-exchange fixture exercises signature validation and
// PKCE, rather than stubbing the OIDC verifier used in production.
type oidcTestProvider struct {
	server                          *httptest.Server
	key                             *rsa.PrivateKey
	nonce, challenge, redirect      string
	subject, audience, issuer, azp  string
	badNonce, badSignature, expired bool
	exchanges                       int
	lastIDToken                     string
	username                        any
	name, email                     string
	extraClaims                     map[string]any
	scopesSupported                 []string
}

func newOIDCTestProvider(t testing.TB) *oidcTestProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &oidcTestProvider{key: key, subject: "PocketID-Subject", audience: "navidrome", username: "alice", name: "PocketID Name", email: "alice@example.test",
		extraClaims: map[string]any{"groups": []string{"admins"}, "isAdmin": true}}
	p.server = httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(p.server.Close)
	return p
}

func (p *oidcTestProvider) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		writeJSON(w, map[string]any{"issuer": p.server.URL,
			"authorization_endpoint": p.server.URL + "/authorize", "token_endpoint": p.server.URL + "/token",
			"jwks_uri": p.server.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
			"scopes_supported": p.scopesSupported})
	case "/keys":
		writeJSON(w, map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "kid": "test", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(p.key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.key.E)).Bytes()),
		}}})
	case "/token":
		p.exchanges++
		_ = r.ParseForm()
		challenge := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if r.Form.Get("code") != "valid-code" || r.Form.Get("redirect_uri") != p.redirect ||
			base64.RawURLEncoding.EncodeToString(challenge[:]) != p.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		nonce, issuer, expiry := p.nonce, p.server.URL, time.Now().Add(time.Minute)
		if p.badNonce {
			nonce = "wrong-nonce"
		}
		if p.issuer != "" {
			issuer = p.issuer
		}
		if p.expired {
			expiry = time.Now().Add(-time.Hour)
		}
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"test"}`))
		tokenClaims := map[string]any{"iss": issuer, "aud": p.audience, "sub": p.subject,
			"iat": time.Now().Unix(), "exp": expiry.Unix(), "nonce": nonce, "azp": p.azp,
			"preferred_username": p.username, "name": p.name, "email": p.email}
		maps.Copy(tokenClaims, p.extraClaims)
		claims, err := json.Marshal(tokenClaims)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		unsigned := header + "." + base64.RawURLEncoding.EncodeToString(claims)
		digest := sha256.Sum256([]byte(unsigned))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, digest[:])
		if p.badSignature {
			sig[0] ^= 1
		}
		p.lastIDToken = unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
		writeJSON(w, map[string]any{"access_token": "provider-access-token", "token_type": "Bearer",
			"id_token": p.lastIDToken})
	}
}

// writeJSON answers a provider request with JSON.
func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func setupOIDC(t *testing.T) (*oidcLogin, *oidcTestProvider, *model.User) {
	t.Helper()
	// Each test gets its own migrated database and leaves the configuration as it found it.
	tests.Init(t, false)
	persistencetest.Init(t)
	t.Cleanup(conf.SnapshotConfig())
	p := newOIDCTestProvider(t)
	ds := persistence.New(db.Db())
	auth.Init(t.Context(), ds)
	configureOIDCTest(p)
	user := &model.User{ID: "existing-user", UserName: "alice", Name: "Existing Name", IsAdmin: true, NewPassword: "local-password"}
	if err := ds.User().Put(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	return newOIDCLogin(ds), p, user
}

func configureOIDCTest(p *oidcTestProvider) {
	conf.Update(func(c *conf.Options) {
		c.BasePath = "/music"
		c.SessionTimeout = 24 * time.Hour
		c.OIDC.Enabled = true
		c.OIDC.IssuerURL = p.server.URL
		c.OIDC.ClientID = "navidrome"
		c.OIDC.RedirectURL = "https://music.example/music/auth/oidc/callback"
		c.OIDC.MaxSessionDuration = time.Hour
		c.OIDC.GroupsClaim = "groups"
		c.OIDC.AutoCreateUsers = true
	})
}

func startOIDC(t testing.TB, o *oidcLogin, p *oidcTestProvider) (*http.Cookie, string) {
	t.Helper()
	w := httptest.NewRecorder()
	o.start(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/music/auth/oidc/login", nil))
	if w.Code != http.StatusFound {
		t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}
	u, _ := url.Parse(w.Header().Get("Location"))
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") == "" || q.Get("scope") != "openid profile email" {
		t.Fatalf("invalid authorization request: %s", u)
	}
	p.nonce, p.challenge, p.redirect = q.Get("nonce"), q.Get("code_challenge"), q.Get("redirect_uri")
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure || cookie.Name != "__Host-"+oidcCookie || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatal("unsafe transaction cookie")
	}
	return cookie, q.Get("state")
}

func callbackOIDC(ctx context.Context, o *oidcLogin, cookie *http.Cookie, state string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/music/auth/oidc/callback?code=valid-code&state="+url.QueryEscape(state), nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	o.callback(w, r)
	return w
}

func sessionOIDC(ctx context.Context, o *oidcLogin, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/music/auth/oidc/session", strings.NewReader("{}"))
	r.AddCookie(cookie)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	o.session(w, r)
	return w
}

func TestOIDCLogin(t *testing.T) {
	o, p, user := setupOIDC(t)
	cookie, state := startOIDC(t, o, p)
	w := callbackOIDC(t.Context(), o, cookie, state)
	if w.Header().Get("Location") != "/music/app/#/login?oidc=complete" || strings.Contains(w.Header().Get("Location"), "token") {
		t.Fatalf("callback: %d %s", w.Code, w.Header().Get("Location"))
	}
	if retry := callbackOIDC(t.Context(), o, cookie, state); !strings.HasSuffix(retry.Header().Get("Location"), "oidc=failed") || p.exchanges != 1 {
		t.Fatal("authorization transaction was replayable")
	}
	handoff := w.Result().Cookies()[0]
	if bad := sessionOIDC(t.Context(), o, handoff, "https://evil.example"); bad.Code != http.StatusForbidden {
		t.Fatal("cross-origin handoff accepted")
	}
	session := sessionOIDC(t.Context(), o, handoff, "https://music.example")
	if session.Code != http.StatusOK {
		t.Fatalf("session: %d %s", session.Code, session.Body.String())
	}
	var payload map[string]any
	_ = json.Unmarshal(session.Body.Bytes(), &payload)
	claims, err := auth.Validate(payload["token"].(string))
	if err != nil || claims.UserID != user.ID || !claims.IsAdmin || claims.Subject != "alice" || claims.SessionExpiresAt.IsZero() {
		t.Fatalf("invalid Navidrome session: %+v, %v", claims, err)
	}
	stored, err := o.ds.User().FindByUsernameWithPassword(t.Context(), user.UserName)
	if err != nil || stored.Name != p.name || stored.Email != p.email || stored.Password != "local-password" || stored.AuthType != model.AuthTypeLocal || !stored.IsAdmin {
		t.Fatalf("OIDC did not refresh the profile and preserve the linked credentials and role: %+v, %v", stored, err)
	}
	if strings.Contains(session.Body.String(), "provider-access-token") {
		t.Fatal("provider token exposed to browser")
	}
	if _, err := auth.Validate(p.lastIDToken); err == nil {
		t.Fatal("identity-provider token was accepted as a Navidrome session")
	}
	if replay := sessionOIDC(t.Context(), o, handoff, "https://music.example"); replay.Code != http.StatusUnauthorized {
		t.Fatal("handoff replay accepted")
	}
}

func TestOIDCRejectsInvalidLogin(t *testing.T) {
	for _, scenario := range []string{"missing browser cookie", "wrong state", "wrong nonce", "wrong audience", "wrong issuer", "expired token", "bad signature", "missing username", "blank username", "malformed username", "missing subject", "wrong authorized party", "expired transaction", "database failure"} {
		t.Run(scenario, func(t *testing.T) {
			o, p, _ := setupOIDC(t)
			cookie, state := startOIDC(t, o, p)
			switch scenario {
			case "missing browser cookie":
				cookie = nil
			case "wrong state":
				state = "attacker-state"
			case "wrong nonce":
				p.badNonce = true
			case "wrong audience":
				p.audience = "another-client"
			case "wrong issuer":
				p.issuer = "https://another-issuer.example"
			case "expired token":
				p.expired = true
			case "bad signature":
				p.badSignature = true
			case "missing username":
				p.username = nil
			case "blank username":
				p.username = "  "
			case "malformed username":
				p.username = []string{"alice"}
			case "missing subject":
				p.subject = ""
			case "wrong authorized party":
				p.azp = "another-client"
			case "expired transaction":
				tx := o.pending[cookie.Value]
				tx.expires = time.Now().Add(-time.Second)
				o.pending[cookie.Value] = tx
			case "database failure":
				o.ds = persistencetest.Stub(o.ds, persistencetest.Repos{User: func(r model.UserRepository) model.UserRepository {
					return unavailableUserRepo{r}
				}})
			}
			w := callbackOIDC(t.Context(), o, cookie, state)
			if w.Header().Get("Location") != "/music/app/#/login?oidc=failed" {
				t.Fatalf("invalid identity accepted: %s", w.Header().Get("Location"))
			}
		})
	}
}

func TestOIDCHandoffRejectsCredentialChange(t *testing.T) {
	o, p, user := setupOIDC(t)
	cookie, state := startOIDC(t, o, p)
	w := callbackOIDC(t.Context(), o, cookie, state)
	// Changing the stored credential epoch revokes every session minted before the change.
	if _, err := db.Db().ExecContext(t.Context(), "UPDATE user SET token_epoch = token_epoch + 1 WHERE id = ?", user.ID); err != nil {
		t.Fatal(err)
	}
	if got := sessionOIDC(t.Context(), o, w.Result().Cookies()[0], "https://music.example"); got.Code != http.StatusUnauthorized {
		t.Fatal("session accepted after credentials were changed")
	}
}

func TestOIDCAutomaticallyCreatesUsers(t *testing.T) {
	o, p, _ := setupOIDC(t)
	p.username = "new-listener"
	cookie, state := startOIDC(t, o, p)
	w := callbackOIDC(t.Context(), o, cookie, state)
	if !strings.HasSuffix(w.Header().Get("Location"), "oidc=complete") {
		t.Fatalf("automatic provisioning failed: %s", w.Header().Get("Location"))
	}
	user, err := o.ds.User().FindByUsernameWithPassword(t.Context(), "new-listener")
	if err != nil {
		t.Fatal(err)
	}
	if user.ID == "" || user.IsAdmin || user.AuthType != model.AuthTypeLocal || user.Name != p.name || user.Email != p.email {
		t.Fatalf("unexpected provisioned user: id=%s, admin=%v, name=%s", user.ID, user.IsAdmin, user.Name)
	}
	if !strings.HasPrefix(user.Password, consts.PasswordAutogenPrefix) {
		t.Fatal("new account did not receive an independent generated credential")
	}
	session := sessionOIDC(t.Context(), o, w.Result().Cookies()[0], "https://music.example")
	var payload map[string]any
	_ = json.Unmarshal(session.Body.Bytes(), &payload)
	if session.Code != http.StatusOK || payload["username"] != "new-listener" || payload["isAdmin"] != false {
		t.Fatalf("new user could not sign in: %d", session.Code)
	}
}

func TestOIDCAutomaticallyMatchesExistingUsernames(t *testing.T) {
	o, p, existing := setupOIDC(t)
	// Put replaced NewPassword with its ciphertext: clear it so the stored password is kept.
	existing.AuthType = model.AuthTypeLDAP
	existing.NewPassword = ""
	if err := o.ds.User().Put(t.Context(), existing); err != nil {
		t.Fatal(err)
	}
	user, err := o.resolveUser(t.Context(), p.subject, oidcUserClaims{PreferredUsername: "ALICE"})
	if err != nil || user.ID != existing.ID || user.AuthType != model.AuthTypeLDAP || !user.IsAdmin {
		t.Fatalf("existing account was not preserved: %v", err)
	}
	if stored, err := o.ds.User().FindByUsernameWithPassword(t.Context(), user.UserName); err != nil || stored.Password != "local-password" {
		t.Fatalf("existing credential was not preserved: %v", err)
	}
	count, _ := o.ds.User().CountAll(t.Context())
	if count != 1 {
		t.Fatal("created a duplicate instead of matching the existing username")
	}
}

func TestOIDCRemembersIdentityAfterUsernameChanges(t *testing.T) {
	o, p, existing := setupOIDC(t)
	if _, err := o.resolveUser(t.Context(), p.subject, oidcUserClaims{PreferredUsername: "alice"}); err != nil {
		t.Fatal(err)
	}
	// The automatic association survives a new login manager/server restart.
	o = newOIDCLogin(o.ds)
	user, err := o.resolveUser(t.Context(), p.subject, oidcUserClaims{PreferredUsername: "new-username"})
	if err != nil || user.ID != existing.ID {
		t.Fatalf("username change lost the existing user's data: %v", err)
	}
	if _, err := o.resolveUser(t.Context(), "different-subject", oidcUserClaims{PreferredUsername: "alice"}); err == nil {
		t.Fatal("a different provider identity claimed an already-associated username")
	}
}

func TestOIDCDeletedAccountsDoNotInheritReplacementPrivileges(t *testing.T) {
	o, p, existing := setupOIDC(t)
	if _, err := o.resolveUser(t.Context(), p.subject, oidcUserClaims{PreferredUsername: "alice"}); err != nil {
		t.Fatal(err)
	}
	// The original account is deleted and a new account takes over its username.
	if _, err := db.Db().ExecContext(t.Context(), "DELETE FROM user WHERE id = ?", existing.ID); err != nil {
		t.Fatal(err)
	}
	replacement := &model.User{ID: "replacement-user", UserName: existing.UserName, Name: existing.Name, IsAdmin: true, NewPassword: "local-password"}
	if err := o.ds.User().Put(t.Context(), replacement); err != nil {
		t.Fatal(err)
	}
	if _, err := o.resolveUser(t.Context(), p.subject, oidcUserClaims{PreferredUsername: "alice"}); err == nil {
		t.Fatal("the deleted identity inherited a replacement account")
	}
}

func TestOIDCRateLimitDoesNotStrandAcceptedFlow(t *testing.T) {
	o, p, _ := setupOIDC(t)
	conf.Update(func(c *conf.Options) {
		c.AuthRequestLimit = 1
		c.AuthWindowLength = time.Hour
	})
	router := chi.NewRouter()
	o.mount(router)
	start := httptest.NewRecorder()
	router.ServeHTTP(start, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/oidc/login", nil))
	if start.Code != http.StatusFound {
		t.Fatalf("start: %d", start.Code)
	}
	u, _ := url.Parse(start.Header().Get("Location"))
	q := u.Query()
	p.nonce, p.challenge, p.redirect = q.Get("nonce"), q.Get("code_challenge"), q.Get("redirect_uri")
	retry := httptest.NewRecorder()
	router.ServeHTTP(retry, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/oidc/login", nil))
	if retry.Code != http.StatusTooManyRequests {
		t.Fatal("authorization attempts were not rate-limited")
	}
	callback := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/oidc/callback?code=valid-code&state="+q.Get("state"), nil)
	r.AddCookie(start.Result().Cookies()[0])
	router.ServeHTTP(callback, r)
	if !strings.HasSuffix(callback.Header().Get("Location"), "oidc=complete") {
		t.Fatal("accepted flow was blocked at callback")
	}
	session := httptest.NewRecorder()
	r = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/oidc/session", strings.NewReader("{}"))
	r.AddCookie(callback.Result().Cookies()[0])
	r.Header.Set("Origin", "https://music.example")
	r.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(session, r)
	if session.Code != http.StatusOK || session.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("accepted flow was blocked at session handoff: %d", session.Code)
	}
}

var _ = Describe("OIDC login policy and profiles", func() {
	var (
		p  *oidcTestProvider
		ds model.DataStore
	)

	BeforeEach(func() {
		p = newOIDCTestProvider(GinkgoTB())
		configureOIDCTest(p)
		ds = persistence.New(db.Db())
		auth.Init(GinkgoT().Context(), ds)
	})

	callback := func(o *oidcLogin) *httptest.ResponseRecorder {
		GinkgoHelper()
		cookie, state := startOIDC(GinkgoTB(), o, p)
		return callbackOIDC(GinkgoT().Context(), o, cookie, state)
	}

	login := func(o *oidcLogin) map[string]any {
		GinkgoHelper()
		result := callback(o)
		Expect(result.Header().Get("Location")).To(HaveSuffix("oidc=complete"))
		session := sessionOIDC(GinkgoT().Context(), o, result.Result().Cookies()[0], "https://music.example")
		Expect(session.Code).To(Equal(http.StatusOK))
		var payload map[string]any
		Expect(json.Unmarshal(session.Body.Bytes(), &payload)).To(Succeed())
		return payload
	}

	DescribeTable("requests the optional groups scope only when advertised and needed",
		func(advertised, needed bool, scope string) {
			if advertised {
				p.scopesSupported = []string{"openid", "profile", "email", "groups"}
			}
			if needed {
				conf.Update(func(c *conf.Options) { c.OIDC.AdminGroups = []string{"admins"} })
			}
			w := httptest.NewRecorder()
			newOIDCLogin(ds).start(w, httptest.NewRequestWithContext(GinkgoT().Context(), http.MethodGet, "/music/auth/oidc/login", nil))
			Expect(w.Code).To(Equal(http.StatusFound))
			location, err := url.Parse(w.Header().Get("Location"))
			Expect(err).NotTo(HaveOccurred())
			Expect(location.Query().Get("scope")).To(Equal(scope))
		},
		Entry("advertised and needed", true, true, "openid profile email groups"),
		Entry("advertised without group policy", true, false, "openid profile email"),
		Entry("not advertised", false, true, "openid profile email"),
	)

	DescribeTable("enforces the group allowlist from the configured claim",
		func(roles any, allowed bool) {
			conf.Update(func(c *conf.Options) {
				c.OIDC.GroupsClaim = "roles"
				c.OIDC.AllowedGroups = []string{" listeners ", "staff"}
			})
			p.extraClaims["groups"] = "staff"
			if roles != nil {
				p.extraClaims["roles"] = roles
			}
			result := callback(newOIDCLogin(ds))
			if allowed {
				Expect(result.Header().Get("Location")).To(HaveSuffix("oidc=complete"))
			} else {
				Expect(result.Header().Get("Location")).To(HaveSuffix("oidc=failed"))
				Expect(ds.User().FindByUsername(GinkgoT().Context(), "alice")).Error().To(MatchError(model.ErrNotFound))
			}
		},
		Entry("single group", "staff", true),
		Entry("multiple groups", []string{"other", "listeners"}, true),
		Entry("nonmember", []string{"other"}, false),
		Entry("case-sensitive nonmember", "Staff", false),
		Entry("absent claim", nil, false),
		Entry("mixed claim containing an allowed group", []any{"staff", 5}, false),
		Entry("claim with null array element", []any{"staff", nil}, false),
	)

	DescribeTable("requires a verified email in an exact allowed domain and an allowed group",
		func(email string, emailVerified any, group string, allowed bool) {
			conf.Update(func(c *conf.Options) {
				c.OIDC.AllowedDomains = []string{"EXAMPLE.TEST"}
				c.OIDC.AllowedGroups = []string{"listeners"}
			})
			p.email = email
			if emailVerified != nil {
				p.extraClaims["email_verified"] = emailVerified
			}
			p.extraClaims["groups"] = group
			result := callback(newOIDCLogin(ds))
			if allowed {
				Expect(result.Header().Get("Location")).To(HaveSuffix("oidc=complete"))
			} else {
				Expect(result.Header().Get("Location")).To(HaveSuffix("oidc=failed"))
			}
		},
		Entry("verified matching domain and group", "alice@example.test", true, "listeners", true),
		Entry("wrong domain", "alice@other.test", true, "listeners", false),
		Entry("subdomain", "alice@sub.example.test", true, "listeners", false),
		Entry("unverified email", "alice@example.test", false, "listeners", false),
		Entry("missing verification", "alice@example.test", nil, "listeners", false),
		Entry("malformed email", "@example.test", true, "listeners", false),
		Entry("matching domain and wrong group", "alice@example.test", true, "other", false),
	)

	It("sets the role for new and linked users without demoting on missing or malformed claims", func(ctx SpecContext) {
		conf.Update(func(c *conf.Options) { c.OIDC.AdminGroups = []string{"admins"} })
		o := newOIDCLogin(ds)
		Expect(login(o)).To(HaveKeyWithValue("isAdmin", true))

		delete(p.extraClaims, "groups")
		Expect(login(o)).To(HaveKeyWithValue("isAdmin", true))
		p.extraClaims["groups"] = []any{"other", nil}
		Expect(login(o)).To(HaveKeyWithValue("isAdmin", true))
		p.extraClaims["groups"] = []string{}
		Expect(login(o)).To(HaveKeyWithValue("isAdmin", false))
		Expect(ds.User().FindByUsername(ctx, "alice")).To(HaveField("IsAdmin", false))
		p.extraClaims["groups"] = "admins"
		Expect(login(o)).To(HaveKeyWithValue("isAdmin", true))
	})

	It("lets existing users log in when automatic creation is disabled", func(ctx SpecContext) {
		conf.Update(func(c *conf.Options) { c.OIDC.AutoCreateUsers = false })
		o := newOIDCLogin(ds)
		Expect(callback(o).Header().Get("Location")).To(HaveSuffix("oidc=failed"))
		Expect(ds.User().FindByUsername(ctx, "alice")).Error().To(MatchError(model.ErrNotFound))

		Expect(ds.User().Put(ctx, &model.User{ID: "existing-alice", UserName: "alice", Name: "Alice"})).To(Succeed())
		Expect(login(o)).To(HaveKeyWithValue("id", "existing-alice"))
		p.username = "renamed-alice"
		Expect(login(o)).To(HaveKeyWithValue("id", "existing-alice"))
	})

	It("refreshes the linked user's profile and returns the last valid stored picture", func(ctx SpecContext) {
		conf.Update(func(c *conf.Options) { c.EnableGravatar = true })
		o := newOIDCLogin(ds)
		const first = "https://id.example.test/avatars/alice.png"
		const second = "https://id.example.test/avatars/alice-v2.png"
		p.extraClaims["picture"] = first
		Expect(login(o)).To(HaveKeyWithValue("avatar", first))

		p.username, p.name, p.email = "renamed", " Updated Name ", "updated@example.test"
		p.extraClaims["picture"] = second
		Expect(login(o)).To(SatisfyAll(
			HaveKeyWithValue("username", "alice"),
			HaveKeyWithValue("name", "Updated Name"),
			HaveKeyWithValue("avatar", second),
		))
		user, err := ds.User().FindByUsername(ctx, "alice")
		Expect(err).NotTo(HaveOccurred())
		Expect(user.Email).To(Equal("updated@example.test"))
		Expect(ds.Property().Get(ctx, oidcUserKey("picture", p.server.URL, user.ID))).To(Equal(second))

		o = newOIDCLogin(ds)
		delete(p.extraClaims, "picture")
		Expect(login(o)).To(HaveKeyWithValue("avatar", second))
		p.extraClaims["picture"] = "javascript:alert(1)"
		Expect(login(o)).To(HaveKeyWithValue("avatar", second))
	})
})
