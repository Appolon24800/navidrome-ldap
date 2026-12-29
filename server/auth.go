package server

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/deluan/rest"
	"github.com/go-chi/jwtauth/v5"
	"github.com/go-ldap/ldap"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/navidrome/navidrome/conf"
	"github.com/navidrome/navidrome/consts"
	"github.com/navidrome/navidrome/core/auth"
	"github.com/navidrome/navidrome/log"
	"github.com/navidrome/navidrome/model"
	"github.com/navidrome/navidrome/model/id"
	"github.com/navidrome/navidrome/model/request"
	"github.com/navidrome/navidrome/utils/gravatar"
)

var (
	ErrNoUsers         = errors.New("no users created")
	ErrUnauthenticated = errors.New("request not authenticated")
	errLDAPDisabled    = errors.New("LDAP account is disabled")
)

func login(ds model.DataStore) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		username, password, err := getCredentialsFromBody(r)
		if err != nil {
			log.Error(r, "Parsing request body", err)
			_ = rest.RespondWithError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}

		doLogin(ds, username, password, w, r)
	}
}

func doLogin(ds model.DataStore, username string, password string, w http.ResponseWriter, r *http.Request) {
	// LDAP-backed users have no persistent password and authenticate against
	// the directory on every web login. To let Navidrome-native clients
	// (e.g. Feishin, which POSTs to /auth/login) work with an LDAP account,
	// allow them to log in using a per-device app password — the same kind
	// used for the Subsonic API. This is a fallback for LDAP users only;
	// everyone else is handled solely by ValidateLogin. The comparison
	// reuses the AppPassword repository's FindActiveByUser (which performs
	// the AES-GCM decryption) and the same plaintext check as
	// server/subsonic/middlewares.go:matchAppPassword.
	user, appPassID, appPassName, appPassSecret := tryAppPasswordLogin(r.Context(), ds, username, password)
	if user == nil {
		var err error
		user, err = ValidateLogin(r.Context(), ds, username, password)
		if err != nil {
			_ = rest.RespondWithError(w, http.StatusInternalServerError, "Unknown error authentication user. Please try again")
			return
		}
		if user == nil {
			log.Warn(r, "Unsuccessful login", "username", username, "request", r.Header)
			_ = rest.RespondWithError(w, http.StatusUnauthorized, "Invalid username or password")
			return
		}
	} else {
		cfg := conf.Server().LDAP
		if cfg.Host != "" && cfg.DisabledFilter != "" && !ldapAppLoginAllowed(r.Context(), user.UserName) {
			_ = rest.RespondWithError(w, http.StatusUnauthorized, "Invalid username or password")
			return
		}
		if err := ds.AppPassword().Touch(r.Context(), appPassID); err != nil {
			log.Warn(r, "Failed to bump app password last_used_at", "id", appPassID, err)
		}
		if err := ds.User().UpdateLastLoginAt(r.Context(), user.ID); err != nil {
			log.Error(r, "Could not update LastLoginAt", "user", user.UserName, err)
		}
	}

	payload, err := loginPayload(user, appPassID, appPassName, appPassSecret)
	if err != nil {
		_ = rest.RespondWithError(w, http.StatusInternalServerError, "Unknown error authenticating user. Please try again")
		return
	}
	if picture := auth.OIDCPicture(r.Context(), ds, user.ID); picture != "" {
		payload["avatar"] = picture
	}
	_ = rest.RespondWithJSON(w, http.StatusOK, payload)
}

// sessionPayload is what the web UI stores to start a session: the user's auth payload and a token.
func sessionPayload(user *model.User) (map[string]any, error) {
	token, err := auth.CreateToken(user)
	if err != nil {
		return nil, err
	}
	payload := buildAuthPayload(user)
	payload["token"] = token
	return payload, nil
}

func buildAuthPayload(user *model.User) map[string]any {
	payload := map[string]any{
		"id":       user.ID,
		"name":     user.Name,
		"username": user.UserName,
		"isAdmin":  user.IsAdmin,
	}
	if conf.Server().EnableGravatar && user.Email != "" {
		payload["avatar"] = gravatar.Url(user.Email, 50)
	}

	bytes := make([]byte, 3)
	_, err := rand.Read(bytes)
	if err != nil {
		log.Error("Could not create subsonic salt", "user", user.UserName, err)
		return payload
	}
	subsonicSalt := hex.EncodeToString(bytes)
	payload["subsonicSalt"] = subsonicSalt

	subsonicToken := md5.Sum([]byte(user.Password + subsonicSalt))
	payload["subsonicToken"] = hex.EncodeToString(subsonicToken[:])

	return payload
}

// loginPayload is sessionPayload, plus what a login with an app password needs. The token names the
// app password, so AppPasswordVerifier can end the session when it is revoked. The Subsonic token
// comes from the app password, because that is the secret /rest checks for LDAP users.
func loginPayload(user *model.User, appPassID, appPassName, appPassSecret string) (map[string]any, error) {
	if appPassID == "" {
		return sessionPayload(user)
	}
	token, err := auth.CreateTokenWithAppPassword(user, appPassID, appPassName)
	if err != nil {
		return nil, err
	}
	withSecret := *user
	withSecret.Password = appPassSecret
	payload := buildAuthPayload(&withSecret)
	payload["token"] = token
	return payload, nil
}

// tryAppPasswordLogin lets an LDAP-backed user authenticate against
// /auth/login using one of their per-device app passwords — the same
// credentials used for the Subsonic API. It looks up the user and, only if
// they are LDAP-backed, compares the supplied plaintext password against
// their active app passwords. This reuses the AppPassword repository's
// FindActiveByUser (which performs the AES-GCM decryption) and the same
// plaintext comparison as server/subsonic/middlewares.go:matchAppPassword, so
// no new hashing/comparison scheme is introduced. Non-LDAP users are
// unaffected. On a match it returns (user, appPassID, appPassName,
// appPassSecret) — the plaintext secret is needed downstream so the login
// response's subsonicToken is derived from that app password (not the user's
// empty directory password), letting the client's subsequent /rest salt+token
// calls verify. Returns (nil, "", "", "") otherwise so the caller falls
// through to ValidateLogin / the LDAP bind.
func tryAppPasswordLogin(ctx context.Context, ds model.DataStore, username, password string) (*model.User, string, string, string) {
	if password == "" {
		return nil, "", "", ""
	}
	u, err := ds.User().FindByUsername(ctx, username)
	if err != nil || !u.IsLDAP() {
		return nil, "", "", ""
	}
	active, err := ds.AppPassword().FindActiveByUser(ctx, u.ID)
	if err != nil {
		log.Warn(ctx, "Error loading app passwords", "username", username, err)
		return nil, "", "", ""
	}
	for _, ap := range active {
		if password == ap.Password {
			u.Password = ""
			return u, ap.ID, ap.Name, ap.Password
		}
	}
	return nil, "", "", ""
}

func ldapAppLoginAllowed(ctx context.Context, userName string) bool {
	l, err := dialLDAP(ctx)
	if err != nil {
		log.Warn(ctx, "LDAP app-password login: connection failed", err)
		return false
	}
	defer l.Close()

	active, reason, err := ldapProbe(l)(userName)
	if !active {
		log.Warn(ctx, "LDAP app-password login: account check failed", "user", userName, "reason", reason, err)
	}
	return active
}

// MaxLoginBodySize bounds the payload of login-type routes across all APIs.
const MaxLoginBodySize = 8 << 10

func LimitLoginBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, MaxLoginBodySize)
		next.ServeHTTP(w, r)
	})
}

func getCredentialsFromBody(r *http.Request) (username string, password string, err error) {
	data := make(map[string]string)
	decoder := json.NewDecoder(r.Body)
	if err = decoder.Decode(&data); err != nil {
		log.Error(r, "parsing request body", err)
		err = errors.New("invalid request payload")
		return
	}
	username = data["username"]
	password = data["password"]
	return username, password, nil
}

func createAdmin(ds model.DataStore) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		username, password, err := getCredentialsFromBody(r)
		if err != nil {
			log.Error(r, "parsing request body", err)
			_ = rest.RespondWithError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		_, err = auth.CreateFirstAdmin(r.Context(), ds, username, password, nil)
		if errors.Is(err, auth.ErrSetupComplete) {
			_ = rest.RespondWithError(w, http.StatusForbidden, "Cannot create another first admin")
			return
		}
		if err != nil {
			_ = rest.RespondWithError(w, http.StatusInternalServerError, err.Error())
			return
		}
		doLogin(ds, username, password, w, r)
	}
}

func ValidateLogin(ctx context.Context, ds model.DataStore, userName, password string) (*model.User, error) {
	if password == "" {
		return nil, nil
	}
	u, err := validateLoginLDAP(ctx, ds, userName, password)
	if errors.Is(err, errLDAPDisabled) {
		return nil, nil
	}
	if u != nil || err != nil {
		return u, err
	}
	userRepo := ds.User()
	u, err = userRepo.FindByUsernameWithPassword(ctx, userName)
	if errors.Is(err, model.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// LDAP-backed users have no valid local password. If we reached this
	// point for one (LDAP unreachable, directory bind failed, etc.), refuse
	// rather than fall through to the local-password compare.
	if u.IsLDAP() || u.Password == "" {
		return nil, nil
	}
	if u.Password != password {
		return nil, nil
	}
	err = userRepo.UpdateLastLoginAt(ctx, u.ID)
	if err != nil {
		log.Error(ctx, "Could not update LastLoginAt", "user", userName)
	}
	return u, nil
}

func validateLoginLDAP(ctx context.Context, ds model.DataStore, userName, password string) (*model.User, error) {
	cfg := conf.Server().LDAP
	if cfg.Host == "" {
		return nil, nil
	}

	l, err := dialLDAP(ctx)
	if err != nil {
		log.Error(ctx, "LDAP connection failed", err)
		return nil, nil
	}
	defer l.Close()

	searchRequest := ldap.NewSearchRequest(
		cfg.Base,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		presenceFilter(userName),
		[]string{"dn", cfg.Name, cfg.Mail},
		nil,
	)
	sr, err := l.Search(searchRequest)
	if err != nil {
		log.Error("LDAP search failed", "user", userName, err)
		return nil, nil
	}
	if len(sr.Entries) != 1 {
		log.Warn("LDAP search returned unexpected number of entries", "user", userName, "matches", len(sr.Entries))
		return nil, nil
	}

	entry := sr.Entries[0]

	disabled, err := ldapUserDisabled(l, userName)
	if err != nil {
		log.Warn(ctx, "LDAP disabled-account lookup failed", "user", userName, err)
		return nil, nil
	}
	if disabled {
		log.Warn(ctx, "LDAP account is disabled", "user", userName)
		return nil, errLDAPDisabled
	}

	// Admin-group check (if configured). Run BEFORE the user-bind, while
	// the connection is still authenticated as the service account —
	// l.Bind below will replace that with the user's bind, which on many
	// directories cannot read group memberships. The result is only
	// applied after the user-bind succeeds.
	var adminCheckResult *bool
	if adminCheckEnabled() {
		isAdmin, adminErr := ldapAdminCheck(l, userName)
		if adminErr != nil {
			// Transient lookup failure — preserve the existing IsAdmin
			// to avoid locking the operator out from a directory hiccup.
			log.Warn("LDAP admin lookup failed; preserving existing IsAdmin", "user", userName, adminErr)
		} else {
			adminCheckResult = &isAdmin
		}
	}

	// Re-bind as the user to verify their password
	if err := l.Bind(entry.DN, password); err != nil {
		log.Warn("LDAP user authentication failed", "user", userName, err)
		return nil, nil
	}

	return syncLDAPUser(ctx, ds, userName, entry.GetAttributeValue(cfg.Name), entry.GetAttributeValue(cfg.Mail), adminCheckResult)
}

func syncLDAPUser(ctx context.Context, ds model.DataStore, userName, name, email string, adminCheckResult *bool) (*model.User, error) {
	var user *model.User
	err := ds.WithTxImmediate(func(tx model.DataStore) error {
		repo := tx.User()
		u, err := repo.FindByUsername(ctx, userName)
		switch {
		case errors.Is(err, model.ErrNotFound):
			u = &model.User{UserName: userName}
			if !adminCheckEnabled() {
				_, err := repo.FindFirstAdmin(ctx)
				if err != nil && !errors.Is(err, model.ErrNotFound) {
					return err
				}
				u.IsAdmin = errors.Is(err, model.ErrNotFound)
			}
		case err != nil:
			return err
		case !u.IsLDAP() || u.Password != "":
			if err := repo.ClearPassword(ctx, u.ID); err != nil {
				return err
			}
		}
		u.Name = name
		u.Email = email
		u.AuthType = model.AuthTypeLDAP
		applyLDAPAdminResult(u, adminCheckResult)
		if err := repo.Put(ctx, u); err != nil {
			return err
		}
		if err := repo.UpdateLastLoginAt(ctx, u.ID); err != nil {
			return err
		}
		user, err = repo.Get(ctx, u.ID)
		return err
	}, "ldapLogin")
	if err != nil {
		log.Error(ctx, "Could not sync LDAP user", "user", userName, err)
		return nil, err
	}
	return user, nil
}

func JWTVerifier(next http.Handler) http.Handler {
	return jwtauth.Verify(auth.TokenAuth, tokenFromHeader, jwtauth.TokenFromCookie, jwtauth.TokenFromQuery)(next)
}

func tokenFromHeader(r *http.Request) string {
	// Get token from authorization header.
	bearer := r.Header.Get(consts.UIAuthorizationHeader)
	if len(bearer) > 7 && strings.ToUpper(bearer[0:6]) == "BEARER" {
		return bearer[7:]
	}
	return ""
}

func UsernameFromToken(r *http.Request) string {
	token, _, err := jwtauth.FromContext(r.Context())
	if err != nil || token == nil {
		return ""
	}
	sub, _ := token.Subject()
	if sub == "" {
		return ""
	}
	log.Trace(r, "Found username in JWT token", "username", sub)
	return sub
}

// UsernameFromExtAuthHeader ignores the header on requests that another site started. The proxy derives the
// header from a browser credential, and browsers attach it to those requests too.
func UsernameFromExtAuthHeader(r *http.Request) string {
	username := usernameFromExtAuthHeaderAnyOrigin(r)
	if username != "" && isCrossOrigin(r) {
		log.Warn(r.Context(), "Ignoring ExtAuth.UserHeader on a request started by another site", "username", username,
			"secFetchSite", r.Header.Get("Sec-Fetch-Site"), "origin", r.Header.Get("Origin"))
		return ""
	}
	return username
}

// usernameFromExtAuthHeaderAnyOrigin is only for the index page, so links from other sites still log in.
func usernameFromExtAuthHeaderAnyOrigin(r *http.Request) string {
	if conf.Server().ExtAuth.TrustedSources == "" {
		return ""
	}
	reverseProxyIp, ok := request.ReverseProxyIpFrom(r.Context())
	if !ok {
		log.Error("ExtAuth enabled but no proxy IP found in request context. Please report this error.")
		return ""
	}
	username := r.Header.Get(conf.Server().ExtAuth.UserHeader)
	if username == "" {
		return ""
	}
	if !validateIPAgainstList(reverseProxyIp, conf.Server().ExtAuth.TrustedSources) {
		log.Warn(r.Context(), "IP is not whitelisted for external authentication", "proxy-ip", reverseProxyIp, "client-ip", r.RemoteAddr)
		return ""
	}
	log.Trace(r, "Found username in ExtAuth.UserHeader", "username", username)
	return username
}

var crossOriginProtection = http.NewCrossOriginProtection()

// isCrossOrigin checks the request as a POST, because Check passes safe methods and Subsonic writes are GETs.
func isCrossOrigin(r *http.Request) bool {
	post := *r
	post.Method = http.MethodPost
	return crossOriginProtection.Check(&post) != nil
}

func InternalAuth(r *http.Request) string {
	username, ok := request.InternalAuthFrom(r.Context())
	if !ok {
		return ""
	}
	log.Trace(r, "Found username in InternalAuth", "username", username)
	return username
}

func UsernameFromConfig(*http.Request) string {
	return conf.Server().DevAutoLoginUsername
}

func contextWithUser(ctx context.Context, ds model.DataStore, username string) (context.Context, error) {
	user, err := ds.User().FindByUsername(ctx, username)
	if err == nil {
		ctx = log.NewContext(ctx, "username", username)
		ctx = request.WithUsername(ctx, user.UserName)
		return request.WithUser(ctx, *user), nil
	}
	log.Error(ctx, "Authenticated username not found in DB", "username", username)
	return ctx, err
}

func authenticateRequest(ctx context.Context, ds model.DataStore, r *http.Request, findUsernameFns ...func(r *http.Request) string) (context.Context, error) {
	var username string
	for _, fn := range findUsernameFns {
		username = fn(r)
		if username != "" {
			break
		}
	}
	if username == "" {
		return nil, ErrUnauthenticated
	}

	return contextWithUser(ctx, ds, username)
}

func Authenticator(ds model.DataStore) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, err := authenticateRequest(r.Context(), ds, r, UsernameFromConfig, UsernameFromToken, UsernameFromExtAuthHeader)
			if err != nil || !tokenAllowed(ctx) {
				_ = rest.RespondWithError(w, http.StatusUnauthorized, "Not authenticated")
				return
			}

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// AppPasswordVerifier invalidates session tokens that were issued via an app
// password (carrying the "apid" claim) the moment that app password no longer
// exists or has been revoked. It only acts on token-bearing requests; tokens
// without the claim — regular local-user sessions, LDAP directory logins, dev
// auto-login, reverse-proxy auth — pass through untouched. Mount it after
// Authenticator on the Native API so JWT clients such as Feishin are cut off
// immediately when an app password is revoked.
func AppPasswordVerifier(ds model.DataStore) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			token, _, err := jwtauth.FromContext(ctx)
			if err != nil || token == nil {
				next.ServeHTTP(w, r)
				return
			}
			claims := auth.ClaimsFromToken(token)
			if claims.AppPasswordID == "" {
				next.ServeHTTP(w, r)
				return
			}
			ap, err := ds.AppPassword().Get(ctx, claims.AppPasswordID)
			// Fail closed: a missing (deleted) or revoked app password — or a
			// lookup error — rejects the request. Authenticator already did a
			// successful DB read for the user, so a transient error here is
			// unlikely; revocation must take effect immediately.
			if err != nil || !ap.IsActive() {
				log.Warn(ctx, "API: Rejecting request backed by revoked/missing app password",
					"appPasswordId", claims.AppPasswordID, "appPasswordName", claims.AppPasswordName,
					"username", claims.Subject, "remoteAddr", r.RemoteAddr, err)
				_ = rest.RespondWithError(w, http.StatusUnauthorized, "Invalid credentials")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// tokenAllowed re-checks a JWT that actually identifies the resolved user. Header and
// config auth carry no token, so they short-circuit to true.
func tokenAllowed(ctx context.Context) bool {
	token, _, err := jwtauth.FromContext(ctx)
	if err != nil || token == nil {
		return true
	}
	usr, ok := request.UserFrom(ctx)
	if !ok {
		return true
	}
	claims := auth.ClaimsFromToken(token)
	if !strings.EqualFold(claims.Subject, usr.UserName) {
		return true
	}
	if err := auth.CheckClaims(claims, usr, auth.AudienceNative); err != nil {
		log.Warn(ctx, "Native API: rejected token", "user", claims.Subject, err)
		return false
	}
	return true
}

// refreshingWriter defers the refreshed-token header until the handler's first write, so an
// epoch the handler bumped reaches the token the client stores.
type refreshingWriter struct {
	http.ResponseWriter
	ctx   context.Context //nolint:containedctx // ResponseWriter wrapper defers work to Write, which has no ctx
	token jwt.Token
	once  sync.Once
}

func (w *refreshingWriter) setToken() {
	w.once.Do(func() {
		claims := auth.ClaimsFromToken(w.token)
		if epoch, ok := request.TokenEpochFrom(w.ctx); ok {
			claims.Epoch = epoch
		}
		newToken, err := auth.TouchClaims(claims)
		if err != nil {
			log.Error(w.ctx, "Could not sign new token", err)
			return
		}
		w.Header().Set(consts.UIAuthorizationHeader, newToken)
	})
}

func (w *refreshingWriter) WriteHeader(code int) {
	w.setToken()
	w.ResponseWriter.WriteHeader(code)
}

func (w *refreshingWriter) Write(b []byte) (int, error) {
	w.setToken()
	return w.ResponseWriter.Write(b)
}

// Flush keeps the SSE events route working through the wrap.
func (w *refreshingWriter) Flush() {
	w.setToken()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets capability lookups, such as SSE's write deadline, see past this wrap.
func (w *refreshingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// JWTRefresher renews the expiry of the received JWT and returns the new token in the X-ND-Authorization header.
func JWTRefresher(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _, err := jwtauth.FromContext(r.Context())
		if err != nil || token == nil {
			next.ServeHTTP(w, r)
			return
		}
		ctx := request.WithTokenEpochHolder(r.Context())
		rw := &refreshingWriter{ResponseWriter: w, ctx: ctx, token: token}
		next.ServeHTTP(rw, r.WithContext(ctx))
		rw.setToken()
	})
}

func handleLoginFromHeaders(ds model.DataStore, r *http.Request) map[string]any {
	username := UsernameFromConfig(r)
	if username == "" {
		username = usernameFromExtAuthHeaderAnyOrigin(r)
		if username == "" {
			return nil
		}
	}

	ctx := r.Context()
	userRepo := ds.User()
	user, err := userRepo.FindByUsernameWithPassword(ctx, username)
	if user == nil || err != nil {
		if !conf.Server().AutoCreateUsers {
			log.Warn(r, "User not found, and AutoCreateUsers is off", "user", username, err)
			return nil
		}
		log.Info(r, "User passed in header not found", "user", username)
		// Locked so two racing first logins cannot both become admin
		err = ds.WithTxImmediate(func(tx model.DataStore) error {
			count, err := tx.User().CountAll(ctx)
			if err != nil {
				return fmt.Errorf("counting users: %w", err)
			}
			return tx.User().Put(ctx, &model.User{
				ID:          id.NewRandom(),
				UserName:    username,
				Name:        username,
				NewPassword: consts.PasswordAutogenPrefix + id.NewRandom(),
				IsAdmin:     count == 0,
			})
		})
		if err != nil {
			log.Error(r, "Could not create new user", "user", username, err)
			return nil
		}
		user, err = userRepo.FindByUsernameWithPassword(ctx, username)
		if user == nil || err != nil {
			log.Error(r, "Created user but failed to fetch it", "user", username)
			return nil
		}
	}

	err = userRepo.UpdateLastLoginAt(ctx, user.ID)
	if err != nil {
		log.Error(r, "Could not update LastLoginAt", "user", username, err)
		return nil
	}

	return buildAuthPayload(user)
}

func validateIPAgainstList(ip string, comaSeparatedList string) bool {
	if comaSeparatedList == "" || ip == "" {
		return false
	}

	cidrs := strings.Split(comaSeparatedList, ",")

	// Per https://github.com/golang/go/issues/49825, the remote address
	// on a unix socket is '@'
	if ip == "@" && strings.HasPrefix(conf.Server().Address, "unix:") {
		return slices.Contains(cidrs, "@")
	}

	if net.ParseIP(ip) == nil {
		ip, _, _ = net.SplitHostPort(ip)
	}

	if ip == "" {
		return false
	}

	testedIP, _, err := net.ParseCIDR(ip + "/32")
	if err != nil {
		return false
	}

	for _, cidr := range cidrs {
		_, ipnet, err := net.ParseCIDR(cidr)
		if err == nil && ipnet.Contains(testedIP) {
			return true
		}
	}

	return false
}
