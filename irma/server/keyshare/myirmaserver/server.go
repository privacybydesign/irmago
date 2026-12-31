package myirmaserver

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-co-op/gocron"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/cors"
	"github.com/go-errors/errors"
	"github.com/privacybydesign/irmago/internal/common"
	"github.com/privacybydesign/irmago/irma/server"
	"github.com/privacybydesign/irmago/irma/server/keyshare"

	"github.com/privacybydesign/irmago/irma"

	"github.com/privacybydesign/irmago/irma/server/irmaserver"
)

type Server struct {
	conf *Configuration

	irmaserv  *irmaserver.Server
	store     sessionStore
	db        db
	scheduler *gocron.Scheduler
}

var errUnknownEmail = errors.New("Email not associated with account")

func New(conf *Configuration) (*Server, error) {
	var store sessionStore
	switch conf.Configuration.StoreType {
	case "":
		fallthrough // no specification defaults to the memory session store
	case "memory":
		store = newMemorySessionStore()
	case "redis":
		cl, err := conf.Configuration.RedisClient()
		if err != nil {
			return nil, err
		}
		store = &redisSessionStore{client: cl, logger: conf.Logger}
	default:
		return nil, errors.New("unsupported session store type")
	}

	irmaserv, err := irmaserver.New(conf.Configuration)
	if err != nil {
		return nil, err
	}
	err = processConfiguration(conf)
	if err != nil {
		return nil, err
	}

	s := &Server{
		conf:      conf,
		irmaserv:  irmaserv,
		store:     store,
		db:        conf.DB,
		scheduler: gocron.NewScheduler(time.UTC),
	}

	if _, err := s.scheduler.Every(10).Seconds().Do(s.store.flush); err != nil {
		return nil, err
	}
	gocron.SetPanicHandler(server.GocronPanicHandler(s.conf.Logger))
	s.scheduler.StartAsync()

	if s.conf.LogJSON {
		s.conf.Logger.WithField("configuration", s.conf).Debug("Configuration")
	} else {
		bts, _ := json.MarshalIndent(s.conf, "", "   ")
		s.conf.Logger.Debug("Configuration: ", string(bts), "\n")
	}

	return s, nil
}

func (s *Server) Stop() {
	s.irmaserv.Stop()
	s.scheduler.Stop()
}

func (s *Server) Handler() http.Handler {
	router := chi.NewRouter()

	router.Use(cors.New(cors.Options{
		AllowedOrigins:   s.conf.CORSAllowedOrigins,
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "Cache-Control"},
		AllowedMethods:   []string{http.MethodGet, http.MethodPost, http.MethodDelete},
		AllowCredentials: true,
	}).Handler)

	router.Group(func(router chi.Router) {
		router.Use(server.RecoverMiddleware)

		router.Use(server.SizeLimitMiddleware)
		router.Use(server.TimeoutMiddleware(nil, server.WriteTimeout))

		opts := server.LogOptions{Response: true, Headers: true, From: false, EncodeBinary: false}
		router.Use(server.LogMiddleware("keyshare-myirma", opts))

		router.Get("/health", func(w http.ResponseWriter, r *http.Request) {
			server.WriteString(w, "OK")
		})

		// Login/logout
		router.Post("/login/irma", s.handleIrmaLogin)
		router.Post("/login/email", s.handleEmailLogin)
		router.Post("/login/token/candidates", s.handleGetCandidates)
		router.Post("/login/token", s.handleTokenLogin)
		router.Post("/logout", s.handleLogout)

		// Email verification
		router.Post("/verify", s.handleVerifyEmail)

		// Email address linking by the app, without login
		router.Post("/email/link", s.handleLinkEmail)
		router.Post("/email/link/finish", s.handleFinishLinkEmail)

		// Session management
		router.Post("/checksession", s.handleCheckSession)

		router.Group(func(router chi.Router) {
			router.Use(s.sessionMiddleware)

			// User account data
			router.Get("/user", s.handleUserInfo)
			router.Get("/user/logs/{offset}", s.handleGetLogs)
			router.Post("/user/delete", s.handleDeleteUser)

			// Email address management
			router.Post("/email/add", s.handleAddEmail)
			router.Post("/email/remove", s.handleRemoveEmail)
		})
	})

	// IRMA session server
	router.Mount("/irma/", s.irmaserv.HandlerFunc())

	if s.conf.StaticPath != "" {
		router.Mount(s.conf.StaticPrefix, s.staticFilesHandler())
	}
	return router
}

func (s *Server) handleCheckSession(w http.ResponseWriter, r *http.Request) {
	var msg string
	err := s.sessionFromCookie(r, func(session *session) error {
		if session.LoginSessionToken != "" {
			if err := s.processLoginIrmaSessionResult(r.Context(), session); err != nil {
				return err
			}
		}

		if session.UserID == nil {
			msg = "expired"
		} else {
			msg = "ok"
		}
		return nil

	})
	// If the session is unknown, we return "expired" to the frontend. This is not an error.
	if err == errUnknownSession {
		msg = "expired"
	} else if rerr, ok := err.(*irma.RemoteError); ok {
		server.WriteResponse(w, nil, rerr)
		return
	} else if err != nil {
		server.WriteError(w, server.ErrorInternal, err.Error())
		return
	}
	server.WriteString(w, msg)
}

func (s *Server) sendDeleteEmails(ctx context.Context, session *session) error {
	user, err := s.db.user(ctx, *session.UserID)
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Could not fetch user information")
		return err
	}

	if len(user.Emails) == 0 {
		return nil
	}

	revalidation := s.db.hasEmailRevalidation(ctx)
	delay := 5 * 24 * time.Hour
	addrs := []string{}

	// Gather all valid and working email addresses. When revalidation is enabled
	// and there is an invalid email address, we schedule revalidation for that email address
	for _, email := range user.Emails {
		err := keyshare.VerifyMXRecord(email.Email)

		if err == nil {
			addrs = append(addrs, email.Email)
			continue
		}

		if err == keyshare.ErrNoNetwork {
			// Already logged
			return err
		}

		if revalidation {
			if err := s.db.scheduleEmailRevalidation(ctx, *session.UserID, email.Email, delay); err != nil {
				s.conf.Logger.WithField("error", err).Error("Could not schedule email revalidation")
				return err
			}
		}
	}

	// When not all email addresses are valid and revalidation is enabled the invalid email addresses are
	// already scheduled for revalidation we block the user account for 5 days
	if len(addrs) < len(user.Emails) && revalidation {
		if err := s.db.setPinBlockDate(ctx, *session.UserID, delay); err != nil {
			s.conf.Logger.WithField("error", err).Error("Could not update pin block date")
			return err
		}

		return nil
	}

	// Send a delete email to the valid email addresses. If there would be none we do not return an error
	// since the account can be deleted without sending a notification email.
	// In case email revalidation is enabled, the email adresses are scheduled for revalidation.
	if len(addrs) > 0 {
		if err := s.conf.SendEmail(
			s.conf.deleteAccountTemplates,
			s.conf.DeleteAccountSubjects,
			map[string]string{"Username": user.Username, "Email": strings.Join(addrs, ", "), "Delay": strconv.Itoa(s.conf.DeleteDelay)},
			addrs,
			user.language,
		); err != nil {
			s.conf.Logger.WithError(err).Warn("Could not send delete email")
			return err
		}
	}

	return nil
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	session := r.Context().Value("session").(*session)

	// First, send emails
	if s.conf.EmailServer != "" {
		if err := s.sendDeleteEmails(r.Context(), session); err != nil {

			if (err == keyshare.ErrInvalidEmail || err == keyshare.ErrInvalidEmailDomain) && s.db.hasEmailRevalidation(r.Context()) {
				server.WriteError(w, server.ErrorRevalidateEmail, "Email address is scheduled for revalidation")
				return
			}

			// already logged
			keyshare.WriteError(w, err)
			return
		}
	}

	// Then remove user
	err := s.db.scheduleUserRemoval(r.Context(), *session.UserID, 24*time.Hour*time.Duration(s.conf.DeleteDelay))
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Problem removing user")
		keyshare.WriteError(w, err)
		return
	}

	s.logoutUser(w, session)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) setCookie(w http.ResponseWriter, token string, maxage int) {
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    token,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   maxage,
		Secure:   s.conf.Production,
		Path:     "/",
		HttpOnly: true,
	})
}

type emailLoginRequest struct {
	Email    string `json:"email"`
	Language string `json:"language"`
}

func (s *Server) sendLoginEmail(ctx context.Context, request emailLoginRequest) error {
	// Parse and validate the address early, both to reject invalid input before the DB lookup
	// and to obtain a clean, parsed address for use in SendEmail (so only post-parse data
	// flows into the email message, not the raw request string).
	parsedEmail, err := keyshare.ParseEmailAddress(request.Email)
	if err != nil {
		return keyshare.ErrInvalidEmail
	}

	if err := keyshare.VerifyMXRecord(request.Email); err != nil {
		return keyshare.ErrInvalidEmailDomain
	}

	token := common.NewSessionToken()
	err = s.db.addLoginToken(ctx, request.Email, token)
	if err == errEmailNotFound || err == errTooManyTokens {
		return err
	} else if err != nil {
		s.conf.Logger.WithField("error", err).Error("Error adding login token to database")
		return err
	}

	baseURL := s.conf.TranslateString(s.conf.LoginURL, request.Language)
	return s.conf.SendEmail(
		s.conf.loginEmailTemplates,
		s.conf.LoginEmailSubjects,
		map[string]string{"TokenURL": baseURL + token},
		[]string{parsedEmail.Address},
		request.Language,
	)
}

func (s *Server) handleEmailLogin(w http.ResponseWriter, r *http.Request) {
	if s.conf.EmailServer == "" {
		server.WriteError(w, server.ErrorInternal, "not enabled in configuration")
		return
	}

	var request emailLoginRequest
	if err := server.ParseBody(r, &request); err != nil {
		server.WriteError(w, server.ErrorInvalidRequest, err.Error())
		return
	}

	// In case sendLoginEmail fails with errEmailNotFound or errTooManyRequests, then we
	// should not write an error. Otherwise, we would leak information about our user base.
	err := s.sendLoginEmail(r.Context(), request)
	if err != nil && err != errEmailNotFound && err != errTooManyTokens {
		// already logged
		keyshare.WriteError(w, err)
		return
	}

	w.WriteHeader(http.StatusNoContent) // No need for content.
}

func (s *Server) handleGetCandidates(w http.ResponseWriter, r *http.Request) {
	var token string
	if err := server.ParseBody(r, &token); err != nil {
		server.WriteError(w, server.ErrorInvalidRequest, err.Error())
		return
	}

	candidates, err := s.db.loginUserCandidates(r.Context(), token)
	if err == errTokenNotFound {
		server.WriteError(w, server.ErrorInvalidToken, "Unknown login token")
		return
	}
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Could not retrieve candidates for token")
		keyshare.WriteError(w, err)
		return
	}

	server.WriteJson(w, candidates)
}

type tokenLoginRequest struct {
	Token    string `json:"token"`
	Username string `json:"username"`
}

func (s *Server) processTokenLogin(ctx context.Context, request tokenLoginRequest) (string, error) {
	id, err := s.db.verifyLoginToken(ctx, request.Token, request.Username)
	if err == errTokenNotFound {
		return "", err
	}
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Could not login user using token")
		return "", err
	}

	session := session{
		Token:  common.NewSessionToken(),
		UserID: &id,
		Expiry: time.Now().Add(time.Duration(s.conf.SessionLifetime) * time.Second),
	}

	if err := s.store.add(ctx, session); err != nil {
		return "", err
	}

	err = s.db.setSeen(ctx, id)
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Could not update users last seen date/time")
		// not relevant for frontend, so ignore beyond log.
	}

	return session.Token, nil
}

func (s *Server) handleTokenLogin(w http.ResponseWriter, r *http.Request) {
	var request tokenLoginRequest
	if err := server.ParseBody(r, &request); err != nil {
		server.WriteError(w, server.ErrorInvalidRequest, err.Error())
		return
	}

	token, err := s.processTokenLogin(r.Context(), request)

	if err == errTokenNotFound {
		server.WriteError(w, server.ErrorInvalidToken, "Invalid login request")
		return
	}
	if err != nil {
		// already logged
		keyshare.WriteError(w, err)
		return
	}

	s.setCookie(w, token, s.conf.SessionLifetime)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) processLoginIrmaSessionResult(ctx context.Context, session *session) error {
	result, err := s.irmaserv.GetSessionResult(session.LoginSessionToken)
	if err != nil {
		return server.RemoteError(server.ErrorInternal, "")
	}
	if result == nil {
		session.LoginSessionToken = ""
		return server.RemoteError(server.ErrorInternal, "unknown login session")
	}

	if result.Status != irma.ServerStatusDone {
		// Ignore incomplete attempts, frontend handles these.
		return nil
	}

	session.LoginSessionToken = ""

	if result.ProofStatus != irma.ProofStatusValid {
		s.conf.Logger.Info("received invalid login attribute")
		return server.RemoteError(server.ErrorInvalidProofs, "")
	}

	username := *result.Disclosed[0][0].RawValue
	id, err := s.db.userIDByUsername(ctx, username)
	if err == keyshare.ErrUserNotFound {
		return server.RemoteError(server.ErrorUserNotRegistered, "")
	} else if err != nil {
		s.conf.Logger.WithField("error", err).Error("Error during processing of login IRMA session result")
		return server.RemoteError(server.ErrorInternal, err.Error())
	}

	session.UserID = &id

	err = s.db.setSeen(ctx, id)
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Could not update users last seen time/date")
		// not relevant for frontend, so ignore beyond log.
	}
	return nil
}

func (s *Server) handleIrmaLogin(w http.ResponseWriter, r *http.Request) {
	qr, loginToken, frontendRequest, err := s.irmaserv.StartSession(
		newIrmaDisclosureRequest(s.conf.KeyshareAttributes),
		nil, "",
	)
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Error during startup of IRMA session for login")
		keyshare.WriteError(w, err)
		return
	}

	session := session{
		Token:             common.NewSessionToken(),
		LoginSessionToken: loginToken,
		Expiry:            time.Now().Add(time.Duration(s.conf.SessionLifetime) * time.Second),
	}
	if err := s.store.add(r.Context(), session); err != nil {
		keyshare.WriteError(w, err)
		return
	}

	s.setCookie(w, session.Token, s.conf.SessionLifetime)
	server.WriteJson(w, server.SessionPackage{
		SessionPtr:      qr,
		FrontendRequest: frontendRequest,
	})
}

func (s *Server) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var token string
	if err := server.ParseBody(r, &token); err != nil {
		server.WriteError(w, server.ErrorInvalidRequest, err.Error())
		return
	}

	id, err := s.db.verifyEmailToken(r.Context(), token)
	if err == errTokenNotFound {
		s.conf.Logger.Info("Unknown email verification token")
		server.WriteError(w, server.ErrorInvalidToken, "Unknown email verification token")
		return
	} else if err != nil {
		s.conf.Logger.WithField("error", err).Error("Could not verify email token")
		keyshare.WriteError(w, err)
		return
	}

	session := session{
		Token:  common.NewSessionToken(),
		UserID: &id,
		Expiry: time.Now().Add(time.Duration(s.conf.SessionLifetime) * time.Second),
	}
	if err := s.store.add(r.Context(), session); err != nil {
		keyshare.WriteError(w, err)
		return
	}

	err = s.db.setSeen(r.Context(), id)
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Could not update users last seen time/date")
		// not relevant for frontend, so ignore beyond log.
	}

	s.setCookie(w, session.Token, s.conf.SessionLifetime)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) logoutUser(w http.ResponseWriter, session *session) {
	session.UserID = nil
	s.setCookie(w, "", -1)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if err := s.sessionFromCookie(r, func(session *session) error {
		s.logoutUser(w, session)
		return nil
	}); err != nil {
		// Ignore error and just delete the cookie.
		s.setCookie(w, "", -1)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUserInfo(w http.ResponseWriter, r *http.Request) {
	// Also keeps the response out of our log, see server.LogMiddleware
	w.Header().Set("Cache-Control", "no-store")

	session := r.Context().Value("session").(*session)

	// Handle finished IRMA session used for adding email address, if any
	if session.EmailSessionToken != "" {
		e, msg := s.processAddEmailIrmaSessionResult(r.Context(), session)
		if e != (server.Error{}) {
			server.WriteError(w, e, msg)
			return
		}
	}

	user, err := s.db.user(r.Context(), *session.UserID)
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Problem fetching user information from database")
		keyshare.WriteError(w, err)
		return
	}

	session.Expiry = time.Now().Add(time.Duration(s.conf.SessionLifetime) * time.Second)
	s.setCookie(w, session.Token, s.conf.SessionLifetime)

	if user.Emails == nil {
		user.Emails = []userEmail{}
	} // Ensure we never send nil in place of an empty list
	server.WriteJson(w, user)
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	offsetS := chi.URLParam(r, "offset")
	offset, err := strconv.Atoi(offsetS)
	if err != nil {
		s.conf.Logger.WithField("error", err).Info("Malformed offset")
		server.WriteError(w, server.ErrorInvalidRequest, err.Error())
		return
	}

	session := r.Context().Value("session").(*session)
	entries, err := s.db.logs(r.Context(), *session.UserID, offset, 11)
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Could not load log entries")
		keyshare.WriteError(w, err)
		return
	}

	session.Expiry = time.Now().Add(time.Duration(s.conf.SessionLifetime) * time.Second)
	s.setCookie(w, session.Token, s.conf.SessionLifetime)

	if entries == nil {
		entries = []logEntry{}
	} // Ensure we never send an nil as empty list
	server.WriteJson(w, entries)
}

func (s *Server) processRemoveEmail(ctx context.Context, session *session, email string) error {
	user, err := s.db.user(ctx, *session.UserID)
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Error checking whether email address can be removed")
		return err
	}
	validEmail := false
	for _, e := range user.Emails {
		if email == e.Email {
			validEmail = true
		}
	}
	if !validEmail {
		s.conf.Logger.Info("Malformed request: invalid email address to delete")
		return errUnknownEmail
	}

	if err := keyshare.VerifyMXRecord(email); err != nil {
		if s.db.hasEmailRevalidation(ctx) {
			if err := s.db.scheduleEmailRevalidation(ctx, *session.UserID, email, 5*24*time.Hour); err != nil {
				s.conf.Logger.WithField("error", err).Error("Could not schedule email address for revalidation")
				return err
			}
		}
		return err
	}

	if s.conf.EmailServer != "" {
		if err = s.conf.SendEmail(
			s.conf.deleteEmailTemplates,
			s.conf.DeleteEmailSubjects,
			map[string]string{"Username": user.Username, "Delay": strconv.Itoa(s.conf.DeleteDelay)},
			[]string{email},
			user.language,
		); err != nil {
			s.conf.Logger.WithError(err).Warn("Could not send delete email")
			return err
		}
	}

	err = s.db.scheduleEmailRemoval(ctx, *session.UserID, email, 24*time.Hour*time.Duration(s.conf.DeleteDelay))
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Error removing user email address")
		return err
	}

	return nil
}

func (s *Server) handleRemoveEmail(w http.ResponseWriter, r *http.Request) {
	var email string
	if err := server.ParseBody(r, &email); err != nil {
		server.WriteError(w, server.ErrorInvalidRequest, err.Error())
		return
	}

	session := r.Context().Value("session").(*session)
	err := s.processRemoveEmail(r.Context(), session, email)
	if err == errUnknownEmail {
		server.WriteError(w, server.ErrorInvalidRequest, "Not a valid email address for user")
		return
	}

	if (err == keyshare.ErrInvalidEmail || err == keyshare.ErrInvalidEmailDomain) && s.db.hasEmailRevalidation(r.Context()) {
		server.WriteError(w, server.ErrorRevalidateEmail, "Email address is scheduled for revalidation")
		return
	}

	if err != nil {
		// already logged
		keyshare.WriteError(w, err)
		return
	}

	session.Expiry = time.Now().Add(time.Duration(s.conf.SessionLifetime) * time.Second)
	s.setCookie(w, session.Token, s.conf.SessionLifetime)

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) processAddEmailIrmaSessionResult(ctx context.Context, session *session) (server.Error, string) {
	result, err := s.irmaserv.GetSessionResult(session.EmailSessionToken)
	if err != nil {
		return server.ErrorInternal, ""
	}
	if result == nil {
		session.EmailSessionToken = ""
		return server.ErrorInternal, "unknown login session"
	}

	if result.Status != irma.ServerStatusDone {
		// Ignore incomplete attempts, frontend does that
		return server.Error{}, ""
	}

	session.EmailSessionToken = ""

	if result.ProofStatus != irma.ProofStatusValid {
		s.conf.Logger.Info("received invalid email attribute")
		return server.ErrorInvalidProofs, ""
	}

	email := *result.Disclosed[0][0].RawValue
	err = s.db.addEmail(ctx, *session.UserID, email)
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Could not add email address to user")
		return server.ErrorInternal, err.Error()
	}

	return server.Error{}, ""
}

func (s *Server) handleAddEmail(w http.ResponseWriter, r *http.Request) {
	session := r.Context().Value("session").(*session)

	qr, emailToken, frontendRequest, err := s.irmaserv.StartSession(
		newIrmaDisclosureRequest(s.conf.EmailAttributes),
		nil, "",
	)
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Error during startup of IRMA session for adding email address")
		keyshare.WriteError(w, err)
		return
	}

	session.EmailSessionToken = emailToken
	session.Expiry = time.Now().Add(time.Duration(s.conf.SessionLifetime) * time.Second)
	s.setCookie(w, session.Token, s.conf.SessionLifetime)

	server.WriteJson(w, server.SessionPackage{
		SessionPtr:      qr,
		FrontendRequest: frontendRequest,
	})
}

// handleLinkEmail starts one disclosure session for a keyshare attribute and an email attribute.
// Both attributes are disclosed in a single session, so they belong to the same wallet. The app
// passes the returned token to handleFinishLinkEmail when the session is done.
func (s *Server) handleLinkEmail(w http.ResponseWriter, r *http.Request) {
	qr, token, frontendRequest, err := s.irmaserv.StartSession(
		newIrmaDisclosureRequest(s.conf.KeyshareAttributes, s.conf.EmailAttributes),
		nil, "",
	)
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Error during startup of IRMA session for linking email address")
		keyshare.WriteError(w, err)
		return
	}

	server.WriteJson(w, server.SessionPackage{
		SessionPtr:      qr,
		Token:           token,
		FrontendRequest: frontendRequest,
	})
}

func (s *Server) handleFinishLinkEmail(w http.ResponseWriter, r *http.Request) {
	var body string
	if err := server.ParseBody(r, &body); err != nil {
		server.WriteError(w, server.ErrorInvalidRequest, err.Error())
		return
	}
	token, err := irma.ParseRequestorToken(body)
	if err != nil {
		server.WriteError(w, server.ErrorInvalidRequest, err.Error())
		return
	}

	result, err := s.irmaserv.GetSessionResult(token)
	if _, unknown := err.(*irmaserver.UnknownSessionError); unknown {
		server.WriteError(w, server.ErrorSessionUnknown, "")
		return
	}
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Could not get result of session for linking email address")
		server.WriteError(w, server.ErrorInternal, "")
		return
	}

	if err := s.processLinkEmailResult(r.Context(), result); err != nil {
		server.WriteResponse(w, nil, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) processLinkEmailResult(ctx context.Context, result *server.SessionResult) *irma.RemoteError {
	if result.Status != irma.ServerStatusDone {
		return server.RemoteError(server.ErrorUnexpectedRequest, "session is not done")
	}
	if result.ProofStatus != irma.ProofStatusValid {
		s.conf.Logger.Info("received invalid keyshare or email attribute")
		return server.RemoteError(server.ErrorInvalidProofs, "")
	}
	// The token comes from the client, so check that this was a session for linking an email address.
	if len(result.Disclosed) != 2 || len(result.Disclosed[0]) != 1 || len(result.Disclosed[1]) != 1 {
		return server.RemoteError(server.ErrorUnexpectedRequest, "not a session for linking an email address")
	}

	username, email := result.Disclosed[0][0].RawValue, result.Disclosed[1][0].RawValue
	if username == nil || email == nil {
		return server.RemoteError(server.ErrorAttributesMissing, "")
	}

	id, err := s.db.userIDByUsername(ctx, *username)
	if err == keyshare.ErrUserNotFound {
		return server.RemoteError(server.ErrorUserNotRegistered, "")
	}
	if err == nil {
		err = s.db.addEmail(ctx, id, *email)
	}
	if err != nil {
		s.conf.Logger.WithField("error", err).Error("Could not link email address to user")
		return server.RemoteError(server.ErrorInternal, "")
	}
	return nil
}

func (s *Server) sessionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder := server.NewHTTPResponseRecorder(w)
		if err := s.sessionFromCookie(r, func(session *session) error {
			if session.UserID == nil {
				s.conf.Logger.Info("Malformed request: user not logged in")
				server.WriteError(recorder, server.ErrorInvalidRequest, "not logged in")
				return nil
			}

			next.ServeHTTP(recorder, r.WithContext(context.WithValue(r.Context(), "session", session)))

			return nil
		}); err != nil {
			if recorder.Flushed {
				s.conf.Logger.WithError(err).Error("Session middleware: error could not be written to client")
			} else if err == errUnknownSession {
				server.WriteError(w, server.ErrorInvalidRequest, "not logged in")
			} else {
				keyshare.WriteError(w, err)
			}
			return
		}
		recorder.Flush()
	})
}

func (s *Server) staticFilesHandler() http.Handler {
	return http.StripPrefix(s.conf.StaticPrefix, http.FileServer(http.Dir(s.conf.StaticPath)))
}

func (s *Server) sessionFromCookie(r *http.Request, handler func(ses *session) error) error {
	token, err := r.Cookie("session")
	if err != nil { // only happens if cookie is not present
		return errUnknownSession
	}
	return s.store.update(r.Context(), token.Value, handler)
}

// newIrmaDisclosureRequest composes an irma.DisclosureRequest with one attribute disjunction for
// each given list, containing every attribute type identifier of that list as an option in that
// disjunction. The disjunctions together form a conjunction.
func newIrmaDisclosureRequest(attrLists ...[]irma.AttributeTypeIdentifier) *irma.DisclosureRequest {
	request := irma.NewDisclosureRequest()
	request.Disclose = irma.AttributeConDisCon{}
	for _, attrs := range attrLists {
		discon := irma.AttributeDisCon{}
		for _, attr := range attrs {
			discon = append(discon, irma.AttributeCon{irma.NewAttributeRequest(attr.String())})
		}
		request.Disclose = append(request.Disclose, discon)
	}
	return request
}
