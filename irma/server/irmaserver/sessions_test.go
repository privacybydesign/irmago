package irmaserver

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/privacybydesign/irmago/internal/test"
	"github.com/privacybydesign/irmago/irma"
	"github.com/privacybydesign/irmago/irma/server"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

var logger = logrus.New()

func init() {
	irma.SetLogger(logger)
	logger.Level = logrus.FatalLevel
}

func sessionsConf(t *testing.T) *server.Configuration {
	return &server.Configuration{
		Logger:      logger,
		LoggerEntry: logrus.NewEntry(logger), // some tests use it without Check()
		SchemesPath: filepath.Join(test.FindTestdataFolder(t), "irma_configuration"),
	}
}

func TestRedisClientTransactionWatchesSessionKey(t *testing.T) {
	mr := miniredis.NewMiniRedis()
	require.NoError(t, mr.Start())
	defer mr.Close()

	client := redis.NewClient(&redis.Options{Addr: mr.Host() + ":" + mr.Port()})
	defer client.Close()

	conf := sessionsConf(t)
	conf.MaxSessionLifetime = 15
	conf.SessionResultLifetime = 5
	store := &redisSessionStore{
		client: &server.RedisClient{Client: client},
		conf:   conf,
	}
	req, err := server.ParseSessionRequest(`{"request":{"@context":"https://irma.app/ld/request/disclosure/v2","context":"AQ==","nonce":"MtILupG0g0J23GNR1YtupQ==","devMode":true,"disclose":[[[{"type":"test.test.email.email","value":"example@example.com"}]]]}}`)
	require.NoError(t, err)
	session := &sessionData{
		Action:         irma.ActionDisclosing,
		RequestorToken: "requestor",
		ClientToken:    "client",
		Rrequest:       req,
		Status:         irma.ServerStatusConnected,
		LastActive:     time.Now(),
	}
	require.NoError(t, store.add(context.Background(), session))

	readDone := make(chan struct{})
	continueWrite := make(chan struct{})
	errChan := make(chan error, 1)
	go func() {
		errChan <- store.clientTransaction(context.Background(), session.ClientToken, func(ses *sessionData) (bool, error) {
			close(readDone)
			<-continueWrite
			ses.Requestor = "transaction"
			return true, nil
		})
	}()

	select {
	case <-readDone:
	case err := <-errChan:
		require.NoError(t, err, "transaction returned before the handler completed")
	case <-time.After(time.Second):
		t.Fatal("transaction did not read the session")
	}

	session.Requestor = "external"
	sessionJSON, err := json.Marshal(session)
	require.NoError(t, err)
	key := store.client.KeyPrefix + clientTokenLookupPrefix + string(session.ClientToken)
	require.NoError(t, client.Set(context.Background(), key, sessionJSON, time.Minute).Err())

	close(continueWrite)
	select {
	case err := <-errChan:
		var redisErr *RedisError
		require.ErrorAs(t, err, &redisErr)
		require.ErrorIs(t, redisErr.err, redis.TxFailedErr)
	case <-time.After(time.Second):
		t.Fatal("transaction did not finish")
	}

	sessionJSON, err = client.Get(context.Background(), key).Bytes()
	require.NoError(t, err)
	var storedSession sessionData
	require.NoError(t, json.Unmarshal(sessionJSON, &storedSession))
	require.Equal(t, "external", storedSession.Requestor)
}

func flakyRedisStore(t *testing.T) (*redisSessionStore, *sessionData, *atomic.Bool, *miniredis.Miniredis) {
	mr := miniredis.NewMiniRedis()
	require.NoError(t, mr.Start())
	t.Cleanup(mr.Close)

	client, broken := test.FlakyRedisClient(t, mr.Addr())

	conf := sessionsConf(t)
	conf.MaxSessionLifetime = 15
	conf.SessionResultLifetime = 5
	store := &redisSessionStore{
		client: &server.RedisClient{Client: client},
		conf:   conf,
	}

	req, err := server.ParseSessionRequest(`{"request":{"@context":"https://irma.app/ld/request/disclosure/v2","context":"AQ==","nonce":"MtILupG0g0J23GNR1YtupQ==","devMode":true,"disclose":[[[{"type":"test.test.email.email","value":"example@example.com"}]]]}}`)
	require.NoError(t, err)
	session := &sessionData{
		Action:         irma.ActionDisclosing,
		RequestorToken: "requestor",
		ClientToken:    "client",
		Rrequest:       req,
		Status:         irma.ServerStatusConnected,
		LastActive:     time.Now(),
	}
	require.NoError(t, store.add(context.Background(), session))

	return store, session, broken, mr
}

func TestRedisSessionStoreAddRetriesRefusedDial(t *testing.T) {
	// Redis is unreachable at first, as it is while Redis Sentinel is still pointing at a
	// master that went away, and becomes reachable partway through the retry budget.
	mr := miniredis.NewMiniRedis()
	t.Cleanup(mr.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := listener.Addr().String()
	require.NoError(t, listener.Close())

	time.AfterFunc(300*time.Millisecond, func() { _ = mr.StartAddr(addr) })

	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })

	conf := sessionsConf(t)
	conf.MaxSessionLifetime = 15
	conf.SessionResultLifetime = 5
	store := &redisSessionStore{client: &server.RedisClient{Client: client}, conf: conf}

	req, err := server.ParseSessionRequest(`{"request":{"@context":"https://irma.app/ld/request/disclosure/v2","context":"AQ==","nonce":"MtILupG0g0J23GNR1YtupQ==","devMode":true,"disclose":[[[{"type":"test.test.email.email","value":"example@example.com"}]]]}}`)
	require.NoError(t, err)
	session := &sessionData{
		Action:         irma.ActionDisclosing,
		RequestorToken: "requestor",
		ClientToken:    "client",
		Rrequest:       req,
		Status:         irma.ServerStatusConnected,
		LastActive:     time.Now(),
	}

	require.NoError(t, store.add(context.Background(), session))

	key := store.client.KeyPrefix + clientTokenLookupPrefix + string(session.ClientToken)
	require.NoError(t, store.client.Get(context.Background(), key).Err())
}

func TestRedisClientTransactionRetriesBrokenConnection(t *testing.T) {
	store, session, broken, _ := flakyRedisStore(t)

	// Break the connection on the transaction's very first command, before the handler runs.
	broken.Store(true)

	handlerCalls := 0
	require.NoError(t, store.clientTransaction(context.Background(), session.ClientToken, func(ses *sessionData) (bool, error) {
		handlerCalls++
		ses.Requestor = "retried"
		return true, nil
	}))
	require.Equal(t, 1, handlerCalls, "handler should have run exactly once")

	key := store.client.KeyPrefix + clientTokenLookupPrefix + string(session.ClientToken)
	sessionJSON, err := store.client.Get(context.Background(), key).Bytes()
	require.NoError(t, err)
	var storedSession sessionData
	require.NoError(t, json.Unmarshal(sessionJSON, &storedSession))
	require.Equal(t, "retried", storedSession.Requestor)
}

func TestRedisClientTransactionRetriesCommit(t *testing.T) {
	store, session, broken, _ := flakyRedisStore(t)

	handlerCalls := 0
	require.NoError(t, store.clientTransaction(context.Background(), session.ClientToken, func(ses *sessionData) (bool, error) {
		handlerCalls++
		// Break the connection on the write that commits the transaction, so it fails
		// after the handler already ran.
		broken.Store(true)
		ses.Requestor = "committed on retry"
		return true, nil
	}))
	require.Equal(t, 1, handlerCalls, "handler should not be invoked again after it has run")

	key := store.client.KeyPrefix + clientTokenLookupPrefix + string(session.ClientToken)
	sessionJSON, err := store.client.Get(context.Background(), key).Bytes()
	require.NoError(t, err)
	var storedSession sessionData
	require.NoError(t, json.Unmarshal(sessionJSON, &storedSession))
	require.Equal(t, "committed on retry", storedSession.Requestor)
}

func TestRedisClientTransactionDoesNotReplayOverConcurrentUpdate(t *testing.T) {
	store, session, broken, mr := flakyRedisStore(t)
	key := store.client.KeyPrefix + clientTokenLookupPrefix + string(session.ClientToken)

	handlerCalls := 0
	err := store.clientTransaction(context.Background(), session.ClientToken, func(ses *sessionData) (bool, error) {
		handlerCalls++

		// Someone else updates the session while the handler runs, so the handler based
		// itself on a session that is no longer current.
		session.Requestor = "external"
		sessionJSON, err := json.Marshal(session)
		require.NoError(t, err)
		require.NoError(t, mr.Set(key, string(sessionJSON)))

		// Break the connection on the write that commits the transaction, so the commit
		// fails on the connection rather than on the WATCH.
		broken.Store(true)
		ses.Requestor = "must not be written"
		return true, nil
	})
	var redisErr *RedisError
	require.ErrorAs(t, err, &redisErr)
	require.ErrorIs(t, redisErr.err, errConcurrentSessionUpdate)
	require.Equal(t, 1, handlerCalls, "handler should not be invoked again after it has run")

	sessionJSON, err := store.client.Get(context.Background(), key).Bytes()
	require.NoError(t, err)
	var storedSession sessionData
	require.NoError(t, json.Unmarshal(sessionJSON, &storedSession))
	require.Equal(t, "external", storedSession.Requestor, "the concurrent update must survive")
}

func TestSessionHandlerInvokedOnCancel(t *testing.T) {
	s, err := New(sessionsConf(t))
	require.NoError(t, err)
	defer s.Stop()

	request := irma.NewDisclosureRequest(irma.NewAttributeTypeIdentifier("irma-demo.RU.studentCard.studentID"))

	handlerDone := make(chan struct{})
	_, token, _, err := s.StartSession(request, func(result *server.SessionResult) {
		close(handlerDone)
	}, "")
	require.NoError(t, err)

	// Give the handler goroutine time to subscribe to status updates
	// before cancelling, so it doesn't miss the status change.
	time.Sleep(100 * time.Millisecond)

	require.NoError(t, s.CancelSession(token))

	select {
	case <-handlerDone:
		// success
	case <-time.After(5 * time.Second):
		t.Fatal("session handler was not invoked within timeout")
	}
}

func TestSessionHandlerInvokedOnTimeout(t *testing.T) {
	s, err := New(sessionsConf(t))
	require.NoError(t, err)
	defer s.Stop()

	request := &irma.ServiceProviderRequest{
		ClientTimeout: 1,
		Request:       irma.NewDisclosureRequest(irma.NewAttributeTypeIdentifier("irma-demo.RU.studentCard.studentID")),
	}

	var handlerInvoked atomic.Bool
	_, _, _, err = s.StartSession(request, func(result *server.SessionResult) {
		handlerInvoked.Store(true)
	}, "")
	require.NoError(t, err)

	time.Sleep(2 * time.Second)
	s.sessions.(*memorySessionStore).deleteExpired()
	time.Sleep(100 * time.Millisecond) // give session handler time to run

	require.True(t, handlerInvoked.Load())
}

// TestMemoryStoreExpiryDoesNotPanic is a regression test for the
// "panic: send on closed channel" that occurred when an expired session was
// deleted while a status update for that session was still being delivered to
// its subscribers (see issue #406). It concurrently subscribes to session
// updates, fires status updates (which notify subscribers) and deletes the
// expired sessions (which closes the subscription channels). With the previous
// implementation, the unsynchronized fire-and-forget notification goroutine
// could send on a channel that deleteExpired had already closed, panicking and
// crashing the server. Run with -race to also catch the data race on the
// updateChannels map.
func TestMemoryStoreExpiryDoesNotPanic(t *testing.T) {
	s, err := New(sessionsConf(t))
	require.NoError(t, err)
	defer s.Stop()

	store := s.sessions.(*memorySessionStore)

	const rounds = 25
	const sessionsPerRound = 20

	for range rounds {
		ctx, cancel := context.WithCancel(context.Background())

		// Setup phase (sequential): create expired sessions and subscribe to
		// their updates without reading, emulating subscribers that have gone
		// away while an update is in flight. Each session gets a freshly parsed
		// request so the concurrent phase below does not race on shared request
		// state during (de)serialization.
		tokens := make([]irma.RequestorToken, 0, sessionsPerRound)
		for range sessionsPerRound {
			req, err := server.ParseSessionRequest(`{"request":{"@context":"https://irma.app/ld/request/disclosure/v2","context":"AQ==","nonce":"MtILupG0g0J23GNR1YtupQ==","devMode":true,"disclose":[[[{"type":"test.test.email.email","value":"example@example.com"}]]]}}`)
			require.NoError(t, err)
			session, err := s.newSession(context.Background(), irma.ActionDisclosing, req, nil, "", "")
			require.NoError(t, err)
			token := session.RequestorToken

			// Mark the session as expired so deleteExpired will remove it and
			// close its subscription channels.
			memSes := store.requestor[token]
			memSes.Lock()
			memSes.Status = irma.ServerStatusDone
			memSes.LastActive = time.Now().Add(-time.Hour)
			memSes.Unlock()

			_, err = store.subscribeUpdates(ctx, token)
			require.NoError(t, err)
			tokens = append(tokens, token)
		}

		// Race phase: fire a status update for every session (which notifies its
		// subscribers) while concurrently deleting the expired sessions (which
		// closes the subscription channels).
		var wg sync.WaitGroup
		for _, token := range tokens {
			wg.Add(1)
			go func(token irma.RequestorToken) {
				defer wg.Done()
				_ = store.transaction(context.Background(), token, func(ses *sessionData) (bool, error) {
					ses.setStatus(irma.ServerStatusCancelled, store.conf)
					return true, nil
				})
			}(token)
		}
		wg.Go(func() {
			store.deleteExpired()
		})

		wg.Wait()
		// Delete anything that survived the race above.
		store.deleteExpired()
		cancel()
	}

	// Give the per-subscription cleanup goroutines time to run, then verify that
	// all subscription channels have been cleaned up.
	time.Sleep(100 * time.Millisecond)
	store.RLock()
	require.Empty(t, store.updateChannels)
	store.RUnlock()
}

func TestMemoryStoreNoDeadlock(t *testing.T) {
	s, err := New(sessionsConf(t))
	require.NoError(t, err)
	defer s.Stop()

	req, err := server.ParseSessionRequest(`{"request":{"@context":"https://irma.app/ld/request/disclosure/v2","context":"AQ==","nonce":"MtILupG0g0J23GNR1YtupQ==","devMode":true,"disclose":[[[{"type":"test.test.email.email","value":"example@example.com"}]]]}}`)
	require.NoError(t, err)
	session, err := s.newSession(context.Background(), irma.ActionDisclosing, req, nil, "", "")
	require.NoError(t, err)

	memSessions, ok := s.sessions.(*memorySessionStore)
	require.True(t, ok)
	memSession := memSessions.requestor[session.RequestorToken]

	memSession.Lock()
	var deletingCompleted, addingCompleted atomic.Bool
	// Make sure the deleting continues on completion such that the test itself will not hang.
	defer func() {
		memSession.Unlock()
		time.Sleep(100 * time.Millisecond)
		require.True(t, deletingCompleted.Load())
	}()

	go func() {
		s.sessions.(*memorySessionStore).deleteExpired()
		deletingCompleted.Store(true)
	}()

	// Make sure the goroutine above is running
	time.Sleep(100 * time.Millisecond)

	// Make a new session; this involves adding it to the memory session store.
	go func() {
		_, _ = s.newSession(context.Background(), irma.ActionDisclosing, req, nil, "", "")
		addingCompleted.Store(true)
	}()

	// Check whether the IRMA server doesn't hang
	time.Sleep(100 * time.Millisecond)
	require.True(t, addingCompleted.Load())
	require.False(t, deletingCompleted.Load())
}
