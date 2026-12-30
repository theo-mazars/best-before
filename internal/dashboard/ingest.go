package dashboard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"sync"
	"time"
	"unicode"

	"github.com/theo-mazars/best-before/internal/dashboard/store"
	"github.com/theo-mazars/best-before/internal/protocol"
	"github.com/theo-mazars/best-before/internal/report"
)

// ingest receives messages from agents. Everything they send is untrusted.
type ingest struct {
	proxies  *proxies
	store    *store.Store
	key      *protocol.DashboardKey
	identity []byte
	log      *slog.Logger
	now      func() time.Time
	perIP    *rateLimiter
	perAgent *rateLimiter
	// maxReport is the largest report accepted, in bytes once decrypted.
	maxReport int
	reading   *gate
	// reported is told about each accepted report, to match it; refused,
	// that one was refused.
	reported func(agentID string)
	refused  func()
}

const (
	maxEnrolSize = 64 << 10 // an enrolment takes a few hundred bytes
	// Reports read at once, how long others wait for their turn, and how long
	// one may take to arrive. Agents give up after a minute, then try again.
	reportsAtOnce = 2
	reportWait    = 20 * time.Second
	readTimeout   = 40 * time.Second
)

// rejection is a reason safe to tell the agent.
type rejection struct{ reason string }

func (r rejection) Error() string { return r.reason }

func reject(reason string) error { return rejection{reason} }

func (in *ingest) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/identity", in.serveIdentity)
	mux.HandleFunc("POST /api/v1/enrol", in.handleEnrol)
	mux.HandleFunc("POST /api/v1/reports", in.handleReport)
}

// serveIdentity needs no protection: agents check it against the fingerprint
// in their enrolment code.
func (in *ingest) serveIdentity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write(in.identity)
}

// handleEnrol reads whole messages from strangers, so only small ones.
func (in *ingest) handleEnrol(w http.ResponseWriter, r *http.Request) {
	ip, ok := in.allowIP(w, r, protocol.KindEnrol)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEnrolSize))
	if err != nil {
		in.unreadable(w, protocol.KindEnrol, ip)
		return
	}
	in.finish(w, protocol.KindEnrol, ip, "", protocol.RequestID(raw), in.process(r.Context(), protocol.KindEnrol, nil, raw, ip, in.enrol))
}

// handleReport keeps a message only once its first bytes name an enrolled
// agent, and only a few at a time: they can be large.
func (in *ingest) handleReport(w http.ResponseWriter, r *http.Request) {
	ip, ok := in.allowIP(w, r, protocol.KindReport)
	if !ok {
		return
	}
	body := bufio.NewReaderSize(http.MaxBytesReader(w, r.Body, protocol.MaxEnvelopeSize), 4<<10)
	head, _ := body.Peek(protocol.PeekSize)
	key, ok := protocol.PeekAgentKey(head)
	err := reject("malformed message: it does not start with an agent key")
	label := "unknown"
	if ok {
		label = shortKey(key)
		_, err = in.enrolled(r.Context(), key)
	}
	if err != nil {
		// Read without keeping it, so that the refusal can be signed: agents
		// believe no other.
		h := sha256.New()
		if _, cerr := io.Copy(h, body); cerr != nil {
			in.unreadable(w, protocol.KindReport, ip)
			return
		}
		in.finish(w, protocol.KindReport, ip, label, h.Sum(nil), err)
		return
	}

	release, ok := in.reading.enter(r.Context(), string(key))
	if !ok {
		// Without a signed reply, the agent tries again.
		in.log.Warn("rejected message", "reason", "too many reports at once", "kind", protocol.KindReport, "remote", ip, "agent", label)
		http.Error(w, "busy, try again later", http.StatusServiceUnavailable)
		return
	}
	defer release()
	// Not supported by test recorders, and only a precaution: a slow sender
	// keeps others waiting.
	http.NewResponseController(w).SetReadDeadline(time.Now().Add(readTimeout))
	raw, err := readAll(body, r.ContentLength)
	if err != nil {
		in.unreadable(w, protocol.KindReport, ip)
		return
	}
	in.finish(w, protocol.KindReport, ip, label, protocol.RequestID(raw), in.process(r.Context(), protocol.KindReport, key, raw, ip, in.report))
}

// readAll reads a message in one piece when its length is announced, rather
// than growing and copying.
func readAll(r io.Reader, length int64) ([]byte, error) {
	if length < 0 || length > protocol.MaxEnvelopeSize {
		return io.ReadAll(r)
	}
	raw := make([]byte, length)
	_, err := io.ReadFull(r, raw)
	return raw, err
}

func (in *ingest) allowIP(w http.ResponseWriter, r *http.Request, kind protocol.Kind) (string, bool) {
	ip := in.proxies.clientIP(r)
	if in.perIP.allow(ip) {
		return ip, true
	}
	in.log.Warn("rejected message", "reason", "rate limited", "kind", kind, "remote", ip)
	http.Error(w, "too many requests", http.StatusTooManyRequests)
	return ip, false
}

func (in *ingest) unreadable(w http.ResponseWriter, kind protocol.Kind, ip string) {
	in.log.Warn("rejected message", "reason", "too large or unreadable", "kind", kind, "remote", ip)
	http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
}

// finish answers a message by the outcome of processing it.
func (in *ingest) finish(w http.ResponseWriter, kind protocol.Kind, ip, agent string, requestID []byte, err error) {
	var rej rejection
	switch {
	case err == nil:
		in.reply(w, requestID, protocol.Accepted, "", http.StatusOK)
	case errors.As(err, &rej):
		in.log.Warn("rejected message", "reason", rej.reason, "kind", kind, "remote", ip, "agent", agent)
		in.reply(w, requestID, protocol.Rejected, rej.reason, http.StatusForbidden)
	default:
		in.log.Error("failed to process message", "error", err, "kind", kind, "remote", ip)
		in.reply(w, requestID, protocol.Rejected, "internal error on the dashboard; try again later", http.StatusInternalServerError)
	}
}

// process checks a message before fn handles it. With peeked set, the agent
// must be the one the first bytes named.
func (in *ingest) process(ctx context.Context, kind protocol.Kind, peeked ed25519.PublicKey, raw []byte, ip string, fn func(context.Context, *protocol.Envelope, []byte, string) error) error {
	e, err := protocol.ParseEnvelope(raw)
	if err != nil {
		return reject("malformed or unsigned message: " + err.Error())
	}
	if e.Kind != kind {
		return reject("wrong message kind for this endpoint")
	}
	if peeked != nil && !bytes.Equal(peeked, e.AgentKey) {
		return reject("malformed message: it names two agent keys")
	}
	// The agent key is genuine from here on.
	if !in.perAgent.allow(string(e.AgentKey)) {
		return reject("rate limited")
	}
	if err := e.CheckTime(in.now()); err != nil {
		return reject(err.Error() + "; check the server's clock")
	}
	if e.Sequence > math.MaxInt64 {
		return reject("sequence number out of range")
	}
	return fn(ctx, e, raw, ip)
}

// enrolled returns the agent with this key, if it may send reports.
func (in *ingest) enrolled(ctx context.Context, key ed25519.PublicKey) (*store.Agent, error) {
	a, err := in.store.AgentByKey(ctx, key)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, reject("unknown agent; enrol it first")
	case err != nil:
		return nil, err
	case a.Revoked():
		return nil, reject("agent has been revoked")
	}
	return a, nil
}

func (in *ingest) enrol(ctx context.Context, e *protocol.Envelope, raw []byte, ip string) error {
	var req protocol.EnrolRequest
	if err := e.Open(in.key, &req); err != nil {
		return reject("invalid enrolment request: " + err.Error())
	}
	if len(req.Secret) != 32 {
		return reject("invalid enrolment code")
	}
	if !printable(req.Hostname, 253) || req.Hostname == "" || !printable(req.AgentVersion, 64) {
		return reject("invalid hostname or agent version")
	}

	var secret [32]byte
	copy(secret[:], req.Secret)
	a, err := in.store.RedeemEnrolmentCode(ctx, protocol.HashSecret(secret), store.NewAgent{
		PublicKey:      e.AgentKey,
		Hostname:       req.Hostname,
		AgentVersion:   req.AgentVersion,
		EnrolledFromIP: ip,
	}, in.now())
	switch {
	case errors.Is(err, store.ErrCodeInvalid), errors.Is(err, store.ErrCodeUsed),
		errors.Is(err, store.ErrCodeExpired), errors.Is(err, store.ErrAlreadyEnrolled):
		return reject(err.Error())
	case err != nil:
		return err
	}
	in.log.Info("agent enrolled", "hostname", a.Hostname, "agent", shortKey(e.AgentKey), "remote", ip)
	return nil
}

func (in *ingest) report(ctx context.Context, e *protocol.Envelope, raw []byte, ip string) error {
	a, err := in.enrolled(ctx, e.AgentKey)
	if err != nil {
		return err
	}

	// A retry after a lost reply.
	if bytes.Equal(a.LastRequestID, protocol.RequestID(raw)) {
		return nil
	}
	if err := e.CheckSequence(a.LastSequence); err != nil {
		return reject(err.Error())
	}

	// The report is this agent's, and new: refusing it from here on is worth
	// showing and an alert.
	rep, size, refused, reason := in.open(e)
	if refused != "" {
		if err := in.store.RecordRefusal(ctx, a.ID, e.Sequence, refused, in.now()); err != nil {
			return err
		}
		if in.refused != nil {
			in.refused()
		}
		return reject(reason)
	}
	body, err := encodeReport(rep)
	if err != nil {
		return err
	}

	err = in.store.RecordReport(ctx, a.ID, e.Sequence, protocol.RequestID(raw), in.now(), rep.AgentVersion, body)
	if errors.Is(err, store.ErrStaleSequence) {
		return reject("sequence number already used, or agent revoked")
	}
	if err != nil {
		return err
	}
	in.log.Info("report accepted", "server", a.Hostname, "bytes", size, "entries", rep.Entries())
	if in.reported != nil {
		in.reported(a.ID)
	}
	return nil
}

// open decrypts and checks a report. When it is refused, it says why: refused
// is one of the store's reasons, and reason what to tell the agent.
func (in *ingest) open(e *protocol.Envelope) (rep *report.Report, size int, refused, reason string) {
	const tooLarge = "report too large for this dashboard"
	if len(e.Payload) > in.maxReport+protocol.SealOverhead {
		return nil, 0, store.RefusedTooLarge, tooLarge
	}
	plain, err := e.Decrypt(in.key)
	if err != nil {
		return nil, 0, store.RefusedInvalid, "invalid report: " + err.Error()
	}
	if len(plain) > in.maxReport {
		return nil, 0, store.RefusedTooLarge, tooLarge
	}
	rep, err = report.Decode(plain)
	switch {
	case errors.Is(err, report.ErrTooMany):
		return nil, 0, store.RefusedTooMany, "invalid report: " + err.Error()
	case err != nil:
		return nil, 0, store.RefusedInvalid, "invalid report: " + err.Error()
	case rep.SchemaVersion != report.SchemaVersion:
		return nil, 0, store.RefusedInvalid, "unsupported report schema version; update the agent or the dashboard"
	case !printable(rep.AgentVersion, 64):
		return nil, 0, store.RefusedInvalid, "invalid agent version"
	}
	return rep, len(plain), "", ""
}

// encodeReport writes a report for storage. Unlike json.Marshal, it does not
// escape HTML, which would make some characters six times longer.
func encodeReport(rep *report.Report) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rep); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

func (in *ingest) reply(w http.ResponseWriter, requestID []byte, status protocol.Status, reason string, code int) {
	body, err := protocol.SignReplyTo(in.key, requestID, status, reason)
	if err != nil {
		in.log.Error("signing reply", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(body)
}

// shortKey labels an agent key in logs.
func shortKey(key ed25519.PublicKey) string {
	h := sha256.Sum256(key)
	return hex.EncodeToString(h[:6])
}

// gate limits how many messages are read and held in memory at once: slots
// in total, and one per agent, so that no agent can take them all.
type gate struct {
	slots chan struct{}
	wait  time.Duration

	mu   sync.Mutex
	busy map[string]bool
}

func newGate(slots int, wait time.Duration) *gate {
	return &gate{slots: make(chan struct{}, slots), wait: wait, busy: map[string]bool{}}
}

// enter waits a while for a slot. The caller must call release if ok.
func (g *gate) enter(ctx context.Context, agent string) (release func(), ok bool) {
	g.mu.Lock()
	if g.busy[agent] {
		g.mu.Unlock()
		return nil, false
	}
	g.busy[agent] = true
	g.mu.Unlock()
	leave := func() {
		g.mu.Lock()
		delete(g.busy, agent)
		g.mu.Unlock()
	}

	t := time.NewTimer(g.wait)
	defer t.Stop()
	select {
	case g.slots <- struct{}{}:
		return func() { <-g.slots; leave() }, true
	case <-t.C:
	case <-ctx.Done():
	}
	leave()
	return nil, false
}

// remoteIP is the direct peer's address; see proxies.clientIP for the client's.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func printable(s string, max int) bool {
	if len(s) > max {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
