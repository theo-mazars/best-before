package protocol

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func TestPeekAgentKey(t *testing.T) {
	agent, err := GenerateAgentKey()
	if err != nil {
		t.Fatal(err)
	}
	dashboard, err := GenerateDashboardKey()
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Seal(agent, dashboard.Public(), KindReport, 1<<63, time.Now(), strings.Repeat("x", 10_000))
	if err != nil {
		t.Fatal(err)
	}
	// The order agents have used since v0.1.0. Changing it would lock out the
	// ones already installed.
	k := base64.StdEncoding.EncodeToString(agent.Public())
	if !bytes.HasPrefix(msg, []byte(`{"version":1,"kind":"report","agent_key":"`+k+`","sequence":`)) {
		t.Errorf("message starts with %.200s", msg)
	}
	if got, ok := PeekAgentKey(msg[:PeekSize]); !ok || !bytes.Equal(got, agent.Public()) {
		t.Errorf("got %x, %v", got, ok)
	}

	for _, bad := range []string{``, `[]`, `"x"`, `{}`, `{"agent_key":"AAAA"}`, `{"agent_key":7}`, `{"payload":"` + strings.Repeat("A", PeekSize), `not json`} {
		if _, ok := PeekAgentKey([]byte(bad)); ok {
			t.Errorf("%.40q gave a key", bad)
		}
	}
}
