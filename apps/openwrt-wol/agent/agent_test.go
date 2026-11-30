package main

import (
	"bytes"
	"testing"
	"time"
)

func TestMagicPacket(t *testing.T) {
	mac, err := ParseMAC("aa:bb:cc:dd:ee:ff")
	if err != nil {
		t.Fatal(err)
	}
	packet := MagicPacket(mac)
	if len(packet) != 102 || !bytes.Equal(packet[:6], bytes.Repeat([]byte{0xff}, 6)) ||
		!bytes.Equal(packet[6:], bytes.Repeat(mac, 16)) {
		t.Fatalf("bad packet %x", packet)
	}
	for _, bad := range []string{"AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff", "aabb.ccdd.eeff", "aa:bb:cc:dd:ee"} {
		if _, err := ParseMAC(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestWakeMACVector(t *testing.T) {
	// Shared with the desktop client's wake_on_lan_test.
	got := WakeMAC("secret-key", "123456789", "aa:bb:cc:dd:ee:ff", 1700000000,
		"000102030405060708090a0b0c0d0e0f")
	const want = "88056c980cb4c8f93b9e5cafb111f62ecd22a100b1e25c1a97b293608e654fae"
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestVerifier(t *testing.T) {
	now := time.Unix(1700000000, 0)
	verifier := &Verifier{Key: "secret-key", Now: func() time.Time { return now }}
	sign := func(mac string, ts int64, nonce string) string {
		return WakeMAC("secret-key", "1", mac, ts, nonce)
	}
	const mac = "aa:bb:cc:dd:ee:ff"
	if code := verifier.Verify("1", mac, now.Unix(), "n1", sign(mac, now.Unix(), "n1")); code != "" {
		t.Fatal(code)
	}
	cases := []struct {
		name, agent, mac, nonce, auth, want string
		ts                                  int64
	}{
		{"replay", "1", mac, "n1", sign(mac, now.Unix(), "n1"), "REPLAYED", now.Unix()},
		{"other mac", "1", "aa:bb:cc:dd:ee:00", "n2", sign(mac, now.Unix(), "n2"), "BAD_AUTH", now.Unix()},
		{"other agent", "2", mac, "n3", sign(mac, now.Unix(), "n3"), "BAD_AUTH", now.Unix()},
		{"wrong key", "1", mac, "n4", WakeMAC("other", "1", mac, now.Unix(), "n4"), "BAD_AUTH", now.Unix()},
		{"stale", "1", mac, "n5", sign(mac, now.Unix()-301, "n5"), "CLOCK_SKEW", now.Unix() - 301},
		{"future", "1", mac, "n6", sign(mac, now.Unix()+301, "n6"), "CLOCK_SKEW", now.Unix() + 301},
	}
	for _, c := range cases {
		if got := verifier.Verify(c.agent, c.mac, c.ts, c.nonce, c.auth); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	if code := (&Verifier{}).Verify("1", mac, now.Unix(), "n", ""); code != "AGENT_NOT_CONFIGURED" {
		t.Error(code)
	}
}

func TestServerURL(t *testing.T) {
	cases := map[string]string{
		"example.com":             "wss://example.com:9099",
		"example.com:9443":        "wss://example.com:9443",
		"example.com/signal":      "wss://example.com:9099/signal",
		"https://example.com/sig": "wss://example.com/sig",
		"wss://example.com:8443":  "wss://example.com:8443",
		"[2001:db8::1]":           "wss://[2001:db8::1]:9099",
		" 192.168.1.2 ":           "wss://192.168.1.2:9099",
	}
	for input, want := range cases {
		if got, err := ServerURL(input, 9099); err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", input, got, err, want)
		}
	}
	for _, bad := range []string{"", "ws://example.com", "http://example.com"} {
		if _, err := ServerURL(bad, 9099); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHandleWake(t *testing.T) {
	identity := &Identity{}
	agent := NewAgent(Config{Key: "secret-key", AllowedMACs: map[string]bool{"aa:bb:cc:dd:ee:ff": true}}, identity)
	var woken []string
	agent.send = func(mac string) error { woken = append(woken, mac); return nil }
	request := func(mac, nonce string) map[string]any {
		ts := time.Now().Unix()
		return map[string]any{"type": "wol_wake", "request_id": "r", "from": "200000002", "mac": mac,
			"ts": float64(ts), "nonce": nonce, "auth": WakeMAC("secret-key", "100000001", mac, ts, nonce)}
	}
	reply := agent.handleWake("100000001", request("aa:bb:cc:dd:ee:ff", "n1"))
	if reply["status"] != "ok" || reply["to"] != "200000002" || reply["request_id"] != "r" || len(woken) != 1 {
		t.Fatalf("%v %v", reply, woken)
	}
	if reply := agent.handleWake("100000001", request("aa:bb:cc:dd:ee:00", "n2")); reply["error_code"] != "MAC_NOT_ALLOWED" {
		t.Fatal(reply)
	}
	forged := request("aa:bb:cc:dd:ee:ff", "n3")
	forged["auth"] = "00"
	if reply := agent.handleWake("100000001", forged); reply["error_code"] != "BAD_AUTH" || len(woken) != 1 {
		t.Fatal(reply)
	}
}
