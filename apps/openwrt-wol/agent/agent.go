package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type Config struct {
	ServerURL    string
	CAFile       string
	Insecure     bool
	Key          string
	Interfaces   []string
	AllowedMACs  map[string]bool
	IdentityPath string
	StatusPath   string
}

type Status struct {
	State     string `json:"state"`
	Server    string `json:"server"`
	AgentID   string `json:"agent_id"`
	Error     string `json:"error,omitempty"`
	Since     int64  `json:"since"`
	LastWake  string `json:"last_wake,omitempty"`
	LastFrom  string `json:"last_from,omitempty"`
	LastCode  string `json:"last_result,omitempty"`
	LastAt    int64  `json:"last_at,omitempty"`
	WakeCount int    `json:"wake_count"`
}

type Agent struct {
	config   Config
	identity *Identity
	verifier *Verifier
	send     func(mac string) error

	mu     sync.Mutex
	status Status
}

func NewAgent(config Config, identity *Identity) *Agent {
	agent := &Agent{config: config, identity: identity, verifier: &Verifier{Key: config.Key}}
	agent.send = func(mac string) error {
		address, err := ParseMAC(mac)
		if err != nil {
			return err
		}
		_, err = SendMagicPacket(address, config.Interfaces)
		return err
	}
	agent.status = Status{State: "connecting", Server: config.ServerURL, Since: time.Now().Unix()}
	if identity.Server == config.ServerURL {
		agent.status.AgentID = identity.DeviceID
	}
	return agent
}

func (a *Agent) setState(state, detail string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.status.State != state || a.status.Error != detail {
		a.status.Since = time.Now().Unix()
	}
	a.status.State, a.status.Error = state, detail
	a.status.AgentID = ""
	if a.identity.Server == a.config.ServerURL {
		a.status.AgentID = a.identity.DeviceID
	}
	a.writeStatus()
}

func (a *Agent) writeStatus() {
	if a.config.StatusPath == "" {
		return
	}
	data, _ := json.Marshal(a.status)
	temporary := a.config.StatusPath + ".tmp"
	if os.WriteFile(temporary, data, 0o644) == nil {
		os.Rename(temporary, a.config.StatusPath)
	}
}

func (a *Agent) tlsConfig() (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: a.config.Insecure}
	if a.config.CAFile != "" {
		pem, err := os.ReadFile(a.config.CAFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file contains no certificate")
		}
		config.RootCAs = pool
	}
	return config, nil
}

// errRejected means the server no longer accepts the saved device ID.
var errRejected = errors.New("device identity rejected")

// Run keeps the agent logged in until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) {
	delay := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		err := a.session(ctx)
		if ctx.Err() != nil {
			break
		}
		if errors.Is(err, errRejected) && a.identity.DeviceID != "" {
			log.Printf("server rejected agent ID %s; registering a new one", a.identity.DeviceID)
			a.identity.DeviceID = ""
			if err := a.identity.Save(); err != nil {
				log.Printf("cannot save identity: %v", err)
			}
		}
		if time.Since(started) > time.Minute {
			delay = time.Second
		}
		log.Printf("disconnected: %v; retrying in %s", err, delay)
		a.setState("disconnected", fmt.Sprint(err))
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
		if delay *= 2; delay > time.Minute {
			delay = time.Minute
		}
	}
	a.setState("stopped", "")
}

func (a *Agent) session(ctx context.Context) error {
	tlsConfig, err := a.tlsConfig()
	if err != nil {
		return err
	}
	dialer := websocket.Dialer{TLSClientConfig: tlsConfig, HandshakeTimeout: 15 * time.Second,
		Proxy: http.ProxyFromEnvironment}
	conn, _, err := dialer.DialContext(ctx, a.config.ServerURL, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-stop:
		}
	}()

	var writeMu sync.Mutex
	write := func(message any) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return conn.WriteJSON(message)
	}
	// The server probes with WebSocket pings; missing several means it is gone.
	idle := 150 * time.Second
	touch := func() { conn.SetReadDeadline(time.Now().Add(idle)) }
	conn.SetPingHandler(func(payload string) error {
		touch()
		writeMu.Lock()
		defer writeMu.Unlock()
		return conn.WriteControl(websocket.PongMessage, []byte(payload), time.Now().Add(15*time.Second))
	})
	conn.SetPongHandler(func(string) error { touch(); return nil })
	conn.SetReadLimit(64 << 10)
	touch()

	deviceID := ""
	if a.identity.Server == a.config.ServerURL {
		deviceID = a.identity.DeviceID
	}
	login := map[string]any{
		"type": "login", "user_id": deviceID, "heartbeat_version": 1, "heartbeat_profile": "desktop",
		"device_key": map[string]any{"version": 1, "public_key": a.identity.PublicKey()},
	}
	if err := write(login); err != nil {
		return err
	}

	loggedIn := false
	for {
		var message map[string]any
		if err := conn.ReadJSON(&message); err != nil {
			return err
		}
		touch()
		switch text(message, "type") {
		case "login_challenge":
			nonce := text(message, "nonce")
			if loggedIn || len(nonce) != 64 || text(message, "user_id") != deviceID {
				return errors.New("unexpected login challenge")
			}
			if required, _ := message["password_required"].(bool); required {
				return errRejected
			}
			transcript, _ := json.Marshal([]string{"crossdesk.device-login.v1", deviceID,
				a.identity.PublicKey(), nonce})
			login["device_key"] = map[string]any{"version": 1, "public_key": a.identity.PublicKey(),
				"nonce": nonce, "signature": a.identity.Sign(transcript)}
			if err := write(login); err != nil {
				return err
			}
		case "login":
			if loggedIn {
				continue
			}
			if text(message, "status") != "success" {
				code := text(message, "error_code")
				if code == "AUTHENTICATION_FAILED" && deviceID != "" {
					return errRejected
				}
				return fmt.Errorf("login failed: %s %s", code, text(message, "reason"))
			}
			assigned, _, _ := strings.Cut(text(message, "user_id"), "@")
			if assigned == "" || (deviceID != "" && assigned != deviceID) {
				return errors.New("server returned an unexpected device ID")
			}
			if a.identity.DeviceID != assigned || a.identity.Server != a.config.ServerURL {
				a.identity.DeviceID, a.identity.Server = assigned, a.config.ServerURL
				if err := a.identity.Save(); err != nil {
					return err
				}
			}
			deviceID, loggedIn = assigned, true
			if err := write(map[string]any{"type": "wol_agent", "enabled": true}); err != nil {
				return err
			}
			if seconds, _ := message["heartbeat_seconds"].(float64); seconds == 0 {
				// Older servers expect the client to keep the connection alive.
				go func() {
					ticker := time.NewTicker(20 * time.Second)
					defer ticker.Stop()
					for {
						select {
						case <-stop:
							return
						case <-ticker.C:
							writeMu.Lock()
							conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(15*time.Second))
							writeMu.Unlock()
						}
					}
				}()
			}
			log.Printf("online as agent %s", deviceID)
			a.setState("online", "")
		case "wol_wake":
			if !loggedIn {
				continue
			}
			if err := write(a.handleWake(deviceID, message)); err != nil {
				return err
			}
		}
	}
}

func (a *Agent) handleWake(agentID string, message map[string]any) map[string]any {
	mac, from := text(message, "mac"), text(message, "from")
	reply := map[string]any{"type": "wol_result", "request_id": text(message, "request_id"),
		"to": from, "status": "failed"}
	ts, _ := message["ts"].(float64)
	code := ""
	if _, err := ParseMAC(mac); err != nil {
		code = "INVALID_MAC"
	} else if code = a.verifier.Verify(agentID, mac, int64(ts), text(message, "nonce"),
		text(message, "auth")); code == "" {
		if len(a.config.AllowedMACs) > 0 && !a.config.AllowedMACs[mac] {
			code = "MAC_NOT_ALLOWED"
		} else if err := a.send(mac); err != nil {
			log.Printf("wake %s failed: %v", mac, err)
			code = "SEND_FAILED"
		}
	}
	if code == "" {
		reply["status"] = "ok"
		log.Printf("woke %s for %s", mac, from)
	} else {
		reply["error_code"] = code
		log.Printf("rejected wake of %s from %s: %s", mac, from, code)
	}
	a.mu.Lock()
	a.status.LastFrom, a.status.LastAt = from, time.Now().Unix()
	a.status.LastCode = "ok"
	if code != "" {
		a.status.LastCode = code
	} else {
		a.status.LastWake = mac
		a.status.WakeCount++
	}
	a.writeStatus()
	a.mu.Unlock()
	return reply
}

func text(message map[string]any, name string) string {
	value, _ := message[name].(string)
	return value
}
