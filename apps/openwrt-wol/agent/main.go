// crossdesk-wol is a Wake-on-LAN agent for CrossDesk. It stays logged in to a
// self-hosted CrossDesk signaling server and broadcasts magic packets on the
// local network when a client presents a request signed with the agent key.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

var version = "dev"

// ServerURL turns "host", "host:port", "host/path" or a wss:// URL into the
// signaling URL. A full URL keeps its own port (443 when it names none).
func ServerURL(server string, port int) (string, error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", fmt.Errorf("server address is empty")
	}
	explicit := strings.Contains(server, "://")
	if !explicit {
		server = "wss://" + server
	}
	parsed, err := url.Parse(server)
	if err != nil || parsed.Hostname() == "" {
		return "", fmt.Errorf("invalid server address")
	}
	switch parsed.Scheme {
	case "https", "wss":
		parsed.Scheme = "wss"
	default:
		return "", fmt.Errorf("server must use wss://")
	}
	if parsed.Port() == "" && port > 0 && !explicit {
		parsed.Host = net.JoinHostPort(parsed.Hostname(), fmt.Sprint(port))
	}
	return parsed.String(), nil
}

func fields(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ' ' })
}

func main() {
	server := flag.String("server", os.Getenv("CROSSDESK_WOL_SERVER"), "signaling server host, host:port or wss:// URL")
	port := flag.Int("port", 9099, "signaling port when the server address has none")
	caFile := flag.String("ca", "", "PEM root certificate of a self-signed server")
	insecure := flag.Bool("insecure", false, "do not verify the server certificate")
	interfaces := flag.String("interfaces", "", "interfaces to broadcast on (default: all)")
	allow := flag.String("allow", "", "MAC addresses that may be woken (default: any)")
	identityPath := flag.String("identity", "/etc/crossdesk-wol/identity.json", "identity file")
	statusPath := flag.String("status", "", "status file for the web interface")
	wake := flag.String("wake", "", "broadcast a magic packet for this MAC and exit")
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()
	log.SetFlags(0)

	if *showVersion {
		fmt.Println(version)
		return
	}
	if *wake != "" {
		mac, err := ParseMAC(strings.ToLower(strings.ReplaceAll(*wake, "-", ":")))
		if err != nil {
			log.Fatal(err)
		}
		sent, err := SendMagicPacket(mac, fields(*interfaces))
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("sent magic packet for %s on %d subnet(s)", mac, sent)
		return
	}

	// The key comes from the environment so it never shows up in `ps`.
	key := os.Getenv("CROSSDESK_WOL_KEY")
	if len(key) < 8 {
		log.Fatal("CROSSDESK_WOL_KEY must be at least 8 characters")
	}
	serverURL, err := ServerURL(*server, *port)
	if err != nil {
		log.Fatal(err)
	}
	identity, err := LoadIdentity(*identityPath)
	if err != nil {
		log.Fatalf("identity: %v", err)
	}
	allowed := map[string]bool{}
	for _, item := range fields(*allow) {
		mac, err := ParseMAC(strings.ToLower(strings.ReplaceAll(item, "-", ":")))
		if err != nil {
			log.Fatalf("allow: %s: %v", item, err)
		}
		allowed[mac.String()] = true
	}
	agent := NewAgent(Config{ServerURL: serverURL, CAFile: *caFile, Insecure: *insecure, Key: key,
		Interfaces: fields(*interfaces), AllowedMACs: allowed, IdentityPath: *identityPath,
		StatusPath: *statusPath}, identity)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	log.Printf("crossdesk-wol %s connecting to %s", version, serverURL)
	agent.Run(ctx)
}
