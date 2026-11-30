package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Identity is the agent's signaling login: an Ed25519 key and the device ID
// the server assigned to it. The ID is tied to the server that issued it.
type Identity struct {
	Seed     string `json:"seed"`
	Server   string `json:"server,omitempty"`
	DeviceID string `json:"device_id,omitempty"`

	path string
	key  ed25519.PrivateKey
}

func LoadIdentity(path string) (*Identity, error) {
	identity := &Identity{path: path}
	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, identity); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	seed, err := hex.DecodeString(identity.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		if identity.Seed != "" {
			return nil, errors.New("identity file is corrupt")
		}
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		identity.Seed = hex.EncodeToString(seed)
		if err := identity.Save(); err != nil {
			return nil, err
		}
	}
	identity.key = ed25519.NewKeyFromSeed(seed)
	return identity, nil
}

func (i *Identity) Save() error {
	data, err := json.Marshal(i)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(i.path), 0o700); err != nil {
		return err
	}
	temporary := i.path + ".tmp"
	if err := os.WriteFile(temporary, data, 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, i.path)
}

func (i *Identity) PublicKey() string {
	return hex.EncodeToString(i.key.Public().(ed25519.PublicKey))
}

func (i *Identity) Sign(text []byte) string {
	return hex.EncodeToString(ed25519.Sign(i.key, text))
}
