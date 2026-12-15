package console

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"

	"freehold/contract/crypto"
)

// consoleEncSecret reads this console's X25519 encryption SECRET (32 bytes) from
// its durable identity (`<stateDir>/console/identity.json`). The build box seals
// the CP-owned secrets (DNS creds, litellm) to the matching PUBLIC key; the
// console opens them with this secret at build time — and, for the MCP tile,
// when it seals a capability's own credential. An absent identity is
// fs.ErrNotExist (a legitimate pre-console CP); a corrupt one is a real defect.
func (s *Server) consoleEncSecret() ([]byte, error) {
	dir := s.stateDir()
	if dir == "" {
		return nil, errors.New("no console state dir")
	}
	path := filepath.Join(dir, "console", "identity.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var id struct {
		EncSecretHex string `json:"enc_secret_hex"`
	}
	if err := json.Unmarshal(raw, &id); err != nil {
		return nil, fmt.Errorf("console identity malformed at %s: %w", path, err)
	}
	if id.EncSecretHex == "" {
		return nil, fmt.Errorf("console identity at %s has no enc_secret_hex", path)
	}
	secret, err := hex.DecodeString(id.EncSecretHex)
	if err != nil {
		return nil, fmt.Errorf("console identity enc_secret_hex at %s is not hex: %w", path, err)
	}
	if len(secret) != 32 {
		return nil, fmt.Errorf("console identity enc_secret_hex at %s is not a 32-byte seed", path)
	}
	return secret, nil
}

// consoleEncPubkey returns this console's X25519 encryption public key (64-hex)
// from its durable identity. It is PUBLIC — a build box seals the CP-owned
// secrets to it — and is served on /api/world so a thin box can hand off
// secrets without a runner to exec into the CP.
//
// An ABSENT identity is a legitimate "" (older CP / pre-console). A corrupt one
// is a real defect and is logged, so it is not silently indistinguishable from
// "no identity" on the public route.
func (s *Server) consoleEncPubkey() string {
	secret, err := s.consoleEncSecret()
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		log.Printf("console identity unreadable: %v", err)
		return ""
	}
	pub, err := crypto.X25519PublicKey(secret)
	if err != nil {
		log.Printf("console identity enc pubkey derivation: %v", err)
		return ""
	}
	return hex.EncodeToString(pub)
}
