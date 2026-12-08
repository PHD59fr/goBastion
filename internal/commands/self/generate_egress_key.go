package self

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"goBastion/internal/commands/cmdhelper"
	"goBastion/internal/config"
	"goBastion/internal/models"
	"goBastion/internal/utils/console"
	"goBastion/internal/utils/cryptokey"
	"goBastion/internal/utils/sshkey"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"gorm.io/gorm"
)

// GenerateEgressKey generates a new SSH egress key pair for the current user.
func GenerateEgressKey(db *gorm.DB, user *models.User, args []string) error {
	fs := flag.NewFlagSet("selfGenerateEgressKey", flag.ContinueOnError)
	var keyType string
	var keySize int
	fs.StringVar(&keyType, "type", "ed25519", "Default: ed25519 - Key type")
	fs.IntVar(&keySize, "size", 256, "Default: 256 - Key size")
	if err := cmdhelper.Parse(fs, args); err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Generate Egress Key",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Usage Error", Body: []string{"Error parsing flags. Usage: selfGenerateEgressKey --type <keytype> --size <keysize>"}},
			},
		})
		return err
	}
	if strings.TrimSpace(keyType) == "" || keySize <= 0 {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Generate Egress Key",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Usage", Body: []string{"selfGenerateEgressKey --type <keytype> --size <keysize>"}},
			},
		})
		return fmt.Errorf("key type and positive key size are required")
	}
	validKeyTypes := map[string]bool{"ed25519": true, "rsa": true, "ecdsa": true}
	if !validKeyTypes[keyType] {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Generate Egress Key",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Invalid Key Type", Body: []string{"Key type must be one of: ed25519, rsa, ecdsa"}},
			},
		})
		return fmt.Errorf("invalid key type %q", keyType)
	}
	if err := sshkey.ValidateGenerationSize(keyType, keySize); err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Generate Egress Key",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Invalid Key Size", Body: []string{"RSA: 2048–8192 bits; ECDSA: 256, 384 or 521 bits; Ed25519: 256 bits."}},
			},
		})
		return err
	}
	tmpDir := filepath.Join(config.Get().Paths.HomeBaseDir, user.Username, ".tmp")
	if err := os.MkdirAll(tmpDir, 0700); err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Generate Egress Key",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Failed to create temporary directory. Please contact admin."}},
			},
		})
		return fmt.Errorf("error creating .tmp directory: %w", err)
	}
	tmpDir, err := os.MkdirTemp(tmpDir, "keygen-")
	if err != nil {
		return fmt.Errorf("error creating key generation directory: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(tmpDir)
	}()
	tmpFile := fmt.Sprintf("%s/sshkey_%s.pem", tmpDir, uuid.New().String())
	cmd := exec.Command("ssh-keygen", "-t", keyType, "-b", strconv.Itoa(keySize), "-f", tmpFile, "-N", "")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Generate Egress Key",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Failed to generate SSH key. Please contact admin."}},
			},
		})
		return fmt.Errorf("error generating SSH key: %v, %s", err, stderr.String())
	}
	privKeyStr, err := os.ReadFile(tmpFile)
	if err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Generate Egress Key",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Failed to read private key. Please contact admin."}},
			},
		})
		return fmt.Errorf("error reading private key: %w", err)
	}
	pubKeyData, err := os.ReadFile(tmpFile + ".pub")
	if err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Generate Egress Key",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Failed to read public key. Please contact admin."}},
			},
		})
		return fmt.Errorf("error reading public key: %w", err)
	}
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey(pubKeyData)
	if err != nil || pubKey == nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Generate Egress Key",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Invalid SSH public key."}},
			},
		})
		return fmt.Errorf("invalid SSH key: %s", err)
	}
	sha256Fingerprint := sha256.Sum256(pubKey.Marshal())
	fingerprint := base64.StdEncoding.EncodeToString(sha256Fingerprint[:])
	keySize = sshkey.GetKeySize(pubKey)

	privKey := strings.TrimSpace(string(privKeyStr))
	encrypted, encErr := cryptokey.ReEncryptIfNeeded(privKey)
	if encErr != nil {
		return fmt.Errorf("error encrypting private key: %v", encErr)
	}

	newKey := models.SelfEgressKey{
		UserID:      user.ID,
		PubKey:      strings.TrimSpace(string(pubKeyData)),
		PrivKey:     encrypted,
		Type:        keyType,
		Size:        keySize,
		Fingerprint: fingerprint,
	}
	if err := db.Create(&newKey).Error; err != nil {
		console.DisplayBlock(console.ContentBlock{
			Title:     "Generate Egress Key",
			BlockType: "error",
			Sections: []console.SectionContent{
				{SubTitle: "Error", Body: []string{"Failed to store key in database. Please contact admin."}},
			},
		})
		return fmt.Errorf("error storing key in database: %w", err)
	}
	console.DisplayBlock(console.ContentBlock{
		Title:     "Generate Egress Key",
		BlockType: "success",
		Sections: []console.SectionContent{
			{SubTitle: "Success", Body: []string{"Egress key generated and stored in the database."}},
		},
	})
	return nil
}
