//go:build !cgo

package crypt

import (
	"errors"

	"github.com/cryptkeeperhq/cryptkeeper/config"
	"github.com/tink-crypto/tink-go/v2/keyset"
)

var errHSMRequiresCGO = errors.New("crypt: PKCS#11 HSM support requires a cgo-enabled build")

// HSM stub for static CGO_ENABLED=0 builds.
type HSM struct{}

func NewHSM(_ *config.Config) (*HSM, error) {
	return nil, errHSMRequiresCGO
}

func (h *HSM) GeneratePathKey() (*keyset.Handle, error)               { return nil, errHSMRequiresCGO }
func (h *HSM) EncryptPathKey(_ *keyset.Handle) ([]byte, error)        { return nil, errHSMRequiresCGO }
func (h *HSM) DecryptPathKey(_ []byte) (*keyset.Handle, error)        { return nil, errHSMRequiresCGO }
func (h *HSM) EncryptSecretValue(_ string, _ *keyset.Handle) ([]byte, []byte, error) {
	return nil, nil, errHSMRequiresCGO
}
func (h *HSM) DecryptSecretValue(_, _ []byte, _ *keyset.Handle) (string, error) {
	return "", errHSMRequiresCGO
}
