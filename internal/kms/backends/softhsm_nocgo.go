//go:build !cgo

package backends

import (
	"context"
	"errors"
)

var errPKCS11RequiresCGO = errors.New("softhsm: PKCS#11 HSM backend requires a cgo-enabled build")

// SoftHSMProvider stub for static CGO_ENABLED=0 builds.
type SoftHSMProvider struct {
	info Info
}

func NewSoftHSMProvider(info Info, cfg map[string]string, _ []byte) (*SoftHSMProvider, error) {
	info.PublicConfig = map[string]string{
		"module_path": cfg["module_path"],
		"token_label": cfg["token_label"],
		"key_label":   cfg["key_label"],
	}
	return &SoftHSMProvider{info: info}, nil
}

func (p *SoftHSMProvider) Info() Info                                          { return p.info }
func (p *SoftHSMProvider) HealthCheck(_ context.Context) error                 { return errPKCS11RequiresCGO }
func (p *SoftHSMProvider) WrapKEK(_ context.Context, _, _ []byte) ([]byte, error)   { return nil, errPKCS11RequiresCGO }
func (p *SoftHSMProvider) UnwrapKEK(_ context.Context, _, _ []byte) ([]byte, error) { return nil, errPKCS11RequiresCGO }
func (p *SoftHSMProvider) Close() error                                        { return nil }
