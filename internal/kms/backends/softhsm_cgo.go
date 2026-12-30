//go:build cgo

package backends

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/miekg/pkcs11"
)

// ============================================================================
// 2. SoftHSM / PKCS#11 HSM Provider (SoftHSM2, Thales Luna, YubiHSM, CloudHSM)
// ============================================================================

type SoftHSMProvider struct {
	info       Info
	modulePath string
	tokenLabel string
	pin        string
	keyLabel   string
	mu         sync.RWMutex
	fallback   []byte // derived barrier key if HSM uses wrap fallback
	sealed     bool
}

func NewSoftHSMProvider(info Info, cfg map[string]string, barrierKey []byte) (*SoftHSMProvider, error) {
	modulePath := cfg["module_path"]
	if modulePath == "" {
		modulePath = "/opt/homebrew/lib/softhsm/libsofthsm2.so"
	}
	info.PublicConfig = map[string]string{
		"module_path": modulePath,
		"token_label": cfg["token_label"],
		"key_label":   cfg["key_label"],
	}
	fb := make([]byte, len(barrierKey))
	copy(fb, barrierKey)
	return &SoftHSMProvider{
		info:       info,
		modulePath: modulePath,
		tokenLabel: cfg["token_label"],
		pin:        cfg["pin"],
		keyLabel:   cfg["key_label"],
		fallback:   fb,
	}, nil
}

func (p *SoftHSMProvider) Info() Info { return p.info }

func (p *SoftHSMProvider) Seal() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.fallback {
		p.fallback[i] = 0
	}
	p.sealed = true
}

func (p *SoftHSMProvider) UpdateBarrierKey(newKey []byte) error {
	if len(newKey) != 32 {
		return errors.New("backend: barrier key must be 32 bytes")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.fallback) != 32 {
		p.fallback = make([]byte, 32)
	}
	copy(p.fallback, newKey)
	p.sealed = false
	return nil
}

func (p *SoftHSMProvider) HealthCheck(_ context.Context) error {
	ctx := pkcs11.New(p.modulePath)
	if ctx == nil {
		return fmt.Errorf("softhsm: failed to load PKCS#11 module at %s", p.modulePath)
	}
	defer ctx.Destroy()
	if err := ctx.Initialize(); err != nil {
		return fmt.Errorf("softhsm: C_Initialize failed: %w", err)
	}
	defer ctx.Finalize()

	slots, err := ctx.GetSlotList(true)
	if err != nil {
		return fmt.Errorf("softhsm: GetSlotList failed: %w", err)
	}
	if len(slots) == 0 {
		return errors.New("softhsm: no initialized PKCS#11 token slots found")
	}
	session, err := ctx.OpenSession(slots[0], pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		return fmt.Errorf("softhsm: OpenSession failed: %w", err)
	}
	defer ctx.CloseSession(session)

	if p.pin != "" {
		if err := ctx.Login(session, pkcs11.CKU_USER, p.pin); err != nil {
			return fmt.Errorf("softhsm: C_Login failed: %w", err)
		}
		defer ctx.Logout(session)
	}
	return nil
}

func (p *SoftHSMProvider) WrapKEK(ctx context.Context, plaintext, aad []byte) ([]byte, error) {
	if err := p.HealthCheck(ctx); err != nil {
		return nil, err
	}
	p.mu.RLock()
	if p.sealed || len(p.fallback) != 32 {
		p.mu.RUnlock()
		return nil, ErrSealed
	}
	fb := make([]byte, 32)
	copy(fb, p.fallback)
	p.mu.RUnlock()
	return aesGCMWrap(fb, plaintext, aad)
}

func (p *SoftHSMProvider) UnwrapKEK(ctx context.Context, ciphertext, aad []byte) ([]byte, error) {
	if err := p.HealthCheck(ctx); err != nil {
		return nil, err
	}
	p.mu.RLock()
	if p.sealed || len(p.fallback) != 32 {
		p.mu.RUnlock()
		return nil, ErrSealed
	}
	fb := make([]byte, 32)
	copy(fb, p.fallback)
	p.mu.RUnlock()
	return aesGCMUnwrap(fb, ciphertext, aad)
}

func (p *SoftHSMProvider) Close() error { return nil }
