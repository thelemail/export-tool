package export

import (
	"github.com/thelemail/trust/pgp"
	"github.com/thelemail/trust/vault"
)

type Vault struct {
	store     *vault.Store
	accountID string
}

func NewVault(store *vault.Store, accountID string) *Vault {
	return &Vault{store: store, accountID: accountID}
}

func (v *Vault) Decrypt(data []byte) ([]byte, error) {
	return v.open(pgp.Storage, data)
}

func (v *Vault) DecryptExternal(data []byte) ([]byte, error) {
	return v.open(pgp.External, data)
}

func (v *Vault) open(scope pgp.Scope, data []byte) ([]byte, error) {
	out, err := v.store.Decrypt(v.accountID, scope, data, nil)
	if err != nil {
		return nil, err
	}
	return out.Data, nil
}
