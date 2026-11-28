package storage_test

import (
	"github.com/perrosenlind/consoleserver/internal/app/dbstore"
	"github.com/perrosenlind/consoleserver/internal/app/storage"
)

// The database store is the production Persister.
var _ storage.Persister = (*dbstore.StorageStore)(nil)
