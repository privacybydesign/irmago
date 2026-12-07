package db

import (
	"errors"
	"fmt"
	"time"

	"github.com/privacybydesign/irmago/eudi/storage/db/models"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// MdocStore persists mso_mdoc credentials: MdocBatch rows and their
// MdocBatchInstance documents. Device keys have their own store
// (MdocDeviceKeyStore).
//
// There are no display preloads here, unlike the SD-JWT store: an mdoc batch
// carries its display metadata as JSON columns that load with the row, so the
// silent under-preload the SD-JWT store's withBatchDisplayPreloads guards
// against cannot happen.
type MdocStore interface {
	// StoreBatch inserts an MdocBatch and all its instances, replacing any batch
	// with the same hash, in one transaction: a re-issuance that fails to store
	// leaves the batch it would have replaced in place. batch.Instances must be
	// non-empty.
	StoreBatch(batch *models.MdocBatch) error

	// ListBatches returns every stored batch, without instances.
	ListBatches() ([]*models.MdocBatch, error)

	// GetBatchByHash returns the batch with the given content hash, without
	// instances. Returns ErrNotFound if none matches.
	GetBatchByHash(hash string) (*models.MdocBatch, error)

	// GetBatchesByDocType returns every batch of the given ISO 18013-5 docType,
	// without instances.
	GetBatchesByDocType(docType string) ([]*models.MdocBatch, error)

	// GetUnusedInstance returns one instance of the batch that has not been
	// presented, with its device key preloaded. Returns ErrNotFound when every
	// instance is used.
	GetUnusedInstance(batchID datatypes.UUID) (*models.MdocBatchInstance, error)

	// GetUnusedInstanceExcluding is GetUnusedInstance restricted to instances
	// whose id is not in excluded, so a caller holding instances it has chosen
	// but not yet spent can ask for a different one. Returns ErrNotFound when
	// every unused instance is excluded.
	GetUnusedInstanceExcluding(batchID datatypes.UUID, excluded []datatypes.UUID) (*models.MdocBatchInstance, error)

	// MarkInstanceUsed sets Used on the instance and decrements the parent
	// batch's RemainingCount, in one transaction. Returns ErrNotFound if the
	// instance does not exist or is already used.
	MarkInstanceUsed(instanceID datatypes.UUID) error

	// MarkInstancesUsed does the same for several instances in ONE transaction,
	// so a multi-credential disclosure cannot spend some and fail on the rest.
	// Every id must name an unused instance; if any does not, none are marked.
	MarkInstancesUsed(instanceIDs []datatypes.UUID) error

	// DeleteBatch deletes a batch; the cascade removes its instances and their
	// device keys. Returns ErrNotFound if no batch has that id.
	DeleteBatch(batchID datatypes.UUID) error

	// DeleteBatchByHash deletes the batch with the given content hash, with the
	// same cascade. Returns ErrNotFound if none matches.
	DeleteBatchByHash(hash string) error

	// CredentialStatusStore is embedded so RevocationService can treat this
	// store's instances the same way it treats SdJwtVcStore's — see
	// credential_status_store.go.
	CredentialStatusStore
}

type mdocStore struct {
	db *gorm.DB
}

// NewMdocStore returns an MdocStore over the given database.
func NewMdocStore(db *gorm.DB) MdocStore {
	return &mdocStore{db: db}
}

func (s *mdocStore) StoreBatch(batch *models.MdocBatch) error {
	if batch == nil {
		return fmt.Errorf("batch is nil")
	}
	if len(batch.Instances) == 0 {
		return fmt.Errorf("batch must contain at least one instance")
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		var existing []datatypes.UUID
		if err := tx.Model(&models.MdocBatch{}).Where("hash = ?", batch.Hash).Pluck("id", &existing).Error; err != nil {
			return err
		}
		for _, id := range existing {
			if err := deleteMdocBatch(tx, id); err != nil {
				return fmt.Errorf("failed to delete the batch this one replaces: %w", err)
			}
		}
		return tx.Create(batch).Error
	})
}

func (s *mdocStore) ListBatches() ([]*models.MdocBatch, error) {
	var batches []*models.MdocBatch
	err := s.db.Find(&batches).Error
	return batches, err
}

func (s *mdocStore) GetBatchByHash(hash string) (*models.MdocBatch, error) {
	if hash == "" {
		return nil, fmt.Errorf("hash is required")
	}
	var batch models.MdocBatch
	err := s.db.First(&batch, "hash = ?", hash).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &batch, nil
}

func (s *mdocStore) GetBatchesByDocType(docType string) ([]*models.MdocBatch, error) {
	if docType == "" {
		return nil, fmt.Errorf("docType is required")
	}
	var batches []*models.MdocBatch
	err := s.db.Where("doc_type = ?", docType).Find(&batches).Error
	return batches, err
}

func (s *mdocStore) GetUnusedInstance(batchID datatypes.UUID) (*models.MdocBatchInstance, error) {
	return s.GetUnusedInstanceExcluding(batchID, nil)
}

func (s *mdocStore) GetUnusedInstanceExcluding(batchID datatypes.UUID, excluded []datatypes.UUID) (*models.MdocBatchInstance, error) {
	if batchID.IsNil() {
		return nil, fmt.Errorf("batchID is required")
	}
	query := s.db.
		Preload("DeviceKey").
		Where("mdoc_batch_id = ? AND used = ?", batchID, false)
	if len(excluded) > 0 {
		query = query.Where("id NOT IN ?", excluded)
	}

	var instance models.MdocBatchInstance
	err := query.First(&instance).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &instance, nil
}

func (s *mdocStore) MarkInstanceUsed(instanceID datatypes.UUID) error {
	if instanceID.IsNil() {
		return fmt.Errorf("instanceID is required")
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		res := tx.Model(&models.MdocBatchInstance{}).
			Where("id = ? AND used = ?", instanceID, false).
			Update("used", true)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		// Floor at zero: a batch whose count already reads 0 is left alone rather
		// than wrapped around.
		return tx.Model(&models.MdocBatch{}).
			Where("id = (SELECT mdoc_batch_id FROM mdoc_batch_instances WHERE id = ?) AND remaining_count > 0", instanceID).
			UpdateColumn("remaining_count", gorm.Expr("remaining_count - 1")).
			Error
	})
}

func (s *mdocStore) DeleteBatch(batchID datatypes.UUID) error {
	if batchID.IsNil() {
		return fmt.Errorf("batchID is required")
	}
	return deleteMdocBatch(s.db, batchID)
}

// deleteMdocBatch deletes a batch within tx; the cascade removes its instances
// and their device keys. Returns ErrNotFound if no batch has that id.
func deleteMdocBatch(tx *gorm.DB, batchID datatypes.UUID) error {
	res := tx.Delete(&models.MdocBatch{}, "id = ?", batchID)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *mdocStore) DeleteBatchByHash(hash string) error {
	batch, err := s.GetBatchByHash(hash)
	if err != nil {
		return err
	}
	return s.DeleteBatch(batch.ID)
}

// MarkInstancesUsed marks every named instance used inside a single transaction.
//
// One transaction, not a loop of MarkInstanceUsed, because a disclosure that
// answers two credential queries spends two instances for one response: if the
// second fails after the first is committed, that first single-use instance is
// gone and the response the verifier would have received was discarded. A use
// lost with nothing to show for it is exactly what single-use accounting exists
// to prevent.
//
// Each row carries the same `used = false` guard the single-row version does, so
// an instance already spent by a concurrent disclosure fails the whole batch
// rather than being double-counted.
func (s *mdocStore) MarkInstancesUsed(instanceIDs []datatypes.UUID) error {
	if len(instanceIDs) == 0 {
		return nil
	}
	for _, id := range instanceIDs {
		if id.IsNil() {
			return fmt.Errorf("instanceID is required")
		}
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		for _, instanceID := range instanceIDs {
			res := tx.Model(&models.MdocBatchInstance{}).
				Where("id = ? AND used = ?", instanceID, false).
				Update("used", true)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return ErrNotFound
			}
			// Floor at zero, as above: a batch already reading 0 is left alone.
			if err := tx.Model(&models.MdocBatch{}).
				Where("id = (SELECT mdoc_batch_id FROM mdoc_batch_instances WHERE id = ?) AND remaining_count > 0", instanceID).
				UpdateColumn("remaining_count", gorm.Expr("remaining_count - 1")).
				Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *mdocStore) ListInstancesWithStatusReference() ([]CredentialStatusInstance, error) {
	return mdocStatusTables.listInstancesWithStatusReference(s.db)
}

func (s *mdocStore) ListStatusReferencedInstanceStatuses() ([]BatchInstanceStatus, error) {
	return mdocStatusTables.listStatusReferencedInstanceStatuses(s.db)
}

func (s *mdocStore) UpdateInstanceStatus(instanceID datatypes.UUID, status uint8, checkedAt time.Time) error {
	return mdocStatusTables.updateInstanceStatus(s.db, instanceID, status, checkedAt)
}
