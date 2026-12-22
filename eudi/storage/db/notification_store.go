package db

import (
	"github.com/privacybydesign/irmago/eudi/storage/db/models"
	"gorm.io/datatypes"
	"gorm.io/gorm"
)

// NotificationStore keeps the notifications table.
type NotificationStore interface {
	// List returns every notification, dismissed ones included, newest first.
	List() ([]models.Notification, error)
	// Apply inserts and deletes in one transaction: either all of it is
	// stored or none of it.
	Apply(insert []models.Notification, deleteIDs []datatypes.UUID) error
	// MarkRead marks the given notifications read at the given unix time and
	// returns how many changed; ones that were read already keep their time.
	MarkRead(ids []datatypes.UUID, at int64) (int64, error)
	// Dismiss marks the notification dismissed (and read) and returns how
	// many changed: zero for an unknown or already dismissed one.
	Dismiss(id datatypes.UUID, at int64) (int64, error)
}

type notificationStore struct {
	db *gorm.DB
}

func NewNotificationStore(db *gorm.DB) NotificationStore {
	return &notificationStore{db: db}
}

func (s *notificationStore) List() ([]models.Notification, error) {
	var rows []models.Notification
	err := s.db.Order("occurred_at DESC, id").Find(&rows).Error
	return rows, err
}

func (s *notificationStore) Apply(insert []models.Notification, deleteIDs []datatypes.UUID) error {
	if len(insert) == 0 && len(deleteIDs) == 0 {
		return nil
	}
	return s.db.Transaction(func(tx *gorm.DB) error {
		// Deletes first: a row that replaces another of the same identity
		// must not meet the one it replaces.
		if len(deleteIDs) > 0 {
			if err := tx.Delete(&models.Notification{}, "id IN ?", deleteIDs).Error; err != nil {
				return err
			}
		}
		if len(insert) > 0 {
			return tx.Create(&insert).Error
		}
		return nil
	})
}

func (s *notificationStore) MarkRead(ids []datatypes.UUID, at int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	res := s.db.Model(&models.Notification{}).
		Where("id IN ? AND read_at IS NULL", ids).
		Update("read_at", at)
	return res.RowsAffected, res.Error
}

func (s *notificationStore) Dismiss(id datatypes.UUID, at int64) (int64, error) {
	res := s.db.Model(&models.Notification{}).
		Where("id = ? AND dismissed_at IS NULL", id).
		Updates(map[string]any{
			"dismissed_at": at,
			"read_at":      gorm.Expr("COALESCE(read_at, ?)", at),
		})
	return res.RowsAffected, res.Error
}
