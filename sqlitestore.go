package ccbserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// sqliteStore is a ReconnectStore backed by a table in a SQLite database, with a
// single writer goroutine. Put/Delete record operations that are coalesced per
// CCBID and committed in one transaction at most once per flush interval, so a
// burst of registrations costs one fsync per window rather than one per
// connection.
//
// The database has one connection, and a session cache snapshot can hold it for
// many seconds. Put and Delete never wait for it, and a batch that could not be
// written is kept and tried again.
//
// Each record's secret fields are encrypted at rest with the caller-supplied
// seal/unseal (the session cache's data-encryption key), so the shared database
// file leaks no reconnect cookies without a signing key. The database is owned
// by the session cache; this store shares its handle and never closes it.
type sqliteStore struct {
	db     *sql.DB
	log    *slog.Logger
	flush  time.Duration
	seal   func([]byte) ([]byte, error)
	unseal func([]byte) ([]byte, error)

	commitTimeout time.Duration
	retryAfter    time.Duration // wait after a failed commit

	mu      sync.Mutex
	pending map[uint64]storeOp // not yet written, by ccbid

	done chan struct{}
	wg   sync.WaitGroup
}

type storeOp struct {
	del bool
	rec ReconnectRecord
}

// sealedReconnect is the plaintext payload sealed into a reconnect row's blob.
// ccbid and updated_at remain plaintext columns so the writer can key and sweep
// rows without decrypting; only the secret fields are encrypted.
type sealedReconnect struct {
	Cookie string `json:"c"`
	PeerIP string `json:"p"`
	Name   string `json:"n"`
}

// OpenSharedReconnectStore returns a ReconnectStore that persists reconnect
// records in db -- typically the session cache's shared SQLite handle -- with
// each record's secret fields encrypted via seal/unseal (the session cache's
// DEK). It creates its table if needed. The store does NOT own db and never
// closes it; the session cache owns the database lifecycle. flush is the maximum
// delay before a queued write is committed (0 selects a 50ms default).
func OpenSharedReconnectStore(db *sql.DB, seal, unseal func([]byte) ([]byte, error), flush time.Duration, log *slog.Logger) (ReconnectStore, error) {
	return openReconnectStore(db, seal, unseal, flush, 10*time.Second, log)
}

func openReconnectStore(db *sql.DB, seal, unseal func([]byte) ([]byte, error), flush, commitTimeout time.Duration, log *slog.Logger) (ReconnectStore, error) {
	if db == nil {
		return nil, fmt.Errorf("reconnect store: nil database")
	}
	if seal == nil || unseal == nil {
		return nil, fmt.Errorf("reconnect store: seal/unseal are required for encrypted persistence")
	}
	if log == nil {
		log = slog.Default()
	}
	if flush <= 0 {
		flush = 50 * time.Millisecond
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS reconnect (
		ccbid      INTEGER PRIMARY KEY,
		sealed     BLOB NOT NULL,
		updated_at INTEGER NOT NULL
	)`); err != nil {
		return nil, fmt.Errorf("creating reconnect table: %w", err)
	}

	s := &sqliteStore{
		db:     db,
		log:    log,
		flush:  flush,
		seal:   seal,
		unseal: unseal,
		done:   make(chan struct{}),

		commitTimeout: commitTimeout,
		retryAfter:    time.Second,
		pending:       map[uint64]storeOp{},
	}
	s.wg.Add(1)
	go s.writer()
	return s, nil
}

func (s *sqliteStore) Load(ctx context.Context) ([]ReconnectRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ccbid, sealed, updated_at FROM reconnect`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReconnectRecord
	for rows.Next() {
		var r ReconnectRecord
		var sealed []byte
		var ts int64
		if err := rows.Scan(&r.CCBID, &sealed, &ts); err != nil {
			return nil, err
		}
		plain, err := s.unseal(sealed)
		if err != nil {
			// A record we cannot decrypt (e.g. after a key loss) is useless;
			// drop it and let the target re-register rather than failing to load.
			s.log.Warn("ccb reconnect store: dropping undecryptable record", "ccbid", r.CCBID, "error", err)
			continue
		}
		var p sealedReconnect
		if err := json.Unmarshal(plain, &p); err != nil {
			s.log.Warn("ccb reconnect store: dropping malformed record", "ccbid", r.CCBID, "error", err)
			continue
		}
		r.Cookie, r.PeerIP, r.Name = p.Cookie, p.PeerIP, p.Name
		r.UpdatedAt = time.Unix(ts, 0)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *sqliteStore) Put(rec ReconnectRecord) {
	s.enqueue(storeOp{rec: rec})
}

func (s *sqliteStore) Delete(ccbid uint64) {
	s.enqueue(storeOp{del: true, rec: ReconnectRecord{CCBID: ccbid}})
}

func (s *sqliteStore) enqueue(op storeOp) {
	s.mu.Lock()
	s.pending[op.rec.CCBID] = op // last write per ccbid wins
	s.mu.Unlock()
}

// Close stops the writer, flushing any pending operations. It does not close the
// shared database (the session cache owns it).
func (s *sqliteStore) Close() error {
	close(s.done)
	s.wg.Wait()
	return nil
}

// writer is the single goroutine that owns all writes. It writes what is
// pending once per flush tick.
func (s *sqliteStore) writer() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.flush)
	defer ticker.Stop()

	failures := 0
	var retryAt time.Time
	for {
		select {
		case <-ticker.C:
			if time.Now().Before(retryAt) {
				continue
			}
			left, err := s.flushPending()
			switch {
			case err != nil:
				failures++
				retryAt = time.Now().Add(s.retryAfter)
				if failures == 1 {
					s.log.Warn("ccb reconnect store: write failed, will retry", "pending", left, "error", err)
				}
			case failures > 0:
				s.log.Info("ccb reconnect store: caught up after failed writes", "failures", failures)
				failures = 0
			}
		case <-s.done:
			left, err := s.flushPending()
			if err != nil {
				left, err = s.flushPending()
			}
			if err != nil {
				s.log.Error("ccb reconnect store: records not saved at shutdown; a daemon registered since the last write loses its ccbid", "pending", left, "error", err)
			}
			return
		}
	}
}

// maxCommit is the most records written in one transaction, so that a backlog
// of any size is written in steps that each fit in the commit timeout.
const maxCommit = 1000

// flushPending writes everything pending. It stops at the first failure and
// returns how many records are left.
func (s *sqliteStore) flushPending() (left int, err error) {
	for {
		batch := s.take(maxCommit)
		if len(batch) == 0 {
			return 0, nil
		}
		if err := s.commit(batch); err != nil {
			return s.putBack(batch), err
		}
	}
}

// take removes up to n pending operations and returns them.
func (s *sqliteStore) take(n int) map[uint64]storeOp {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pending) <= n {
		batch := s.pending
		s.pending = map[uint64]storeOp{}
		return batch
	}
	batch := make(map[uint64]storeOp, n)
	for id, op := range s.pending {
		if len(batch) == n {
			break
		}
		batch[id] = op
		delete(s.pending, id)
	}
	return batch
}

// putBack makes a batch pending again, except where a newer operation is, and
// returns how many are pending.
func (s *sqliteStore) putBack(batch map[uint64]storeOp) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, op := range batch {
		if _, newer := s.pending[id]; !newer {
			s.pending[id] = op
		}
	}
	return len(s.pending)
}

func (s *sqliteStore) commit(batch map[uint64]storeOp) error {
	ctx, cancel := context.WithTimeout(context.Background(), s.commitTimeout)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	for _, op := range batch {
		if err := s.apply(ctx, tx, op); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *sqliteStore) apply(ctx context.Context, tx *sql.Tx, op storeOp) error {
	if op.del {
		_, err := tx.ExecContext(ctx, `DELETE FROM reconnect WHERE ccbid = ?`, op.rec.CCBID)
		return err
	}
	payload, err := json.Marshal(sealedReconnect{
		Cookie: op.rec.Cookie,
		PeerIP: op.rec.PeerIP,
		Name:   op.rec.Name,
	})
	if err != nil {
		return err
	}
	sealed, err := s.seal(payload)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO reconnect (ccbid, sealed, updated_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT(ccbid) DO UPDATE SET
		   sealed=excluded.sealed, updated_at=excluded.updated_at`,
		op.rec.CCBID, sealed, op.rec.UpdatedAt.Unix())
	return err
}
