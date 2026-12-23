package litestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/heartwilltell/hc"
	"github.com/marsolab/plainq/internal/metrics"
	"github.com/marsolab/plainq/internal/server/authz"
	v1 "github.com/marsolab/plainq/internal/server/schema/v1"
	"github.com/marsolab/plainq/internal/server/service/queue"
	"github.com/marsolab/plainq/internal/server/service/queue/litestore/sqlcgen"
	"github.com/marsolab/plainq/internal/server/service/quota"
	"github.com/marsolab/plainq/internal/server/service/telemetry"
	"github.com/marsolab/plainq/internal/shared/pqerr"
	"github.com/marsolab/plainq/internal/shared/pqlite"
	"github.com/marsolab/servekit/errkit"
	"github.com/marsolab/servekit/idkit"
	"github.com/marsolab/servekit/logkit"
	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Compilation time check that Storage implements the hc.HealthChecker.
var _ hc.HealthChecker = (*Storage)(nil)

const (
	// gcTimeout represents default timeout between garbage collection runs.
	gcTimeout = 30 * time.Minute

	// msgVisibilityTimeout represents the visibility timeout for messages,
	// which determines how long a message remains invisible to receivers after it has been received.
	msgVisibilityTimeout = 30 * time.Second

	// msgRetentionPeriod represents the default retention period for messages,
	// which is set to 7 days.
	msgRetentionPeriod = 7 * 24 * time.Hour

	// maxReceiveAttempts represents the maximum number of receive attempts for a message.
	maxReceiveAttempts = 5

	// sendInsertColumns is how many parameters each message binds in a
	// replicated multi-row INSERT: id, body, created_at, visible_at.
	sendInsertColumns = 4

	// sendInsertColumnsUnstamped is the same for a standalone write, which
	// leaves the timestamps to their column defaults: id, body.
	sendInsertColumnsUnstamped = 2

	// maxSendInsertBatch caps how many messages go into a single multi-row
	// INSERT, so the statement stays well under SQLite's bind-parameter limit;
	// larger Send batches are split into this many messages per statement.
	maxSendInsertBatch = 2500

	// queuePropsCacheSize represents the size of the queue properties cache.
	queuePropsCacheSize = 1000

	// queuePropsCacheFillingTimeout represents the default timeout duration
	// for filling the queue properties cache.
	queuePropsCacheFillingTimeout = 30 * time.Second

	// defaultPageSize represents the default page size used for listing queues.
	defaultPageSize uint32 = 10

	// peekDefaultLimit is the fallback browse page size when a Peek request
	// leaves Limit unset. Callers (the HTTP handler) normally pre-clamp it.
	peekDefaultLimit uint32 = 50
)

// Option represents an optional functions which configures the Storage.
type Option func(o *Storage)

// WithGCTimeout sets the timeout for garbage collection.
func WithGCTimeout(to time.Duration) Option {
	return func(s *Storage) { s.gcTimeout = to }
}

// WithLogger sets the Storage logger.
func WithLogger(logger *slog.Logger) Option {
	return func(o *Storage) { o.logger = logger }
}

// WithoutGC stops the store from sweeping on its own schedule.
//
// It exists for cluster members: eviction changes replicated state, so it has
// to be proposed through the consensus log by the leader rather than decided
// independently by each node.
func WithoutGC() Option {
	return func(o *Storage) { o.gcDisabled = true }
}

// WithObserver hands the store the observer it records through.
//
// It exists so the server can give one observer to the storage layer and to
// the telemetry collector: Prometheus and Houston then describe the same
// events rather than two independently-wired approximations of them.
func WithObserver(observer *telemetry.Observer) Option {
	return func(o *Storage) {
		if observer != nil {
			o.observer = observer
		}
	}
}

// Storage represents a storage system.
// This struct holds the necessary configurations and dependencies for the storage.
type Storage struct {
	db      pqlite.DB
	queries *sqlcgen.Queries
	logger  *slog.Logger

	// cache holds information about queues properties.
	cache *QueuePropsCache

	// cacheFillingTimeout represents duration after which
	// the cache filling procedure will be considered as failed.
	cacheFillingTimeout time.Duration

	// gcTimeout represents timeout duration between the garbage collection schedules.
	gcTimeout time.Duration

	// gcDisabled turns off the local sweeper. Set on cluster members, where
	// the leader proposes eviction through the consensus log instead.
	gcDisabled bool

	// observer is responsible for observing certain events and transform them to metrics.
	observer *telemetry.Observer

	// stop is a function that can be called to stop the telemetry and garbage collection processes.
	stop func()

	// background lets Close wait until the canceled sampler and garbage
	// collector have released the database and its queue tables.
	background sync.WaitGroup

	// restore holds the in-flight snapshot restore, if any.
	restore restoreState
}

// New returns a pointer to a new instance of Storage with a pointer to sql.DB struct.
func New(db pqlite.DB, options ...Option) (*Storage, error) {
	s := Storage{
		db:      db,
		queries: sqlcgen.New(db),
		logger:  logkit.NewNop(),

		cache:               NewQueuePropsCache(queuePropsCacheSize),
		cacheFillingTimeout: queuePropsCacheFillingTimeout,

		gcTimeout: gcTimeout,

		observer: telemetry.NewObserver(metrics.BackendSQLite),

		stop: nil,
	}

	for _, option := range options {
		option(&s)
	}

	prepareCtx, prepareCancel := context.WithTimeout(context.Background(), s.cacheFillingTimeout)
	defer prepareCancel()

	count, countErr := s.countQueues(prepareCtx)
	if countErr != nil {
		return nil, fmt.Errorf("count existing queues: %w", countErr)
	}

	s.observer.SetQueues(count)

	if err := s.fillCache(prepareCtx, ""); err != nil {
		return nil, fmt.Errorf("filling cache: %w", err)
	}

	if err := s.repairQueueTables(prepareCtx); err != nil {
		return nil, fmt.Errorf("repair queue tables: %w", err)
	}

	ctx, stop := context.WithCancel(context.Background())
	s.stop = stop

	s.background.Add(2)
	go func() {
		defer s.background.Done()

		s.gc(ctx)
	}()

	// Correct the delta-tracked gauges against what is actually on disk. A
	// process restarting onto a database full of messages would otherwise
	// report a depth of zero until the next write, and a delete before then
	// would drive it negative.
	go func() {
		defer s.background.Done()

		s.sampleAllQueues(ctx)
	}()

	return &s, nil
}

//nolint:cyclop,funlen,gocyclo // Queue creation keeps validation, SQL, cache, and cleanup failures distinct.
func (s *Storage) CreateQueue(ctx context.Context, input *v1.CreateQueueRequest) (_ *v1.CreateQueueResponse, sErr error) {
	scope := queue.ScopeFromContext(ctx)
	// Under replication the leader has already chosen the id and the creation
	// instant; a replica that minted its own would name the same queue
	// differently on every node.
	queueID := queue.NextID(ctx, idkit.XID)
	createdAt := queue.WriteTime(ctx)

	if input.QueueName == "" {
		return nil, fmt.Errorf("%w: queue name is empty", errkit.ErrInvalidArgument)
	}

	if input.MaxReceiveAttempts == 0 {
		input.MaxReceiveAttempts = maxReceiveAttempts
	}

	if input.RetentionPeriodSeconds == 0 {
		input.RetentionPeriodSeconds = uint64(msgRetentionPeriod.Seconds())
	}

	if input.VisibilityTimeoutSeconds == 0 {
		input.VisibilityTimeoutSeconds = uint64(msgVisibilityTimeout.Seconds())
	}

	if input.DeadLetterQueueId != "" {
		if err := s.ensureQueueAccessible(ctx, input.DeadLetterQueueId); err != nil {
			return nil, fmt.Errorf("resolve dead-letter queue: %w", err)
		}
	}

	tx, txErr := beginQueueWrite(ctx, s.db)
	if txErr != nil {
		return nil, fmt.Errorf(fmtBeginTxError, txErr)
	}

	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			sErr = errors.Join(sErr, fmt.Errorf("rollback transaction: %w", err))
		}
	}()

	var policyTransaction sqliteQueuePolicyTx

	if mutation, ok := sqliteQueueMutation(ctx); ok {
		replayed, found, err := replaySQLiteQueuePolicy[v1.CreateQueueResponse](
			ctx, tx, mutation, authz.ActionQueueCreate, mutation.TenantID,
		)
		if err != nil {
			return nil, err
		}

		if found {
			return &replayed, nil
		}

		policyTransaction, err = reserveSQLiteQueuePolicy(ctx, tx, mutation)
		if err != nil {
			return nil, err
		}
	}

	if err := s.queries.WithTx(tx).InsertQueueProperties(ctx, sqlcgen.InsertQueuePropertiesParams{
		QueueID:                  queueID,
		QueueName:                input.QueueName,
		RetentionPeriodSeconds:   int64(input.RetentionPeriodSeconds),   //nolint:gosec // retention seconds is bounded by validation.
		VisibilityTimeoutSeconds: int64(input.VisibilityTimeoutSeconds), //nolint:gosec // visibility timeout is bounded by validation.
		MaxReceiveAttempts:       int64(input.MaxReceiveAttempts),
		DropPolicy:               int64(input.EvictionPolicy),
		DeadLetterQueueID:        toNullString(input.DeadLetterQueueId),
		TenantID:                 scope.TenantID,
		CreatedByKind:            string(scope.CreatorKind),
		CreatedByID:              scope.CreatorID,
	}); err != nil {
		return nil, fmt.Errorf("create queue properties record: execute query: %w", err)
	}

	if _, err := tx.ExecContext(ctx, queryCreateQueueTable(queueID)); err != nil {
		return nil, fmt.Errorf("create queue table: execute query: %w", err)
	}

	// created_at and gc_at come from column defaults, which read the node's
	// own clock. Under replication that is a divergence, so overwrite them
	// with the leader's stamp. A standalone write skips the statement and
	// keeps the defaults.
	if queue.Replicated(ctx) {
		stamp := sqliteTime(createdAt)

		if _, err := tx.ExecContext(ctx, queryStampQueueTimestamps(), stamp, stamp, queueID); err != nil {
			return nil, fmt.Errorf("stamp queue timestamps: execute query: %w", err)
		}
	}

	output := v1.CreateQueueResponse{QueueId: queueID}

	if mutation, ok := sqliteQueueMutation(ctx); ok {
		if err := quota.ApplyActualUsageTx(ctx, policyTransaction, quota.UsageDelta{
			TenantID: mutation.TenantID, QueueCountAdded: 1,
		}); err != nil {
			return nil, fmt.Errorf("apply created queue usage: %w", err)
		}

		if err := finishSQLiteQueuePolicy(ctx, policyTransaction, mutation, &output); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit transaction: %w", err)
	}

	// The cached copy has to match what a read of this row would return, or
	// DescribeQueue (which answers from cache) contradicts ListQueues (which
	// reads the table). created_at comes from a column default, so mirror it
	// here; an eviction policy left unspecified resolves to DROP exactly as
	// listQueues resolves it on the way out.
	evictionPolicy := input.EvictionPolicy
	if evictionPolicy == v1.EvictionPolicy_EVICTION_POLICY_UNSPECIFIED {
		evictionPolicy = v1.EvictionPolicy_EVICTION_POLICY_DROP
	}

	props := QueueProps{
		ID:                       queueID,
		Name:                     input.QueueName,
		CreatedAt:                createdAt,
		RetentionPeriodSeconds:   input.RetentionPeriodSeconds,
		VisibilityTimeoutSeconds: input.VisibilityTimeoutSeconds,
		MaxReceiveAttempts:       input.MaxReceiveAttempts,
		EvictionPolicy:           uint32(evictionPolicy),
		DeadLetterQueueID:        input.DeadLetterQueueId,
	}

	s.cache.put(props)

	s.observer.QueueCreated()

	return &output, nil
}

//nolint:nonamedreturns // sErr is set by the deferred rollback to surface rollback errors.
func (s *Storage) ListQueues(ctx context.Context, input *v1.ListQueuesRequest) (_ *v1.ListQueuesResponse, sErr error) {
	scope := queue.ScopeFromContext(ctx)
	// Set default page size if not specified.
	pageSize := input.Limit
	if pageSize <= 0 {
		pageSize = int32(defaultPageSize)
	}

	// The +1 is used to fetch one extra item to determine if there are more results.
	limit := pageSize + 1

	query, args, queryErr := queryListQueues(limit, input.QueuePrefix, input.Cursor, input.OrderBy, input.SortBy, scope)
	if queryErr != nil {
		return nil, queryErr
	}

	queues, listErr := s.listQueues(ctx, query, args, uint32(limit))
	if listErr != nil {
		return nil, fmt.Errorf("list queues: %w", listErr)
	}

	var totalCount int64

	countQuery, countArgs := queryCountQueues(input.QueuePrefix, scope)
	if err := s.db.QueryRowContext(ctx, countQuery, countArgs...).Scan(&totalCount); err != nil {
		return nil, fmt.Errorf("count queues: %w", err)
	}

	var (
		nextCursor string
		hasMore    bool
	)

	// If we fetched more items than requested page size,
	// we know there are more results and we can set the next page token.
	if len(queues) > int(pageSize) {
		// Remove the extra item before returning.
		lastItem := queues[len(queues)-2]
		nextCursor = encodeQueueCursor(queueCursor{
			Version: 1,
			Order:   int32(input.OrderBy),
			Value:   queueCursorValueFor(lastItem, input.OrderBy),
			ID:      lastItem.QueueId,
		})
		queues = queues[:len(queues)-1]
		hasMore = true
	}

	output := v1.ListQueuesResponse{
		Queues:     queues,
		NextCursor: nextCursor,
		HasMore:    hasMore,
		TotalCount: totalCount,
	}

	return &output, nil
}

func (s *Storage) DescribeQueue(ctx context.Context, input *v1.DescribeQueueRequest) (*v1.DescribeQueueResponse, error) {
	scope := queue.ScopeFromContext(ctx)

	var (
		row sqlcgen.QueueProperty
		err error
	)

	switch {
	case input.QueueId != "":
		row, err = s.queries.GetQueuePropertiesByID(ctx, sqlcgen.GetQueuePropertiesByIDParams{
			QueueID: input.QueueId, TenantID: scope.TenantID, LegacyCompat: scope.Compatibility,
		})

	case input.QueueName != "":
		row, err = s.queries.GetQueuePropertiesByName(ctx, sqlcgen.GetQueuePropertiesByNameParams{
			QueueName: input.QueueName, TenantID: scope.TenantID, LegacyCompat: scope.Compatibility,
		})

	default:
		return nil, fmt.Errorf("%w: queue_id or queue_name should be specified", pqerr.ErrInvalidInput)
	}

	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("queue not found: %w", pqerr.ErrNotFound)
	}

	if err != nil {
		return nil, fmt.Errorf("get queue properties: %w", err)
	}

	output := queuePropertyToProto(row)

	s.cache.put(propsFromProto(output))

	return output, nil
}

//nolint:cyclop,gocyclo // Purge keeps dynamic-table, exact count, audit, replay, and rollback paths together.
func (s *Storage) PurgeQueue(ctx context.Context, input *v1.PurgeQueueRequest) (_ *v1.PurgeQueueResponse, sErr error) {
	if err := s.ensureQueueAccessible(ctx, input.GetQueueId()); err != nil {
		return nil, err
	}

	tx, txErr := beginQueueWrite(ctx, s.db)
	if txErr != nil {
		return nil, fmt.Errorf("begin transaction: %w", txErr)
	}

	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			sErr = errors.Join(sErr, fmt.Errorf("rollback transaction: %w", err))
		}
	}()

	var policyTransaction sqliteQueuePolicyTx

	if mutation, ok := sqliteQueueMutation(ctx); ok {
		replayed, found, err := replaySQLiteQueuePolicy[v1.PurgeQueueResponse](
			ctx, tx, mutation, authz.ActionQueuePurge, input.GetQueueId(),
		)
		if err != nil {
			return nil, err
		}

		if found {
			return &replayed, nil
		}

		policyTransaction, err = reserveSQLiteQueuePolicy(ctx, tx, mutation)
		if err != nil {
			return nil, err
		}
	}

	queueID := input.GetQueueId()

	var count uint64
	if err := tx.QueryRowContext(ctx, queryCountMessages(queueID)).Scan(&count); err != nil {
		return nil, fmt.Errorf("purge queue %q count messages: %w", queueID, err)
	}

	purgeQueueRes, purgeQueueErr := tx.ExecContext(ctx, queryPurgeQueue(queueID))
	if purgeQueueErr != nil {
		return nil, fmt.Errorf("purge queue %q table: %w", queueID, purgeQueueErr)
	}

	rows, rowsErr := purgeQueueRes.RowsAffected()
	if rowsErr != nil {
		return nil, fmt.Errorf("purge queue %q info record: %w", queueID, rowsErr)
	}

	if rows != int64(count) {
		return nil, fmt.Errorf("purge queue %q count (%d) != rows affected (%d) by purge", queueID, count, rows)
	}

	output := v1.PurgeQueueResponse{MessagesCount: count}
	if mutation, ok := sqliteQueueMutation(ctx); ok {
		mutation.Audit.Metadata = map[string]string{auditMetadataMessageCount: strconv.FormatUint(count, 10)}
		if err := finishSQLiteQueuePolicy(ctx, policyTransaction, mutation, &output); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit transaction: %w", err)
	}

	return &output, nil
}

//nolint:cyclop // Delete keeps force, replicated-apply, rollback, policy, cache, and telemetry outcomes distinct.
func (s *Storage) DeleteQueue(ctx context.Context, input *v1.DeleteQueueRequest) (_ *queue.DeleteQueueResult, sErr error) {
	queueID := input.GetQueueId()
	scope := queue.ScopeFromContext(ctx)

	tx, txErr := beginQueueWrite(ctx, s.db)
	if txErr != nil {
		return nil, fmt.Errorf("begin transaction: %w", normalizePubSubError(txErr, pubSubDeleteQueue))
	}

	defer func() {
		sErr = joinSQLiteRollback(sErr, tx, pubSubDeleteQueue, "transaction")
	}()

	var policyTransaction sqliteQueuePolicyTx

	mutation, policyMutation := sqliteQueueMutation(ctx)
	if policyMutation {
		replayed, found, err := replaySQLiteQueuePolicy[queue.DeleteQueueResult](
			ctx, tx, mutation, authz.ActionQueueDelete, queueID,
		)
		if err != nil {
			return nil, err
		}

		if found {
			return &replayed, nil
		}

		policyTransaction, err = reserveSQLiteQueuePolicy(ctx, tx, mutation)
		if err != nil {
			return nil, err
		}
	}

	if err := lockQueueForDelete(ctx, tx, queueID, scope); err != nil {
		return nil, err
	}

	var queueName string
	if err := tx.QueryRowContext(ctx, `SELECT queue_name FROM queue_properties
		WHERE queue_id = ? AND tenant_id = ?
		  AND (? = FALSE OR (created_by_kind = 'system' AND created_by_id IN ('migration', 'legacy-v1')));`,
		queueID, scope.TenantID, scope.Compatibility).Scan(&queueName); err != nil {
		return nil, fmt.Errorf("read queue %q name for delete: %w", queueID, normalizePubSubError(err, pubSubDeleteQueue))
	}

	messageCount, err := validateQueueDelete(ctx, tx, input, queueID)
	if err != nil {
		return nil, err
	}

	deleteResult, err := s.deleteQueueRecords(ctx, tx, queueID, scope)
	if err != nil {
		return nil, err
	}

	if policyMutation {
		if err := quota.ApplyActualUsageTx(ctx, policyTransaction, quota.UsageDelta{
			TenantID: mutation.TenantID, QueueCountRemoved: 1,
			SubscriptionCountRemoved: uint64(len(deleteResult.RemovedSubscriptions)),
		}); err != nil {
			return nil, fmt.Errorf("apply deleted queue usage: %w", err)
		}

		mutation.Audit.Metadata = map[string]string{auditMetadataMessageCount: strconv.FormatUint(messageCount, 10)}
		if err := finishSQLiteQueuePolicy(ctx, policyTransaction, mutation, deleteResult); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit transaction: %w", normalizePubSubError(err, pubSubDeleteQueue))
	}

	s.cache.delete(queueID, queueName)
	s.observer.QueueDeleted(queueID)

	return deleteResult, nil
}

func lockQueueForDelete(ctx context.Context, tx *sql.Tx, queueID string, scope queue.AccessScope) error {
	// Claim the parent row with a no-op write before inspecting the dynamic
	// queue table. SQLite has no SELECT FOR UPDATE; this acquires writer
	// ownership without changing replicated state.
	lockResult, err := tx.ExecContext(
		ctx,
		`UPDATE queue_properties SET queue_id = queue_id
		 WHERE queue_id = ? AND tenant_id = ?
		   AND (? = FALSE OR (created_by_kind = 'system' AND created_by_id IN ('migration', 'legacy-v1')));`,
		queueID,
		scope.TenantID,
		scope.Compatibility,
	)
	if err != nil {
		return fmt.Errorf("lock queue %q for delete: %w", queueID, normalizePubSubError(err, pubSubDeleteQueue))
	}

	lockedRows, err := lockResult.RowsAffected()
	if err != nil {
		return fmt.Errorf("lock queue %q for delete rows: %w", queueID, normalizePubSubError(err, pubSubDeleteQueue))
	}

	if lockedRows < 1 {
		return fmt.Errorf("lock queue %q for delete: %w", queueID, pqerr.ErrNotFound)
	}

	return nil
}

func validateQueueDelete(
	ctx context.Context,
	tx *sql.Tx,
	input *v1.DeleteQueueRequest,
	queueID string,
) (uint64, error) {
	var messageCount uint64
	if err := tx.QueryRowContext(ctx, queryCountMessages(queueID)).Scan(&messageCount); err != nil {
		return 0, fmt.Errorf(
			"count queue %q messages before delete: %w",
			queueID,
			normalizePubSubError(err, pubSubDeleteQueue),
		)
	}

	// A committed legacy leader may have proposed Force=false before this
	// invariant existed. Every follower must still apply that log entry; only
	// standalone calls enforce here. New clustered calls are rejected by the
	// leader's proposal preflight before they can enter the log.
	if messageCount > 0 && !input.GetForce() && !queue.Replicated(ctx) {
		return 0, fmt.Errorf("delete non-empty queue %q: %w", queueID, pqerr.ErrFailedPrecondition)
	}

	return messageCount, nil
}

func (s *Storage) deleteQueueRecords(
	ctx context.Context,
	tx *sql.Tx,
	queueID string,
	scope queue.AccessScope,
) (*queue.DeleteQueueResult, error) {
	removedSubscriptions, err := listSubscriptionsByQueue(ctx, tx, queueID)
	if err != nil {
		return nil, fmt.Errorf("capture queue %q subscriptions: %w", queueID, err)
	}

	deleteResult := &queue.DeleteQueueResult{RemovedSubscriptions: removedSubscriptions}

	if _, err := tx.ExecContext(ctx, `DELETE FROM topic_subscriptions WHERE queue_id = ?;`, queueID); err != nil {
		return nil, fmt.Errorf("delete queue %q subscriptions: %w", queueID, normalizePubSubError(err, pubSubDeleteQueue))
	}

	rows, err := s.queries.WithTx(tx).DeleteQueueProperties(ctx, sqlcgen.DeleteQueuePropertiesParams{
		QueueID: queueID, TenantID: scope.TenantID, LegacyCompat: scope.Compatibility,
	})
	if err != nil {
		return nil, fmt.Errorf("delete queue %q info record: %w", queueID, normalizePubSubError(err, pubSubDeleteQueue))
	}

	if rows < 1 {
		return nil, fmt.Errorf("delete queue %q info record: %w", queueID, pqerr.ErrNotFound)
	}

	if _, err := tx.ExecContext(ctx, queryDeleteQueueTable(queueID)); err != nil {
		return nil, fmt.Errorf("drop queue %q table: %w", queueID, normalizePubSubError(err, pubSubDeleteQueue))
	}

	return deleteResult, nil
}

//nolint:cyclop,gocyclo // Validation, dynamic-table insertion, audit, replay, rollback, and metrics share this mutation path.
func (s *Storage) Send(ctx context.Context, input *v1.SendRequest) (_ *v1.SendResponse, sErr error) {
	queueID := input.GetQueueId()
	if err := s.ensureQueueAccessible(ctx, queueID); err != nil {
		return nil, err
	}

	messages := input.GetMessages()

	output := v1.SendResponse{
		MessageIds: make([]string, 0, len(messages)),
	}

	if _, policyMutation := sqliteQueueMutation(ctx); len(messages) == 0 && !policyMutation {
		return &output, nil
	}

	// Pre-generate IDs (response order matches request order) and flatten the
	// batch into one (msg_id, msg_body, created_at, visible_at) argument slice
	// for multi-row INSERT. Under replication the ids and the timestamp come
	// from the leader instead of from this node.
	// Only a replicated write stamps its timestamps; see
	// queryInsertMessagesBatch for why a standalone one does not.
	stamped := queue.Replicated(ctx)
	columns := sendInsertColumnsFor(stamped)

	args, ids := buildSendArgs(ctx, messages, stamped)
	output.MessageIds = ids

	tx, txErr := beginQueueWrite(ctx, s.db)
	if txErr != nil {
		return nil, fmt.Errorf("begin transaction: %w", txErr)
	}

	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			sErr = errors.Join(sErr, fmt.Errorf("rollback transaction: %w", err))
		}
	}()

	var policyTransaction sqliteQueuePolicyTx

	if mutation, ok := sqliteQueueMutation(ctx); ok {
		replayed, found, err := replaySQLiteQueuePolicy[v1.SendResponse](
			ctx, tx, mutation, authz.ActionQueueSend, queueID,
		)
		if err != nil {
			return nil, err
		}

		if found {
			return &replayed, nil
		}

		policyTransaction, err = reserveSQLiteQueuePolicy(ctx, tx, mutation)
		if err != nil {
			return nil, err
		}
	}

	// One multi-row INSERT per chunk instead of one INSERT per message. Chunks
	// stay under SQLite's bind-parameter limit; the surrounding transaction
	// keeps the whole Send all-or-nothing.
	for start := 0; start < len(messages); start += maxSendInsertBatch {
		end := min(start+maxSendInsertBatch, len(messages))

		chunk := args[start*columns : end*columns]

		if _, err := tx.ExecContext(ctx, queryInsertMessagesBatch(queueID, end-start, stamped), chunk...); err != nil {
			return nil, fmt.Errorf("insert messages: %w", err)
		}
	}

	if mutation, ok := sqliteQueueMutation(ctx); ok {
		mutation.Audit.Metadata = map[string]string{auditMetadataMessageCount: strconv.Itoa(len(output.MessageIds))}
		if err := finishSQLiteQueuePolicy(ctx, policyTransaction, mutation, &output); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit transaction: %w", err)
	}

	return &output, nil
}

//nolint:cyclop // Lease, visibility, replay, audit, rollback, and redelivery metrics remain one mutation path.
func (s *Storage) Receive(ctx context.Context, input *v1.ReceiveRequest) (_ *v1.ReceiveResponse, sErr error) {
	queueID := input.GetQueueId()
	if err := s.ensureQueueAccessible(ctx, queueID); err != nil {
		return nil, err
	}

	info, describeErr := s.DescribeQueue(ctx, &v1.DescribeQueueRequest{QueueId: queueID})
	if describeErr != nil {
		return nil, fmt.Errorf("describe queue (id: %q): %w", queueID, describeErr)
	}

	tx, txErr := beginQueueWrite(ctx, s.db)
	if txErr != nil {
		return nil, fmt.Errorf("begin transaction: %w", txErr)
	}

	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			sErr = errors.Join(sErr, fmt.Errorf("rollback transaction: %w", err))
		}
	}()

	var policyTransaction sqliteQueuePolicyTx

	if mutation, ok := sqliteQueueMutation(ctx); ok {
		replayed, found, err := replaySQLiteQueuePolicy[v1.ReceiveResponse](
			ctx, tx, mutation, authz.ActionQueueReceive, queueID,
		)
		if err != nil {
			return nil, err
		}

		if found {
			return &replayed, nil
		}

		policyTransaction, err = reserveSQLiteQueuePolicy(ctx, tx, mutation)
		if err != nil {
			return nil, err
		}
	}

	// Both the visibility predicate and the new deadline are anchored to one
	// instant, taken from the command under replication. Reading the clock
	// twice — or letting SQLite read its own — would have two replicas claim
	// different messages for the same Receive.
	now := queue.WriteTime(ctx)

	messages, redelivered, selectErr := selectVisibleMessages(ctx, tx, queueID, now, info.MaxReceiveAttempts, input.BatchSize)
	if selectErr != nil {
		return nil, selectErr
	}

	//nolint:gosec // VisibilityTimeoutSeconds is bounded by validation; conversion to int64 is safe.
	visibleAt := now.Add(time.Duration(info.VisibilityTimeoutSeconds) * time.Second)

	if err := bumpVisibility(ctx, tx, queueID, messages, visibleAt); err != nil {
		return nil, err
	}

	output := v1.ReceiveResponse{Messages: messages}
	if mutation, ok := sqliteQueueMutation(ctx); ok {
		mutation.Audit.Metadata = map[string]string{"batch_size": strconv.Itoa(len(messages))}
		if err := finishSQLiteQueuePolicy(ctx, policyTransaction, mutation, &output); err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit transaction: %w", err)
	}

	// A message whose retry count was already above zero is being handed out
	// again after a visibility timeout expired, which is the one signal that
	// separates "consumers are busy" from "consumers are failing".
	s.observer.Redelivered(queueID, redelivered)

	return &output, nil
}

// sendInsertColumnsFor reports how many parameters each message binds.
func sendInsertColumnsFor(stamped bool) int {
	if stamped {
		return sendInsertColumns
	}

	return sendInsertColumnsUnstamped
}

// buildSendArgs flattens a batch into the argument slice the multi-row INSERT
// takes, and returns the ids assigned to the messages in request order.
//
// The ids are minted monotonically: every message in the batch shares a
// created_at, so the identifier is what orders them, and a consumer should see
// them in the order the client sent them.
//
//nolint:nonamedreturns // two same-shaped-looking results; the names are the documentation.
func buildSendArgs(
	ctx context.Context,
	messages []*v1.SendMessage,
	stamped bool,
) (args []any, ids []string) {
	var (
		enqueuedAt = writeTime(ctx)
		nextID     = queue.NewBatchIDs(queue.WriteTime(ctx))
	)

	args = make([]any, 0, len(messages)*sendInsertColumnsFor(stamped))
	ids = make([]string, 0, len(messages))

	for _, m := range messages {
		msgID := queue.NextID(ctx, nextID)

		args = append(args, msgID, m.Body)
		if stamped {
			args = append(args, enqueuedAt, enqueuedAt)
		}

		ids = append(ids, msgID)
	}

	return args, ids
}

// selectVisibleMessages reads up to limit visible, under-attempt-limit messages
// ordered by created_at. It fully drains and closes the read cursor before
// returning so the caller can issue the batched visibility UPDATE — SQLite
// cannot write through an open read cursor on the same connection. A batch size
// of 0 defaults to 1.
func selectVisibleMessages(
	ctx context.Context,
	tx *sql.Tx,
	queueID string,
	now time.Time,
	maxReceiveAttempts, batchSize uint32,
) (_ []*v1.ReceiveMessage, _ uint64, err error) {
	limit := batchSize
	if limit == 0 {
		limit = 1
	}

	rows, queryErr := tx.QueryContext(ctx, querySelectMessages(queueID), sqliteTime(now), maxReceiveAttempts, limit)
	if queryErr != nil {
		return nil, 0, fmt.Errorf("select query: %w", queryErr)
	}

	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close rows: %w", closeErr)
		}
	}()

	messages := make([]*v1.ReceiveMessage, 0, limit)

	var redelivered uint64

	for rows.Next() {
		var (
			m       v1.ReceiveMessage
			retries int64
		)

		if scanErr := rows.Scan(&m.Id, &m.Body, &retries); scanErr != nil {
			return nil, 0, fmt.Errorf("scan message record: %w", scanErr)
		}

		if retries > 0 {
			redelivered++
		}

		messages = append(messages, &m)
	}

	if rowsErr := rows.Err(); rowsErr != nil {
		return nil, 0, fmt.Errorf("iterate message rows: %w", rowsErr)
	}

	return messages, redelivered, nil
}

// bumpVisibility hides a freshly-received batch until visibleAt and increments
// each message's retry count in a single UPDATE. A nil/empty batch is a no-op.
func bumpVisibility(ctx context.Context, tx *sql.Tx, queueID string, messages []*v1.ReceiveMessage, visibleAt time.Time) error {
	if len(messages) == 0 {
		return nil
	}

	args := make([]any, 0, len(messages)+1)
	args = append(args, sqliteTime(visibleAt))

	for _, m := range messages {
		args = append(args, m.Id)
	}

	if _, err := tx.ExecContext(ctx, queryUpdateMessagesVisibility(queueID, len(messages)), args...); err != nil {
		return fmt.Errorf("update messages visibility: %w", err)
	}

	return nil
}

func (s *Storage) Delete(ctx context.Context, input *v1.DeleteRequest) (*v1.DeleteResponse, error) {
	queueID := input.GetQueueId()
	if err := s.ensureQueueAccessible(ctx, queueID); err != nil {
		return nil, err
	}

	ids := input.GetMessageIds()

	output := v1.DeleteResponse{
		Successful: make([]string, 0, len(ids)),
		Failed:     make([]*v1.DeleteFailure, 0),
	}

	if mutation, ok := sqliteQueueMutation(ctx); ok {
		return s.deleteWithPolicy(ctx, input, mutation)
	}

	if len(ids) == 0 {
		return &output, nil
	}

	args := make([]any, 0, len(ids))
	for _, id := range ids {
		args = append(args, id)
	}

	// One DELETE … IN (…) RETURNING removes the whole batch in a single
	// statement; the returned ids are the messages that actually existed.
	rows, queryErr := s.db.QueryContext(ctx, queryDeleteMessages(queueID, len(ids)), args...)
	if queryErr != nil {
		return nil, fmt.Errorf("delete messages: %w", queryErr)
	}

	deleted, collectErr := collectReturnedIDs(rows)
	if collectErr != nil {
		return nil, collectErr
	}

	// Ids that came back were removed (successful); ids that didn't were not in
	// the queue (failed).
	for _, id := range ids {
		if _, ok := deleted[id]; !ok {
			output.Failed = append(output.Failed, &v1.DeleteFailure{MessageId: id})

			continue
		}

		recordTimeInQueue(s.observer, queueID, id)

		output.Successful = append(output.Successful, id)
	}

	return &output, nil
}

// Peek browses up to input.Limit messages starting at input.Offset, oldest
// first, without consuming them or touching their visibility/retry state. It is
// a pure read for the admin UI; the queue's created_at index backs the scan.
func (s *Storage) Peek(ctx context.Context, input *queue.PeekRequest) (_ *queue.PeekResponse, err error) {
	queueID := input.QueueID
	if err := s.ensureQueueAccessible(ctx, queueID); err != nil {
		return nil, err
	}

	if _, describeErr := s.DescribeQueue(ctx, &v1.DescribeQueueRequest{QueueId: queueID}); describeErr != nil {
		return nil, fmt.Errorf("describe queue (id: %q): %w", queueID, describeErr)
	}

	limit := input.Limit
	if limit == 0 {
		limit = peekDefaultLimit
	}

	rows, queryErr := s.db.QueryContext(ctx, queryPeekMessages(queueID), limit, input.Offset)
	if queryErr != nil {
		return nil, fmt.Errorf("peek query: %w", queryErr)
	}

	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close rows: %w", closeErr)
		}
	}()

	messages, scanErr := scanPeekMessages(rows, limit)
	if scanErr != nil {
		return nil, scanErr
	}

	total, countErr := s.countMessages(ctx, queueID)
	if countErr != nil {
		return nil, countErr
	}

	return &queue.PeekResponse{
		Messages: messages,
		Total:    total,
	}, nil
}

// scanPeekMessages drains a peek result set into PeekMessage values.
func scanPeekMessages(rows *sql.Rows, capacity uint32) ([]*queue.PeekMessage, error) {
	messages := make([]*queue.PeekMessage, 0, capacity)

	for rows.Next() {
		var (
			m        queue.PeekMessage
			retries  int64
			inFlight int64
		)

		if scanErr := rows.Scan(&m.ID, &m.Body, &m.CreatedAt, &m.VisibleAt, &retries, &inFlight); scanErr != nil {
			return nil, fmt.Errorf("scan message record: %w", scanErr)
		}

		m.Retries = uint32(retries) //nolint:gosec // retries is a non-negative counter.
		m.InFlight = inFlight != 0

		messages = append(messages, &m)
	}

	if rowsErr := rows.Err(); rowsErr != nil {
		return nil, fmt.Errorf("iterate message rows: %w", rowsErr)
	}

	return messages, nil
}

// countMessages returns the total number of messages in a queue.
func (s *Storage) countMessages(ctx context.Context, queueID string) (uint64, error) {
	var total int64
	if err := s.db.QueryRowContext(ctx, queryCountMessages(queueID)).Scan(&total); err != nil {
		return 0, fmt.Errorf("count messages: %w", err)
	}

	if total < 0 {
		return 0, nil
	}

	return uint64(total), nil
}

func (s *Storage) ensureQueueAccessible(ctx context.Context, queueID string) error {
	if queueID == "" {
		return fmt.Errorf("queue not found: %w", pqerr.ErrNotFound)
	}

	scope := queue.ScopeFromContext(ctx)

	_, err := s.queries.GetQueuePropertiesByID(ctx, sqlcgen.GetQueuePropertiesByIDParams{
		QueueID: queueID, TenantID: scope.TenantID, LegacyCompat: scope.Compatibility,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("queue not found: %w", pqerr.ErrNotFound)
	}

	if err != nil {
		return fmt.Errorf("resolve queue tenant scope: %w", err)
	}

	return nil
}

// collectReturnedIDs drains a RETURNING result set into a set of ids, closing
// the cursor when done.
func collectReturnedIDs(rows *sql.Rows) (_ map[string]struct{}, err error) {
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close rows: %w", closeErr)
		}
	}()

	ids := make(map[string]struct{})

	for rows.Next() {
		var id string

		if scanErr := rows.Scan(&id); scanErr != nil {
			return nil, fmt.Errorf("scan deleted id: %w", scanErr)
		}

		ids[id] = struct{}{}
	}

	if rowsErr := rows.Err(); rowsErr != nil {
		return nil, fmt.Errorf("iterate deleted ids: %w", rowsErr)
	}

	return ids, nil
}

// recordTimeInQueue observes how long a message lived in the queue, using the
// timestamp embedded in its ULID id as the enqueue instant. A message id that
// fails to parse is skipped rather than fatal: the metric is best-effort and
// must never take the server down on delete.
func recordTimeInQueue(observer *telemetry.Observer, queueID, msgID string) {
	if u, err := ulid.Parse(msgID); err == nil {
		observer.TimeInQueue(queueID, time.Since(ulid.Time(u.Time())))
	}
}

// Health implements hc.HealthChecker interface.
func (s *Storage) Health(ctx context.Context) error {
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("health check: %w", err)
	}

	return nil
}

func (s *Storage) Close() error {
	s.stop()
	s.background.Wait()

	return nil
}

//nolint:cyclop // sErr is set by deferred rollback; covers the full SQL fetch path.
func (s *Storage) listQueues(ctx context.Context, query string, args []any, pageSize uint32) (_ []*v1.DescribeQueueResponse, sErr error) {
	tx, txErr := beginQueueWrite(ctx, s.db)
	if txErr != nil {
		return nil, fmt.Errorf("begin transaction: %w", txErr)
	}

	defer func() {
		if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			sErr = errors.Join(sErr, fmt.Errorf("rollback transaction: %w", err))
		}
	}()

	rows, txQueryErr := tx.QueryContext(ctx, query, args...)
	if txQueryErr != nil {
		return nil, fmt.Errorf("execute query (query: %q): %w", query, txQueryErr)
	}

	defer func() {
		if err := rows.Close(); err != nil {
			sErr = errors.Join(sErr, fmt.Errorf("close rows: %w", err))
		}
	}()

	queues := make([]*v1.DescribeQueueResponse, 0, pageSize)

	for rows.Next() {
		var (
			info      v1.DescribeQueueResponse
			createdAt time.Time
			gcAt      time.Time

			// A queue with no dead-letter queue stores NULL here, which is the
			// common case, so this cannot be scanned straight into a string.
			deadLetterQueueID sql.NullString
		)

		if err := rows.Scan(
			&info.QueueId,
			&info.QueueName,
			&createdAt,
			&gcAt,
			&info.RetentionPeriodSeconds,
			&info.VisibilityTimeoutSeconds,
			&info.MaxReceiveAttempts,
			&info.EvictionPolicy,
			&deadLetterQueueID,
		); err != nil {
			return nil, fmt.Errorf("row scan: %w", err)
		}

		info.DeadLetterQueueId = deadLetterQueueID.String
		info.CreatedAt = timestamppb.New(createdAt)

		// Default eviction policy is DROP.
		// It should never happen, but we have to handle it anyway.
		if info.EvictionPolicy == v1.EvictionPolicy_EVICTION_POLICY_UNSPECIFIED {
			info.EvictionPolicy = v1.EvictionPolicy_EVICTION_POLICY_DROP
		}

		queues = append(queues, &info)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate queue rows: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit transaction: %w", err)
	}

	return queues, nil
}

func queueCursorValueFor(queueInfo *v1.DescribeQueueResponse, orderBy v1.ListQueuesRequest_OrderBy) string {
	switch orderBy {
	case v1.ListQueuesRequest_ORDER_BY_ID:
		return queueInfo.QueueId
	case v1.ListQueuesRequest_ORDER_BY_NAME:
		return queueInfo.QueueName
	case v1.ListQueuesRequest_ORDER_BY_CREATED_AT:
		return queueInfo.CreatedAt.AsTime().UTC().Format(time.RFC3339Nano)
	default:
		return queueInfo.QueueId
	}
}

// repairQueueTables brings queue tables created by older versions up to the
// shape queryCreateQueueTable produces today.
//
// Those versions declared a trigger that maintains updated_at without
// declaring the column, which left every one of their tables unable to serve a
// Receive. Repairing on open is what makes the fix reach queues that already
// exist; on a database with nothing to repair it costs one query.
func (s *Storage) repairQueueTables(ctx context.Context) error {
	queueIDs, listErr := s.queuesMissingUpdatedAt(ctx)
	if listErr != nil {
		return listErr
	}

	for _, queueID := range queueIDs {
		if _, err := s.db.ExecContext(ctx, queryAddUpdatedAtColumn(queueID)); err != nil {
			return fmt.Errorf("add updated_at column to queue (id: %q): %w", queueID, err)
		}

		s.logger.Info("Repaired queue table missing the updated_at column",
			slog.String("queue_id", queueID),
		)
	}

	return nil
}

// queuesMissingUpdatedAt returns the ids of queue tables that predate the
// updated_at column. sErr is set by the deferred close to surface close errors.
func (s *Storage) queuesMissingUpdatedAt(ctx context.Context) (_ []string, sErr error) {
	rows, queryErr := s.db.QueryContext(ctx, querySelectQueuesMissingUpdatedAt)
	if queryErr != nil {
		return nil, fmt.Errorf("list queue tables missing updated_at: %w", queryErr)
	}

	defer func() {
		if err := rows.Close(); err != nil {
			sErr = errors.Join(sErr, fmt.Errorf("close rows: %w", err))
		}
	}()

	queueIDs := make([]string, 0)

	for rows.Next() {
		var queueID string

		if err := rows.Scan(&queueID); err != nil {
			return nil, fmt.Errorf("scan queue id: %w", err)
		}

		queueIDs = append(queueIDs, queueID)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate queue ids: %w", err)
	}

	return queueIDs, nil
}

func (s *Storage) fillCache(ctx context.Context, cursor string) error {
	s.logger.Debug("Listing queue to fill the cache")

	queues, listErr := s.ListQueues(ctx, &v1.ListQueuesRequest{
		Cursor: cursor,
	})
	if listErr != nil {
		return fmt.Errorf("filling cache: %w", listErr)
	}

	for _, q := range queues.GetQueues() {
		props := QueueProps{
			ID:                       q.QueueId,
			Name:                     q.QueueName,
			CreatedAt:                q.CreatedAt.AsTime().UTC(),
			RetentionPeriodSeconds:   q.RetentionPeriodSeconds,
			VisibilityTimeoutSeconds: q.VisibilityTimeoutSeconds,
			MaxReceiveAttempts:       q.MaxReceiveAttempts,
			EvictionPolicy:           uint32(q.EvictionPolicy), //nolint:gosec // EvictionPolicy enum is non-negative.
			DeadLetterQueueID:        q.DeadLetterQueueId,
		}

		s.cache.put(props)
	}

	if queues.HasMore {
		return s.fillCache(ctx, queues.NextCursor)
	}

	return nil
}

func (s *Storage) countQueues(ctx context.Context) (uint64, error) {
	count, err := s.queries.CountQueueProperties(ctx)
	if err != nil {
		return 0, fmt.Errorf("count queue properties: %w", err)
	}

	if count < 0 {
		return 0, nil
	}

	return uint64(count), nil
}

// toNullString converts a Go string to sql.NullString. Empty strings
// become NULL, which matches the existing on-disk convention for
// "no dead-letter queue configured".
func toNullString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}

	return sql.NullString{String: s, Valid: true}
}

// queuePropertyToProto converts a sqlc-generated QueueProperty row into
// the protobuf DescribeQueueResponse used throughout the service layer.
func queuePropertyToProto(row sqlcgen.QueueProperty) *v1.DescribeQueueResponse {
	resp := v1.DescribeQueueResponse{
		QueueId:                  row.QueueID,
		QueueName:                row.QueueName,
		CreatedAt:                timestamppb.New(row.CreatedAt),
		RetentionPeriodSeconds:   uint64(row.RetentionPeriodSeconds),   //nolint:gosec // retention seconds is non-negative.
		VisibilityTimeoutSeconds: uint64(row.VisibilityTimeoutSeconds), //nolint:gosec // visibility timeout is non-negative.
		MaxReceiveAttempts:       uint32(row.MaxReceiveAttempts),       //nolint:gosec // max receive attempts is non-negative.
		EvictionPolicy:           v1.EvictionPolicy(row.DropPolicy),    //nolint:gosec // drop policy is bounded by the EvictionPolicy enum.
		DeadLetterQueueId:        row.DeadLetterQueueID.String,
	}

	return &resp
}

// beginQueueWrite reserves SQLite's writer before reading the idempotency
// record or quota. Concurrent deferred transactions cannot upgrade stale
// WAL snapshots. The empty UPDATE takes the write lock without changing rows.
func beginQueueWrite(ctx context.Context, db pqlite.DB) (*sql.Tx, error) {
	tx, err := pqlite.BeginTx(ctx, db)
	if err != nil {
		return nil, fmt.Errorf("begin queue write: %w", err)
	}

	if _, err = tx.ExecContext(ctx, "UPDATE queue_properties SET queue_id=queue_id WHERE 0"); err != nil {
		return nil, fmt.Errorf("reserve queue write: %w", errors.Join(err, tx.Rollback()))
	}

	return tx, nil
}
