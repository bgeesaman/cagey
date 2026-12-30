//go:build darwin

package sqlite

/*
#cgo LDFLAGS: -lsqlite3
#include <sqlite3.h>
#include <stdlib.h>

static int cagey_bind_text(sqlite3_stmt *stmt, int idx, const char *val, int len) {
	return sqlite3_bind_text(stmt, idx, val, len, SQLITE_TRANSIENT);
}

static int cagey_bind_blob(sqlite3_stmt *stmt, int idx, const void *val, int len) {
	return sqlite3_bind_blob(stmt, idx, val, len, SQLITE_TRANSIENT);
}
*/
import "C"

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"unsafe"
)

func init() {
	sql.Register("sqlite3", &Driver{})
}

type Driver struct{}

func (d *Driver) Open(dsn string) (driver.Conn, error) {
	flags := C.int(C.SQLITE_OPEN_READWRITE | C.SQLITE_OPEN_CREATE | C.SQLITE_OPEN_URI | C.SQLITE_OPEN_FULLMUTEX)
	busyMs := C.int(5000)

	if strings.HasPrefix(dsn, "file:") {
		if qIdx := strings.IndexByte(dsn, '?'); qIdx >= 0 {
			if vals, err := url.ParseQuery(dsn[qIdx+1:]); err == nil {
				if vals.Get("mode") == "ro" {
					flags = C.int(C.SQLITE_OPEN_READONLY | C.SQLITE_OPEN_URI | C.SQLITE_OPEN_FULLMUTEX)
				}
			}
		}
	}

	cDSN := C.CString(dsn)
	defer C.free(unsafe.Pointer(cDSN))

	var db *C.sqlite3
	rc := C.sqlite3_open_v2(cDSN, &db, flags, nil)
	if rc != C.SQLITE_OK {
		errMsg := "sqlite3_open_v2 failed"
		if db != nil {
			errMsg = C.GoString(C.sqlite3_errmsg(db))
			C.sqlite3_close_v2(db)
		}
		return nil, fmt.Errorf("sqlite open %q: %s (code %d)", dsn, errMsg, int(rc))
	}
	C.sqlite3_busy_timeout(db, busyMs)
	return &sqliteConn{db: db}, nil
}

type sqliteConn struct {
	mu     sync.Mutex
	db     *C.sqlite3
	closed bool
}

func (c *sqliteConn) errLocked(rc C.int) error {
	if c.db == nil {
		return driver.ErrBadConn
	}
	return fmt.Errorf("sqlite error (%d): %s", int(rc), C.GoString(C.sqlite3_errmsg(c.db)))
}

func (c *sqliteConn) Prepare(query string) (driver.Stmt, error) {
	return c.PrepareContext(context.Background(), query)
}

func (c *sqliteConn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.db == nil {
		return nil, driver.ErrBadConn
	}
	cQuery := C.CString(query)
	defer C.free(unsafe.Pointer(cQuery))

	var stmt *C.sqlite3_stmt
	rc := C.sqlite3_prepare_v2(c.db, cQuery, -1, &stmt, nil)
	if rc != C.SQLITE_OK {
		return nil, c.errLocked(rc)
	}
	return &sqliteStmt{conn: c, stmt: stmt}, nil
}

func (c *sqliteConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if len(args) == 0 {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closed || c.db == nil {
			return nil, driver.ErrBadConn
		}
		cQuery := C.CString(query)
		defer C.free(unsafe.Pointer(cQuery))
		var errMsg *C.char
		rc := C.sqlite3_exec(c.db, cQuery, nil, nil, &errMsg)
		if rc != C.SQLITE_OK {
			msg := "sqlite3_exec error"
			if errMsg != nil {
				msg = C.GoString(errMsg)
				C.sqlite3_free(unsafe.Pointer(errMsg))
			}
			return nil, fmt.Errorf("sqlite exec: %s (code %d)", msg, int(rc))
		}
		return sqliteResult{
			lastID:   int64(C.sqlite3_last_insert_rowid(c.db)),
			affected: int64(C.sqlite3_changes(c.db)),
		}, nil
	}

	st, err := c.PrepareContext(context.Background(), query)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	return st.(*sqliteStmt).ExecContext(context.Background(), args)
}

func (c *sqliteConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	st, err := c.PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	ss := st.(*sqliteStmt)
	ss.ownsStmtOnRowsClose = true
	rows, err := ss.QueryContext(ctx, args)
	if err != nil {
		_ = ss.Close()
		return nil, err
	}
	return rows, nil
}

func (c *sqliteConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.db == nil {
		return nil
	}
	c.closed = true
	C.sqlite3_close_v2(c.db)
	c.db = nil
	return nil
}

func (c *sqliteConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *sqliteConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	cmd := "BEGIN IMMEDIATE"
	if opts.ReadOnly {
		cmd = "BEGIN DEFERRED"
	}
	if _, err := c.ExecContext(ctx, cmd, nil); err != nil {
		return nil, err
	}
	return &sqliteTx{conn: c}, nil
}

type sqliteTx struct {
	conn *sqliteConn
}

func (tx *sqliteTx) Commit() error {
	_, err := tx.conn.ExecContext(context.Background(), "COMMIT", nil)
	return err
}

func (tx *sqliteTx) Rollback() error {
	_, err := tx.conn.ExecContext(context.Background(), "ROLLBACK", nil)
	return err
}

type sqliteStmt struct {
	conn                *sqliteConn
	stmt                *C.sqlite3_stmt
	closed              bool
	ownsStmtOnRowsClose bool
}

func (s *sqliteStmt) Close() error {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if s.closed || s.stmt == nil {
		return nil
	}
	s.closed = true
	C.sqlite3_finalize(s.stmt)
	s.stmt = nil
	return nil
}

func (s *sqliteStmt) NumInput() int {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if s.stmt == nil {
		return -1
	}
	return int(C.sqlite3_bind_parameter_count(s.stmt))
}

func (s *sqliteStmt) bindLocked(args []driver.NamedValue) error {
	C.sqlite3_reset(s.stmt)
	C.sqlite3_clear_bindings(s.stmt)

	for _, nv := range args {
		idx := C.int(nv.Ordinal)
		if nv.Value == nil {
			if rc := C.sqlite3_bind_null(s.stmt, idx); rc != C.SQLITE_OK {
				return s.conn.errLocked(rc)
			}
			continue
		}
		var rc C.int
		switch v := nv.Value.(type) {
		case int64:
			rc = C.sqlite3_bind_int64(s.stmt, idx, C.sqlite3_int64(v))
		case float64:
			rc = C.sqlite3_bind_double(s.stmt, idx, C.double(v))
		case bool:
			var iv C.sqlite3_int64
			if v {
				iv = 1
			}
			rc = C.sqlite3_bind_int64(s.stmt, idx, iv)
		case string:
			if len(v) == 0 {
				empty := C.CString("")
				rc = C.cagey_bind_text(s.stmt, idx, empty, 0)
				C.free(unsafe.Pointer(empty))
			} else {
				cs := C.CString(v)
				rc = C.cagey_bind_text(s.stmt, idx, cs, C.int(len(v)))
				C.free(unsafe.Pointer(cs))
			}
		case []byte:
			if len(v) == 0 {
				rc = C.sqlite3_bind_zeroblob(s.stmt, idx, 0)
			} else {
				cb := C.CBytes(v)
				rc = C.cagey_bind_blob(s.stmt, idx, cb, C.int(len(v)))
				C.free(cb)
			}
		default:
			return fmt.Errorf("sqlite unsupported bind type %T", nv.Value)
		}
		if rc != C.SQLITE_OK {
			return s.conn.errLocked(rc)
		}
	}
	return nil
}

func (s *sqliteStmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), valuesToNamed(args))
}

func (s *sqliteStmt) ExecContext(_ context.Context, args []driver.NamedValue) (driver.Result, error) {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if s.closed || s.stmt == nil || s.conn.db == nil {
		return nil, driver.ErrBadConn
	}
	if err := s.bindLocked(args); err != nil {
		return nil, err
	}
	for {
		rc := C.sqlite3_step(s.stmt)
		if rc == C.SQLITE_ROW {
			continue
		}
		if rc == C.SQLITE_DONE {
			break
		}
		C.sqlite3_reset(s.stmt)
		return nil, s.conn.errLocked(rc)
	}
	lastID := int64(C.sqlite3_last_insert_rowid(s.conn.db))
	changes := int64(C.sqlite3_changes(s.conn.db))
	C.sqlite3_reset(s.stmt)
	return sqliteResult{lastID: lastID, affected: changes}, nil
}

func (s *sqliteStmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), valuesToNamed(args))
}

func (s *sqliteStmt) QueryContext(_ context.Context, args []driver.NamedValue) (driver.Rows, error) {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if s.closed || s.stmt == nil || s.conn.db == nil {
		return nil, driver.ErrBadConn
	}
	if err := s.bindLocked(args); err != nil {
		return nil, err
	}
	colCnt := int(C.sqlite3_column_count(s.stmt))
	cols := make([]string, colCnt)
	for i := 0; i < colCnt; i++ {
		cols[i] = C.GoString(C.sqlite3_column_name(s.stmt, C.int(i)))
	}
	return &sqliteRows{
		stmt: s,
		cols: cols,
	}, nil
}

type sqliteRows struct {
	stmt *sqliteStmt
	cols []string
	done bool
}

func (r *sqliteRows) Columns() []string { return r.cols }

func (r *sqliteRows) Close() error {
	r.done = true
	if r.stmt.ownsStmtOnRowsClose {
		return r.stmt.Close()
	}
	r.stmt.conn.mu.Lock()
	if !r.stmt.closed && r.stmt.stmt != nil {
		C.sqlite3_reset(r.stmt.stmt)
	}
	r.stmt.conn.mu.Unlock()
	return nil
}

func (r *sqliteRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.stmt.conn.mu.Lock()
	defer r.stmt.conn.mu.Unlock()
	if r.stmt.closed || r.stmt.stmt == nil {
		return io.EOF
	}

	rc := C.sqlite3_step(r.stmt.stmt)
	if rc == C.SQLITE_DONE {
		r.done = true
		return io.EOF
	}
	if rc != C.SQLITE_ROW {
		r.done = true
		return r.stmt.conn.errLocked(rc)
	}

	for i := range dest {
		cIdx := C.int(i)
		switch C.sqlite3_column_type(r.stmt.stmt, cIdx) {
		case C.SQLITE_INTEGER:
			dest[i] = int64(C.sqlite3_column_int64(r.stmt.stmt, cIdx))
		case C.SQLITE_FLOAT:
			dest[i] = float64(C.sqlite3_column_double(r.stmt.stmt, cIdx))
		case C.SQLITE_TEXT:
			ptr := C.sqlite3_column_text(r.stmt.stmt, cIdx)
			n := C.sqlite3_column_bytes(r.stmt.stmt, cIdx)
			if ptr == nil || n == 0 {
				dest[i] = ""
			} else {
				dest[i] = C.GoStringN((*C.char)(unsafe.Pointer(ptr)), n)
			}
		case C.SQLITE_BLOB:
			ptr := C.sqlite3_column_blob(r.stmt.stmt, cIdx)
			n := C.sqlite3_column_bytes(r.stmt.stmt, cIdx)
			if ptr == nil || n == 0 {
				dest[i] = []byte{}
			} else {
				dest[i] = C.GoBytes(ptr, n)
			}
		default:
			dest[i] = nil
		}
	}
	return nil
}

type sqliteResult struct {
	lastID   int64
	affected int64
}

func (r sqliteResult) LastInsertId() (int64, error) { return r.lastID, nil }
func (r sqliteResult) RowsAffected() (int64, error) { return r.affected, nil }

func valuesToNamed(vals []driver.Value) []driver.NamedValue {
	nv := make([]driver.NamedValue, len(vals))
	for i, v := range vals {
		nv[i] = driver.NamedValue{
			Ordinal: i + 1,
			Value:   v,
		}
	}
	return nv
}

var _ driver.Conn = (*sqliteConn)(nil)
var _ driver.ExecerContext = (*sqliteConn)(nil)
var _ driver.QueryerContext = (*sqliteConn)(nil)
var _ driver.ConnPrepareContext = (*sqliteConn)(nil)
var _ driver.ConnBeginTx = (*sqliteConn)(nil)
var _ = errors.New
