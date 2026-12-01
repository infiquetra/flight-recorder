use crate::FlightSqlError;
use rusqlite::{
    Batch, Connection, ErrorCode, Row,
    fallible_iterator::FallibleIterator,
    hooks::{AuthAction, AuthContext, Authorization},
    limits::Limit,
    types::ValueRef,
};
use serde::Serialize;
use serde_json::Value;
use std::time::{Duration, Instant};

pub const DEFAULT_ROW_LIMIT: usize = 500;
pub const MAX_ROW_LIMIT: usize = 2_000;
pub const DEFAULT_MAX_BYTES: usize = 64 * 1024;
pub const MAX_BYTES: usize = 256 * 1024;
const MAX_SQL_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct QueryOptions {
    pub limit: usize,
    pub max_bytes: usize,
    pub timeout: Duration,
}

impl Default for QueryOptions {
    fn default() -> Self {
        Self {
            limit: DEFAULT_ROW_LIMIT,
            max_bytes: DEFAULT_MAX_BYTES,
            timeout: Duration::from_secs(2),
        }
    }
}

/// An ordered result. Column names can repeat, so each row is an array.
#[derive(Debug, Serialize)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub truncated: bool,
}

pub(super) fn restrict(connection: &mut Connection) -> Result<(), rusqlite::Error> {
    connection.execute_batch("PRAGMA query_only = ON; PRAGMA temp_store = MEMORY;")?;
    connection.set_limit(Limit::SQLITE_LIMIT_LENGTH, 4 * 1024 * 1024)?;
    connection.authorizer(Some(authorize))?;
    Ok(())
}

fn authorize(context: AuthContext<'_>) -> Authorization {
    match context.action {
        AuthAction::Select | AuthAction::Recursive => Authorization::Allow,
        AuthAction::Read { table_name, .. }
            if !table_name
                .get(..7)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("pragma_")) =>
        {
            Authorization::Allow
        }
        AuthAction::Function { function_name }
            if !function_name.eq_ignore_ascii_case("load_extension") =>
        {
            Authorization::Allow
        }
        _ => Authorization::Deny,
    }
}

pub(super) fn run(
    connection: &mut Connection,
    sql: &str,
    options: QueryOptions,
) -> Result<QueryResult, FlightSqlError> {
    if !(1..=MAX_ROW_LIMIT).contains(&options.limit)
        || !(1..=MAX_BYTES).contains(&options.max_bytes)
    {
        return Err(FlightSqlError::InvalidQuery(
            "query row or byte limit is out of range",
        ));
    }
    if sql.is_empty() || sql.len() > MAX_SQL_BYTES || sql.contains('\0') {
        return Err(FlightSqlError::InvalidQuery(
            "SQL must be nonempty, at most 65536 bytes, and contain no null byte",
        ));
    }
    let start = Instant::now();
    connection.progress_handler(1_000, Some(move || start.elapsed() >= options.timeout))?;
    let result = collect(connection, sql, options);
    connection.progress_handler(0, None::<fn() -> bool>)?;
    if result.is_ok() && start.elapsed() >= options.timeout {
        return Err(FlightSqlError::Timeout);
    }
    result
}

fn collect(
    connection: &Connection,
    sql: &str,
    options: QueryOptions,
) -> Result<QueryResult, FlightSqlError> {
    let mut batch = Batch::new(connection, sql);
    let mut stmt = batch
        .next()
        .map_err(prepare_error)?
        .ok_or(FlightSqlError::InvalidQuery(
            "expected one read-only SQL statement",
        ))?;
    if batch.next().map_err(prepare_error)?.is_some()
        || !stmt.readonly()
        || stmt.column_count() == 0
    {
        return Err(FlightSqlError::InvalidQuery(
            "expected one read-only SQL statement returning rows",
        ));
    }
    let width = stmt.column_count();
    let mut result = QueryResult {
        columns: stmt.column_names().map(str::to_owned).collect(),
        rows: Vec::new(),
        truncated: false,
    };
    // Account for the serialized envelope and commas exactly. Reserving for "false" also
    // covers the shorter "true" once any rows are omitted.
    let mut used = serde_json::to_vec(&result)?.len();
    if used > options.max_bytes {
        return Err(FlightSqlError::InvalidQuery(
            "byte limit cannot hold the query result columns",
        ));
    }
    let mut rows = stmt.query([]).map_err(prepare_error)?;
    while let Some(row) = rows.next().map_err(execution_error)? {
        if result.rows.len() == options.limit {
            result.truncated = true;
            break;
        }
        let available = options.max_bytes - used;
        let Some(values) = read_row(row, width, available)? else {
            result.truncated = true;
            break;
        };
        let cost = serde_json::to_vec(&values)?.len() + usize::from(!result.rows.is_empty());
        if cost > available {
            result.truncated = true;
            break;
        }
        used += cost;
        result.rows.push(values);
    }
    Ok(result)
}

fn read_row(
    row: &Row<'_>,
    width: usize,
    available: usize,
) -> Result<Option<Vec<Value>>, FlightSqlError> {
    let mut values = Vec::with_capacity(width);
    let mut remaining = available;
    for i in 0..width {
        let value = row.get_ref(i)?;
        let bytes = match value {
            ValueRef::Text(bytes) => bytes.len(),
            ValueRef::Blob(bytes) => bytes.len() * 2,
            _ => 0,
        };
        if bytes > remaining {
            return Ok(None);
        }
        remaining -= bytes;
        values.push(match value {
            ValueRef::Null => Value::Null,
            ValueRef::Integer(n) => n.into(),
            ValueRef::Real(n) => n.into(),
            ValueRef::Text(bytes) => String::from_utf8_lossy(bytes).into_owned().into(),
            ValueRef::Blob(bytes) => hex::encode(bytes).into(),
        });
    }
    Ok(Some(values))
}

fn prepare_error(error: rusqlite::Error) -> FlightSqlError {
    if error.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) {
        FlightSqlError::Timeout
    } else {
        FlightSqlError::InvalidQuery("SQL must be one authorized read-only statement")
    }
}

fn execution_error(error: rusqlite::Error) -> FlightSqlError {
    match error.sqlite_error_code() {
        Some(ErrorCode::OperationInterrupted) => FlightSqlError::Timeout,
        Some(ErrorCode::AuthorizationForStatementDenied | ErrorCode::ReadOnly) => {
            prepare_error(error)
        }
        _ => FlightSqlError::Sqlite(error),
    }
}
