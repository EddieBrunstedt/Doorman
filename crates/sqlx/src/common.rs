use std::borrow::Cow;

use doorman_core::error::{StorageError, StorageResult};
use doorman_core::storage::TokenHash;
use jiff::Timestamp;
use sqlx::Row as _;
use uuid::Uuid;

pub(crate) fn storage_err(e: sqlx::Error) -> StorageError {
    match e.as_database_error() {
        Some(db) if db.is_unique_violation() => StorageError::conflict(e.to_string()),
        _ => StorageError::msg(e.to_string()),
    }
}

#[cfg(feature = "mysql")]
pub(crate) fn is_mysql_deadlock(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .is_some_and(|db| matches!(db.code().as_deref(), Some("1213" | "40001")))
}

pub(crate) fn new_row_id_bytes() -> Vec<u8> {
    Uuid::new_v4().as_bytes().to_vec()
}

#[cfg(feature = "sqlite")]
pub(crate) fn ph_sqlite(sql: &'static str) -> Cow<'static, str> {
    Cow::Borrowed(sql)
}

#[cfg(feature = "mysql")]
pub(crate) fn ph_mysql(sql: &'static str) -> Cow<'static, str> {
    Cow::Borrowed(sql)
}

#[cfg(feature = "postgres")]
pub(crate) fn ph_postgres(sql: &'static str) -> Cow<'static, str> {
    let mut out = String::with_capacity(sql.len() + 8);
    let mut n: u32 = 0;
    for ch in sql.chars() {
        if ch == '?' {
            n += 1;
            out.push('$');
            out.push_str(&n.to_string());
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

// Fixed-width UTC RFC 3339 so SQLite's lexicographical `<=` matches chronological order even
// when comparing whole seconds against timestamps with sub-second precision.
#[cfg(feature = "sqlite")]
pub(crate) fn ts_sqlite<T: SqliteTimestamp>(t: T) -> StorageResult<T::Bind> {
    Ok(t.into_sqlite())
}

#[cfg(feature = "sqlite")]
pub(crate) trait SqliteTimestamp {
    type Bind;
    fn into_sqlite(self) -> Self::Bind;
}

#[cfg(feature = "sqlite")]
impl SqliteTimestamp for Timestamp {
    type Bind = String;
    fn into_sqlite(self) -> Self::Bind {
        self.strftime("%Y-%m-%dT%H:%M:%S.%9fZ").to_string()
    }
}

#[cfg(feature = "sqlite")]
impl SqliteTimestamp for Option<Timestamp> {
    type Bind = Option<String>;
    fn into_sqlite(self) -> Self::Bind {
        self.map(SqliteTimestamp::into_sqlite)
    }
}

#[cfg(feature = "sqlite")]
pub(crate) fn read_ts_sqlite(row: &sqlx::sqlite::SqliteRow, col: &str) -> StorageResult<Timestamp> {
    let raw: String = row.try_get(col).map_err(storage_err)?;
    raw.parse()
        .map_err(|e| StorageError::msg(format!("invalid timestamp in column `{col}`: {e}")))
}

#[cfg(feature = "sqlite")]
pub(crate) fn read_opt_ts_sqlite(
    row: &sqlx::sqlite::SqliteRow,
    col: &str,
) -> StorageResult<Option<Timestamp>> {
    let raw: Option<String> = row.try_get(col).map_err(storage_err)?;
    raw.map(|s| {
        s.parse()
            .map_err(|e| StorageError::msg(format!("invalid timestamp in column `{col}`: {e}")))
    })
    .transpose()
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
fn to_offset(ts: Timestamp) -> StorageResult<time::OffsetDateTime> {
    time::OffsetDateTime::from_unix_timestamp_nanos(ts.as_nanosecond())
        .map_err(|e| StorageError::msg(format!("timestamp out of range: {e}")))
}

#[cfg(any(feature = "postgres", feature = "mysql"))]
fn from_offset(dt: time::OffsetDateTime) -> StorageResult<Timestamp> {
    Timestamp::from_nanosecond(dt.unix_timestamp_nanos())
        .map_err(|e| StorageError::msg(format!("timestamp out of range: {e}")))
}

#[cfg(feature = "postgres")]
pub(crate) fn ts_postgres<T: PostgresTimestamp>(t: T) -> StorageResult<T::Bind> {
    t.into_postgres()
}

#[cfg(feature = "postgres")]
pub(crate) trait PostgresTimestamp {
    type Bind;
    fn into_postgres(self) -> StorageResult<Self::Bind>;
}

#[cfg(feature = "postgres")]
impl PostgresTimestamp for Timestamp {
    type Bind = time::OffsetDateTime;
    fn into_postgres(self) -> StorageResult<Self::Bind> {
        to_offset(self)
    }
}

#[cfg(feature = "postgres")]
impl PostgresTimestamp for Option<Timestamp> {
    type Bind = Option<time::OffsetDateTime>;
    fn into_postgres(self) -> StorageResult<Self::Bind> {
        self.map(to_offset).transpose()
    }
}

#[cfg(feature = "postgres")]
pub(crate) fn read_ts_postgres(row: &sqlx::postgres::PgRow, col: &str) -> StorageResult<Timestamp> {
    let dt: time::OffsetDateTime = row.try_get(col).map_err(storage_err)?;
    from_offset(dt)
}

#[cfg(feature = "postgres")]
pub(crate) fn read_opt_ts_postgres(
    row: &sqlx::postgres::PgRow,
    col: &str,
) -> StorageResult<Option<Timestamp>> {
    let dt: Option<time::OffsetDateTime> = row.try_get(col).map_err(storage_err)?;
    dt.map(from_offset).transpose()
}

#[cfg(feature = "mysql")]
pub(crate) fn ts_mysql<T: MysqlDatetime>(t: T) -> StorageResult<T::Bind> {
    t.into_datetime()
}

#[cfg(feature = "mysql")]
pub(crate) trait MysqlDatetime {
    type Bind;
    fn into_datetime(self) -> StorageResult<Self::Bind>;
}

#[cfg(feature = "mysql")]
fn to_primitive(ts: Timestamp) -> StorageResult<time::PrimitiveDateTime> {
    let odt = to_offset(ts)?;
    Ok(time::PrimitiveDateTime::new(odt.date(), odt.time()))
}

#[cfg(feature = "mysql")]
impl MysqlDatetime for Timestamp {
    type Bind = time::PrimitiveDateTime;
    fn into_datetime(self) -> StorageResult<Self::Bind> {
        to_primitive(self)
    }
}

#[cfg(feature = "mysql")]
impl MysqlDatetime for Option<Timestamp> {
    type Bind = Option<time::PrimitiveDateTime>;
    fn into_datetime(self) -> StorageResult<Self::Bind> {
        self.map(to_primitive).transpose()
    }
}

#[cfg(feature = "mysql")]
pub(crate) fn read_ts_mysql(row: &sqlx::mysql::MySqlRow, col: &str) -> StorageResult<Timestamp> {
    let dt: time::PrimitiveDateTime = row.try_get(col).map_err(storage_err)?;
    from_offset(dt.assume_utc())
}

#[cfg(feature = "mysql")]
pub(crate) fn read_opt_ts_mysql(
    row: &sqlx::mysql::MySqlRow,
    col: &str,
) -> StorageResult<Option<Timestamp>> {
    let dt: Option<time::PrimitiveDateTime> = row.try_get(col).map_err(storage_err)?;
    dt.map(|d| from_offset(d.assume_utc())).transpose()
}

pub(crate) fn token_hash_bytes(h: &TokenHash) -> &[u8] {
    &h.0
}

pub(crate) fn token_hash_from_bytes(b: &[u8]) -> StorageResult<TokenHash> {
    let arr: [u8; 32] = b
        .try_into()
        .map_err(|_| StorageError::msg("token_hash row was not 32 bytes"))?;
    Ok(TokenHash(arr))
}

pub(crate) fn uuid_to_bytes(u: Uuid) -> Vec<u8> {
    u.as_bytes().to_vec()
}

pub(crate) fn uuid_from_row(b: Vec<u8>) -> StorageResult<Uuid> {
    Uuid::from_slice(&b).map_err(|e| StorageError::msg(e.to_string()))
}

pub(crate) use doorman_core::encoding::{
    aaguid_from_str, aaguid_to_str, authentication_purpose_from_str, authentication_purpose_to_str,
    client_ip_from_str, email_link_kind_from_parts, purpose_to_str, registration_purpose_from_str,
    registration_purpose_to_str, session_transport_from_parts, session_transport_to_str,
    transports_from_str, transports_to_str,
};
