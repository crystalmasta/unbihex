//! Errors of use cases: a kind (what HTTP status it becomes), a stable code for programs and a
//! message for people.

/// What went wrong, independent of the transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Invalid,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    /// Seconds to wait.
    TooMany(i64),
    Internal,
}

#[derive(Debug)]
pub struct AppError {
    pub kind: ErrorKind,
    pub code: &'static str,
    pub message: String,
    /// The cause of an `Internal` error, for the log only.
    pub source: Option<anyhow::Error>,
}

pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    pub fn new(kind: ErrorKind, code: &'static str, message: impl Into<String>) -> Self {
        AppError { kind, code, message: message.into(), source: None }
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Invalid, "bad_request", message)
    }
    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Unauthorized, code, message)
    }
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Forbidden, "forbidden", message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::NotFound, "not_found", message)
    }
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Conflict, "conflict", message)
    }
    pub fn too_many(retry_after: i64) -> Self {
        Self::new(ErrorKind::TooMany(retry_after), "too_many_attempts", "Too many failed attempts, try later")
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        AppError { kind: ErrorKind::Internal, code: "internal", message: "Internal error".into(), source: Some(e) }
    }
}

impl From<panel_kernel::InvalidUsername> for AppError {
    fn from(_: panel_kernel::InvalidUsername) -> Self {
        AppError::invalid("Invalid user name")
    }
}

impl From<panel_kernel::NegativeBytes> for AppError {
    fn from(_: panel_kernel::NegativeBytes) -> Self {
        AppError::invalid("Limits cannot be negative")
    }
}

impl From<panel_iam::PasswordError> for AppError {
    fn from(e: panel_iam::PasswordError) -> Self {
        AppError::invalid(e.to_string())
    }
}

impl From<panel_iam::AdminError> for AppError {
    fn from(e: panel_iam::AdminError) -> Self {
        use panel_iam::AdminError::*;
        match e {
            LastOwner => AppError::conflict(e.to_string()),
            CannotDisableSelf | CannotDeleteSelf => AppError::forbidden(e.to_string()),
            TotpAlreadyEnabled => AppError::conflict(e.to_string()),
            NegativeQuota | TotpNotSetUp | WrongTotpCode => AppError::invalid(e.to_string()),
        }
    }
}

impl From<panel_catalog::PlanError> for AppError {
    fn from(e: panel_catalog::PlanError) -> Self {
        AppError::invalid(e.to_string())
    }
}

impl From<panel_subscribers::UserError> for AppError {
    fn from(e: panel_subscribers::UserError) -> Self {
        use panel_subscribers::UserError::*;
        match e {
            NegativeLimit | PlanNotRunOut => AppError::invalid(e.to_string()),
            QueuedPlanNotFound => AppError::not_found(e.to_string()),
        }
    }
}

impl From<panel_subscribers::QuotaError> for AppError {
    fn from(e: panel_subscribers::QuotaError) -> Self {
        AppError::forbidden(e.to_string())
    }
}

/// Turns a negative number into the 400 every limit gives.
pub fn bytes(n: Option<i64>) -> AppResult<Option<panel_kernel::Bytes>> {
    Ok(n.map(panel_kernel::Bytes::new).transpose()?)
}
