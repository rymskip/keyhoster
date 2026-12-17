use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;

pub enum ApiError {
    Unauthorized,
    Forbidden,
    NotFound,
    /// A variable the set lists has no stored value yet.
    Incomplete,
    /// The set stopped listing a variable while its value was being stored.
    Changed,
    /// A store named a variable the set does not list, or an invalid value.
    Unprocessable(&'static str),
    Unavailable(&'static str),
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "invalid authentication"),
            Self::Forbidden => (StatusCode::FORBIDDEN, "insufficient project access"),
            Self::NotFound => (StatusCode::NOT_FOUND, "environment set not found"),
            Self::Incomplete => (
                StatusCode::CONFLICT,
                "environment set lists a variable with no stored value",
            ),
            Self::Changed => (
                StatusCode::CONFLICT,
                "environment set changed while storing; values it no longer lists were not kept",
            ),
            Self::Unprocessable(message) => (StatusCode::UNPROCESSABLE_ENTITY, message),
            Self::Unavailable(operation) => {
                tracing::error!(operation, "upstream operation failed");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upstream service unavailable",
                )
            }
        };
        let mut response = (status, Json(ErrorBody { error: message })).into_response();
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        if status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Bearer"),
            );
        }
        response
    }
}
