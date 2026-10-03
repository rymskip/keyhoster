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
