printf '[package]\nname = "hello"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\naxum = "0.8"\ntokio = { version = "1", features = ["full"] }\ntower-http = { version = "0.6", features = ["fs"] }\n' | put Cargo.toml
put src/main.rs <<'P'
use axum::{Router, routing::get};
use tower_http::services::ServeDir;

#[tokio::main]
async fn main() {
    let app = Router::new().route("/", get(|| async { "hello from axum" })).nest_service("/assets", ServeDir::new("assets"));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
P
echo 'body{}' | put assets/a.css
text="hello from axum" also=("/assets/a.css 200 body")
