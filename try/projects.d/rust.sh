printf '[package]\nname = "shop"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\naxum = "0.8"\ntokio = { version = "1", features = ["full"] }\n' | put Cargo.toml
printf 'use axum::{Router, routing::get};\n#[tokio::main]\nasync fn main() {\n    let app = Router::new().route("/", get(|| async { "hello from rust" }));\n    let port = std::env::var("PORT").unwrap_or("3000".into());\n    axum::serve(tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await.unwrap(), app).await.unwrap();\n}\n' | put src/main.rs
text="hello from rust"
