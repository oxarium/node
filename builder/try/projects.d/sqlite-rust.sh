put Cargo.toml <<'P'
[package]
name = "small"
version = "0.1.0"
edition = "2024"

[dependencies]
axum = "0.8"
rusqlite = { version = "0.37", features = ["bundled"] }
tokio = { version = "1", features = ["full"] }
P
put src/main.rs <<'P'
use std::sync::{Arc, Mutex};

use axum::{Router, extract::State, routing::get};
use rusqlite::Connection;

type Db = Arc<Mutex<Connection>>;

async fn home(State(db): State<Db>) -> String {
    let n: i64 = db.lock().unwrap().query_row("select count(*) from t", [], |row| row.get(0)).unwrap();
    format!("rows {n}")
}

async fn add(State(db): State<Db>) {
    db.lock().unwrap().execute("insert into t values (1)", []).unwrap();
}

#[tokio::main]
async fn main() {
    let db = Connection::open("shop.db").unwrap();
    db.execute("create table if not exists t (a)", []).unwrap();
    let app = Router::new().route("/", get(home)).route("/add", get(add)).with_state(Arc::new(Mutex::new(db)));
    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".to_owned());
    axum::serve(tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await.unwrap(), app).await.unwrap();
}
P
needs="disk" text="rows 0" adds=/add kept="rows 1"
