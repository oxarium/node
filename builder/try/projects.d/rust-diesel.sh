# It links with a library of the system.
printf '[package]\nname = "hello"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\naxum = "0.8"\ntokio = { version = "1", features = ["full"] }\ndiesel = { version = "2", features = ["postgres"] }\n' | put Cargo.toml
put src/main.rs <<'P'
use axum::{Router, routing::get};
use diesel::{Connection, PgConnection, RunQueryDsl, dsl::sql, sql_types::Integer};

async fn two() -> String {
    let mut db = PgConnection::establish(&std::env::var("DATABASE_URL").unwrap()).unwrap();
    let two: i32 = diesel::select(sql::<Integer>("1 + 1")).get_result(&mut db).unwrap();
    format!("two is {two}")
}

#[tokio::main]
async fn main() {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listener, Router::new().route("/", get(two))).await.unwrap();
}
P
# Somewhere else: this repository is a workspace of its own.
apart=$(mktemp -d); cp -R "$made/$name/." "$apart"; (cd "$apart" && cargo generate-lockfile); cp "$apart/Cargo.lock" "$made/$name/"
text="two is 2" needs="database"
