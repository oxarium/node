printf '[workspace]\nresolver = "3"\nmembers = ["crates/*"]\n' | put Cargo.toml
printf '[package]\nname = "names"\nversion = "0.1.0"\nedition = "2024"\n' | put crates/names/Cargo.toml
echo "pub fn name() -> &'static str { \"actix\" }" | put crates/names/src/lib.rs
printf '[package]\nname = "web"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\nactix-web = "4"\nnames = { path = "../names" }\nreqwest = "0.12"\n' | put crates/web/Cargo.toml
put crates/web/src/main.rs <<'P'
use actix_web::{App, HttpServer, Responder, get};

#[get("/")]
async fn home() -> impl Responder {
    let https = reqwest::get("https://crates.io").await.map(|r| r.status().as_u16()).unwrap_or(0);
    format!("hello from {} https {}", names::name(), https > 0)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let port = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8080);
    HttpServer::new(|| App::new().service(home)).bind(("0.0.0.0", port))?.run().await
}
P
text="hello from actix https true"
