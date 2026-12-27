# A crate from before the middle of 2023: it calls the functions for large files by names that musl has given up.
printf '[package]\nname = "hello"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nlibc = "=0.2.140"\n' | put Cargo.toml
put src/main.rs <<'P'
use std::io::{Read, Write};

fn main() {
    let bytes = unsafe {
        let file = libc::open64("/etc/passwd\0".as_ptr().cast(), libc::O_RDONLY);
        libc::lseek64(file, 0, libc::SEEK_END)
    };
    let page = if bytes > 0 { "an old name still opens a file" } else { "it opens nothing" };
    for visitor in std::net::TcpListener::bind("0.0.0.0:3000").unwrap().incoming() {
        let mut visitor = visitor.unwrap();
        let _ = visitor.read(&mut [0; 4096]);
        let _ = write!(visitor, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}", page.len());
    }
}
P
# Somewhere else: this repository is a workspace of its own.
apart=$(mktemp -d); cp -R "$made/$name/." "$apart"; (cd "$apart" && cargo generate-lockfile); cp "$apart/Cargo.lock" "$made/$name/"
text="an old name still opens a file"
