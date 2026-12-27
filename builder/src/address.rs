//! The names under which a project reads its own address: `APP_URL`, `NEXTAUTH_URL`, `NEXT_PUBLIC_SITE_URL`. The
//! platform knows where the project is found, so nobody has to type it.

use std::collections::BTreeSet;

use crate::detect::Builder;
use crate::needs::Names;
use crate::spec::without_public;

/// It is the project's own address wherever somebody writes this.
const ITS_OWN: [&str; 15] = [
    "APPLICATION_URL",
    "APP_BASE_URL",
    "APP_ORIGIN",
    "APP_URL",
    "BETTER_AUTH_URL",
    "CANONICAL_URL",
    "DEFAULT_URI",
    "NEXTAUTH_URL",
    "ROOT_URL",
    "SITE_ORIGIN",
    "SITE_ROOT",
    "SITE_URL",
    "WAGTAILADMIN_BASE_URL",
    "WEBAPP_URL",
    "WEBSITE_URL",
];

/// The same where an example has an address for it. Elsewhere it is a path, or where another server is.
const WHERE_IT_SAYS_SO: [&str; 6] = ["AUTH_URL", "BASE_URL", "HOST_URL", "PUBLIC_URL", "SERVER_URL", "URL"];

/// The host alone.
const HOSTS: [&str; 5] = ["APP_DOMAIN", "DOMAIN", "DOMAIN_NAME", "ROOT_DOMAIN", "SITE_DOMAIN"];

/// Which addresses a project answers, whatever its example says.
const ANSWERS: [(&str, &str); 2] = [("ALLOWED_HOSTS", "hostname"), ("CSRF_TRUSTED_ORIGINS", "url")];

/// What Vercel has for it, a host each. Code that was written for there reads these.
const OF_VERCEL: [&str; 3] = ["VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL", "VERCEL_URL"];

const PORTS: [&str; 5] = ["PORT", "APP_PORT", "SERVER_PORT", "HTTP_PORT", "NODE_PORT"];

const MAX_NAMES: usize = 20;
const MAX_PATH_CHARS: usize = 100;

/// An address as an example shows it: `http://localhost:3000/api`.
#[derive(Clone, Copy)]
struct Address<'a> {
    host: &'a str,
    port: Option<&'a str>,
    path: &'a str,
}

impl<'a> Address<'a> {
    fn of(value: &'a str) -> Option<Self> {
        let rest = value.strip_prefix("https://").or_else(|| value.strip_prefix("http://"))?;
        let (place, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let (host, port) = place.split_once(':').map_or((place, None), |(host, port)| (host, Some(port)));
        (!host.is_empty() && !place.contains('@')).then_some(Self { host, port, path })
    }

    fn port(&self) -> Option<u16> {
        self.port?.parse().ok()
    }

    /// What its name takes: the address here, with the path that the example has behind it.
    fn part(&self) -> Option<String> {
        let is_plain = |b: u8| b.is_ascii_alphanumeric() || b"/._~-".contains(&b);
        match self.path {
            "" => Some("url".to_owned()),
            path if path.len() <= MAX_PATH_CHARS && path.bytes().all(is_plain) => Some(format!("url:{path}")),
            _ => None,
        }
    }
}

/// The computer of whoever writes the project.
fn is_local(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "0.0.0.0") || host.ends_with(".localhost")
}

/// A name that stands for the one that somebody has.
fn is_made_up(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    ["example.com", "example.org", "example.net", "domain.com", "domain.tld"].iter().any(|end| host.ends_with(end))
        || ["your", "<"].iter().any(|part| host.contains(part))
}

/// Where a framework answers on the computer of whoever writes the project, the usual port first.
fn at_home(builder: Builder, framework: Option<&str>) -> &'static [u16] {
    match framework {
        Some("Next.js" | "Nuxt" | "SolidStart" | "Docusaurus" | "Create React App") => &[3000],
        Some("TanStack Start") => &[3000, 5173],
        Some("SvelteKit" | "React Router" | "Remix") => &[5173, 3000],
        Some("Astro") => &[4321, 3000],
        Some("Angular") => &[4200],
        Some("Vue CLI" | "Eleventy") => &[8080],
        Some("Gatsby" | "Laravel" | "Statamic" | "Symfony" | "Django" | "FastAPI") => &[8000],
        Some("Flask") => &[5000],
        _ if builder == Builder::Vite => &[5173],
        _ => &[],
    }
}

/// The port that the project has at home, as far as somebody says so.
#[derive(Clone, Copy)]
struct Home {
    port: Option<u16>,
    /// It is a server of which nothing else is known, and its example names the port: whatever is on another one is
    /// something else, a site in front of it for example.
    alone: bool,
}

fn of_an_example(name: &str, value: &str, home: Home) -> Option<String> {
    let plain = without_public(name);
    let is_one_of = |names: &[&str]| names.contains(&name) || names.contains(&plain);
    if let Some((_, part)) = ANSWERS.iter().find(|(end, _)| name.ends_with(end)) {
        return Some((*part).to_owned());
    }
    if is_one_of(&HOSTS) {
        let host = value.split(':').next().unwrap_or(value);
        return (is_local(host) || is_made_up(host)).then(|| "host".to_owned());
    }
    let Some(at) = Address::of(value) else {
        // Empty, or put together from others. Whoever takes this one for sign-in finds it out by itself, too.
        let is_open = is_one_of(&ITS_OWN) || (value.is_empty() && plain == "AUTH_URL");
        return is_open.then(|| "url".to_owned());
    };
    let on_a_port = is_local(at.host) && at.port.is_some();
    // This is the project itself, whatever the name.
    let is_home = on_a_port && at.port().is_some() && at.port() == home.port;
    if is_one_of(&ITS_OWN) {
        let is_here = is_home || !on_a_port || !home.alone;
        return is_here.then(|| at.part().unwrap_or_else(|| "url".to_owned()));
    }
    let may_be = is_made_up(at.host) || (is_local(at.host) && (at.port.is_none() || home.port.is_none()));
    if is_home || (is_one_of(&WHERE_IT_SAYS_SO) && may_be) { at.part() } else { None }
}

/// What a name takes that only the code has.
fn of_the_code(name: &str) -> Option<&'static str> {
    let plain = without_public(name);
    if ITS_OWN.contains(&name) || ITS_OWN.contains(&plain) {
        Some("url")
    } else {
        (OF_VERCEL.contains(&name) || OF_VERCEL.contains(&plain)).then_some("host")
    }
}

/// Whether a line of code asks for the project's own address by this name. One that knows another address for itself
/// where nobody says one keeps that: `process.env.SITE_URL ?? "https://shop.example.net"`.
pub fn is_asked(name: &str, line: &str) -> bool {
    let of_somebody_else = |at: usize| {
        let rest = &line[at..];
        let end = rest.find(['"', '\'', '`', ' ', ')', ',']).unwrap_or(rest.len());
        Address::of(&rest[..end]).is_some_and(|at| !is_local(at.host) && !is_made_up(at.host) && !at.host.contains('$'))
    };
    of_the_code(name).is_some() && !line.match_indices("http").any(|(at, _)| of_somebody_else(at))
}

/// Whether the repository itself says where the project will be: `SITE_URL=https://shop.example.net` in its
/// `.env.production`.
pub fn is_settled(value: &str) -> bool {
    Address::of(value).is_some_and(|at| !is_local(at.host) && !is_made_up(at.host) && !at.host.contains('$'))
}

/// The names that take the project's own address, and which part of it: `url`, `url:/api` with a path behind it,
/// `host` with its port where it has one, `hostname` without. `listed`: its example of a `.env`. `read`: what its
/// code reads. `port`: the one that its code or its own Dockerfile names.
pub fn names(
    listed: &[(String, String)],
    read: &BTreeSet<String>,
    builder: Builder,
    framework: Option<&str>,
    port: Option<u16>,
) -> Names {
    let says = |name: &str| listed.iter().find(|(known, _)| known == name).map(|(_, value)| value.as_str());
    let said = PORTS.iter().find_map(|name| says(name)?.parse::<u16>().ok());
    let usual = at_home(builder, framework);
    let in_use = |port: &&u16| {
        let mut all = listed.iter().filter_map(|(_, value)| Address::of(value));
        all.any(|at| is_local(at.host) && at.port() == Some(**port))
    };
    let usually = usual.iter().find(in_use).or(usual.first()).copied();
    let home = Home { port: said.or(usually).or(port), alone: said.is_some() && usual.is_empty() };
    let shown = listed.iter().filter_map(|(name, value)| Some((name.clone(), of_an_example(name, value, home)?)));
    let code = read.iter().filter(|name| says(name).is_none());
    let code = code.filter_map(|name| Some((name.clone(), of_the_code(name)?.to_owned())));
    shown.chain(code).take(MAX_NAMES).collect()
}

/// What such a name gets for the address `https://shop.example.com`.
pub fn value(address: &str, part: &str) -> Option<String> {
    let host = address.split_once("://")?.1;
    match part {
        "url" => Some(address.to_owned()),
        "host" => Some(host.to_owned()),
        "hostname" => Some(host.split(':').next().unwrap_or(host).to_owned()),
        part => Some(format!("{address}{}", part.strip_prefix("url:")?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(builder: Builder, framework: Option<&str>, example: &[(&str, &str)], read: &[&str]) -> Vec<(String, String)> {
        let listed: Vec<_> = example.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect();
        let read = read.iter().map(|name| (*name).to_owned()).collect();
        names(&listed, &read, builder, framework, None).into_iter().collect()
    }

    fn one(name: &str, value: &str) -> Option<String> {
        let found = of(Builder::Nextjs, Some("Next.js"), &[(name, value)], &[]);
        found.into_iter().next().map(|(_, part)| part)
    }

    #[test]
    fn what_an_example_says_of_the_project_itself() {
        for (name, value, part) in [
            ("NEXTAUTH_URL", "http://localhost:3000", Some("url")),
            ("NEXTAUTH_URL", "http://localhost:3000/api/v1/auth", Some("url:/api/v1/auth")),
            ("NEXT_PUBLIC_APP_URL", "", Some("url")),
            ("APP_URL", "https://your-app.example.net", Some("url")),
            ("APP_URL", "$NEXTAUTH_URL", Some("url")),
            ("SITE_URL", "http://localhost:3000/", Some("url:/")),
            ("SITE_URL", "http://localhost:3000/?a=b", Some("url")),
            // On its own port it is the project, under any name.
            ("NEXT_PUBLIC_API_URL", "http://localhost:3000/api", Some("url:/api")),
            ("GOOGLE_REDIRECT_URI", "http://127.0.0.1:3000/auth/google", Some("url:/auth/google")),
            ("NEXT_PUBLIC_API_URL", "http://localhost:8000/api", None),
            ("NEXT_PUBLIC_API_URL", "https://api.example.com", None),
            ("SERVER_URL", "http://localhost:3000", Some("url")),
            ("SERVER_URL", "http://localhost:8000", None),
            ("BASE_URL", "https://example.com", Some("url")),
            ("BASE_URL", "http://localhost", Some("url")),
            ("BASE_URL", "/shop", None),
            ("BASE_URL", "", None),
            ("BASE_URL", "https://www.oxarium.dev", None),
            ("AUTH_URL", "", Some("url")),
            ("AUTH_URL", "http://localhost:9999", None),
            ("API_URL", "http://localhost", None),
            ("DATABASE_URL", "postgres://a@localhost:3000/b", None),
            ("ALLOWED_HOSTS", "localhost,127.0.0.1", Some("hostname")),
            ("DJANGO_ALLOWED_HOSTS", "*", Some("hostname")),
            ("DJANGO_CSRF_TRUSTED_ORIGINS", "http://localhost:8000", Some("url")),
            ("NEXT_PUBLIC_ROOT_DOMAIN", "localhost:3000", Some("host")),
            ("DOMAIN", "yourdomain.com", Some("host")),
            ("DOMAIN", "shop.oxarium.dev", None),
            ("DOMAIN", "", None),
            ("MAIL_HOST", "localhost", None),
        ] {
            assert_eq!(one(name, value).as_deref(), part, "{name}={value}");
        }
    }

    #[test]
    fn a_server_and_a_site_in_front_of_it() {
        let own = |example: &[(&str, &str)]| {
            let found = of(Builder::Node, Some("Express"), example, &[]);
            found.into_iter().map(|(name, _)| name).collect::<Vec<_>>()
        };
        let example = [
            ("PORT", "4000"),
            ("APP_URL", "http://localhost:3000"),
            ("CLIENT_URL", "http://localhost:3000"),
            ("SERVER_URL", "http://localhost:4000"),
            ("CALLBACK", "http://localhost:4000/back"),
            ("BASE_URL", "http://localhost:5000"),
        ];
        assert_eq!(own(&example), ["CALLBACK", "SERVER_URL"]);
        // Nobody says its port.
        assert_eq!(own(&example[1..]), ["APP_URL", "BASE_URL", "SERVER_URL"]);
        // SvelteKit's own server has another port than the one that it is written with.
        let kit = |example: &[(&str, &str)]| of(Builder::Node, Some("SvelteKit"), example, &[]).len();
        assert_eq!(kit(&[("ORIGIN", "http://localhost:3000")]), 1);
        assert_eq!(kit(&[("ORIGIN", "http://localhost:5173"), ("PUBLIC_API", "http://localhost:3000")]), 1);
    }

    #[test]
    fn what_only_the_code_says() {
        let read = ["AUTH_URL", "BASE_URL", "NEXT_PUBLIC_SITE_URL", "NEXT_PUBLIC_VERCEL_URL", "SECRET_KEY", "SITE_URL"];
        let found = of(Builder::Nextjs, Some("Next.js"), &[("SITE_URL", "http://localhost:3000/blog")], &read);
        let expected = [("NEXT_PUBLIC_SITE_URL", "url"), ("NEXT_PUBLIC_VERCEL_URL", "host"), ("SITE_URL", "url:/blog")];
        assert_eq!(found, expected.map(|(name, part)| (name.to_owned(), part.to_owned())));

        assert!(is_asked("SITE_URL", "const url = process.env.SITE_URL;"));
        assert!(is_asked("SITE_URL", "const url = process.env.SITE_URL || 'http://localhost:3000';"));
        assert!(!is_asked("SITE_URL", "const url = process.env.SITE_URL ?? \"https://shop.oxarium.dev\";"));
        assert!(is_asked("VERCEL_URL", "return process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : '';"));
        assert!(!is_asked("OTHER_URL", "process.env.OTHER_URL"));
        assert!(is_settled("https://shop.oxarium.dev/a") && !is_settled("http://localhost:3000") && !is_settled(""));
    }

    #[test]
    fn what_a_name_gets() {
        let address = "https://shop.example.com:8443";
        for (part, expected) in [
            ("url", Some("https://shop.example.com:8443")),
            ("url:/api", Some("https://shop.example.com:8443/api")),
            ("host", Some("shop.example.com:8443")),
            ("hostname", Some("shop.example.com")),
            ("port", None),
        ] {
            assert_eq!(value(address, part).as_deref(), expected, "{part}");
        }
        assert_eq!(value("shop.example.com", "url"), None);
    }
}
