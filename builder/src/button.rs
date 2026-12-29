//! What a project says for the button that deploys it elsewhere: the `app.json` of Heroku, the `render.yaml` of Render.
//! Both name its variables, and which of them only have to be secret.

use std::path::Path;

use serde_json::Value;

use crate::detect::text;
use crate::paths::Checkout;
use crate::spec::valid_env_key;

/// More names than any form has.
const MOST: usize = 60;

/// A variable that one of them names.
#[derive(Debug, PartialEq, Eq)]
pub struct Asked {
    pub name: String,
    /// It is made at random there. Else a person fills it in.
    pub random: bool,
}

pub fn asked(checkout: &Checkout, dir: &Path) -> Vec<Asked> {
    let of = |name: &str, read: fn(&str) -> Vec<Asked>| {
        text(checkout, dir, &[name]).map_or_else(Vec::new, |said| read(&said))
    };
    let mut all = of("app.json", of_heroku);
    for one in of("render.yaml", of_render) {
        if !all.iter().any(|known| known.name == one.name) {
            all.push(one);
        }
    }
    all.retain(|one| valid_env_key(&one.name));
    all.truncate(MOST);
    all
}

/// One that brings its value, or that may stay empty, is nobody's question.
fn of_heroku(said: &str) -> Vec<Asked> {
    let said: Value = serde_json::from_str(said).unwrap_or_default();
    let variables = said.get("env").and_then(Value::as_object).into_iter().flatten();
    let asked = variables.filter_map(|(name, what)| {
        let what = what.as_object()?;
        let random = what.get("generator").and_then(Value::as_str) == Some("secret");
        let is_open = !what.contains_key("value") && what.get("required") != Some(&Value::Bool(false));
        (random || is_open).then(|| Asked { name: name.clone(), random })
    });
    asked.collect()
}

/// Its lists of variables, read line by line: `- key: NAME`, and beside it `generateValue: true` or `sync: false`.
fn of_render(said: &str) -> Vec<Asked> {
    let mut all = Vec::new();
    let mut name: Option<String> = None;
    let mut random: Option<bool> = None;
    // An empty item at the end closes the last one.
    for line in said.lines().chain(["- "]) {
        let line = line.split(" #").next().unwrap_or_default().trim();
        let line = match line.strip_prefix('-') {
            Some(item) => {
                if let (Some(name), Some(random)) = (name.take(), random.take()) {
                    all.push(Asked { name, random });
                }
                item.trim_start()
            }
            None => line,
        };
        let Some((key, value)) = line.split_once(':') else { continue };
        match (key.trim(), value.trim().trim_matches(['"', '\''])) {
            ("key", value) => name = Some(value.to_owned()),
            ("generateValue", "true") => random = Some(true),
            ("sync", "false") => random = Some(false),
            _ => {}
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::dir;

    fn of(files: &[(&str, &str)]) -> Vec<(String, bool)> {
        let (_tmp, checkout) = dir(files);
        asked(&checkout, checkout.root()).into_iter().map(|one| (one.name, one.random)).collect()
    }

    #[test]
    fn what_heroku_makes_at_random_and_what_it_asks_for() {
        let said = r#"{"name": "Reader", "env": {
            "SECRET_KEY_BASE": {"description": "For its cookies", "generator": "secret"},
            "ENCRYPTION_SALT": {"generator": "secret", "required": false},
            "SMTP_HOST": {"description": "Where mail goes"},
            "SENTRY_DSN": {"required": false},
            "LOCALE": {"value": "en"},
            "NODE_ENV": "production",
            "not a name": {"generator": "secret"}}}"#;
        let found = of(&[("app.json", said)]);
        let names: Vec<(&str, bool)> = found.iter().map(|(name, random)| (name.as_str(), *random)).collect();
        assert_eq!(names, [("ENCRYPTION_SALT", true), ("SECRET_KEY_BASE", true), ("SMTP_HOST", false)]);
        // Expo has a file of that name too, and it is about something else.
        assert_eq!(of(&[("app.json", r#"{"expo": {"name": "shop"}}"#)]), []);
        assert_eq!(of(&[("app.json", "{")]), []);
    }

    #[test]
    fn what_render_makes_at_random_and_what_it_asks_for() {
        let said = "databases:\n  - name: shop\n    plan: free # for now\n\nservices:\n  - type: web\n    name: shop\n    envVars:\n      \
                    - key: DATABASE_URL\n        fromDatabase:\n          name: shop\n          property: connectionString\n      \
                    - generateValue: true\n        key: SECRET_KEY\n      - key: STRIPE_KEY # of the shop\n        sync: false\n      \
                    - key: WEB_CONCURRENCY\n        value: 4\n      - fromGroup: more\n      - key: \"COOKIE_KEY\"\n        generateValue: true\n";
        let found = of(&[("render.yaml", said), ("app.json", r#"{"env": {"STRIPE_KEY": {}}}"#)]);
        let names: Vec<(&str, bool)> = found.iter().map(|(name, random)| (name.as_str(), *random)).collect();
        assert_eq!(names, [("STRIPE_KEY", false), ("SECRET_KEY", true), ("COOKIE_KEY", true)]);
    }
}
