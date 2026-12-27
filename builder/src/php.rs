//! PHP: the folder that is served, and the framework by its name. Which PHP
//! and which extensions a project needs is asked while it is built, of
//! Composer itself (`templates/php`).

use std::path::Path;

use crate::detect::{Builder, Found, text};
use crate::needs::Known;
use crate::paths::Checkout;

/// Frameworks and systems by the package that they are.
const FRAMEWORKS: [(&str, &str); 12] = [
    ("laravel/framework", "Laravel"),
    ("symfony/framework-bundle", "Symfony"),
    ("codeigniter4/framework", "CodeIgniter"),
    ("codeigniter/framework", "CodeIgniter"),
    ("cakephp/cakephp", "CakePHP"),
    ("yiisoft/yii2", "Yii"),
    ("drupal/core-recommended", "Drupal"),
    ("drupal/core", "Drupal"),
    ("roots/wordpress", "WordPress"),
    ("statamic/cms", "Statamic"),
    ("slim/slim", "Slim"),
    ("mezzio/mezzio", "Mezzio"),
];

/// Where visitors are answered: the folder with its `index.php`.
pub fn served(checkout: &Checkout, dir: &Path) -> Option<&'static str> {
    const FOLDERS: [(&str, &str); 6] = [
        ("public", "public/index.php"),
        ("web", "web/index.php"),
        ("webroot", "webroot/index.php"),
        ("public_html", "public_html/index.php"),
        ("htdocs", "htdocs/index.php"),
        (".", "index.php"),
    ];
    FOLDERS.iter().find(|(_, file)| checkout.has_file(dir, file)).map(|(folder, _)| *folder)
}

/// A PHP project that serves `folder`; `None`: it says itself what it starts.
pub fn found(checkout: &Checkout, dir: &Path, folder: Option<&str>) -> Found {
    let composer = text(checkout, dir, &["composer.json"]).unwrap_or_default();
    let json: serde_json::Value = serde_json::from_str(&composer).unwrap_or_default();
    let framework =
        FRAMEWORKS.iter().find(|(package, _)| json.get("require").is_some_and(|r| r.get(package).is_some()));
    let wordpress = || {
        ["wp-load.php", "wp-config.php", "wp-config-sample.php"]
            .iter()
            .any(|name| checkout.has_file(dir, name))
            .then_some("WordPress")
    };
    Found {
        framework: framework.map(|(_, name)| *name).or_else(wordpress),
        output: folder.map(str::to_owned),
        start: folder.map(|_| "serve".to_owned()),
        ..Found::new(Builder::Php)
    }
}

/// What the frameworks need beside the code.
pub fn needs(checkout: &Checkout, dir: &Path, framework: Option<&str>) -> Known {
    let holds = |folder: &str| checkout.has_extension(&dir.join(folder), "php");
    let known = |key: Option<(&str, &'static str)>, database: bool, release: Option<&str>| Known {
        secrets: key.into_iter().map(|(name, kind)| (name.to_owned(), kind)).collect(),
        database,
        speaks: vec!["postgres"],
        release: release.map(str::to_owned),
        ..Known::default()
    };
    let key = Some(("APP_KEY", "base64:32"));
    match framework {
        // Its sessions and its queue are tables too. Which databases it speaks with stands in a file of its own;
        // without that file it is Laravel's, with all of them.
        Some("Laravel") => {
            let connections = text(checkout, dir, &["config/database.php", "app/Config/database.php"]);
            let only_mysql = connections.is_some_and(|text| text.contains("mysql") && !text.contains("pgsql"));
            let tables = holds("database/migrations").then_some("php artisan migrate --force");
            let known = known(key, !only_mysql, tables);
            if only_mysql { Known { speaks: vec!["mysql"], ..known } } else { known }
        }
        Some("Statamic") => known(key, false, None),
        Some("Symfony") => known(
            None,
            false,
            // Where Symfony puts them since the end of 2026, and where it did before.
            (holds("src/Migrations") || holds("migrations"))
                .then_some("php bin/console doctrine:migrations:migrate --no-interaction --allow-no-migration"),
        ),
        Some("CakePHP") => {
            let tables = holds("config/Migrations");
            known(Some(("SECURITY_SALT", "hex:32")), tables, tables.then_some("bin/cake migrations migrate"))
        }
        _ => Known { speaks: vec!["postgres"], ..Known::default() },
    }
}

#[cfg(test)]
mod tests {
    use crate::detect::tests::what;

    #[test]
    fn frameworks_and_the_folder_they_serve() {
        let laravel = r#"{"require": {"php": "^8.2", "laravel/framework": "^12.0"}}"#;
        let drupal = r#"{"require": {"drupal/core-recommended": "^11"}}"#;
        for (files, name, folder) in [
            (vec![("composer.json", laravel), ("public/index.php", ""), ("artisan", "")], Some("Laravel"), "public"),
            (vec![("composer.json", drupal), ("web/index.php", "")], Some("Drupal"), "web"),
            (vec![("index.php", ""), ("wp-load.php", "")], Some("WordPress"), "."),
            (vec![("index.php", ""), ("contact.php", "")], None, "."),
            (vec![("composer.json", "not json"), ("webroot/index.php", "")], None, "webroot"),
        ] {
            let found = what(&files).unwrap().unwrap();
            assert_eq!((found.framework, found.output.as_deref()), (name, Some(folder)));
            assert_eq!(found.start.as_deref(), Some("serve"));
        }
    }
}
