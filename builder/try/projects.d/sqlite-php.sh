put index.php <<'P'
<?php
if (!is_dir(__DIR__ . '/data')) { mkdir(__DIR__ . '/data'); }
$db = new PDO('sqlite:' . __DIR__ . '/data/shop.db');
$db->exec('create table if not exists t (a)');
if (isset($_GET['add'])) { $db->exec('insert into t values (1)'); }
echo 'rows ', $db->query('select count(*) from t')->fetchColumn();
P
needs="disk" text="rows 0" adds="/?add" kept="rows 1"
