composer create-project --ignore-platform-reqs cakephp/app cakephp
# The page that comes with it refuses to be shown where debugging is off.
echo '<h1>hello from CakePHP <?= PHP_VERSION ?></h1>' | put templates/Pages/home.php
text="hello from CakePHP 8."
needs="SECURITY_SALT"
