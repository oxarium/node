#!/usr/bin/env bash
# One PHP project, from its own create command to its first answer: built with the template, run in gVisor as an app runs.
#   php.sh NAME
set -euo pipefail
name=$1 src=$PWD/source/$1 work=$PWD/work
mkdir -p "$work" "$PWD/source"
composer() { docker run --rm -u "$(id -u):$(id -g)" -e COMPOSER_HOME=/tmp/composer -e COMPOSER_CACHE_DIR=/tmp/composer/cache -e COMPOSER_NO_SECURITY_BLOCKING=1 -v "$work:/app" -w "/app/${dir:-.}" composer:2 "$@"; }
root=public assets=none text="" path=/ release="" env=() fails=""
case "$name" in
  plain)
    root=. text="hello from PHP 8.5" path=/about
    mkdir -p "$work/$name/.git-like"
    cat > "$work/$name/index.php" <<'P'
<?php echo "home";
P
    cat > "$work/$name/about.php" <<'P'
<?php
session_start();
echo "hello from PHP ", PHP_VERSION, "\n", json_encode(["https" => $_SERVER["HTTPS"] ?? null, "addr" => $_SERVER["REMOTE_ADDR"], "host" => $_SERVER["HTTP_HOST"],
  "auth" => $_SERVER["HTTP_AUTHORIZATION"] ?? null, "name" => $_ENV["GREETING"] ?? null, "uid" => posix_getuid(), "ext" => count(get_loaded_extensions())]), "\n";
error_log("a line of the app\nand its second line");
trigger_error("a warning of the app", E_USER_WARNING);
P
    printf 'RewriteEngine On\nRewriteRule ^about$ about.php [L]\n' > "$work/$name/.htaccess"
    printf '<?php throw new RuntimeException("it broke");\n' > "$work/$name/broken.php"
    echo 'SECRET=1' > "$work/$name/.env"; echo 'select 1;' > "$work/$name/dump.sql"; echo 'body{}' > "$work/$name/style.css"
    mkdir -p "$work/$name/vendor/x"; echo '<?php echo "from a package";' > "$work/$name/vendor/x/eval.php" ;;
  packages)
    root=. text="hello Carbon"
    mkdir -p "$work/$name"
    echo '{"require": {"php": ">=8.2", "nesbot/carbon": "^3", "ext-mongodb": "*"}, "config": {"platform": {"php": "8.4.1"}}}' > "$work/$name/composer.json"
    echo '<?php require "vendor/autoload.php"; echo "hello Carbon ", PHP_VERSION, " ", Carbon\Carbon::parse("2026-12-27")->locale("id")->isoFormat("LL"), " ", extension_loaded("mongodb") ? "mongodb" : "no mongodb";' > "$work/$name/index.php" ;;
  old)
    root=. fails="asks for PHP ~8.1.0"
    mkdir -p "$work/$name"; echo '{"require": {"php": "~8.1.0"}}' > "$work/$name/composer.json"; echo '<?php echo 1;' > "$work/$name/index.php" ;;
  laravel) assets=npm text=Laravel release="php artisan migrate --force"; composer create-project laravel/laravel laravel ;;
  laravel-react) assets=npm text=Laravel release="php artisan migrate --force"; composer create-project laravel/react-starter-kit laravel-react ;;
  laravel-livewire) assets=npm text=Laravel release="php artisan migrate --force"; composer create-project laravel/livewire-starter-kit laravel-livewire ;;
  symfony)
    text="A page of Symfony" path=/hello
    composer create-project symfony/skeleton symfony; dir=symfony composer require webapp
    mkdir -p "$work/symfony/src/Controller" "$work/symfony/templates/hello"
    cat > "$work/symfony/src/Controller/HelloController.php" <<'P'
<?php
namespace App\Controller;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
final class HelloController extends AbstractController {
    #[Route('/hello', name: 'hello')]
    public function index(Request $request): Response { return $this->render('hello/index.html.twig', ['secure' => $request->isSecure(), 'env' => $this->getParameter('kernel.environment')]); }
}
P
    echo '{% extends "base.html.twig" %}{% block body %}A page of Symfony: {{ env }}, {{ secure ? "secure" : "not secure" }}, {{ url("hello") }}{% endblock %}' > "$work/symfony/templates/hello/index.html.twig" ;;
  codeigniter) text="Welcome to CodeIgniter"; composer create-project --ignore-platform-reqs codeigniter4/appstarter codeigniter ;;
  slim) text="Hello world"; composer create-project --ignore-platform-reqs slim/slim-skeleton slim ;;
  cakephp) root=webroot text="CakePHP"; composer create-project --ignore-platform-reqs cakephp/app cakephp; env=(-e SECURITY_SALT=0123456789012345678901234567890123456789) ;;
  yii) root=web text="Congratulations"; composer create-project --ignore-platform-reqs yiisoft/yii2-app-basic yii ;;
  drupal) root=web text="Drupal" path=/core/install.php; composer create-project --ignore-platform-reqs drupal/recommended-project drupal ;;
esac
# As a clone of its repository has it: without what .gitignore keeps out.
git -C "$work/$name" init -q; git -C "$work/$name" add -A; git -C "$work/$name" -c user.name=a -c user.email=a@example.com commit -qm first
git clone -q "$work/$name" "$src"; ls -la "$src"; cat "$src/composer.json" 2>/dev/null | head -40 || true

build() { docker buildx build --load --progress=plain -t "tried-$name" -f images/builder/templates/php/Dockerfile --build-arg ROOT="$root" --build-arg ASSETS="$assets" "$src"; }
started=$(date +%s.%N)
if [ -n "$fails" ]; then
  if build > "$work/build.log" 2>&1; then echo "it was built"; exit 1; fi
  tail -n 25 "$work/build.log"; grep -q "$fails" "$work/build.log"; echo "RESULT $name: refused, and says why"; exit 0
fi
build 2>&1 | tee "$work/build.log" | grep -v "^#[0-9]* [0-9.]* (\|Installing \|Extracting \|Downloading " | tail -n 150
built=$(date +%s.%N)
echo a small change >> "$src/README.md"
build > "$work/again.log" 2>&1; again=$(date +%s.%N)
docker image inspect -f '{{.Size}}' "tried-$name"

docker network create app >/dev/null
docker run -d --name db --network app -e POSTGRES_PASSWORD=pw -e POSTGRES_DB=app postgres:18-alpine >/dev/null
env+=(-e APP_KEY="base64:$(head -c 32 /dev/urandom | base64)" -e APP_SECRET=0123456789abcdef0123456789abcdef -e GREETING=hi)
# By its address: gVisor does not reach the names that Docker gives.
env+=(-e DATABASE_URL="postgres://postgres:pw@$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' db):5432/app")
until docker exec db pg_isready -q -h 127.0.0.1 -U postgres; do sleep 0.5; done
if [ -n "$release" ]; then docker run --rm --runtime runsc --network app "${env[@]}" "tried-$name" sh -c "$release"; fi
ask() { curl -sS -m 20 -H 'Host: app.example.com' -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-For: 203.0.113.9' "$@"; }
for runtime in runc runsc; do
  from=$(date +%s.%N)
  docker run -d --name "web-$runtime" --runtime "$runtime" --network app --memory 256m --memory-swap 256m --cpus 1 --cap-drop ALL --security-opt no-new-privileges "${env[@]}" "tried-$name" >/dev/null
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "web-$runtime")
  for _ in $(seq 100); do ask -o "$work/first" -w '%{http_code}' "http://$ip:8080$path" > "$work/code" 2>/dev/null && break; sleep 0.1; done
  to=$(date +%s.%N)
  echo "== $runtime: first answer $(cat "$work/code") after $(echo "($to - $from) * 1000 / 1" | bc) ms"
  if ! grep -qF "$text" "$work/first"; then
    head -c 3000 "$work/first"; docker logs "web-$runtime" 2>&1 | tail -n 40; echo "RESULT $name: FAILS in $runtime"; exit 1
  fi
  for i in $(seq 40); do ask -o /dev/null -w '%{time_total} ' "http://$ip:8080$path"; done; echo
  for i in $(seq 60); do ask -o /dev/null "http://$ip:8080$path" & done; wait
  docker stats --no-stream --format "$runtime: {{.MemUsage}}, {{.PIDs}} processes" "web-$runtime"
done
head -c 600 "$work/first"; echo
grep -o 'http://[^"]*' "$work/first" | sort -u | head -5 || true
case "$name" in
  plain)
    ask -u me:pw "http://$ip:8080/about"
    for p in /.env /dump.sql /vendor/x/eval.php /.git/config /style.css /nothing /broken.php /composer.json; do echo "$p $(ask -o /dev/null -w '%{http_code}' "http://$ip:8080$p")"; done ;;
  laravel*) for p in /up /login /build/manifest.json /nothing /.env; do echo "$p $(ask -o /dev/null -w '%{http_code}' "http://$ip:8080$p")"; done
    docker run -d --name worker --runtime runsc --network app --memory 256m "${env[@]}" "tried-$name" sh -c 'exec php artisan queue:work --sleep=1' >/dev/null
    docker exec "web-$runtime" sh -c 'id; php artisan about --only=environment,drivers; ls -la /app /app/public; php artisan tinker --execute "logger()->error(\"a line of the log\"); echo DB::table(\"migrations\")->count(); dispatch(function () { logger()->error(\"from the queue\"); });"' || true
    sleep 4; echo "--- the worker"; docker logs worker 2>&1 | tail -n 5; docker stats --no-stream --format 'worker: {{.MemUsage}}' worker ;;
  symfony) docker exec "web-$runtime" sh -c 'php bin/console about | head -40; ls -la /app' || true ;;
esac
echo "--- its log"; docker logs "web-$runtime" 2>&1 | tail -n 25
docker exec "web-$runtime" sh -c 'cat /etc/oxarium/packages; ps; php -v; find /app -maxdepth 2 -user app | head' || true
echo "RESULT $name: works; built in $(echo "($built - $started) / 1" | bc) s, after a small change $(echo "($again - $built) / 1" | bc) s, image $(docker image inspect -f '{{.Size}}' "tried-$name" | awk '{print int($1/1048576)}') MiB"
