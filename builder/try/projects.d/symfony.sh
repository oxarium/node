composer create-project --ignore-platform-reqs symfony/skeleton symfony
in=symfony composer config --json extra.symfony.docker false
in=symfony composer require --ignore-platform-reqs symfony/orm-pack
put src/Controller/HomeController.php <<'P'
<?php
namespace App\Controller;
use Doctrine\DBAL\Connection;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
class HomeController extends AbstractController
{
    #[Route('/')]
    public function home(Connection $db): Response
    {
        $db->executeStatement('INSERT INTO visit DEFAULT VALUES');
        return new Response('hello from Symfony '.$this->getParameter('kernel.environment').': '.($db->fetchOne('SELECT count(*) FROM visit') > 0 ? 'counted' : 'nobody'));
    }
}
P
at=migrations space=DoctrineMigrations
if grep -q src/Migrations "$made/$name/config/packages/doctrine_migrations.yaml"; then at=src/Migrations space='App\\Migrations'; fi
sed "s/SPACE/$space/" <<'P' | put "$at/Version20260101000000.php"
<?php
declare(strict_types=1);
namespace SPACE;
use Doctrine\DBAL\Schema\Schema;
use Doctrine\Migrations\AbstractMigration;
final class Version20260101000000 extends AbstractMigration
{
    public function up(Schema $schema): void { $this->addSql('CREATE TABLE visit (id SERIAL PRIMARY KEY)'); }
    public function down(Schema $schema): void { $this->addSql('DROP TABLE visit'); }
}
P
cat "$made/$name/.env"
text="hello from Symfony prod: counted" also=("/.env 404" "/nothing 404")
needs="APP_SECRET database"
