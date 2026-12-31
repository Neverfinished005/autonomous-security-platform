<?php

namespace Tests;

use App\Entity\Note;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Tools\SchemaTool;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

abstract class PageCase extends WebTestCase
{
    protected function page(string $path, array $query = []): string
    {
        self::ensureKernelShutdown();
        $client = self::createClient();
        $em = self::getContainer()->get(EntityManagerInterface::class);
        (new SchemaTool($em))->createSchema($em->getMetadataFactory()->getAllMetadata());
        $em->persist(new Note('buy milk'));
        $em->persist(new Note('the secret', true));
        $em->flush();
        $client->request('GET', $path, $query);

        return (string) $client->getResponse()->getContent();
    }
}
