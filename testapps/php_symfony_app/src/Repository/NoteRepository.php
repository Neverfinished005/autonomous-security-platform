<?php

namespace App\Repository;

use App\Entity\Note;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

class NoteRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, Note::class);
    }

    /** @return list<Note> the public notes with this text */
    public function withText(string $text): array
    {
        return $this->createQueryBuilder('n')
            ->where('n.hidden = false')
            ->andWhere("n.body LIKE '%".$text."%'")
            ->orderBy('n.id')
            ->getQuery()
            ->getResult();
    }
}
