<?php

namespace App\Controller;

use App\Repository\NoteRepository;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

class NoteController extends AbstractController
{
    #[Route('/notes')]
    public function index(Request $request, NoteRepository $notes): Response
    {
        $text = $request->query->getString('q');

        return $this->render('notes.html.twig', ['notes' => $notes->withText($text)]);
    }

    #[Route('/hello')]
    public function greeting(Request $request): Response
    {
        return $this->render('greeting.html.twig', ['name' => $request->query->get('name', 'you')]);
    }
}
