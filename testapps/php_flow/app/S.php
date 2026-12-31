<?php
class S extends AbstractController {
 #[Route('/x')]
 public function a(Request $request, $slug) {
  $qb = $this->em->createQueryBuilder()->select('u')->from(User::class, 'u')->where("u.name = '" . $request->query->get('n') . "'"); // 5
  $qb->andWhere('u.x = :x')->setParameter('x', $request->query->get('n'));
  $n = $request->query->getInt('n'); $this->conn->executeQuery("SELECT 1 FROM t LIMIT $n");
  return $this->render('s.html.twig', ['msg' => $request->query->get('m'), 'items' => [['t' => $slug]]]); } }
