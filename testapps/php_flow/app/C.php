<?php
namespace App;
use Illuminate\Http\Request; use Illuminate\Support\Facades\DB;
class Repo { public function __construct(private \PDO $db) {}
  public function search(string $s) { return $this->db->query("SELECT * FROM a WHERE n LIKE '%$s%'"); } // 5
  public function byId(int $s) { return $this->db->query("SELECT * FROM a WHERE id=$s"); } }
class C { public function __construct(private Repo $repo) {}
  public function index(Request $request) {
    $this->repo->search($request->input('s')); $this->repo->byId($request->input('s'));
    User::orderByRaw($request->get('sort')); // 10
    DB::table('x')->whereRaw("a = " . $request->a); // 11
    $data = $request->validate(['dir' => 'in:asc,desc', 'name' => 'string']);
    DB::select("select * from t order by a " . $data['dir']); DB::select("select * from t order by a " . $data['name']); // 13
    return view('home', ['q' => $request->q, 'n' => 5])->with('bio', $request->input('bio')); }
}
