<?php

namespace App\Http\Controllers;

use App\Models\Note;
use Illuminate\Http\Request;

class NoteController
{
    public function index(Request $request)
    {
        $text = (string) $request->query('q', '');

        return view('notes', ['notes' => Note::matching($text)]);
    }

    public function greeting(Request $request)
    {
        return view('greeting', ['name' => $request->input('name', 'you')]);
    }
}
