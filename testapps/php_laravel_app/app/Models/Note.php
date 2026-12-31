<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Note extends Model
{
    public $timestamps = false;

    protected $guarded = [];

    /** The public notes with this text. */
    public static function matching(string $text)
    {
        return static::where('hidden', 0)
            ->whereRaw("body like '%$text%'")
            ->orderBy('id')
            ->get();
    }
}
