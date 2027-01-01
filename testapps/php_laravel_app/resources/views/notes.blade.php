<h1>Notes</h1>
<ul>
@foreach ($notes as $note)
    <li>{{ $note->body }}</li>
@endforeach
</ul>
